import { deadline } from "../internal/http.js";
import { parseUintField } from "./decimal.js";

import { isDigestHex } from "../suite/hash.js";
import { checkBatchDigests } from "./anchor-query.js";
import { verifyBatchAuthorship } from "./batch-authorship.js";
import {
  checkAdmissionStateFresh,
  resolveListAdmission,
  type AuthorityRegistryKey,
} from "./key-list.js";
import {
  MAX_BATCH_RECORDS,
  parseEnvelopeJson,
  verifyEnvelopesFoldToRoot,
  type RecordEnvelope,
} from "./envelope.js";
import {
  lcdGetJson,
  lcdBaseUrl,
  GRPC_CODE_NOT_FOUND,
  type LcdQueryFetch,
} from "./lcd.js";
import { SIG_1, sigSuiteOf } from "../suite/index.js";
import { fail, ok, type VerifyFailure } from "./reasons.js";
import type { ExportedBatch } from "./types.js";

/**
 * Transaction-level batch verification.
 *
 * A batch is committed by a typed `MsgSubmitBatch` that CARRIES its member
 * record envelopes, the authority key ID, and the authorship signature.
 * Fetching the transaction by hash therefore yields the batch's entire record
 * content, re-provable offline:
 *
 *   1. the tx executed successfully and carries exactly one MsgSubmitBatch
 *      whose (authority_id, batch_seq, merkle_root) equals the
 *      batch under verification;
 *   2. every envelope is in the closed record grammar, and the record
 *      commitments derived from them fold to the committed merkle_root;
 *   3. the authorship signature verifies over the root and the record count
 *      (the number of envelopes carried), under a key the chain's key list
 *      admits (given `writerKeys`) or a key you hand in.
 *
 * For state-level confirmation without a tx hash, use `verifyBatchAnchored`
 * (anchor-query.ts): it reads the same facts from consensus state. This path
 * exists because the TRANSACTION is where the envelopes live: it is how a
 * verifier recovers records, not just confirms roots.
 *
 * The message type URL and the proto-JSON field names read below are
 * the ledger node's.
 */

const MSG_SUBMIT_BATCH_TYPE = "/ultidem.anchor.v1.MsgSubmitBatch";

/** Minimal shape of the LCD `GET /cosmos/tx/v1beta1/txs/{hash}` response. */
export interface LcdTxByHashResponse {
  code?: number;
  tx?: {
    body?: {
      messages?: Array<Record<string, unknown>>;
      memo?: unknown;
      timeout_height?: unknown;
      unordered?: unknown;
      timeout_timestamp?: unknown;
      extension_options?: unknown;
      non_critical_extension_options?: unknown;
    };
  } | null;
  tx_response?: { code?: number; height?: string };
}

/** Injectable fetch so callers can supply timeouts, proxies, or a test double. */
export type VerifyFetch = LcdQueryFetch;

/** Choose record recovery, pinned authorship or admission under pinned writer keys. */
export type VerifyBatchTxOptions = (
  | { mode: "recovery"; authorityPublicKey?: never; writerKeys?: never }
  | { mode: "authorship"; authorityPublicKey: string; writerKeys?: never }
  | {
      mode: "key-list";
      writerKeys: readonly string[];
      authorityPublicKey?: never;
    }
) & {
  /** Cosmos LCD base URL, e.g. `https://lcd.ultidem.com`. */
  lcdUrl: string;
  /** Required cosmos submitter address. Omit ONLY if you accept any sender. */
  expectedSender?: string;
  /** Bound on the age of the key-list state; see `AdmissionStateFreshOptions.maxStateAgeMs`. */
  maxStateAgeMs?: number | null;
  /** The reader's clock, in ms since the epoch. Default `Date.now`. */
  now?: () => number;
  /** Whole-operation timeout. Default 15s. */
  timeoutMs?: number;
  signal?: AbortSignal;
  fetchFn?: VerifyFetch;
};

function validPolicy(options: VerifyBatchTxOptions): boolean {
  if (
    !options ||
    ("expectedSender" in options &&
      (typeof options.expectedSender !== "string" ||
        !options.expectedSender.trim()))
  )
    return false;
  switch (options.mode) {
    case "authorship":
      return (
        !("writerKeys" in options) &&
        sigSuiteOf(options.authorityPublicKey) === SIG_1
      );
    case "key-list":
      return (
        !("authorityPublicKey" in options) &&
        Array.isArray(options.writerKeys) &&
        options.writerKeys.length > 0 &&
        Array.from(options.writerKeys).every((k) => sigSuiteOf(k) === SIG_1)
      );
    case "recovery":
      return !("authorityPublicKey" in options || "writerKeys" in options);
    default:
      return false;
  }
}

/** The decoded content of a verified batch transaction. */
export interface VerifiedBatchTx {
  mode: VerifyBatchTxOptions["mode"];
  signer: string;
  authorityId: string;
  batchSeq: number;
  merkleRoot: string;
  envelopes: RecordEnvelope[];
  /** The number of envelopes, signed with the root. */
  recordCount: number;
  authorityKid: string;
  /** Height the tx executed at, or null when the LCD did not say. */
  height: number | null;
  /** When `writerKeys` was given: the key-list key that signed the batch. Null otherwise. */
  writerKey: AuthorityRegistryKey | null;
}

interface ParsedSubmitBatch {
  signer: string;
  authorityId: string;
  batchSeq: number;
  merkleRoot: string;
  authorityKid: string;
  /** `sig-1.sig.…`, or null when absent. */
  authoritySig: string | null;
  rawRecords: unknown[];
}

/** The fields of a `MsgSubmitBatch` in proto-JSON; anything else is not this message. */
const SUBMIT_BATCH_KEYS = new Set([
  "@type",
  "signer",
  "authority_id",
  "batch_seq",
  "merkle_root",
  "records",
  "authority_kid",
  "authority_sig",
]);

/** Parse a MsgSubmitBatch out of LCD proto-JSON. Null = not parseable, or a field outside the message. */
function parseSubmitBatchJson(
  message: Record<string, unknown>,
): ParsedSubmitBatch | null {
  if (!Object.keys(message).every((key) => SUBMIT_BATCH_KEYS.has(key))) {
    return null;
  }
  const batchSeq = parseUintField(message.batch_seq);
  if (
    batchSeq === null ||
    typeof message.authority_id !== "string" ||
    typeof message.merkle_root !== "string"
  ) {
    return null;
  }
  // A string field on the wire: the sig-1 text itself.
  const rawSig = message.authority_sig;
  if (rawSig !== undefined && typeof rawSig !== "string") {
    return null;
  }
  const signature: string | null =
    typeof rawSig === "string" && rawSig !== "" ? rawSig : null;
  const rawRecords = message.records ?? [];
  if (!Array.isArray(rawRecords)) {
    return null;
  }
  return {
    ...baseParsed(message, batchSeq),
    authoritySig: signature,
    rawRecords,
  };
}

function baseParsed(
  message: Record<string, unknown>,
  batchSeq: number,
): Omit<ParsedSubmitBatch, "authoritySig" | "rawRecords"> {
  return {
    signer: typeof message.signer === "string" ? message.signer : "",
    authorityId: message.authority_id as string,
    batchSeq,
    merkleRoot: message.merkle_root as string,
    authorityKid:
      typeof message.authority_kid === "string" ? message.authority_kid : "",
  };
}

/**
 * Verify a batch against its committing transaction. In order:
 *
 *   1. the expected `merkleRoot` is a One digest (`batch-digest-invalid`) and
 *      the batch names a tx (`chain-anchor-missing`);
 *   2. the tx exists (`chain-anchor-missing`), executed with code 0, and
 *      carries exactly one well-typed `MsgSubmitBatch` committing our tuple
 *      (`chain-anchor-mismatch`);
 *   3. `expectedSender`, when given, is its signer (`chain-sender-mismatch`);
 *   4. every envelope is well-typed (`envelope-fold-mismatch`), in the
 *      record grammar (`envelope-invalid`, `commitment-mismatch`), and the
 *      derived record commitments fold to the root (`envelope-fold-mismatch`);
 *   5. with `writerKeys`: the key list admits the batch at the tx height
 *      (`resolveListAdmission`), the signature verifies under the listed key
 *      (`authority-signature-invalid`), and the list state is current
 *      (`chain-view-stale`);
 *   6. with `authorityPublicKey`: the signature verifies under that key
 *      (`authority-signature-invalid`).
 *
 * Fails closed: a transport error throws (so the caller can distinguish
 * "could not check" from "checked and rejected"), while a definitive absence
 * returns `chain-anchor-missing`.
 *
 * On success, returns the verified tx content, envelopes included, so a
 * caller recovering records does not re-parse the response.
 */
export async function verifyBatchTx(
  batch: ExportedBatch,
  options: VerifyBatchTxOptions,
): Promise<
  | (VerifyFailure & { verified?: never })
  | { ok: true; verified: VerifiedBatchTx }
> {
  options = { ...options };
  if (!validPolicy(options)) return fail("invalid-verification-policy");
  if (options.mode === "key-list") options.writerKeys = [...options.writerKeys];
  if (!isDigestHex(batch.merkleRoot)) {
    return fail("batch-digest-invalid", {
      why: "merkleRoot is not a One digest (256 lowercase hex)",
    });
  }
  // A batch with no on-chain pointer cannot be verified this way: fail
  // closed here; state-level lookup (`verifyBatchAnchored`) needs no hash.
  if (typeof batch.txHash !== "string" || batch.txHash.length === 0) {
    return fail("chain-anchor-missing", { why: "batch carries no txHash" });
  }
  const base = lcdBaseUrl(options.lcdUrl);
  const url = `${base}/cosmos/tx/v1beta1/txs/${encodeURIComponent(batch.txHash)}`;
  const fetchFn = options.fetchFn ?? globalThis.fetch;

  const remaining = deadline(options.timeoutMs ?? 15_000);
  const response = await lcdGetJson(url, remaining(), fetchFn, options.signal);
  if (response.status === 404)
    return fail("chain-anchor-missing", { txHash: batch.txHash });
  return verifyTransaction(
    response.payload as LcdTxByHashResponse | null,
    batch,
    options,
    remaining,
    fetchFn,
  );
}

async function verifyTransaction(
  payload: LcdTxByHashResponse | null,
  batch: ExportedBatch,
  options: VerifyBatchTxOptions,
  remaining: () => number,
  fetchFn: LcdQueryFetch,
): ReturnType<typeof verifyBatchTx> {
  // Some cosmos-sdk LCD versions answer 200 with a gRPC NotFound (code 5) or
  // an empty body instead of a 404.
  if (!payload?.tx || payload.code === GRPC_CODE_NOT_FOUND) {
    return fail("chain-anchor-missing", { txHash: batch.txHash });
  }
  // The tx must have executed successfully. A failed tx anchored nothing.
  const execCode = payload.tx_response?.code;
  if (execCode !== 0) {
    return fail("chain-anchor-mismatch", { txResponseCode: execCode ?? null });
  }

  const bodyShape = checkAnchorTxBody(payload.tx.body);
  if (bodyShape !== null) {
    return fail("chain-anchor-mismatch", { why: bodyShape });
  }
  const submit = (
    payload.tx.body?.messages as Array<Record<string, unknown>>
  )[0] as Record<string, unknown>;
  const parsed = parseSubmitBatchJson(submit);
  if (parsed === null) {
    return fail("chain-anchor-mismatch", {
      why: "MsgSubmitBatch fields are ill-typed",
    });
  }
  if (
    parsed.authorityId !== batch.authorityId ||
    parsed.batchSeq !== batch.batchSeq ||
    parsed.merkleRoot !== batch.merkleRoot
  ) {
    // A hash alone is not provenance: the tx must commit exactly OUR tuple.
    return fail("chain-anchor-mismatch", {
      expected: {
        authorityId: batch.authorityId,
        batchSeq: batch.batchSeq,
        merkleRoot: batch.merkleRoot,
      },
      actual: {
        authorityId: parsed.authorityId,
        batchSeq: parsed.batchSeq,
        merkleRoot: parsed.merkleRoot,
      },
    });
  }
  if (options.expectedSender && parsed.signer !== options.expectedSender) {
    return fail("chain-sender-mismatch", {
      expectedSender: options.expectedSender,
      observedSender: parsed.signer,
    });
  }
  const envelopes: RecordEnvelope[] = [];
  if (parsed.rawRecords.length > MAX_BATCH_RECORDS) {
    return fail("envelope-invalid", {
      why: `the batch carries ${parsed.rawRecords.length} records`,
      max: MAX_BATCH_RECORDS,
    });
  }
  for (const raw of parsed.rawRecords) {
    const envelope = parseEnvelopeJson(raw);
    if (!envelope)
      return fail("envelope-fold-mismatch", {
        why: "an envelope in the tx is ill-typed",
      });
    envelopes.push(envelope);
  }
  const fold = verifyEnvelopesFoldToRoot(
    envelopes,
    batch.merkleRoot,
    batch.recordCount,
  );
  if (!fold.ok) {
    return fold;
  }
  const heightRaw = payload.tx_response?.height;
  const height =
    typeof heightRaw === "string" &&
    /^\d+$/u.test(heightRaw) &&
    Number.isSafeInteger(Number(heightRaw))
      ? Number(heightRaw)
      : null;
  const digests = checkBatchDigests(parsed.merkleRoot, envelopes.length);
  if (digests !== null) {
    return digests;
  }
  // The count is derived from what the tx carries and signed with the root.
  const tuple = {
    authorityId: batch.authorityId,
    batchSeq: batch.batchSeq,
    merkleRoot: batch.merkleRoot,
    recordCount: envelopes.length,
  };
  const verifySig = (key: string): boolean =>
    parsed.authoritySig !== null &&
    verifyBatchAuthorship(tuple, parsed.authoritySig, key);
  let writerKey: AuthorityRegistryKey | null = null;
  // Admission is re-checked against chain state when the caller pinned
  // writer keys to check it by.
  if (options.mode === "key-list") {
    // The entry's submitters are the CURRENT ones (an update replaces
    // them), so the tx signer of an old batch is not checked against
    // them; `expectedSender` above is the caller's own statement.
    const admitted = await resolveListAdmission({
      lcdUrl: options.lcdUrl,
      authorityId: batch.authorityId,
      authorityKid: parsed.authorityKid,
      blockHeight: height,
      writerKeys: options.writerKeys,
      timeoutMs: remaining(),
      signal: options.signal,
      fetchFn,
    });
    if (!admitted.ok) {
      return admitted;
    }
    if (!verifySig(admitted.key)) {
      return fail("authority-signature-invalid", { kid: parsed.authorityKid });
    }
    const stale = await checkAdmissionStateFresh({
      lcdUrl: options.lcdUrl,
      stateHeights: [admitted.stateHeight],
      ...(options.maxStateAgeMs !== undefined
        ? { maxStateAgeMs: options.maxStateAgeMs }
        : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
      timeoutMs: remaining(),
      signal: options.signal,
      fetchFn,
    });
    if (stale !== null) {
      return stale;
    }
    writerKey = admitted.listKey;
  }
  if (options.mode === "authorship") {
    if (parsed.authoritySig === null) {
      return fail("authority-signature-invalid", {
        why: "tx carries no authorship signature",
      });
    }
    if (!verifySig(options.authorityPublicKey)) {
      return fail("authority-signature-invalid", { kid: parsed.authorityKid });
    }
  }
  return {
    ...ok(),
    verified: {
      mode: options.mode,
      signer: parsed.signer,
      authorityId: parsed.authorityId,
      batchSeq: parsed.batchSeq,
      merkleRoot: parsed.merkleRoot,
      envelopes: envelopes,
      recordCount: envelopes.length,
      authorityKid: parsed.authorityKid,
      height,
      writerKey,
    },
  };
}

const TX_BODY_KEYS = new Set([
  "messages",
  "memo",
  "timeout_height",
  "unordered",
  "timeout_timestamp",
  "extension_options",
  "non_critical_extension_options",
]);

/**
 * The final anchor transaction-body grammar, read from the LCD's JSON form of
 * the body: exactly one message in total and it is a `MsgSubmitBatch`, an
 * empty memo, `timeout_height` 0, `timeout_timestamp` ABSENT (a present
 * timestamp, zero included, is refused), `unordered` false and no extension
 * options of either kind. A field the body grammar does not have is refused.
 * The node refuses the same bodies (code 26), so a reply that shows one is
 * not a transaction of this ledger. Returns why it fails, or null.
 */
function checkAnchorTxBody(body: unknown): string | null {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    return "the tx carries no body";
  }
  const fields = body as Record<string, unknown>;
  const extra = Object.keys(fields).find((key) => !TX_BODY_KEYS.has(key));
  if (extra !== undefined) {
    return `the tx body carries a field the grammar does not have: ${extra}`;
  }
  const messages = fields.messages;
  if (!Array.isArray(messages) || messages.length !== 1) {
    return `an anchor tx carries exactly one message, found ${Array.isArray(messages) ? messages.length : 0}`;
  }
  const only = messages[0] as unknown;
  if (
    only === null ||
    typeof only !== "object" ||
    (only as Record<string, unknown>)["@type"] !== MSG_SUBMIT_BATCH_TYPE
  ) {
    return "the tx's one message is not a MsgSubmitBatch";
  }
  if (fields.memo !== undefined && fields.memo !== "") {
    return "an anchor tx carries no memo";
  }
  const timeoutHeight = fields.timeout_height;
  if (
    timeoutHeight !== undefined &&
    timeoutHeight !== "0" &&
    timeoutHeight !== 0
  ) {
    return "an anchor tx carries no timeout_height";
  }
  if (
    fields.timeout_timestamp !== undefined &&
    fields.timeout_timestamp !== null
  ) {
    return "an anchor tx carries no timeout_timestamp";
  }
  if (fields.unordered !== undefined && fields.unordered !== false) {
    return "an anchor tx is not unordered";
  }
  for (const key of [
    "extension_options",
    "non_critical_extension_options",
  ] as const) {
    const options = fields[key];
    if (
      options !== undefined &&
      options !== null &&
      !(Array.isArray(options) && options.length === 0)
    ) {
      return `an anchor tx carries no ${key}`;
    }
  }
  return null;
}
