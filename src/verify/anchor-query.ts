import { deadline } from "../internal/http.js";
import { isDigestHex } from "../suite/hash.js";
import { verifyBatchAuthorship } from "./batch-authorship.js";
import { TICK_ROOT } from "./envelope.js";
import { checkAdmissionStateFresh, resolveListAdmission } from "./key-list.js";
import { parseUintField } from "./decimal.js";
import { lcdGetJson, lcdBaseUrl, GRPC_CODE_NOT_FOUND, type LcdQueryFetch, type LcdQueryResponse } from "./lcd.js";
import { fail, ok, type VerifyFailure, type VerifyResult } from "./reasons.js";
import type { ExportedBatch } from "./types.js";

/**
 * Typed batch verification: the batch root IS consensus state.
 *
 * A batch is committed by a typed `MsgSubmitBatch` message handled by the
 * chain's `x/anchor` module. You ask the chain what root is committed at
 * `(authority_id, batch_seq)` and require it to equal the
 * expected `merkleRoot`.
 *
 *  - It needs no `txHash`. The author and batch sequence identify the entry.
 *  - It is enumerable. `/ultidem/anchor/v1/batches/{authority}` walks
 *    every committed `batch_seq` independently of the publisher.
 *  - Authorization is consensus-enforced. `ultidemd` rejects `MsgSubmitBatch`
 *    unless the batch carries a valid authorship signature by a key on the
 *    authority's key-list entry. The stored signature, kid and record count make
 *    per-batch authorship independently re-verifiable; `key-list.ts` is the
 *    reader's side of the rule.
 *
 * The query path and the proto-JSON field names read in
 * {@link queryAnchorBatch} are the ledger node's (`authority_sig` is a
 * string field carrying the sig-1 text).
 */

export type AnchorQueryResponse = LcdQueryResponse;
/** Transport for reading chain anchor data. */
export type AnchorQueryFetch = LcdQueryFetch;

/** A batch as the chain reports it. */
export interface OnChainBatch {
  authorityId: string;
  batchSeq: number;
  merkleRoot: string;
  blockHeight: number | null;
  /** Kid of the key-list key that signed the batch. */
  authorityKid: string;
  /** The `sig-1.sig.…` authorship signature, or null when absent. */
  authoritySig: string | null;
  /** The number of records in the batch, signed with the Merkle root; 0 for a liveness tick. */
  recordCount: number;
}

/** Result of looking up a particular anchored batch. */
export type AnchorBatchLookup =
  | { kind: "found"; batch: OnChainBatch }
  | { kind: "not_found" }
  /** The reply is not evidence about our batch either way — fail closed. */
  | { kind: "anomaly"; reason: string };

/** Query parameters for a specific batch. */
export interface AnchorBatchQuery {
  lcdUrl: string;
  authorityId: string;
  batchSeq: number;
  timeoutMs?: number | undefined;
  signal?: AbortSignal | undefined;
  fetchFn?: AnchorQueryFetch;
}

interface RawBatch {
  authority_id?: unknown;
  batch_seq?: unknown;
  merkle_root?: unknown;
  record_count?: unknown;
  block_height?: unknown;
  authority_kid?: unknown;
  authority_sig?: unknown;
}

/** The fields of a stored `Batch` in proto-JSON; anything else is not this ledger's batch. */
const BATCH_KEYS = new Set([
  "authority_id",
  "batch_seq",
  "merkle_root",
  "record_count",
  "block_height",
  "authority_kid",
  "authority_sig"
]);

/** `authority_sig` is a string field (the sig-1 text); absent means none. */
function parseSigField(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

/**
 * Ask the chain which root is committed at `(authority_id, batch_seq)`.
 *
 * The response is required to ECHO the pair asked about. That is not paranoia
 * about the keeper (which reads by exact store key) but about everything between
 * you and it: an `lcdUrl` pointed at a different chain, or a proxy serving a
 * cached or rewritten body, would otherwise let a root from a DIFFERENT batch
 * be compared against your row. A pair that does not echo is an `anomaly`
 * rather than a mismatch — the reply is not evidence either way.
 */
export async function queryAnchorBatch(query: AnchorBatchQuery): Promise<AnchorBatchLookup> {
  const url =
    `${lcdBaseUrl(query.lcdUrl)}/ultidem/anchor/v1/batch/` +
    `${encodeURIComponent(query.authorityId)}/` +
    `${encodeURIComponent(String(query.batchSeq))}`;

  const fetchFn = query.fetchFn ?? globalThis.fetch;
  const { status, payload } = await lcdGetJson(url, query.timeoutMs ?? 15_000, fetchFn, query.signal);
  if (status === 404) {
    return { kind: "not_found" };
  }

  return readBatchReply(payload, query.authorityId, query.batchSeq);
}

/**
 * Read a `{batch}` reply. `batchSeq` null means "the greatest batch": any
 * number echoes, the authority must still echo.
 */
function readBatchReply(payload: unknown, authorityId: string, batchSeq: number | null): AnchorBatchLookup {
  const body = payload as { batch?: RawBatch; code?: unknown } | null;
  if (body === null || typeof body !== "object") {
    return { kind: "anomaly", reason: "LCD returned 200 with a non-object body" };
  }
  // Some gateway/proxy versions answer a gRPC NotFound as 200 + {code: 5}.
  if (body.code === GRPC_CODE_NOT_FOUND) {
    return { kind: "not_found" };
  }
  const raw = body.batch;
  if (raw === undefined || raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    // A real x/anchor 200 ALWAYS carries `batch`. Its absence means you are not
    // talking to x/anchor (wrong LCD, an interstitial, a rewritten body) — which
    // is NOT the same statement as "no batch is committed there".
    return { kind: "anomaly", reason: "LCD returned 200 with no `batch` object" };
  }
  const extra = Object.keys(raw).find((key) => !BATCH_KEYS.has(key));
  if (extra !== undefined) {
    return { kind: "anomaly", reason: `batch carries a field this ledger does not have: ${extra}` };
  }

  const merkleRoot = raw.merkle_root;
  if (typeof merkleRoot !== "string" || merkleRoot.length === 0) {
    return { kind: "anomaly", reason: "batch present but merkle_root is absent or not a string" };
  }
  const seq = parseUintField(raw.batch_seq);
  if (seq === null) {
    return { kind: "anomaly", reason: "batch present but batch_seq is not a canonical decimal string" };
  }
  // A liveness tick says "0"; the count is never omitted.
  const recordCount = parseUintField(raw.record_count);
  if (recordCount === null) {
    return { kind: "anomaly", reason: "batch present but record_count is not a canonical decimal string" };
  }
  const blockHeight = parseUintField(raw.block_height);
  if (blockHeight === null) {
    return { kind: "anomaly", reason: "batch present but block_height is not a canonical decimal string" };
  }
  if (raw.authority_id !== authorityId || (batchSeq !== null && seq !== batchSeq)) {
    return {
      kind: "anomaly",
      reason:
        "LCD answered about a DIFFERENT batch " +
        `(got ${String(raw.authority_id)}/${seq}, ` +
        `asked ${authorityId}/${batchSeq === null ? "greatest" : batchSeq})`
    };
  }

  return {
    kind: "found",
    batch: {
      authorityId,
      batchSeq: seq,
      merkleRoot,
      recordCount,
      blockHeight,
      authorityKid: typeof raw.authority_kid === "string" ? raw.authority_kid : "",
      authoritySig: parseSigField(raw.authority_sig)
    }
  };
}

/** Query parameters for the highest anchored batch. */
export interface GreatestBatchQuery {
  lcdUrl: string;
  authorityId: string;
  timeoutMs?: number | undefined;
  signal?: AbortSignal | undefined;
  fetchFn?: AnchorQueryFetch;
}

/**
 * Ask the chain for an authority's greatest batch: the stored batch with the
 * greatest `batch_seq` (not the one committed last), at
 * `/ultidem/anchor/v1/greatest-batch/{authority_id}`. The reply must echo the
 * authority; `not_found` when the authority has written no batch.
 */
export async function queryGreatestBatch(query: GreatestBatchQuery): Promise<AnchorBatchLookup> {
  const url = `${lcdBaseUrl(query.lcdUrl)}/ultidem/anchor/v1/greatest-batch/${encodeURIComponent(query.authorityId)}`;
  const fetchFn = query.fetchFn ?? globalThis.fetch;
  const { status, payload } = await lcdGetJson(url, query.timeoutMs ?? 15_000, fetchFn, query.signal);
  if (status === 404) {
    return { kind: "not_found" };
  }
  return readBatchReply(payload, query.authorityId, null);
}

/** Chain lookup settings for checking a batch against its anchor. */
export interface VerifyBatchAnchoredOptions {
  /** Cosmos LCD base URL, e.g. `https://lcd.ultidem.com`. */
  lcdUrl: string;
  /**
   * If set, require this address to be one of the key-list entry's CURRENT
   * submitters (an update replaces them, so this says who may submit now,
   * not who submitted an old batch). The authorship signature is the
   * per-batch binding.
   */
  expectedSubmitter?: string;
  /**
   * The writer public keys you trust (`sig-1.pub.…`), pinned from
   * somewhere other than `lcdUrl`. When set, the batch must be signed by one
   * of them, or it fails `writer-key-untrusted`. List every key that wrote
   * what you read, retired ones included. Without it the key list is trusted
   * as the LCD reports it, as batch roots are.
   */
  writerKeys?: readonly string[];
  /**
   * Bound on the age of the key-list state a pass rests on; see
   * `AdmissionStateFreshOptions.maxStateAgeMs`.
   */
  maxStateAgeMs?: number | null;
  /** The reader's clock, in ms since the epoch. Default `Date.now`. */
  now?: () => number;
  timeoutMs?: number | undefined;
  signal?: AbortSignal | undefined;
  fetchFn?: AnchorQueryFetch;
}

/**
 * A batch's root is a One digest: 256 lowercase hex characters. A root of any
 * other form (the 64 characters of a SHA-256 tree included) is not a batch of
 * this ledger, nor is a batch without records whose root is not the tick
 * root, nor a record count that is not a non-negative safe integer:
 * `batch-digest-invalid`. Returns null when the pair is well formed.
 */
export function checkBatchDigests(merkleRoot: string, recordCount: number): VerifyFailure | null {
  if (!isDigestHex(merkleRoot)) {
    return fail("batch-digest-invalid", { why: "merkle_root is not a One digest (256 lowercase hex)" });
  }
  if (!Number.isSafeInteger(recordCount) || recordCount < 0) {
    return fail("batch-digest-invalid", { why: "record_count is not a non-negative integer" });
  }
  if (recordCount === 0 && merkleRoot !== TICK_ROOT) {
    return fail("batch-digest-invalid", { why: "a batch without records carries a root other than the tick root" });
  }
  return null;
}

/**
 * Confirm a batch against typed consensus state. In order:
 *
 *   1. the expected `merkleRoot` is a One digest (`batch-digest-invalid`);
 *   2. the chain holds a batch at the sequence position
 *      (`chain-anchor-missing`), and its root equals ours
 *      (`chain-anchor-mismatch`);
 *   3. the stored record count is well formed, a record-less batch has the
 *      tick root (`batch-digest-invalid`), the expected count matches
 *      the chain's (`chain-anchor-mismatch`), and the batch carries
 *      an authorship signature (`authority-signature-invalid`);
 *   4. the key list admits it ({@link resolveListAdmission}): the authority
 *      has an entry that is not revoked at the batch's height
 *      (`authority-unregistered`; unreadable: `key-list-unavailable`),
 *      `authority_kid` names a key on it (`authority-signature-invalid`),
 *      that key is not revoked from a height at or below the batch, under
 *      any kid (`writer-key-revoked`), and it is one of `writerKeys` when
 *      you pin them (`writer-key-untrusted`);
 *   5. `expectedSubmitter`, when given, is one of the entry's submitters
 *      (`chain-sender-mismatch`);
 *   6. the signature verifies over (authority, number, root, record count)
 *      under that key (`authority-signature-invalid`);
 *   7. the key-list state the pass rests on is current (`chain-view-stale`).
 *
 * A key retired by rotation is revoked at the height it stopped signing, so
 * what it signed before still verifies; a compromised key is revoked from a
 * height in the past and what it signed from there is disowned.
 *
 * Fails closed throughout: an unreadable reply is a failure, never a pass,
 * and a transport error throws so callers can distinguish "could not check"
 * from "checked and rejected".
 */
export async function verifyBatchAnchored(
  batch: ExportedBatch,
  options: VerifyBatchAnchoredOptions
): Promise<VerifyResult> {
  if (!isDigestHex(batch.merkleRoot)) {
    return fail("batch-digest-invalid", { why: "merkleRoot is not a One digest (256 lowercase hex)" });
  }
  const remaining = deadline(options.timeoutMs ?? 15_000);
  const fetchFn = options.fetchFn ?? globalThis.fetch;

  const lookup = await queryAnchorBatch({
    lcdUrl: options.lcdUrl,
    authorityId: batch.authorityId,
    batchSeq: batch.batchSeq,
    timeoutMs: remaining(),
    signal: options.signal,
    fetchFn
  });

  if (lookup.kind === "not_found") {
    return fail("chain-anchor-missing", { authorityId: batch.authorityId, batchSeq: batch.batchSeq });
  }
  if (lookup.kind === "anomaly") {
    return fail("chain-anchor-missing", { authorityId: batch.authorityId, anomaly: lookup.reason });
  }
  const onChain = lookup.batch;
  if (onChain.merkleRoot !== batch.merkleRoot) {
    return fail("chain-anchor-mismatch", {
      authorityId: batch.authorityId,
      batchSeq: batch.batchSeq,
      expectedMerkleRoot: batch.merkleRoot,
      onChainMerkleRoot: onChain.merkleRoot,
      onChainBlockHeight: onChain.blockHeight
    });
  }
  const digests = checkBatchDigests(onChain.merkleRoot, onChain.recordCount);
  if (digests !== null) {
    return digests;
  }
  if (typeof batch.recordCount !== "number" || !Number.isSafeInteger(batch.recordCount) || batch.recordCount < 0) {
    // The count is half the batch's authenticated identity: [a,b,c] and
    // [a,b,c,c] share a root. The count disambiguates them.
    return fail("chain-anchor-mismatch", {
      authorityId: batch.authorityId,
      batchSeq: batch.batchSeq,
      why: "missing or malformed expected record count"
    });
  }
  if (batch.recordCount !== onChain.recordCount) {
    return fail("chain-anchor-mismatch", {
      authorityId: batch.authorityId,
      batchSeq: batch.batchSeq,
      expectedRecordCount: batch.recordCount,
      onChainRecordCount: onChain.recordCount
    });
  }
  const signature = onChain.authoritySig;
  if (signature === null) {
    return fail("authority-signature-invalid", { why: "batch carries no authorship signature" });
  }
  const admitted = await resolveListAdmission({
    lcdUrl: options.lcdUrl,
    authorityId: batch.authorityId,
    authorityKid: onChain.authorityKid,
    blockHeight: onChain.blockHeight,
    ...(options.writerKeys !== undefined ? { writerKeys: options.writerKeys } : {}),
    timeoutMs: remaining(),
    signal: options.signal,
    fetchFn
  });
  if (!admitted.ok) {
    return admitted;
  }
  if (options.expectedSubmitter && !admitted.entry.submitters.includes(options.expectedSubmitter)) {
    return fail("chain-sender-mismatch", {
      expectedSubmitter: options.expectedSubmitter,
      registeredSubmitters: admitted.entry.submitters
    });
  }
  const authored = verifyBatchAuthorship(
    {
      authorityId: batch.authorityId,
      batchSeq: batch.batchSeq,
      merkleRoot: batch.merkleRoot,
      recordCount: onChain.recordCount
    },
    signature,
    admitted.key
  );
  if (!authored) {
    return fail("authority-signature-invalid", { kid: admitted.listKey.kid });
  }
  // Last: only a pass needs the state it rests on to be current.
  const stale = await checkAdmissionStateFresh({
    lcdUrl: options.lcdUrl,
    stateHeights: [admitted.stateHeight],
    ...(options.maxStateAgeMs !== undefined ? { maxStateAgeMs: options.maxStateAgeMs } : {}),
    ...(options.now !== undefined ? { now: options.now } : {}),
    timeoutMs: remaining(),
    signal: options.signal,
    fetchFn
  });
  return stale ?? ok();
}
