import { parseUintField } from "./decimal.js";
import { digestHex, isDigestHex } from "../suite/hash.js";
import { isStrictCid, strictCidOf } from "./ledger/encoding.js";
import { computeMerkleRoot, leafFor } from "./merkle.js";
import { computeRecordCommitment, type RecordEnvelope } from "./record.js";
import { fail, ok, type VerifyResult } from "./reasons.js";

export type { RecordEnvelope, RecordPayloadRef } from "./record.js";

/**
 * Record envelopes: what a batch carries.
 *
 * `MsgSubmitBatch` carries its member record envelopes in the transaction
 * itself, and the keeper refuses a batch whose envelopes do not fold to its
 * `merkle_root`. Block history therefore IS the record archive: a verifier
 * holding the chain's transactions can enumerate and verify every record
 * without any Ultidem service.
 *
 * An envelope carries six things and nothing else: the record's authority,
 * its stream, its sequence, its payload reference, the subject-root version
 * and, on a subject root only, the statement itself. No commitment travels
 * with it: every reader derives the record commitment from these fields
 * (`record.ts`), and the batch tree folds those (`merkle.ts`). The stream
 * decides the record's type: `subject-root`, `profile`, or a 64-hex slot
 * label for saved data.
 *
 * The record grammar is closed. The keeper refuses anything outside it before
 * a transaction reaches a block, and {@link checkRecordEnvelope} re-checks it
 * on read.
 */

/** The fixed marker whose leaf is the root of every empty liveness tick. */
export const EMPTY_BATCH_MARKER = "ultidem-batch/tick/v1";

/** Root of a zero-record liveness tick: `leafFor(EMPTY_BATCH_MARKER)`, a One digest. */
export const TICK_ROOT: string = leafFor(EMPTY_BATCH_MARKER);

/** The largest inline subject-root statement, in UTF-8 bytes. */
export const MAX_STATEMENT_BYTES = 49_152;

/** The largest sum of inline statement bytes in one batch. */
export const MAX_BATCH_STATEMENT_BYTES = 1_048_576;

/** The most records one batch may carry. */
export const MAX_BATCH_RECORDS = 512;

const SELF_SIGNED = /^self-signed:[a-f0-9]{128}$/u;
const SLOT_LABEL = /^[a-f0-9]{64}$/u;
const VERSION = /^[0-9A-Za-z.+-]{1,16}$/u;

/** Valid text on the wire: no NUL, no unpaired surrogate (so it is valid UTF-8). */
function isText(value: unknown): value is string {
  return typeof value === "string" && !value.includes("\0") && !/\p{Cs}/u.test(value);
}

/** True when `stream` is one the record grammar admits. */
export function isRecordStream(stream: string): boolean {
  return stream === "subject-root" || stream === "profile" || SLOT_LABEL.test(stream);
}

/**
 * The closed record grammar, checked on one envelope as the keeper checks it
 * at admission, plus the stateful statement binding:
 *
 *   - `authorityId` is `self-signed:` and 128 lowercase hex;
 *   - `recordStream` is `subject-root`, `profile` or 64 lowercase hex;
 *   - `sequence` is an integer in 1 .. 2^53 - 1;
 *   - `payloadRef` is present: `cid` the one strict CID form, `digest` a One
 *     digest;
 *   - a subject root carries a `version` from its grammar and a non-empty
 *     statement of at most 49,152 bytes; every other record carries neither;
 *
 * all `envelope-invalid` when broken. Then, on a subject root, the statement's
 * own CID and digest must be `payloadRef`'s (`commitment-mismatch`).
 */
export function checkRecordEnvelope(envelope: RecordEnvelope): VerifyResult {
  return checkEnvelope(envelope);
}

function checkEnvelope(envelope: RecordEnvelope, batch?: { bytes: number }): VerifyResult {
  const where = {
    authorityId: envelope?.authorityId,
    recordStream: envelope?.recordStream,
    sequence: envelope?.sequence
  };
  const invalid = (why: string): VerifyResult => fail("envelope-invalid", { ...where, why });
  if (!closedObject(envelope, NORMALIZED_KEYS)) return invalid("not an envelope");
  if (!isText(envelope.authorityId) || !SELF_SIGNED.test(envelope.authorityId)) {
    return invalid("authority_id is not self-signed: and 128 lowercase hex");
  }
  if (!isText(envelope.recordStream) || !isRecordStream(envelope.recordStream)) {
    return invalid("record_stream is not subject-root, profile or a 64-hex label");
  }
  if (!Number.isSafeInteger(envelope.sequence) || envelope.sequence < 1) {
    return invalid("sequence is not an integer in 1 .. 2^53 - 1");
  }
  const ref = envelope.payloadRef;
  if (!closedObject(ref, PAYLOAD_REF_KEYS) || !isText(ref.cid) || !isStrictCid(ref.cid) || !isDigestHex(ref.digest)) {
    return invalid("payload_ref is absent or not a strict CID and a One digest");
  }
  if (!isText(envelope.version)) return invalid("version is not text");
  const statement = textField(envelope.statement);
  if (!isText(statement)) return invalid("statement is not text");
  if (envelope.recordStream !== "subject-root") {
    if (envelope.version !== "") return invalid("version is set on a record that is not a subject root");
    if (statement !== "") return invalid("a statement is carried on a record that is not a subject root");
    return ok();
  }
  if (!VERSION.test(envelope.version)) return invalid("a subject root's version is outside its grammar");
  const bytes = new TextEncoder().encode(statement);
  if (bytes.length === 0) return invalid("a subject root carries no statement");
  if (bytes.length > MAX_STATEMENT_BYTES) return invalid("the statement is over 49,152 bytes");
  if (batch) batch.bytes += bytes.length;
  if (digestHex(bytes) !== ref.digest || strictCidOf(bytes) !== ref.cid) {
    return fail("commitment-mismatch", { ...where, why: "the statement's CID or digest is not payload_ref's" });
  }
  return ok();
}

/**
 * Fold a batch's envelopes to their Merkle root, a One digest: each record
 * commitment is derived from its envelope and becomes a leaf, in batch
 * order. Zero envelopes is a liveness tick and folds to {@link TICK_ROOT}.
 */
export function foldEnvelopes(envelopes: readonly RecordEnvelope[]): string {
  if (envelopes.length === 0) {
    return TICK_ROOT;
  }
  return computeMerkleRoot(envelopes.map((envelope) => leafFor(computeRecordCommitment(envelope))));
}

/**
 * Verify a batch's envelopes against its committed root: every envelope is in
 * the record grammar ({@link checkRecordEnvelope}), the batch is within its
 * record and statement bounds (`envelope-invalid`), the record count is
 * given and is the number of envelopes (a missing or ill-typed count fails
 * closed: `[a,b,c]` and `[a,b,c,c]` are different batches), and the derived record commitments fold to
 * `merkleRoot` exactly (`envelope-fold-mismatch`). The same rule the keeper
 * enforces at acceptance, so a batch read back from a transaction can be
 * re-proven by anyone.
 */
export function verifyEnvelopesFoldToRoot(
  envelopes: readonly RecordEnvelope[],
  merkleRoot: string,
  recordCount: number
): VerifyResult {
  if (typeof recordCount !== "number" || !Number.isSafeInteger(recordCount) || recordCount < 0) {
    return fail("envelope-fold-mismatch", { why: "the batch gives no well-formed record count" });
  }
  if (envelopes.length > MAX_BATCH_RECORDS) {
    return fail("envelope-invalid", { why: `the batch carries ${envelopes.length} records`, max: MAX_BATCH_RECORDS });
  }
  const batch = { bytes: 0 };
  for (const envelope of envelopes) {
    const checked = checkEnvelope(envelope, batch);
    if (!checked.ok) {
      return checked;
    }
    if (batch.bytes > MAX_BATCH_STATEMENT_BYTES) {
      return fail("envelope-invalid", { why: `the batch carries ${batch.bytes} statement bytes` });
    }
  }
  if (recordCount !== envelopes.length) {
    return fail("envelope-fold-mismatch", {
      why: "the record count is not the number of envelopes",
      recordCount,
      envelopeCount: envelopes.length
    });
  }
  const folded = foldEnvelopes(envelopes);
  if (folded !== merkleRoot) {
    return fail("envelope-fold-mismatch", {
      expectedMerkleRoot: merkleRoot,
      foldedMerkleRoot: folded,
      envelopeCount: envelopes.length
    });
  }
  return ok();
}

const NORMALIZED_KEYS = new Set(["authorityId", "recordStream", "sequence", "payloadRef", "version", "statement"]);
const ENVELOPE_KEYS = new Set(["authority_id", "record_stream", "sequence", "payload_ref", "version", "statement"]);
const PAYLOAD_REF_KEYS = new Set(["cid", "digest"]);

function closedObject(value: unknown, keys: ReadonlySet<string>): Record<string, unknown> | null {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return null;
  }
  return Object.keys(value).every((key) => keys.has(key)) ? (value as Record<string, unknown>) : null;
}

/** Proto-JSON text: a string, or absent for the default "". */
function textField(value: unknown): string | null {
  return value === undefined ? "" : typeof value === "string" ? value : null;
}

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u;

/**
 * The `bytes statement` field as proto-JSON renders it: standard base64 with
 * padding, the one spelling that re-encodes to itself, read as UTF-8 text.
 * Absent is the default "". Anything else (URL-safe or unpadded base64, a
 * non-canonical last character, bytes that are not UTF-8) is null.
 */
function statementField(value: unknown): string | null {
  if (value === undefined) {
    return "";
  }
  if (typeof value !== "string" || !BASE64.test(value)) {
    return null;
  }
  const bytes = Buffer.from(value, "base64");
  if (bytes.toString("base64") !== value) {
    return null;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Parse one envelope out of LCD protobuf-JSON (snake_case field names,
 * uint64 rendered as strings, defaults omitted). Returns null when the shape
 * is not an envelope of this ledger, including one that carries any field
 * outside the six (`sidechain_commitment`, `anchor_commitment`, `schema_id`,
 * `locator`, `ext` and `payload_ref.content_encoding` are not fields of this
 * format): the caller treats that as an anomaly, never as an empty batch.
 * The statement is `bytes` on the wire, so proto-JSON carries it as
 * standard base64; it is returned as its UTF-8 text. The grammar itself is
 * {@link checkRecordEnvelope}'s.
 */
export function parseEnvelopeJson(raw: unknown): RecordEnvelope | null {
  const record = closedObject(raw, ENVELOPE_KEYS);
  if (record === null) {
    return null;
  }
  const sequence = parseUintField(record.sequence);
  const authorityId = textField(record.authority_id);
  const recordStream = textField(record.record_stream);
  const version = textField(record.version);
  const statement = statementField(record.statement);
  if (sequence === null || authorityId === null || recordStream === null || version === null || statement === null) {
    return null;
  }
  const ref = closedObject(record.payload_ref, PAYLOAD_REF_KEYS);
  if (ref === null) {
    return null;
  }
  const cid = textField(ref.cid);
  const digest = textField(ref.digest);
  if (cid === null || digest === null) {
    return null;
  }
  return {
    authorityId,
    recordStream,
    sequence,
    version,
    payloadRef: { cid, digest },
    ...(statement !== "" ? { statement } : {})
  };
}
