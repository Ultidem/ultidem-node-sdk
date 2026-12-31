import { utf8 } from "../internal/utf8.js";
import { digestHex } from "../suite/hash.js";

/**
 * The record entry and the record commitment: how one record envelope is
 * bound into its batch.
 *
 * A batch carries its record envelopes in the transaction. Nothing about a
 * record is committed by a value the writer supplies: every reader derives
 * the record commitment from the envelope's own fields, and the batch Merkle
 * tree folds those commitments (`merkle.ts`).
 *
 *   str(x)  = u32be(byteLength(utf8(x))) || utf8(x)
 *   entry   = str(authority_id) || str(record_stream) || u64be(sequence)
 *             || str(version) || str(payload_ref.cid) || str(payload_ref.digest)
 *   recordCommitment = hex( D( utf8("ultidem-record/v1|") || entry ) )
 *
 * `D` is the One digest, `SHA-512(m) || SHA3-512(m)`: the commitment is 256
 * lowercase hex characters. `version` is "" for every record that is not a
 * subject root, so it encodes as four zero bytes. The subject-root statement
 * carried inline is bound through `payload_ref` (its CID and digest are the
 * statement's), not by a separate field.
 *
 * The same bytes are built by the chain's keeper and by every other reader;
 * `tests/vectors/node/record-commitment.json` holds them to one answer.
 */

/** Domain prefix hashed ahead of the record entry. */
export const RECORD_COMMITMENT_DOMAIN = "ultidem-record/v1|";

/** A payload pointer: the content's CID and the One digest of its bytes. */
export interface RecordPayloadRef {
  cid: string;
  /** The One digest of the payload's bytes: 256 lowercase hex characters. */
  digest: string;
}

/** One record envelope as a batch carries it. */
export interface RecordEnvelope {
  /** The record's own authority: `self-signed:` and the holder's 128-hex handle. */
  authorityId: string;
  /** `subject-root`, `profile`, or a 64-hex slot label. */
  recordStream: string;
  /** 1 .. 2^53 - 1. */
  sequence: number;
  /** The subject-root version ("4.0"); "" for every other record. */
  version: string;
  payloadRef: RecordPayloadRef;
  /** The subject-root statement's UTF-8 text; absent or "" for every other record. */
  statement?: string;
}

/** The fields the record entry encodes. */
export type RecordEntryFields = Pick<RecordEnvelope, "authorityId" | "recordStream" | "version" | "payloadRef"> & {
  /** A safe integer, or decimal text for a value a double cannot hold. */
  sequence: number | string | bigint;
};

const U64_MAX = (1n << 64n) - 1n;

function u64(value: number | string | bigint): bigint {
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new RangeError("Sequence is not an integer");
  if (typeof value === "string" && !/^(0|[1-9][0-9]*)$/u.test(value)) throw new RangeError("Sequence is not decimal text");
  if (typeof value === "string" && value.length > 20) throw new RangeError("Sequence is outside uint64");
  const n = BigInt(value);
  if (n < 0n || n > U64_MAX) throw new RangeError("Sequence is outside uint64");
  return n;
}

function str(text: string): Uint8Array {
  if (typeof text !== "string") throw new TypeError("Expected text");
  const bytes = utf8(text);
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

/** The record entry bytes (see the module comment). Throws for a sequence outside uint64. */
export function recordEntry(envelope: RecordEntryFields): Uint8Array {
  const seq = new Uint8Array(8);
  new DataView(seq.buffer).setBigUint64(0, u64(envelope.sequence), false);
  const parts = [
    str(envelope.authorityId),
    str(envelope.recordStream),
    seq,
    str(envelope.version),
    str(envelope.payloadRef.cid),
    str(envelope.payloadRef.digest),
  ];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** `hex(D(utf8("ultidem-record/v1|") || recordEntry(envelope)))`: 256 lowercase hex. */
export function computeRecordCommitment(envelope: RecordEntryFields): string {
  const entry = recordEntry(envelope);
  const domain = utf8(RECORD_COMMITMENT_DOMAIN);
  const input = new Uint8Array(domain.length + entry.length);
  input.set(domain);
  input.set(entry, domain.length);
  return digestHex(input);
}
