import { createHash } from "node:crypto";

import { generateSigKeyPair, signWithSuite } from "../../src/suite/index.js";

import type { AnchorQueryFetch } from "../../src/verify/anchor-query.js";
import type { RecordEnvelope } from "../../src/verify/envelope.js";
import type { ExportedBatch } from "../../src/verify/types.js";

/**
 * A batch of the ledger, built here and not captured from a chain.
 *
 * The rules that read a batch are tested against data made by this file from
 * the documented schemes, with `node:crypto` for every hash: nothing here
 * calls the function it is used to check. The signature is made with the
 * suite's signer (`signWithSuite`); the node's own cross-language vectors in
 * `tests/vectors/node/` pin that signer and the verifier to the Go keeper.
 *
 *   D(m)           = SHA-512(m) || SHA3-512(m)                    (the One digest)
 *   str(x)         = u32be(byteLength(utf8(x))) || utf8(x)
 *   entry          = str(authority) || str(stream) || u64be(sequence) || str(version) || str(cid) || str(digest)
 *   record         = hex(D("ultidem-record/v1|" || entry))
 *   leaf           = D(0x00 || utf8(record))
 *   node           = D(0x01 || left || right), an odd level pairing its last node with itself
 *   signed text    = "ultidem-batch-auth/v3|<authority>|<seq>|<merkle root>|<record count>"
 *   signature      = sig-1 (ML-DSA-87 + P-384), purpose "batch-auth", over the signed text
 */

/** The One digest from `node:crypto`: SHA-512, then SHA3-512, 128 bytes. */
export const oneDigest = (input: string | Uint8Array): Buffer =>
  Buffer.concat([createHash("sha512").update(input).digest(), createHash("sha3-512").update(input).digest()]);

export const oneDigestHex = (input: string | Uint8Array): string => oneDigest(input).toString("hex");

/** CIDv1, raw, sha2-256, base32 lower without padding, from `node:crypto`. */
export function cidOf(content: string | Uint8Array): string {
  const bytes = Buffer.concat([Buffer.from([0x01, 0x55, 0x12, 0x20]), createHash("sha256").update(content).digest()]);
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let bits = 0;
  let value = 0;
  let out = "b";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return bits > 0 ? out + alphabet[(value << (5 - bits)) & 31] : out;
}

// ---------------------------------------------------------------------------
// The writer's key

export interface WriterKey {
  /** `sig-1.sec.<base64url>`. */
  secretKey: string;
  /** `sig-1.pub.<base64url>`: what the key list holds. */
  publicKey: string;
}

/** A fresh sig-1 writer key. */
export function makeWriterKey(): WriterKey {
  const { secretKey, publicKey } = generateSigKeyPair();
  return { secretKey, publicKey };
}

/** The same signature text with one byte of its body changed. */
export function tamperSig(signature: string): string {
  const prefix = "sig-1.sig.";
  const body = Buffer.from(signature.slice(prefix.length), "base64url");
  const at = body.length - 50;
  body[at] = (body[at] ?? 0) ^ 0x01;
  return prefix + body.toString("base64url");
}

// ---------------------------------------------------------------------------
// Envelopes

/** A keyed handle: a whole HMAC-SHA-512 in hex, 128 characters. Any 128 hex stand in for one here. */
export const HANDLE: string = "5a".repeat(64);
/** A slot label: 64 hex. */
export const LABEL: string = "c3".repeat(32);

export interface EnvelopeFields {
  authorityId?: string;
  recordStream?: string;
  sequence: number;
  version?: string;
  /** The payload's bytes; the CID and digest are theirs unless `payloadRef` is given. */
  content?: string;
  payloadRef?: RecordEnvelope["payloadRef"];
  statement?: string;
}

/** An envelope; a subject root carries its content inline as the statement. */
export function makeEnvelope(fields: EnvelopeFields): RecordEnvelope {
  const recordStream = fields.recordStream ?? "profile";
  const root = recordStream === "subject-root";
  const content = fields.content ?? (root ? `{"t":"root","n":${fields.sequence}}` : `ciphertext ${fields.sequence}`);
  const statement = fields.statement ?? (root ? content : undefined);
  return {
    authorityId: fields.authorityId ?? `self-signed:${HANDLE}`,
    recordStream,
    sequence: fields.sequence,
    version: fields.version ?? (root ? "4.0" : ""),
    payloadRef: fields.payloadRef ?? { cid: cidOf(content), digest: oneDigestHex(content) },
    ...(statement !== undefined ? { statement } : {})
  };
}

/** Three envelopes: a profile, a subject root carrying its statement, and saved data in a slot. */
export function makeEnvelopes(): RecordEnvelope[] {
  return [
    makeEnvelope({ sequence: 7 }),
    makeEnvelope({ recordStream: "subject-root", sequence: 1 }),
    makeEnvelope({ recordStream: LABEL, sequence: 8 })
  ];
}

const u32be = (value: number): Buffer => {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(value, 0);
  return out;
};
const str = (value: string): Buffer => {
  const bytes = Buffer.from(value, "utf8");
  return Buffer.concat([u32be(bytes.length), bytes]);
};

/** One envelope's record entry, from the documented encoding. */
export function recordEntryOf(envelope: RecordEnvelope): Buffer {
  const seq = Buffer.alloc(8);
  seq.writeBigUInt64BE(BigInt(envelope.sequence), 0);
  return Buffer.concat([
    str(envelope.authorityId),
    str(envelope.recordStream),
    seq,
    str(envelope.version),
    str(envelope.payloadRef.cid),
    str(envelope.payloadRef.digest)
  ]);
}

/** The record commitment, from the documented formula. */
export function recordCommitmentOf(envelope: RecordEnvelope): string {
  return oneDigestHex(Buffer.concat([Buffer.from("ultidem-record/v1|", "utf8"), recordEntryOf(envelope)]));
}

const leafOf = (recordCommitment: string): Buffer =>
  oneDigest(Buffer.concat([Buffer.from([0x00]), Buffer.from(recordCommitment, "utf8")]));

/** The batch Merkle root over record commitments; one leaf is its own root. */
export function merkleRootOf(recordCommitments: readonly string[]): string {
  let level = recordCommitments.map(leafOf);
  while (level.length > 1) {
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i] as Buffer;
      const right = level[i + 1] ?? left;
      next.push(oneDigest(Buffer.concat([Buffer.from([0x01]), left, right])));
    }
    level = next;
  }
  return (level[0] as Buffer).toString("hex");
}

/** The batch root over the envelopes, from the documented schemes. */
export const rootOfEnvelopes = (envelopes: readonly RecordEnvelope[]): string =>
  merkleRootOf(envelopes.map(recordCommitmentOf));

/** An envelope as the LCD's proto-JSON renders it: defaults omitted, uint64 as text, bytes as base64. */
export function envelopeLcdJson(envelope: RecordEnvelope): Record<string, unknown> {
  return {
    authority_id: envelope.authorityId,
    record_stream: envelope.recordStream,
    sequence: String(envelope.sequence),
    payload_ref: { cid: envelope.payloadRef.cid, digest: envelope.payloadRef.digest },
    ...(envelope.version !== "" ? { version: envelope.version } : {}),
    ...(envelope.statement ? { statement: Buffer.from(envelope.statement, "utf8").toString("base64") } : {})
  };
}

// ---------------------------------------------------------------------------
// A signed batch

export interface BatchTuple {
  authorityId: string;
  batchSeq: number;
  merkleRoot: string;
  recordCount: number;
}

/** The one line of text the batch author signs. */
export const signedTextOf = (tuple: BatchTuple): string =>
  `ultidem-batch-auth/v3|${tuple.authorityId}|${tuple.batchSeq}|${tuple.merkleRoot}|${tuple.recordCount}`;

/** sig-1 over the signed text, purpose `batch-auth`: `sig-1.sig.<base64url>`. */
export function signBatch(writer: WriterKey, tuple: BatchTuple): string {
  return signWithSuite(writer.secretKey, "batch-auth", new TextEncoder().encode(signedTextOf(tuple)));
}

export interface SignedBatch {
  writer: WriterKey;
  envelopes: RecordEnvelope[];
  tuple: BatchTuple;
  /** `sig-1.sig.<base64url>`. */
  signature: string;
  /** The batch as the feed carries it. */
  exported: ExportedBatch;
}

export const TX_HASH = "ABCDEF";
export const BATCH_HEIGHT = 5000;

/** The root of a zero-record tick, from the documented scheme. */
export const TICK_ROOT_OF: string = oneDigestHex(Buffer.concat([Buffer.from([0x00]), Buffer.from("ultidem-batch/tick/v1", "utf8")]));

export function makeSignedBatch(envelopes: RecordEnvelope[] = makeEnvelopes(), writer: WriterKey = makeWriterKey()): SignedBatch {
  const tuple: BatchTuple = {
    authorityId: "ultidem",
    batchSeq: 129,
    merkleRoot: envelopes.length === 0 ? TICK_ROOT_OF : rootOfEnvelopes(envelopes),
    recordCount: envelopes.length
  };
  return {
    writer,
    envelopes,
    tuple,
    signature: signBatch(writer, tuple),
    exported: {
      authorityId: tuple.authorityId,
      batchSeq: tuple.batchSeq,
      merkleRoot: tuple.merkleRoot,
      txHash: TX_HASH,
      txHeight: BATCH_HEIGHT,
      recordCount: envelopes.length
    }
  };
}

// ---------------------------------------------------------------------------
// A mocked LCD, shaped as ultidemd's grpc-gateway serves it: replies under
// `batch` and `entry`, uint64 as strings, bytes as standard base64, `authority_sig` as its sig-1 text.

export const LCD = "http://ultidem-node:1317";
export const KID = "ca50f1bf7c24b9c0";
export const SUBMITTER = "cosmos1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnrql8a";
/** The height every state reply says it was answered at. */
export const VIEW_HEIGHT: number = BATCH_HEIGHT + 400;

export interface LcdOverrides {
  /** Fields of the stored batch to override; null serves a 404. */
  batch?: Record<string, unknown> | null;
  /** The whole body of the batch reply. */
  batchBody?: unknown;
  /** Fields of the `MsgSubmitBatch` in the tx to override. */
  tx?: Record<string, unknown>;
  /** Fields of the key-list entry to override; null serves a 404. */
  entry?: Record<string, unknown> | null;
  /** The whole body of the entry reply. */
  entryBody?: unknown;
  /** `x-cosmos-block-height` on every reply; null sends none. */
  stateHeight?: number | null;
  /** The same header on the entry reply only (a load-balanced LCD answering from another node). */
  entryStateHeight?: number;
  /** How old the view block is. Default 5 s. */
  viewAgeMs?: number;
  /** An HTTP status to answer one path with instead. */
  status?: { path: string; code: number };
}

export function listKeyJson(signed: SignedBatch, fields: Record<string, unknown> = {}): Record<string, unknown> {
  return { kid: KID, public_key: signed.writer.publicKey, ...fields };
}

export const BATCH_PATH = (signed: SignedBatch): string =>
  `/ultidem/anchor/v1/batch/${signed.tuple.authorityId}/${signed.tuple.batchSeq}`;
export const GREATEST_PATH = (signed: SignedBatch): string => `/ultidem/anchor/v1/greatest-batch/${signed.tuple.authorityId}`;
export const ENTRY_PATH = (signed: SignedBatch): string => `/ultidem/anchor/v1/authority/${signed.tuple.authorityId}`;
export const TX_PATH: string = `/cosmos/tx/v1beta1/txs/${TX_HASH}`;
export const blockPath = (height: number): string => `/cosmos/base/tendermint/v1beta1/blocks/${height}`;

export function mockLcd(signed: SignedBatch, o: LcdOverrides = {}): { fetchFn: AnchorQueryFetch; urls: string[] } {
  const urls: string[] = [];
  const t = signed.tuple;
  const submit = {
    authority_id: t.authorityId,
    batch_seq: String(t.batchSeq),
    merkle_root: t.merkleRoot,
    authority_kid: KID,
    authority_sig: signed.signature
  };
  const now = Date.now();
  const block = (height: number, ageMs: number): { status: number; body: unknown } => ({
    status: 200,
    body: { sdk_block: { header: { height: String(height), time: new Date(now - ageMs).toISOString() } } }
  });
  const viewAgeMs = o.viewAgeMs ?? 5_000;
  const routes: Record<string, { status: number; body: unknown }> = {
    [BATCH_PATH(signed)]: {
      status: o.batch === null ? 404 : 200,
      body: o.batchBody ?? {
        batch: {
          ...submit,
          // The node's gateway emits defaults: a tick says "0".
          record_count: String(t.recordCount),
          block_height: String(BATCH_HEIGHT),
          ...o.batch
        }
      }
    },
    [GREATEST_PATH(signed)]: {
      status: o.batch === null ? 404 : 200,
      body: o.batchBody ?? {
        batch: {
          ...submit,
          // The node's gateway emits defaults: a tick says "0".
          record_count: String(t.recordCount),
          block_height: String(BATCH_HEIGHT),
          ...o.batch
        }
      }
    },
    [ENTRY_PATH(signed)]: {
      status: o.entry === null ? 404 : 200,
      body: o.entryBody ?? {
        entry: {
          authority_id: t.authorityId,
          keys: [listKeyJson(signed)],
          submitters: [SUBMITTER],
          ...o.entry
        }
      }
    },
    [blockPath(VIEW_HEIGHT)]: block(VIEW_HEIGHT, viewAgeMs),
    ...(o.entryStateHeight !== undefined ? { [blockPath(o.entryStateHeight)]: block(o.entryStateHeight, viewAgeMs) } : {}),
    [TX_PATH]: {
      status: 200,
      body: {
        tx: {
          body: {
            messages: [
              {
                "@type": "/ultidem.anchor.v1.MsgSubmitBatch",
                signer: SUBMITTER,
                ...submit,
                records: signed.envelopes.map(envelopeLcdJson),
                ...o.tx
              }
            ]
          }
        },
        tx_response: { code: 0, height: String(BATCH_HEIGHT) }
      }
    }
  };
  const fetchFn: AnchorQueryFetch = async (url) => {
    urls.push(url);
    const path = url.slice(LCD.length);
    const route = routes[path];
    if (!route) {
      throw new Error(`unrouted URL in test: ${url}`);
    }
    const height =
      o.stateHeight === null
        ? null
        : path === ENTRY_PATH(signed) && o.entryStateHeight !== undefined
          ? o.entryStateHeight
          : (o.stateHeight ?? VIEW_HEIGHT);
    return {
      status: o.status?.path === path ? o.status.code : route.status,
      body: Response.json(route.body).body,
      headers: { get: (name: string) => (name.toLowerCase() === "x-cosmos-block-height" && height !== null ? String(height) : null) }
    };
  };
  return { fetchFn, urls };
}

export const reasonOf = (result: { ok: boolean; reason?: string }): string | undefined =>
  result.ok ? undefined : result.reason;
