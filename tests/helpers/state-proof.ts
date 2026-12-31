import { createHash, randomBytes } from "node:crypto";

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import type { CommitJson, CommitSigJson, HeaderJson, SignedHeaderJson, ValidatorJson } from "../../src/verify/cometbft.js";
import type { BatchProofBundle } from "../../src/verify/proof-bundle.js";
import type { ExportedBatch } from "../../src/verify/types.js";

/**
 * Build a synthetic state proof and signed header independently of the
 * verifier. This checks the encodings against a second implementation.
 * Only a proof captured from a node can test interoperability with it.
 *
 *   ICS23 (IAVL and simple specs): leaf = SHA-256(prefix || len(key) || key || len(SHA-256(value)) || SHA-256(value)),
 *                                  inner = SHA-256(prefix || child || suffix)
 *   CometBFT: RFC 6962 tree over the header's 14 encoded fields; the
 *             validator-set hash over `SimpleValidator`s; a length-delimited
 *             `CanonicalVote` as the bytes a precommit signs (Ed25519).
 *
 * What the proof proves is ours: the stored `Batch` carries the batch's
 * Merkle root, a One digest.
 */

const sha256 = (...parts: Uint8Array[]): Buffer => createHash("sha256").update(Buffer.concat(parts)).digest();

// ── protobuf, written out ───────────────────────────────────────────────────

export function varint(value: number | bigint): Buffer {
  let n = BigInt(value);
  const out: number[] = [];
  for (;;) {
    const byte = Number(n & 0x7fn);
    n >>= 7n;
    if (n > 0n) {
      out.push(byte | 0x80);
    } else {
      out.push(byte);
      return Buffer.from(out);
    }
  }
}

const tag = (field: number, wire: number): Buffer => varint((field << 3) | wire);
/** A length-delimited field; proto3 leaves an empty one out. */
export const bytesField = (field: number, bytes: Uint8Array): Buffer =>
  bytes.length === 0 ? Buffer.alloc(0) : Buffer.concat([tag(field, 2), varint(bytes.length), bytes]);
const stringField = (field: number, value: string): Buffer => bytesField(field, Buffer.from(value, "utf8"));
/** A varint field; proto3 leaves a zero out. */
export const uintField = (field: number, value: number | bigint): Buffer =>
  value === 0 || value === 0n ? Buffer.alloc(0) : Buffer.concat([tag(field, 0), varint(value)]);
/** An sfixed64 field, little-endian; left out when zero. */
const sfixed64Field = (field: number, value: number | bigint): Buffer => {
  if (value === 0) {
    return Buffer.alloc(0);
  }
  const out = Buffer.alloc(8);
  out.writeBigInt64LE(BigInt(value), 0);
  return Buffer.concat([tag(field, 1), out]);
};

// ── the stored batch ────────────────────────────────────────────────────────

export interface ProofTuple {
  authorityId: string;
  batchSeq: number;
  merkleRoot: string;
  recordCount: number;
  blockHeight: number;
  authorityKid: string;
  authoritySig: string;
}

/** `0x01 || authority || "|" || uint64 big-endian sequence`. */
export function storeKeyOf(authorityId: string, batchSeq: number): Buffer {
  const seq = Buffer.alloc(8);
  seq.writeBigUInt64BE(BigInt(batchSeq), 0);
  return Buffer.concat([Buffer.from([0x01]), Buffer.from(`${authorityId}|`, "utf8"), seq]);
}

/**
 * `ultidem.anchor.v1.Batch`, canonical proto3: 1 authority_id, 2 batch_seq,
 * 3 merkle_root, 4 record_count, 5 block_height, 6 authority_kid,
 * 7 authority_sig, in field order, defaults left out.
 */
export function batchValueOf(tuple: ProofTuple): Buffer {
  return Buffer.concat([
    stringField(1, tuple.authorityId),
    uintField(2, tuple.batchSeq),
    stringField(3, tuple.merkleRoot),
    uintField(4, tuple.recordCount),
    uintField(5, tuple.blockHeight),
    stringField(6, tuple.authorityKid),
    stringField(7, tuple.authoritySig)
  ]);
}

/** A raw field for building non-canonical values in tests: a tag and its encoded body. */
export const rawField = (field: number, wire: number, body: Buffer): Buffer => Buffer.concat([tag(field, wire), body]);

// ── ICS23 existence proofs ──────────────────────────────────────────────────

const HASH_SHA256 = 1;
const LENGTH_VAR_PROTO = 1;

interface Step {
  prefix: Buffer;
  suffix: Buffer;
}

/** One existence proof and the root it folds to. */
export function existenceProof(key: Buffer, value: Buffer, leafPrefix: Buffer, path: Step[]): { proof: Buffer; root: Buffer } {
  const valueHash = sha256(value);
  let root = sha256(leafPrefix, varint(key.length), key, varint(valueHash.length), valueHash);
  for (const step of path) {
    root = sha256(step.prefix, root, step.suffix);
  }
  // LeafOp: 1 hash, 2 prehash_key (none), 3 prehash_value, 4 length, 5 prefix.
  const leafOp = Buffer.concat([
    uintField(1, HASH_SHA256),
    uintField(3, HASH_SHA256),
    uintField(4, LENGTH_VAR_PROTO),
    bytesField(5, leafPrefix)
  ]);
  // InnerOp: 1 hash, 2 prefix, 3 suffix.
  const innerOps = path.map((step) =>
    bytesField(4, Buffer.concat([uintField(1, HASH_SHA256), bytesField(2, step.prefix), bytesField(3, step.suffix)]))
  );
  // ExistenceProof: 1 key, 2 value, 3 leaf, 4 path. CommitmentProof: 1 exist.
  const exist = Buffer.concat([bytesField(1, key), bytesField(2, value), bytesField(3, leafOp), ...innerOps]);
  return { proof: bytesField(1, exist), root };
}

const filler = (byte: number): Buffer => Buffer.alloc(32, byte);

// ── CometBFT ────────────────────────────────────────────────────────────────

/** RFC 6962: a leaf is SHA-256(0x00 || item), a node SHA-256(0x01 || left || right), split at the largest power of two below n. */
export function rfc6962Root(items: readonly Uint8Array[]): Buffer {
  if (items.length === 0) {
    return Buffer.alloc(0);
  }
  if (items.length === 1) {
    return sha256(Buffer.from([0x00]), items[0] as Uint8Array);
  }
  let split = 1;
  while (split * 2 < items.length) {
    split *= 2;
  }
  return sha256(Buffer.from([0x01]), rfc6962Root(items.slice(0, split)), rfc6962Root(items.slice(split)));
}

const hex = (value: string | undefined): Buffer => Buffer.from(value ?? "", "hex");

/** `google.protobuf.Timestamp` of an RFC 3339 UTC time with up to nine fractional digits. */
function timestampOf(value: string): Buffer {
  const [whole, fraction = ""] = value.replace(/Z$/u, "").split(".");
  const seconds = Date.parse(`${whole as string}Z`) / 1000;
  const nanos = Number(fraction.padEnd(9, "0"));
  return Buffer.concat([uintField(1, seconds), uintField(2, nanos)]);
}

function blockIdOf(blockId: { hash: string; parts?: { total: number; hash: string } } | undefined): Buffer {
  if (!blockId?.hash) {
    return Buffer.alloc(0);
  }
  const parts = Buffer.concat([uintField(1, blockId.parts?.total ?? 0), bytesField(2, hex(blockId.parts?.hash))]);
  return Buffer.concat([bytesField(1, hex(blockId.hash)), bytesField(2, parts)]);
}

/** The header hash: the RFC 6962 root of its fourteen fields, each a protobuf message or a wrapped scalar. */
export function headerHashOf(header: HeaderJson): Buffer {
  const wrapped = (value: string | undefined): Buffer => bytesField(1, hex(value));
  return rfc6962Root([
    Buffer.concat([uintField(1, BigInt(header.version?.block ?? 0)), uintField(2, BigInt(header.version?.app ?? 0))]),
    stringField(1, header.chain_id),
    uintField(1, BigInt(header.height)),
    timestampOf(header.time),
    blockIdOf(header.last_block_id as { hash: string; parts?: { total: number; hash: string } } | undefined),
    wrapped(header.last_commit_hash),
    wrapped(header.data_hash),
    wrapped(header.validators_hash),
    wrapped(header.next_validators_hash),
    wrapped(header.consensus_hash),
    wrapped(header.app_hash),
    wrapped(header.last_results_hash),
    wrapped(header.evidence_hash),
    wrapped(header.proposer_address)
  ]);
}

/** The validator-set hash: the RFC 6962 root of each `SimpleValidator { 1: PublicKey { 4: mldsa65 }, 2: voting_power }`. */
export function validatorsHashOf(validators: readonly ValidatorJson[]): Buffer {
  return rfc6962Root(
    validators.map((validator) =>
      Buffer.concat([
        bytesField(1, bytesField(4, Buffer.from(validator.pub_key.value, "base64"))),
        uintField(2, BigInt(validator.voting_power))
      ])
    )
  );
}

/**
 * What a precommit signs: a length-delimited `CanonicalVote { 1: type = 2,
 * 2: height (sfixed64), 3: round (sfixed64), 4: block_id, 5: timestamp,
 * 6: chain_id }`. A zero round is left out.
 */
export function voteSignBytesOf(chainId: string, commit: CommitJson, timestamp: string): Buffer {
  const body = Buffer.concat([
    uintField(1, 2),
    sfixed64Field(2, BigInt(commit.height)),
    sfixed64Field(3, commit.round),
    bytesField(4, blockIdOf(commit.block_id as { hash: string; parts?: { total: number; hash: string } })),
    bytesField(5, timestampOf(timestamp)),
    stringField(6, chainId)
  ]);
  return Buffer.concat([varint(body.length), body]);
}

export interface TestValidator {
  /** The ML-DSA-65 secret key. */
  privateKey: Uint8Array;
  json: ValidatorJson;
}

/** Build a validator with an optional reproducible key seed. */
export function makeValidator(votingPower: number | bigint, seed: Uint8Array = randomBytes(32)): TestValidator {
  const { secretKey: privateKey, publicKey } = ml_dsa65.keygen(seed);
  const raw = Buffer.from(publicKey);
  return {
    privateKey,
    json: {
      // The address is the first 20 bytes of SHA-256(public key).
      address: sha256(raw).subarray(0, 20).toString("hex").toUpperCase(),
      pub_key: { type: "cometbft/PubKeyMlDsa65", value: raw.toString("base64") },
      voting_power: String(votingPower)
    }
  };
}

const upper = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex").toUpperCase();

/** A header at `height` committing `appHash`, signed by `signers` out of `validators`. */
export function signHeader(args: {
  chainId: string;
  height: number | bigint;
  appHash: string;
  validators: readonly TestValidator[];
  /** Who precommits. Default: every validator. */
  signers?: readonly TestValidator[];
  nilVoter?: TestValidator;
  round?: number;
}): SignedHeaderJson {
  const validatorsHash = upper(validatorsHashOf(args.validators.map((validator) => validator.json)));
  const header: HeaderJson = {
    version: { block: "11" },
    chain_id: args.chainId,
    height: String(args.height),
    time: "2026-12-04T12:00:05.123456789Z",
    last_block_id: { hash: upper(filler(0xa1)), parts: { total: 1, hash: upper(filler(0xa2)) } },
    last_commit_hash: upper(filler(0xa3)),
    data_hash: upper(filler(0xa4)),
    validators_hash: validatorsHash,
    next_validators_hash: validatorsHash,
    consensus_hash: upper(filler(0xa5)),
    app_hash: args.appHash,
    last_results_hash: upper(filler(0xa6)),
    evidence_hash: upper(filler(0xa7)),
    proposer_address: (args.validators[0] as TestValidator).json.address
  };
  const commit: CommitJson = {
    height: header.height,
    round: args.round ?? 0,
    block_id: { hash: upper(headerHashOf(header)), parts: { total: 1, hash: upper(filler(0xa8)) } },
    signatures: []
  };
  const signers = new Set(args.signers ?? args.validators);
  commit.signatures = args.validators.map((validator, index): CommitSigJson => {
    if (!signers.has(validator)) {
      // BlockIDFlagAbsent: no signature, no vote.
      return { block_id_flag: 1 };
    }
    const timestamp = `2026-12-04T12:00:06.${String(index + 1).padStart(9, "0")}Z`;
    const nil = args.nilVoter === validator;
    const vote = nil ? { ...commit, block_id: { hash: "" } } : commit;
    return {
      block_id_flag: nil ? 3 : 2,
      validator_address: validator.json.address,
      timestamp,
      signature: Buffer.from(ml_dsa65.sign(voteSignBytesOf(args.chainId, vote, timestamp), validator.privateKey, { extraEntropy: false })).toString("base64")
    };
  });
  return { header, commit };
}

// ── the bundle ──────────────────────────────────────────────────────────────

export const PROOF_CHAIN_ID = "ultidem-2";

export interface BuiltProof {
  tuple: ProofTuple;
  /** The batch as the feed carries it. */
  batch: ExportedBatch;
  /** The bundle with no signed header. */
  bundle: BatchProofBundle;
  /** The app hash the two proofs fold to, computed here: uppercase hex. */
  appHash: string;
}

/**
 * A proof that `tuple` is in the `anchor` store: an IAVL existence proof
 * with one inner step (the leaf on the left), under a multistore proof with
 * two (the store on the right, then on the left).
 */
export function buildProof(tuple: ProofTuple, storeName = "anchor"): BuiltProof {
  const key = storeKeyOf(tuple.authorityId, tuple.batchSeq);
  const value = batchValueOf(tuple);
  // IAVL leaf prefix: 0x00, then height, size and version; an inner node's
  // prefix ends with the length byte of the child hash that follows.
  const iavl = existenceProof(key, value, Buffer.from([0x00, 0x02, 0xc8, 0x01]), [
    { prefix: Buffer.from([0x02, 0x04, 0xc8, 0x01, 0x20]), suffix: Buffer.concat([Buffer.from([0x20]), filler(0xb1)]) }
  ]);
  const simple = existenceProof(Buffer.from(storeName, "utf8"), iavl.root, Buffer.from([0x00]), [
    { prefix: Buffer.concat([Buffer.from([0x01]), filler(0xb2)]), suffix: Buffer.alloc(0) },
    { prefix: Buffer.from([0x01]), suffix: filler(0xb3) }
  ]);
  const appHash = upper(simple.root);
  const queryHeight = tuple.blockHeight + 10;
  return {
    tuple,
    batch: {
      authorityId: tuple.authorityId,
      batchSeq: tuple.batchSeq,
      merkleRoot: tuple.merkleRoot,
      txHash: null,
      txHeight: null,
      recordCount: tuple.recordCount
    },
    bundle: {
      authorityId: tuple.authorityId,
      batchSeq: tuple.batchSeq,
      queryHeight,
      key: key.toString("base64"),
      value: value.toString("base64"),
      iavlProof: iavl.proof.toString("base64"),
      simpleProof: simple.proof.toString("base64"),
      header: { height: queryHeight + 1, chainId: PROOF_CHAIN_ID, appHash, time: "2026-12-04T12:00:05.123456789Z" }
    },
    appHash
  };
}
