import { utf8 } from "../internal/utf8.js";
import { sha256 } from "../suite/accelerator.js";

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

/**
 * CometBFT header hashing, validator-set hashing, and precommit signature
 * verification — enough to check that a signed header was actually signed by a
 * chain's validator set.
 *
 * A verified commit authenticates the header under the supplied validator
 * set. Consensus verification also requires an independent pin for that set.
 *
 * Every algorithm here was first validated against what a running node
 * served, rather than derived from documentation:
 *
 *  - {@link hashHeader} reproduces the `block_id.hash` that the chain's own
 *    commit carries for that header.
 *  - {@link hashValidatorSet} reproduces the header's `validators_hash`.
 *  - {@link voteSignBytes} produces bytes the validator's real signature
 *    verifies against.
 *
 * Validators sign with ML-DSA-65 (CometBFT v0.40,
 * `cometbft/PubKeyMlDsa65`, `PublicKey.mldsa65` = field 4), pure with an
 * empty context over the vote sign bytes. A validator of any other key type
 * causes header verification to fail.
 *
 * Two encoding rules determine which bytes the verifier must check.
 *
 *  1. **CometBFT's Merkle tree is not ours.** It splits at the largest power of
 *     two below the item count, rather than pairing and duplicating the last
 *     node (the batch shape). Same 0x00/0x01 domain separation, different tree.
 *  2. **`CanonicalVote.round` is omitted when zero.** gogoproto applies proto3
 *     default-omission to the `sfixed64` height/round fields, so always
 *     emitting them changes the bytes covered by the signature.
 */

// ── protobuf writing ────────────────────────────────────────────────────────

class InvalidHeader extends Error {}

const MAX_UINT64 = (1n << 64n) - 1n;
const MAX_INT64 = MAX_UINT64 >> 1n;

function decimal(text: string, max = MAX_INT64, min = 1n): bigint {
  if (typeof text !== "string" || text.length > 20 || !/^(0|[1-9][0-9]*)$/u.test(text)) {
    throw new InvalidHeader("invalid decimal integer");
  }
  const value = BigInt(text);
  if (value < min || value > max) throw new InvalidHeader("integer out of range");
  return value;
}

function uvarint(value: number | bigint): Uint8Array {
  if (typeof value !== "bigint" && !Number.isSafeInteger(value)) throw new InvalidHeader("invalid varint");
  let n = BigInt(value);
  if (n < 0n || n > MAX_UINT64) throw new InvalidHeader("varint out of range");
  const out: number[] = [];
  while (n >= 128n) {
    out.push(Number(n & 127n) | 128);
    n >>= 7n;
  }
  out.push(Number(n));
  return Uint8Array.from(out);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

const tag = (field: number, wire: number): Uint8Array => uvarint((field << 3) | wire);

/** proto3 scalar: omitted when zero. */
const fieldVarint = (field: number, value: number | bigint): Uint8Array =>
  value === 0 || value === 0n ? new Uint8Array(0) : concat(tag(field, 0), uvarint(value));

const fieldBytes = (field: number, bytes: Uint8Array): Uint8Array =>
  bytes.length === 0
    ? new Uint8Array(0)
    : concat(tag(field, 2), uvarint(bytes.length), bytes);

const fieldString = (field: number, value: string): Uint8Array =>
  fieldBytes(field, utf8(value));

/** sfixed64, little-endian. Omitted when zero under the protobuf default-value rule. */
function fieldSFixed64(field: number, value: bigint): Uint8Array {
  if (value === 0n) return new Uint8Array(0);
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigInt64(0, value, true);
  return concat(tag(field, 1), buf);
}

const hexBytes = (hex: string | undefined): Uint8Array =>
  hex && hex.length > 0 ? Uint8Array.from(Buffer.from(hex, "hex")) : new Uint8Array(0);

/** `cdcEncode`: wrap a scalar in gogotypes.{String,Int64,Bytes}Value. */
const cdcString = (value: string): Uint8Array =>
  value === "" ? new Uint8Array(0) : fieldString(1, value);
const cdcInt64 = (value: bigint): Uint8Array => fieldVarint(1, value);
const cdcBytes = (value: Uint8Array): Uint8Array =>
  value.length === 0 ? new Uint8Array(0) : fieldBytes(1, value);

// ── CometBFT Merkle (distinct from the batch tree — see module note) ────────

const leafHash = (bytes: Uint8Array): Uint8Array =>
  sha256(concat(Uint8Array.from([0x00]), bytes));

const innerHash = (left: Uint8Array, right: Uint8Array): Uint8Array =>
  sha256(concat(Uint8Array.from([0x01]), left, right));

/** Largest power of two strictly less than `length`. */
function splitPoint(length: number): number {
  const k = 1 << (31 - Math.clz32(length));
  return k === length ? k >> 1 : k;
}

/** Compute a CometBFT Merkle root over the supplied byte slices. */
export function merkleRootFromByteSlices(items: readonly Uint8Array[]): Uint8Array {
  if (items.length === 0) return new Uint8Array(0);
  if (items.length === 1) return leafHash(items[0] as Uint8Array);
  const k = splitPoint(items.length);
  return innerHash(merkleRootFromByteSlices(items.slice(0, k)), merkleRootFromByteSlices(items.slice(k)));
}

// ── wire shapes as CometBFT's JSON RPC reports them ─────────────────────────

/** Block part count and commitment as returned by the node. */
export interface PartSetHeaderJson {
  total: number;
  hash: string;
}

/** Block hash and part set header from the node. */
export interface BlockIdJson {
  hash: string;
  parts?: PartSetHeaderJson;
  part_set_header?: PartSetHeaderJson;
}

/** Block header fields used to reconstruct the signed commitment. */
export interface HeaderJson {
  version?: { block?: string; app?: string };
  chain_id: string;
  height: string;
  time: string;
  last_block_id?: BlockIdJson;
  last_commit_hash?: string;
  data_hash?: string;
  validators_hash?: string;
  next_validators_hash?: string;
  consensus_hash?: string;
  app_hash?: string;
  last_results_hash?: string;
  evidence_hash?: string;
  proposer_address?: string;
}

/** One validator's vote in a commit. */
export interface CommitSigJson {
  block_id_flag: number;
  validator_address?: string;
  timestamp?: string;
  signature?: string | null;
}

/** Votes and block identifier at a given height and round. */
export interface CommitJson {
  height: string;
  round: number;
  block_id: BlockIdJson;
  signatures: CommitSigJson[];
}

/** Block header paired with its commit. */
export interface SignedHeaderJson {
  header: HeaderJson;
  commit: CommitJson;
}

/** Validator data used to check a signed header. */
export interface ValidatorJson {
  address: string;
  pub_key: { type: string; value: string };
  voting_power: string;
}

// ── encoding ────────────────────────────────────────────────────────────────

/**
 * Parse an RFC3339 timestamp to (seconds, nanos). Nanosecond precision is
 * required: CometBFT timestamps carry 9 fractional digits and `Date.parse`
 * truncates to milliseconds, which would change the signed bytes.
 */
export function parseRfc3339(value: string): { seconds: number; nanos: number } {
  if (typeof value !== "string" || value.length > 30) throw new InvalidHeader("invalid timestamp");
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/u.exec(value);
  if (!match || value.startsWith("0000")) throw new InvalidHeader("invalid timestamp");
  const seconds = Math.floor(Date.parse(`${match[1] as string}Z`) / 1000);
  // Date.parse normalizes impossible dates and hour 24.
  if (!Number.isFinite(seconds) || new Date(seconds * 1000).toISOString().slice(0, 19) !== match[1]) {
    throw new InvalidHeader("invalid timestamp components");
  }
  const nanos = Number(((match[2] ?? "") + "000000000").slice(0, 9));
  return { seconds, nanos };
}

const marshalTimestamp = (value: string): Uint8Array => {
  const { seconds, nanos } = parseRfc3339(value);
  return concat(fieldVarint(1, BigInt.asUintN(64, BigInt(seconds))), fieldVarint(2, nanos));
};

const marshalVersion = (version: HeaderJson["version"]): Uint8Array =>
  concat(fieldVarint(1, decimal(version?.block ?? "0", MAX_UINT64, 0n)), fieldVarint(2, decimal(version?.app ?? "0", MAX_UINT64, 0n)));

function marshalBlockId(blockId: BlockIdJson | undefined): Uint8Array {
  if (!blockId?.hash) return new Uint8Array(0);
  const parts = blockId.parts ?? blockId.part_set_header;
  const psh = concat(fieldVarint(1, parts?.total ?? 0), fieldBytes(2, hexBytes(parts?.hash)));
  return concat(fieldBytes(1, hexBytes(blockId.hash)), fieldBytes(2, psh));
}

/**
 * The header hash — the value a commit's `block_id.hash` refers to, and thus
 * what the validators actually signed over.
 */
export function hashHeader(header: HeaderJson): Uint8Array {
  return merkleRootFromByteSlices([
    marshalVersion(header.version),
    cdcString(header.chain_id),
    cdcInt64(decimal(header.height)),
    marshalTimestamp(header.time),
    // Block 1 has no last block: CometBFT still encodes the empty BlockID with
    // its non-nullable part_set_header (field 2, length 0), i.e. 0x12 0x00.
    header.last_block_id?.hash ? marshalBlockId(header.last_block_id) : Uint8Array.of(0x12, 0x00),
    cdcBytes(hexBytes(header.last_commit_hash)),
    cdcBytes(hexBytes(header.data_hash)),
    cdcBytes(hexBytes(header.validators_hash)),
    cdcBytes(hexBytes(header.next_validators_hash)),
    cdcBytes(hexBytes(header.consensus_hash)),
    cdcBytes(hexBytes(header.app_hash)),
    cdcBytes(hexBytes(header.last_results_hash)),
    cdcBytes(hexBytes(header.evidence_hash)),
    cdcBytes(hexBytes(header.proposer_address))
  ]);
}

/**
 * The validator-set hash, which a header commits to via `validators_hash`.
 *
 * Checking it is what binds a supplied validator set to the header. Without it
 * a verifier would happily check signatures against *any* set handed to it.
 */
export function hashValidatorSet(validators: readonly ValidatorJson[]): Uint8Array {
  const encoded = validators.map((v) => {
    const pubKeyBytes = Uint8Array.from(Buffer.from(v.pub_key.value, "base64"));
    // PublicKey is a oneof; mldsa65 is field 4.
    const pubKeyMsg = fieldBytes(4, pubKeyBytes);
    return concat(fieldBytes(1, pubKeyMsg), fieldVarint(2, decimal(v.voting_power)));
  });
  return merkleRootFromByteSlices(encoded);
}

const PRECOMMIT = 2;
/** `BlockIDFlagCommit` — the only flag whose signature covers the block ID. */
export const BLOCK_ID_FLAG_COMMIT = 2;

/**
 * The bytes a validator signs for a precommit: a length-delimited
 * `CanonicalVote`.
 *
 * A nil vote omits the block ID.
 * `round` is omitted when zero under the protobuf default-value rule — emitting it produces
 * bytes no real signature verifies against.
 */
export function voteSignBytes(
  chainId: string,
  commit: CommitJson,
  signature: CommitSigJson
): Uint8Array {
  if (!signature.timestamp) {
    throw new InvalidHeader("cometbft: commit signature has no timestamp");
  }
  const body = concat(
    fieldVarint(1, PRECOMMIT),
    fieldSFixed64(2, decimal(commit.height)),
    fieldSFixed64(3, BigInt(commit.round)),
    signature.block_id_flag === 3 ? new Uint8Array(0) : fieldBytes(4, marshalBlockId(commit.block_id)),
    fieldBytes(5, marshalTimestamp(signature.timestamp)),
    fieldString(6, chainId)
  );
  return concat(uvarint(body.length), body);
}

/** The amino JSON type of an ML-DSA-65 consensus key (CometBFT v0.40). */
export const MLDSA65_PUBKEY_TYPE = "cometbft/PubKeyMlDsa65";
/** Byte lengths of an ML-DSA-65 public key and signature (FIPS 204). */
export const MLDSA65_PUBKEY_BYTES = 1952;
/** Encoded length of an ML-DSA-65 signature in bytes. */
export const MLDSA65_SIGNATURE_BYTES = 3309;

function mlDsa65Verify(pubKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (pubKey.length !== MLDSA65_PUBKEY_BYTES || signature.length !== MLDSA65_SIGNATURE_BYTES) return false;
  try {
    return ml_dsa65.verify(signature, message, pubKey);
  } catch {
    return false;
  }
}

/** Exact decimal power totals are safe to serialize even above 2^53. */
export interface SignedHeaderVerdict {
  ok: boolean;
  reason?: string;
  /** Power that signed this block, in decimal. */
  signedPower: string;
  /** Power of the validator set, in decimal. */
  totalPower: string;
  /** Uppercase hex, empty when the input could not be parsed. */
  headerHash: string;
}

function requireObject(value: unknown): void {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new InvalidHeader("expected object");
}

function hex(value: string | undefined, bytes: number): void {
  if (typeof value !== "string" || value.length !== bytes * 2 || !/^[0-9a-f]+$/iu.test(value)) {
    throw new InvalidHeader("invalid hex field");
  }
}

function base64(text: string | null | undefined, bytes: number, error: string): Buffer {
  if (typeof text !== "string" || text.length !== 4 * Math.ceil(bytes / 3) || !/^[A-Za-z0-9+/]+={0,2}$/u.test(text)) {
    throw new InvalidHeader(error);
  }
  const decoded = Buffer.from(text, "base64");
  if (decoded.length !== bytes || decoded.toString("base64") !== text) throw new InvalidHeader(error);
  return decoded;
}

function blockId(id: BlockIdJson, allowEmpty: boolean): void {
  requireObject(id);
  if (id.parts !== undefined && id.part_set_header !== undefined) throw new InvalidHeader("ambiguous block parts");
  const parts = id.parts === undefined ? id.part_set_header : id.parts;
  if (allowEmpty && id.hash === "" && (parts === undefined || (parts?.total === 0 && parts.hash === ""))) return;
  hex(id.hash, 32);
  if (!parts || !Number.isInteger(parts.total) || parts.total < 1 || parts.total > 0xffffffff) {
    throw new InvalidHeader("invalid block parts");
  }
  hex(parts.hash, 32);
}

function checkHeader(header: HeaderJson): void {
  requireObject(header);
  if (typeof header.chain_id !== "string" || !header.chain_id || header.chain_id.length > 50 ||
      Buffer.byteLength(header.chain_id) > 50 || /[\ud800-\udfff]/u.test(header.chain_id)) throw new InvalidHeader("invalid chain id");
  decimal(header.height);
  parseRfc3339(header.time);
  if (header.version !== undefined) {
    requireObject(header.version);
    for (const n of [header.version.block, header.version.app]) if (n !== undefined) decimal(n, MAX_UINT64, 0n);
  }
  if (header.last_block_id !== undefined) blockId(header.last_block_id, true);
  hex(header.validators_hash, 32);
  for (const hash of [header.last_commit_hash, header.data_hash, header.next_validators_hash, header.consensus_hash,
    header.app_hash, header.last_results_hash, header.evidence_hash]) {
    if (hash !== undefined && hash !== "") hex(hash, 32);
  }
  if (header.proposer_address !== undefined) hex(header.proposer_address, 20);
}

function parseParticipation(sig: CommitSigJson): Buffer | null {
  requireObject(sig);
  if (sig.block_id_flag === 1) {
    // RPC represents an absent vote with empty fields and Go's zero time.
    if ((sig.validator_address !== undefined && sig.validator_address !== "") || sig.signature != null ||
        (sig.timestamp !== undefined && sig.timestamp !== "0001-01-01T00:00:00Z")) throw new InvalidHeader("invalid absent vote");
    return null;
  }
  if (sig.block_id_flag !== BLOCK_ID_FLAG_COMMIT && sig.block_id_flag !== 3) throw new InvalidHeader("invalid vote flag");
  hex(sig.validator_address, 20);
  if (!sig.timestamp) throw new InvalidHeader("missing vote timestamp");
  parseRfc3339(sig.timestamp);
  return base64(sig.signature, MLDSA65_SIGNATURE_BYTES, "invalid precommit signature");
}

function parseSignedHeader(input: SignedHeaderJson, validators: readonly ValidatorJson[]) {
  requireObject(input);
  const { header, commit } = input;
  checkHeader(header);
  requireObject(commit);
  decimal(commit.height);
  if (commit.height !== header.height) throw new InvalidHeader("commit height does not match header height");
  if (!Number.isInteger(commit.round) || commit.round < 0 || commit.round > 0x7fffffff) throw new InvalidHeader("invalid round");
  blockId(commit.block_id, false);
  if (!Array.isArray(validators) || !validators.length || !Array.isArray(commit.signatures) ||
      validators.length !== commit.signatures.length) throw new InvalidHeader("expected one vote slot per validator");

  const addresses = new Set<string>();
  let total = 0n;
  const votes = [];
  for (const [i, validator] of validators.entries()) {
    requireObject(validator);
    hex(validator.address, 20);
    if (validator.pub_key?.type !== MLDSA65_PUBKEY_TYPE) throw new InvalidHeader("expected ML-DSA-65 key");
    const key = base64(validator.pub_key.value, MLDSA65_PUBKEY_BYTES, "invalid ML-DSA-65 key");
    const address = Buffer.from(sha256(key).subarray(0, 20)).toString("hex").toUpperCase();
    if (validator.address.toUpperCase() !== address || addresses.has(address)) throw new InvalidHeader("invalid or duplicate validator address");
    addresses.add(address);
    const power = decimal(validator.voting_power);
    total += power;
    // CometBFT reserves headroom for proposer priority arithmetic.
    if (total > MAX_INT64 / 8n) throw new InvalidHeader("validator power exceeds chain limit");
    const sig = commit.signatures[i]!;
    const signature = parseParticipation(sig);
    if (signature) votes.push({ sig, signature, key, power, address });
  }
  return { header, commit, total, votes };
}

/**
 * Verify that a signed header really was committed by the given validator set.
 *
 * Validates RPC shapes and ranges before encoding. Each slot belongs to one
 * unique validator whose address derives from its key. The committed set
 * and block hashes must match. Nil votes are verified but carry no power
 * for this block. A quorum requires strictly more than two thirds.
 *
 * Returns a failed verdict for malformed input.
 */
export function verifySignedHeader(
  signedHeader: SignedHeaderJson,
  validators: readonly ValidatorJson[]
): SignedHeaderVerdict {
  let parsed: ReturnType<typeof parseSignedHeader>;
  try {
    parsed = parseSignedHeader(signedHeader, validators);
  } catch (error) {
    if (!(error instanceof InvalidHeader)) throw error;
    return { ok: false, signedPower: "0", totalPower: "0", headerHash: "", reason: error.message };
  }
  const { header, commit, total, votes } = parsed;
  const headerHash = Buffer.from(hashHeader(header)).toString("hex").toUpperCase();
  const base = { signedPower: "0", totalPower: String(total), headerHash };
  const setHash = Buffer.from(hashValidatorSet(validators)).toString("hex").toUpperCase();
  if (setHash !== header.validators_hash!.toUpperCase()) {
    return { ...base, ok: false, reason: `validator set hashes to ${setHash} but the header commits to ${header.validators_hash}` };
  }
  if (commit.block_id.hash.toUpperCase() !== headerHash) {
    return { ...base, ok: false, reason: `commit is for block ${commit.block_id.hash} but this header hashes to ${headerHash}` };
  }
  let signed = 0n;
  for (const { sig, signature, key, power, address } of votes) {
    if (sig.validator_address!.toUpperCase() !== address) return { ...base, ok: false, reason: "wrong validator slot" };
    if (!mlDsa65Verify(key, voteSignBytes(header.chain_id, commit, sig), signature)) {
      return { ...base, ok: false, reason: `invalid precommit signature from ${sig.validator_address}` };
    }
    if (sig.block_id_flag === BLOCK_ID_FLAG_COMMIT) signed += power;
  }
  const signedPower = String(signed);
  if (signed * 3n <= total * 2n) {
    return { ...base, ok: false, signedPower, reason: `signed voting power ${signed}/${total} does not exceed 2/3` };
  }
  return { ...base, ok: true, signedPower };
}
