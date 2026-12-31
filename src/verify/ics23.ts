import { utf8 } from "../internal/utf8.js";
import { bytesEqual } from "../internal/bytes.js";
import { sha256 } from "../suite/accelerator.js";

/**
 * Minimal ICS23 existence-proof verification.
 *
 * A Cosmos state proof arrives as two `proofOps`:
 *
 *   ics23:iavl    proves  key -> the module store's root
 *   ics23:simple  proves  store name -> the app hash (multistore root)
 *
 * and the second op's *value* is the first op's computed root. Folding both
 * yields the block's `app_hash`, which is what binds a value to consensus.
 *
 * ## Why this is hand-rolled rather than a dependency
 *
 * A verification package should depend on as little as it can: every
 * dependency is code an auditor must also trust, in the one library whose
 * entire purpose is not having to trust anyone. The subset of ICS23 needed
 * here — existence proofs under the IAVL and simple specs — is small and
 * fully specified.
 *
 * **Scope limit:** existence proofs only. Non-existence proofs (proving a key is
 * absent) are deliberately unimplemented — nothing in ledger verification needs
 * them, and a half-implemented absence proof is worse than none. A proof that is
 * not an existence proof is rejected, never assumed.
 *
 * ICS23 and the Cosmos SDK specify SHA-256 for these proofs. The tests
 * construct proofs locally in `tests/helpers/state-proof.ts`, so they check
 * the encoding rules without requiring a running node.
 */

// ── protobuf reader (wire types 0 and 2 only — all ICS23 needs) ─────────────

interface Reader {
  buf: Uint8Array;
  pos: number;
}

// Both protobuf and IAVL use unsigned base-128 groups. IAVL then unzigzags
// its metadata, which can exceed the precision of a JavaScript number.
function readUnsigned(r: Reader): bigint {
  let result = 0n;
  for (let shift = 0n; shift <= 63n; shift += 7n) {
    const byte = r.buf[r.pos++];
    if (byte === undefined) throw new Error("ics23: truncated varint");
    if (shift === 63n && byte > 1) throw new Error("ics23: varint overflow");
    result |= BigInt(byte & 127) << shift;
    if (byte < 128) {
      if (shift && byte === 0) throw new Error("ics23: noncanonical varint");
      return result;
    }
  }
  throw new Error("ics23: varint overflow");
}

function readVarint(r: Reader): number {
  const value = readUnsigned(r);
  // Tags, lengths and operation enums all fit in 32 bits.
  if (value > 0xffffffffn) throw new Error("ics23: oversized field");
  return Number(value);
}

function writeVarint(value: number): Uint8Array {
  const out: number[] = [];
  let n = value;
  for (;;) {
    const byte = n & 0x7f;
    n = Math.floor(n / 128);
    if (n > 0) {
      out.push(byte | 0x80);
    } else {
      out.push(byte);
      return Uint8Array.from(out);
    }
  }
}

type Field = { no: number; wire: number; bytes?: Uint8Array; value?: number };

function* readFields(buf: Uint8Array, repeated?: number): Generator<Field> {
  const seen = new Set<number>();
  const r: Reader = { buf, pos: 0 };
  while (r.pos < buf.length) {
    const tag = readVarint(r);
    const no = tag >>> 3;
    if (!no || (seen.has(no) && no !== repeated)) throw new Error("ics23: invalid or duplicate field");
    seen.add(no);
    const wire = tag & 7;
    if (wire === 2) {
      const len = readVarint(r);
      if (r.pos + len > buf.length) {
        throw new Error("ics23: length-delimited field overruns buffer");
      }
      yield { no, wire, bytes: buf.subarray(r.pos, r.pos + len) };
      r.pos += len;
    } else if (wire === 0) {
      yield { no, wire, value: readVarint(r) };
    } else {
      // ICS23 uses only varint and length-delimited fields. Anything else means
      // this is not the message we think it is.
      throw new Error(`ics23: unsupported wire type ${wire}`);
    }
  }
}

// ── ICS23 ops ───────────────────────────────────────────────────────────────

/** ICS23 HashOp. Only NO_HASH and SHA256 occur in the IAVL/simple specs. */
const HASH_NO_HASH = 0;
const HASH_SHA256 = 1;

/** ICS23 LengthOp. Only NO_PREFIX and VAR_PROTO occur in these specs. */
const LENGTH_NO_PREFIX = 0;
const LENGTH_VAR_PROTO = 1;

/** ICS23 operation that hashes a key and value into a leaf. */
export interface LeafOp {
  hash: number;
  prehashKey: number;
  prehashValue: number;
  length: number;
  prefix: Uint8Array;
}

/** ICS23 operation that combines a child hash with surrounding bytes. */
export interface InnerOp {
  hash: number;
  prefix: Uint8Array;
  suffix: Uint8Array;
}

/** ICS23 membership witness for one key and value. */
export interface ExistenceProof {
  key: Uint8Array;
  value: Uint8Array;
  leaf: LeafOp;
  path: InnerOp[];
}

const EMPTY = new Uint8Array(0);

/**
 * Copy a parsed slice into its own buffer. Parsed fields are `subarray` views
 * over the input, which both widens the type (`ArrayBufferLike`) and keeps the
 * whole proof alive in memory; proofs are ~1 KB, so copying costs nothing.
 */
function copy(bytes: Uint8Array): Uint8Array {
  return Uint8Array.from(bytes);
}

function parseLeafOp(buf: Uint8Array): LeafOp {
  const op: LeafOp = {
    hash: HASH_NO_HASH,
    prehashKey: HASH_NO_HASH,
    prehashValue: HASH_NO_HASH,
    length: LENGTH_NO_PREFIX,
    prefix: EMPTY
  };
  for (const f of readFields(buf)) {
    if (f.no === 1 && f.wire === 0) op.hash = f.value as number;
    else if (f.no === 2 && f.wire === 0) op.prehashKey = f.value as number;
    else if (f.no === 3 && f.wire === 0) op.prehashValue = f.value as number;
    else if (f.no === 4 && f.wire === 0) op.length = f.value as number;
    else if (f.no === 5 && f.wire === 2) op.prefix = copy(f.bytes as Uint8Array);
    else throw new Error("ics23: invalid operation field");
  }
  return op;
}

function parseInnerOp(buf: Uint8Array): InnerOp {
  const op: InnerOp = { hash: HASH_NO_HASH, prefix: EMPTY, suffix: EMPTY };
  for (const f of readFields(buf)) {
    if (f.no === 1 && f.wire === 0) op.hash = f.value as number;
    else if (f.no === 2 && f.wire === 2) op.prefix = copy(f.bytes as Uint8Array);
    else if (f.no === 3 && f.wire === 2) op.suffix = copy(f.bytes as Uint8Array);
    else throw new Error("ics23: invalid operation field");
  }
  return op;
}

function parseExistenceProof(buf: Uint8Array): ExistenceProof {
  let key: Uint8Array = EMPTY;
  let value: Uint8Array = EMPTY;
  let leaf: LeafOp | null = null;
  const path: InnerOp[] = [];
  for (const f of readFields(buf, 4)) {
    if (f.no === 1 && f.wire === 2) key = copy(f.bytes as Uint8Array);
    else if (f.no === 2 && f.wire === 2) value = copy(f.bytes as Uint8Array);
    else if (f.no === 3 && f.wire === 2) leaf = parseLeafOp(f.bytes as Uint8Array);
    else if (f.no === 4 && f.wire === 2) {
      if (path.length >= MAX_DEPTH) throw new Error("ics23: path too deep");
      path.push(parseInnerOp(f.bytes as Uint8Array));
    } else throw new Error("ics23: invalid existence field");
  }
  if (leaf === null) {
    throw new Error("ics23: existence proof has no leaf op");
  }
  return { key, value, leaf, path };
}

/**
 * Parse a `CommitmentProof`, requiring the `exist` variant (field 1).
 *
 * Fails closed on every other variant. `nonexist`, `batch` and `compressed`
 * are not implemented, and treating one as an existence proof would be a
 * verification bypass rather than a missing feature.
 */
export function parseCommitmentProof(buf: Uint8Array): ExistenceProof {
  let exist: Uint8Array | undefined;
  for (const f of readFields(buf)) {
    if (f.no !== 1 || f.wire !== 2) throw new Error("ics23: proof is not an existence proof");
    exist = f.bytes;
  }
  if (!exist) throw new Error("ics23: CommitmentProof carries no proof variant");
  return parseExistenceProof(exist);
}

// Both specs allow a lone leaf (depth zero). ICS23 defaults an unset
// maximum to 128 inner operations to bound verification work.
const MAX_DEPTH = 128;

function metadata(r: Reader): bigint {
  const encoded = readUnsigned(r);
  if (encoded & 1n) throw new Error("ics23: negative IAVL metadata");
  return encoded >> 1n;
}

function checkIavl(prefix: Uint8Array, suffix: Uint8Array, depth: number): void {
  const r = { buf: prefix, pos: 0 };
  const height = metadata(r);
  const size = metadata(r);
  metadata(r); // version
  if (depth === 0) {
    // A leaf has height zero, size one and no child framing.
    if (height !== 0n || size !== 1n || r.pos !== prefix.length) throw new Error("ics23: invalid IAVL leaf");
    return;
  }
  // IAVL stores height in an int8. An inner node covers at least two
  // leaves and its height must reach the current layer of the proof.
  if (height < BigInt(depth) || height > 127n || size < 2n) throw new Error("ics23: invalid IAVL node");
  // The three signed varints plus one child length occupy 4..12 bytes.
  // A sibling takes 33 more (length byte and SHA-256 digest), either
  // before the proven right child or after the proven left child.
  const base = r.pos + 1;
  const left = prefix.length === base && suffix.length === 33 && suffix[0] === 32;
  const right = prefix.length === base + 33 && prefix[base + 32] === 32 && !suffix.length;
  if (base < 4 || base > 12 || prefix[r.pos] !== 32 || !(left || right)) {
    throw new Error("ics23: invalid IAVL child framing");
  }
}

function checkProfile(proof: ExistenceProof, tree: "iavl" | "simple"): void {
  const { leaf, path } = proof;
  if (path.length > MAX_DEPTH) throw new Error("ics23: path too deep");
  if (leaf.hash !== HASH_SHA256 || leaf.prehashKey !== HASH_NO_HASH ||
      leaf.prehashValue !== HASH_SHA256 || leaf.length !== LENGTH_VAR_PROTO || leaf.prefix[0] !== 0) {
    throw new Error("ics23: invalid leaf operation");
  }
  if (tree === "iavl") checkIavl(leaf.prefix, EMPTY, 0);
  else if (leaf.prefix.length !== 1) throw new Error("ics23: invalid simple leaf");
  for (const [index, { hash, prefix, suffix }] of path.entries()) {
    if (hash !== HASH_SHA256) throw new Error("ics23: invalid inner hash");
    if (tree === "iavl") checkIavl(prefix, suffix, index + 1);
    // Simple nodes have one domain byte and exactly one unframed
    // 32-byte sibling, on the opposite side from the proven child.
    else if (prefix[0] !== 1 || !((prefix.length === 1 && suffix.length === 32) ||
        (prefix.length === 33 && suffix.length === 0))) throw new Error("ics23: invalid simple node");
  }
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

function checkedRoot(proof: ExistenceProof, tree: "iavl" | "simple"): Uint8Array {
  checkProfile(proof, tree);
  const { key, value, leaf, path } = proof;
  if (!key.length || !value.length) throw new Error("ics23: empty key or value");
  // Both profiles use VAR_PROTO framing and prehash only the value.
  const digest = sha256(value);
  let current = sha256(concat(leaf.prefix, writeVarint(key.length), key, writeVarint(digest.length), digest));
  for (const step of path) current = sha256(concat(step.prefix, current, step.suffix));
  return current;
}

/**
 * Fold a single IAVL or Tendermint simple proof after checking its profile.
 * Only the simple leaf has a one-byte prefix. Use computeAppHash to bind
 * each profile to its required level in a state proof.
 */
export function calculateRoot(proof: ExistenceProof): Uint8Array {
  return checkedRoot(proof, proof.leaf.prefix.length === 1 ? "simple" : "iavl");
}

/**
 * Fold the two-op Cosmos store proof to the block's `app_hash`.
 *
 * Requires, in order:
 *  - the IAVL proof to be *about the key asked for* — otherwise a valid proof
 *    for a different key would be accepted as if it were this one;
 *  - the simple proof's value to equal the IAVL root, which is the link between
 *    the two levels;
 *  - the simple proof to be about the named store.
 *
 * Returns the computed app hash. Comparing it to a header is the caller's job.
 */
export function computeAppHash(args: {
  /** base64 `proofOps[0].data` — the `ics23:iavl` op. */
  iavlProof: Uint8Array;
  /** base64 `proofOps[1].data` — the `ics23:simple` op. */
  simpleProof: Uint8Array;
  /** The store key the value is claimed to live at. */
  key: Uint8Array;
  /** The value claimed to be stored there. */
  value: Uint8Array;
  /** The module store name, e.g. `anchor`. */
  storeName: string;
}): Uint8Array {
  const iavl = parseCommitmentProof(args.iavlProof);
  if (!bytesEqual(iavl.key, args.key)) {
    throw new Error("ics23: IAVL proof is for a different key than the one asked about");
  }
  if (!bytesEqual(iavl.value, args.value)) {
    throw new Error("ics23: IAVL proof carries a different value than the one supplied");
  }
  const storeRoot = checkedRoot(iavl, "iavl");

  const simple = parseCommitmentProof(args.simpleProof);
  const storeNameBytes = utf8(args.storeName);
  if (!bytesEqual(simple.key, storeNameBytes)) {
    throw new Error(
      `ics23: multistore proof is for store "${new TextDecoder().decode(simple.key)}", expected "${args.storeName}"`
    );
  }
  if (!bytesEqual(simple.value, storeRoot)) {
    throw new Error("ics23: multistore proof does not commit to the IAVL store root");
  }
  return checkedRoot(simple, "simple");
}


/**
 * A state proof queried at height H commits to the `app_hash` carried by the
 * header at height **H + 1**, because a CometBFT header's `app_hash` is the
 * application state *after executing the previous block*.
 *
 * Getting this wrong produces proofs that never verify, so it is stated as a
 * named constant rather than left implicit. Confirmed against a running
 * node: a proof queried at one height folds to the `app_hash` of the next
 * header, not of its own.
 */
export const APP_HASH_HEIGHT_OFFSET = 1;
