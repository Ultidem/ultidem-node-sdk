import { utf8 } from "../internal/utf8.js";
import { digestHex, isDigestHex } from "../suite/hash.js";
import type { InclusionProof } from "./types.js";

/**
 * Domain-separated Merkle tree over record commitments, under the One digest
 * `D(m) = SHA-512(m) || SHA3-512(m)`.
 *
 * A batch folds its records into one root, so the chain carries one
 * transaction per batch instead of one per record. A record proves membership
 * with an inclusion proof against that root, its position and the batch's
 * record count.
 *
 * Hashing contract (byte-for-byte stable — this IS the spec):
 *   leafHash = D(0x00 || utf8(recordCommitment))
 *   nodeHash = D(0x01 || leftDigest || rightDigest)
 * where left/right are the RAW 128-byte digests, not their hex text. The
 * 0x00/0x01 domain separation prevents passing an internal node off as a leaf.
 *
 * Tree shape:
 *   - Leaves are in the batch's record order.
 *   - Odd level → the last node is paired with itself.
 *   - All digests are 256 lowercase hex characters. A sibling or root of any
 *     other form folds to nothing: {@link verifyInclusion} is false.
 *   - A single-leaf tree has the leaf itself as root and an empty proof.
 *
 * Because the last node of an odd level pairs with itself, `[a,b,c]` and
 * `[a,b,c,c]` fold to the same root. That is why the record count is part of
 * a batch's authenticated identity (the batch authorship tuple signs it) and
 * why an inclusion proof is checked against the count: the count fixes the
 * depth, and the position fixes every direction and every self-pairing.
 */

const LEAF_PREFIX = 0x00;
const NODE_PREFIX = 0x01;

/** leafHash = D(0x00 || utf8(recordCommitment)), 256 lowercase hex. */
export function leafFor(recordCommitment: string): string {
  return digestHex(Buffer.concat([Buffer.from([LEAF_PREFIX]), utf8(recordCommitment)]));
}

/** nodeHash = D(0x01 || leftDigest || rightDigest), operating on whole hex digests. */
function nodeHash(left: string, right: string): string {
  if (!isDigestHex(left) || !isDigestHex(right)) {
    throw new Error("merkle: a node digest is 256 lowercase hex characters");
  }
  return digestHex(Buffer.concat([Buffer.from([NODE_PREFIX]), Buffer.from(left, "hex"), Buffer.from(right, "hex")]));
}

/** Reduce one level to the next, pairing the last node with itself on an odd count. */
function reduceLevel(level: readonly string[]): string[] {
  const next: string[] = [];
  for (let i = 0; i < level.length; i += 2) {
    const left = level[i] as string;
    next.push(nodeHash(left, level[i + 1] ?? left));
  }
  return next;
}

function checkLeaves(leaves: readonly string[], what: string): void {
  if (leaves.length === 0) {
    throw new Error(`${what}: cannot fold an empty leaf set`);
  }
  if (!leaves.every((leaf) => isDigestHex(leaf))) {
    throw new Error(`${what}: every leaf is a leafFor() digest, 256 lowercase hex characters`);
  }
}

/**
 * Merkle root over an ordered array of leaf digests. Throws on an empty array —
 * a root over nothing is undefined; a zero-record batch has the fixed tick
 * root instead — and on a leaf that is not a whole One digest.
 */
export function computeMerkleRoot(leaves: readonly string[]): string {
  checkLeaves(leaves, "computeMerkleRoot");
  let level = [...leaves];
  while (level.length > 1) {
    level = reduceLevel(level);
  }
  return level[0] as string;
}

/** The number of levels a tree of `count` leaves reduces through (0 for one leaf). */
export function inclusionDepth(count: number): number {
  if (!Number.isSafeInteger(count) || count < 1) throw new RangeError("Expected a positive safe integer leaf count");
  let depth = 0;
  for (let width = count; width > 1; width = Math.ceil(width / 2)) {
    depth++;
  }
  return depth;
}

/**
 * The inclusion proof for the leaf at `index`: one entry per level from the
 * leaf up, the sibling digest, or `null` where the node is the last of an odd
 * level and is paired with itself. Throws for an index outside the leaves.
 */
export function merkleProof(leaves: readonly string[], index: number): InclusionProof {
  checkLeaves(leaves, "merkleProof");
  if (!Number.isSafeInteger(index) || index < 0 || index >= leaves.length) {
    throw new RangeError("merkleProof: index is outside the leaves");
  }
  const proof: (string | null)[] = [];
  let level = [...leaves];
  let i = index;
  while (level.length > 1) {
    if (i % 2 === 1) proof.push(level[i - 1] as string);
    else proof.push(i === level.length - 1 ? null : (level[i + 1] as string));
    level = reduceLevel(level);
    i = Math.floor(i / 2);
  }
  return proof;
}

/**
 * Low-level, count-aware fold: is `leaf` the record at `index` of a batch of
 * `count` records whose root is `root`?
 *
 * The proof carries no directions: they follow from `index`. At each level of
 * width `w` with position `i`, the entry MUST be `null` when `i` is even and
 * the last of the level (the node pairs with itself), and a digest otherwise:
 * the left sibling when `i` is odd, the right one when it is even. The proof's
 * length must be the depth `count` implies. Any violation is false, never a
 * throw: an index outside `0 .. count-1`, a count below 1 (so a tick root is
 * never an inclusion root), a short or long proof, a digest where the node
 * must pair with itself or `null` where a sibling exists.
 *
 * ⚠️ PRECONDITION (security-critical): `leaf` MUST be a domain-separated digest
 * produced by {@link leafFor}. If you hold a record commitment, use
 * {@link verifyRecordInclusion}, which computes the leaf itself.
 */
export function verifyInclusion(
  leaf: string,
  proof: InclusionProof,
  root: string,
  index: number,
  count: number
): boolean {
  if (!isDigestHex(leaf) || !isDigestHex(root) || !Array.isArray(proof)) {
    return false;
  }
  if (!Number.isSafeInteger(count) || count < 1 || !Number.isSafeInteger(index) || index < 0 || index >= count) {
    return false;
  }
  if (proof.length !== inclusionDepth(count)) {
    return false;
  }
  let digest = leaf;
  let i = index;
  let width = count;
  for (const entry of proof) {
    if (i % 2 === 0 && i === width - 1) {
      if (entry !== null) return false;
      digest = nodeHash(digest, digest);
    } else {
      if (typeof entry !== "string" || !isDigestHex(entry)) return false;
      digest = i % 2 === 1 ? nodeHash(entry, digest) : nodeHash(digest, entry);
    }
    i = Math.floor(i / 2);
    width = Math.ceil(width / 2);
  }
  return digest === root;
}

/**
 * Verify inclusion of a record commitment (`computeRecordCommitment`) at
 * `index` of a batch of `count` records under `root`. The safe boundary:
 * the leaf is computed here, so a pre-hashed value cannot be supplied.
 */
export function verifyRecordInclusion(
  recordCommitment: string,
  proof: InclusionProof,
  root: string,
  index: number,
  count: number
): boolean {
  if (typeof recordCommitment !== "string" || !isDigestHex(recordCommitment)) {
    return false;
  }
  return verifyInclusion(leafFor(recordCommitment), proof, root, index, count);
}
