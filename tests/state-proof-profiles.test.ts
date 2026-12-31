import { expect, it } from "vitest";
import { calculateRoot, computeAppHash, parseCommitmentProof } from "../src/verify/ics23.js";
import { bytesField, existenceProof, uintField } from "./helpers/state-proof.js";

const key = Buffer.from("key");
const value = Buffer.from("value");
const store = Buffer.from("anchor");
const leaf = Buffer.from([0, 2, 200, 1]);
const hash = Buffer.alloc(32, 12);
const empty = Buffer.alloc(0);
const left = { prefix: Buffer.from([1]), suffix: hash };
const right = { prefix: Buffer.concat([Buffer.from([2, 4, 200, 1, 32]), hash, Buffer.from([32])]), suffix: empty };
const fold = (prefix = leaf, path = [right], simple = [left], simpleLeaf = Buffer.from([0])) => {
  const tree = existenceProof(key, value, prefix, path);
  const root = existenceProof(store, tree.root, simpleLeaf, simple);
  return computeAppHash({ key, value, storeName: "anchor", iavlProof: tree.proof, simpleProof: root.proof });
};

it("reads signed IAVL metadata and length-prefixed siblings", () => {
  expect(fold()).toHaveLength(32);
  expect(fold(leaf, [], [])).toHaveLength(32);
  for (const prefix of [[0], [0, 2, 1], [0, 4, 2], [0, 2, 128], [0, 2, 2, 2]]) {
    expect(() => fold(Buffer.from(prefix))).toThrow();
  }
  for (const prefix of [[1], [0, 2, 2, 32], [2, 4, 2, 31], [2, 4, 2, 32]]) {
    expect(() => fold(leaf, [{ prefix: Buffer.from(prefix), suffix: hash }])).toThrow();
  }
});

it("requires one simple sibling and limits path depth", () => {
  for (const step of [{ ...left, suffix: empty }, { ...left, suffix: Buffer.alloc(33) },
    { ...left, prefix: Buffer.from([2]) }, right]) {
    expect(() => fold(leaf, [], [step])).toThrow();
  }
  expect(() => fold(leaf, [], [], leaf)).toThrow();
  expect(() => fold(leaf, [], Array(129).fill(left))).toThrow();
});

it("rejects repeated fields and mixed variants in either order", () => {
  const proof = existenceProof(key, value, leaf, []).proof;
  for (const extra of [proof, bytesField(2, key)]) {
    expect(() => parseCommitmentProof(Buffer.concat([proof, extra]))).toThrow();
    expect(() => parseCommitmentProof(Buffer.concat([extra, proof]))).toThrow();
  }
  const body = proof.subarray(2);
  expect(() => parseCommitmentProof(bytesField(1, Buffer.concat([body, bytesField(1, key)])))).toThrow();
});

it("checks every simple leaf and inner operation before hashing", () => {
  const tree = existenceProof(key, value, leaf, []);
  const sha = uintField(1, 1);
  const prehash = uintField(3, 1);
  const length = uintField(4, 1);
  const prefix = bytesField(5, Buffer.from([0]));
  const standard = Buffer.concat([sha, prehash, length, prefix]);
  const inner = Buffer.concat([sha, bytesField(2, left.prefix), bytesField(3, hash)]);
  const check = (op: Buffer, step: Buffer) => {
    const simpleProof = bytesField(1, Buffer.concat([
      bytesField(1, store), bytesField(2, tree.root), bytesField(3, op), bytesField(4, step)
    ]));
    return computeAppHash({ key, value, storeName: "anchor", iavlProof: tree.proof, simpleProof });
  };
  expect(check(standard, inner)).toHaveLength(32);
  for (const fields of [[prehash, length, prefix], [sha, length, prefix], [sha, prehash, prefix],
    [standard, uintField(2, 1)], [standard, sha], [standard, prefix], [uintField(1, 9), prehash, length, prefix]]) {
    expect(() => check(Buffer.concat(fields), inner)).toThrow();
  }
  for (const step of [inner.subarray(2), Buffer.concat([inner, sha]), Buffer.concat([inner, bytesField(3, hash)])]) {
    expect(() => check(standard, step)).toThrow();
  }
});

it("bounds IAVL metadata separately from either child", () => {
  const suffix = Buffer.concat([Buffer.from([32]), hash]);
  const step = (versionBytes: number) => ({
    prefix: Buffer.from([2, 4, ...Array(versionBytes - 1).fill(128), 1, 32]), suffix
  });
  expect(fold(leaf, [step(9)])).toHaveLength(32);
  expect(() => fold(leaf, [step(10)])).toThrow();
  expect(() => fold(leaf, [step(9), step(9)])).toThrow();
  expect(fold(leaf, [], Array(128).fill(left))).toHaveLength(32);
});

it("also checks operation profiles for a directly supplied existence proof", () => {
  const tree = existenceProof(key, value, leaf, []);
  const proof = parseCommitmentProof(tree.proof);
  expect(Buffer.from(calculateRoot(proof))).toEqual(tree.root);
  proof.leaf.prehashKey = 1;
  expect(() => calculateRoot(proof)).toThrow();
});
