import { expect, it } from "vitest";
import { digestHex, generateJwsKeyPair, generateSigKeyPair, signJws, signMessage, verifyJws, verifyMessage } from "../src/suite/index.js";
import { sha512 } from "../src/suite/sha512.js";
import { batchStoreKey } from "../src/verify/proof-bundle.js";
import { recordEntry } from "../src/verify/record.js";
import { leafFor } from "../src/verify/merkle.js";

it.each(["\ud800", "x\udfff"])("rejects malformed text before hashing or framing", text => {
  expect(() => digestHex(text)).toThrow();
  expect(() => sha512(text)).toThrow();
  expect(() => batchStoreKey(text, 1)).toThrow();
  expect(() => leafFor(text)).toThrow();
  expect(() => recordEntry({ authorityId: text, recordStream: "profile", version: "", sequence: 1,
    payloadRef: { cid: "cid", digest: "digest" } })).toThrow();
});

it("prevents malformed messages from verifying as signed replacement characters", { timeout: 60_000 }, () => {
  const key = generateSigKeyPair();
  const jwt = generateJwsKeyPair();
  expect(verifyMessage(key.publicKey, "\ud800", signMessage(key.secretKey, "\ufffd")).ok).toBe(false);
  expect(verifyJws(jwt.publicKey, "\udfff", signJws(jwt.secretKey, "\ufffd")).ok).toBe(false);
  expect(() => signMessage(key.secretKey, "\ud800")).toThrow();
  expect(() => signJws(jwt.secretKey, "\udfff")).toThrow();
});
