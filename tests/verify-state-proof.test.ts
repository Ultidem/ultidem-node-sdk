import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  BLOCK_ID_FLAG_COMMIT,
  hashHeader,
  hashValidatorSet,
  merkleRootFromByteSlices,
  verifySignedHeader,
  voteSignBytes,
  type CommitSigJson
} from "../src/verify/cometbft.js";
import { APP_HASH_HEIGHT_OFFSET, parseCommitmentProof } from "../src/verify/ics23.js";
import { ANCHOR_STORE_NAME, batchStoreKey, decodeBatchValue, verifyBatchProof } from "../src/verify/proof-bundle.js";
import { oneDigestHex, TICK_ROOT_OF } from "./helpers/ledger-batch.js";
import {
  PROOF_CHAIN_ID,
  batchValueOf,
  buildProof,
  headerHashOf,
  makeValidator,
  rawField,
  rfc6962Root,
  signHeader,
  storeKeyOf,
  validatorsHashOf,
  varint,
  voteSignBytesOf,
  type ProofTuple
} from "./helpers/state-proof.js";

/**
 * Offline batch confirmation: the ICS23 state proof, the CometBFT signed
 * header, and the trust level a bundle reaches.
 *
 * SELF-BUILT VECTORS. The proofs and headers come from `tests/helpers/state-proof.ts`,
 * which writes the framework's encodings out from their specifications and
 * calls nothing from `src/verify`. So these tests show two readings of the
 * specifications agree; a capture from the new chain is what shows they agree
 * with a node.
 */

const CHAIN = PROOF_CHAIN_ID;
const tuple: ProofTuple = {
  authorityId: "ultidem",
  batchSeq: 3,
  merkleRoot: oneDigestHex("a batch root"),
  recordCount: 3,
  blockHeight: 81990,
  authorityKid: "ca50f1bf7c24b9c0",
  authoritySig: "sig-1.sig.AAAA"
};
const built = buildProof(tuple);
const { batch, bundle } = built;
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex").toUpperCase();

describe("ICS23 state proof", () => {
  it("derives the on-chain store key from the batch tuple", () => {
    expect(ANCHOR_STORE_NAME).toBe("anchor");
    expect(Buffer.from(batchStoreKey("ultidem", 3)).equals(storeKeyOf("ultidem", 3))).toBe(true);
    expect(Buffer.from(batchStoreKey("ultidem", 3)).toString("base64")).toBe(bundle.key);
    // The sequence is eight bytes, big-endian.
    expect(Buffer.from(batchStoreKey("a", 258)).toString("hex")).toBe("01617c0000000000000102");
  });

  it("decodes the proven Batch value, every field, the root a One digest", () => {
    const proven = decodeBatchValue(Uint8Array.from(Buffer.from(bundle.value, "base64")));
    expect(proven).toEqual(tuple);
    expect(proven.merkleRoot).toMatch(/^[0-9a-f]{256}$/u);
    // A tick: no records and no height leave fields 4 and 5 out.
    const tick = { ...tuple, merkleRoot: TICK_ROOT_OF, recordCount: 0, blockHeight: 0, authorityKid: "", authoritySig: "" };
    expect(decodeBatchValue(batchValueOf(tick))).toEqual(tick);
    expect(decodeBatchValue(new Uint8Array())).toEqual({ ...tick, authorityId: "", batchSeq: 0, merkleRoot: "" });
    const max = { ...tuple, batchSeq: Number.MAX_SAFE_INTEGER, blockHeight: Number.MAX_SAFE_INTEGER };
    expect(decodeBatchValue(batchValueOf(max))).toEqual(max);
  });

  describe("refuses every Batch encoding but the canonical one", () => {
    const text = (value: string): Buffer => Buffer.concat([varint(Buffer.byteLength(value)), Buffer.from(value)]);
    const f1 = rawField(1, 2, text(tuple.authorityId));
    const f2 = rawField(2, 0, varint(tuple.batchSeq));
    const f3 = rawField(3, 2, text(tuple.merkleRoot));
    const f4 = rawField(4, 0, varint(3));
    const f5 = rawField(5, 0, varint(tuple.blockHeight));
    const f6 = rawField(6, 2, text(tuple.authorityKid));
    const f7 = rawField(7, 2, text(tuple.authoritySig));
    const ok = Buffer.concat([f1, f2, f3, f4, f5, f6, f7]);
    it("the field-by-field encoding above is the canonical one", () => {
      expect(ok.equals(batchValueOf(tuple))).toBe(true);
    });
    const cases: Array<[string, Buffer, RegExp]> = [
      ["an unknown field number (8)", Buffer.concat([ok, rawField(8, 2, text("x"))]), /unknown field 8/u],
      ["field 0", Buffer.concat([rawField(0, 0, varint(1)), ok]), /unknown field 0/u],
      // The retired layout: 2 batch_stream (reserved), 3 batch_seq, 4 merkle_root, 8/9 envelope extras.
      ["the retired layout's extras root (9)", Buffer.concat([ok, rawField(9, 2, text("ab".repeat(128)))]), /unknown field 9/u],
      ["batch_seq where the retired layout put it (3, a varint)", Buffer.concat([f1, rawField(3, 0, varint(3))]), /wire type 0/u],
      ["merkle_root where the retired layout put it (4, text)", Buffer.concat([f1, f2, f3, rawField(4, 2, text("x"))]), /wire type 2/u],
      ["a fixed64 field", Buffer.concat([f1, rawField(2, 1, Buffer.alloc(8))]), /wire type 1/u],
      ["a fixed32 field", Buffer.concat([f1, rawField(2, 5, Buffer.alloc(4))]), /wire type 5/u],
      ["fields out of order", Buffer.concat([f2, f1, f3]), /out of order/u],
      ["a repeated field", Buffer.concat([f1, f1, f2]), /repeated or out of order/u],
      ["a repeated count", Buffer.concat([f1, f2, f3, f4, f4]), /repeated or out of order/u],
      ["a zero count spelled out", Buffer.concat([f1, f2, f3, rawField(4, 0, varint(0))]), /default/u],
      ["an empty kid spelled out", Buffer.concat([f1, f2, f3, f4, f5, rawField(6, 2, varint(0))]), /default/u],
      ["a zero height spelled out", Buffer.concat([f1, f2, f3, f4, rawField(5, 0, varint(0))]), /default/u],
      ["a non-minimal varint value", Buffer.concat([f1, rawField(2, 0, Buffer.from([0x83, 0x00]))]), /non-minimal/u],
      ["a non-minimal tag", Buffer.concat([Buffer.from([0x8a, 0x00]), text(tuple.authorityId)]), /non-minimal/u],
      ["a non-minimal length", Buffer.concat([rawField(1, 2, Buffer.concat([Buffer.from([0x87, 0x00]), Buffer.from("ultidem")]))]), /non-minimal/u],
      ["a truncated varint", Buffer.concat([f1, rawField(2, 0, Buffer.from([0x83]))]), /truncated/u],
      ["a truncated string", Buffer.concat([rawField(1, 2, Buffer.concat([varint(20), Buffer.from("ultidem")]))]), /truncated/u],
      ["a varint over ten bytes", Buffer.concat([f1, rawField(2, 0, Buffer.from([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]))]), /overflow/u],
      ["a batch_seq above 2^53 - 1", Buffer.concat([f1, rawField(2, 0, varint(2n ** 53n))]), /2\^53/u],
      ["a record_count above 2^53 - 1", Buffer.concat([f1, f2, f3, rawField(4, 0, varint(2n ** 60n))]), /2\^53/u],
      ["a negative block_height", Buffer.concat([f1, f2, f3, f4, rawField(5, 0, varint(2n ** 64n - 1n))]), /negative/u],
      ["text that is not UTF-8", Buffer.concat([rawField(1, 2, Buffer.from([0x02, 0xc3, 0x28]))]), /./u],
      ["text with NUL", Buffer.concat([rawField(1, 2, text("ult\u0000idem"))]), /NUL/u]
    ];
    it.each(cases)("refuses %s", (_name, bytes, error) => {
      expect(() => decodeBatchValue(bytes)).toThrow(error);
    });
  });

  it("the proven record count must be the feed's, and a record-less batch must carry the tick root", () => {
    expect(verifyBatchProof({ ...batch, recordCount: 4 }, bundle, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
      ok: false,
      reason: "chain-anchor-mismatch"
    });
    const tick = buildProof({ ...tuple, merkleRoot: TICK_ROOT_OF, recordCount: 0 });
    expect(verifyBatchProof(tick.batch, tick.bundle, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({ ok: true });
    const empty = buildProof({ ...tuple, recordCount: 0 });
    expect(verifyBatchProof(empty.batch, empty.bundle, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
      ok: false,
      reason: "batch-digest-invalid"
    });
  });

  it("folds the proof to the app hash the specification gives", () => {
    const result = verifyBatchProof(batch, bundle, { mode: "consistency-only", expectedChainId: CHAIN });
    expect(result.ok).toBe(true);
    expect(result.verdict?.appHash).toBe(built.appHash);
    expect(result.verdict?.provenBatch).toEqual(tuple);
  });

  it("reports self-asserted-header trust when the caller supplies no app hash", () => {
    const result = verifyBatchProof(batch, bundle, { mode: "consistency-only", expectedChainId: CHAIN });
    expect(result.verdict?.trustLevel).toBe("self-asserted-header");
  });

  it("reports trusted-app-hash when the caller supplies one independently", () => {
    const result = verifyBatchProof(batch, bundle, { mode: "app-hash", expectedChainId: CHAIN, trustedAppHash: built.appHash.toLowerCase() });
    expect(result.verdict?.trustLevel).toBe("trusted-app-hash");
  });

  it("rejects an independently-supplied app hash that disagrees", () => {
    const result = verifyBatchProof(batch, bundle, { mode: "app-hash", expectedChainId: CHAIN, trustedAppHash: "00".repeat(32) });
    expect(result).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
  });

  it("rejects a header whose app hash is not the one the proof folds to", () => {
    const forged = { ...bundle, header: { ...bundle.header, appHash: "11".repeat(32) } };
    expect(verifyBatchProof(batch, forged, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
      ok: false,
      reason: "chain-anchor-mismatch"
    });
  });

  it("refuses a feed root that is not a One digest, whatever the bundle proves", () => {
    // A bundle that honestly proves a SHA-256 root for the same tuple.
    const sha256Root = createHash("sha256").update("a batch root").digest("hex");
    const old = buildProof({ ...tuple, merkleRoot: sha256Root });
    expect(verifyBatchProof(old.batch, old.bundle, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
      ok: false,
      reason: "batch-digest-invalid"
    });
    for (const merkleRoot of [tuple.merkleRoot.slice(0, 128), tuple.merkleRoot.toUpperCase(), ""]) {
      expect(verifyBatchProof({ ...batch, merkleRoot }, bundle, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
        ok: false,
        reason: "batch-digest-invalid"
      });
    }
  });

  it("rejects a merkle root that differs from the proven one", () => {
    const result = verifyBatchProof({ ...batch, merkleRoot: "ab".repeat(128) }, bundle, { mode: "consistency-only", expectedChainId: CHAIN });
    expect(result).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
    expect(JSON.stringify(result)).toMatch(/merkle root/u);
    // And the other way: the chain holds a SHA-256 root where the feed claims a digest.
    const old = buildProof({ ...tuple, merkleRoot: "ab".repeat(32) });
    expect(verifyBatchProof(batch, old.bundle, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
      ok: false,
      reason: "chain-anchor-mismatch"
    });
  });

  it("rejects a proof from another chain", () => {
    const result = verifyBatchProof(batch, bundle, { mode: "consistency-only", expectedChainId: "ultidem-3" });
    expect(result).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
  });

  it("rejects a header that is not at queryHeight + 1", () => {
    // The off-by-one that silently breaks every proof if you get it wrong.
    expect(APP_HASH_HEIGHT_OFFSET).toBe(1);
    for (const height of [bundle.queryHeight, bundle.queryHeight + 2]) {
      const moved = { ...bundle, header: { ...bundle.header, height } };
      expect(verifyBatchProof(batch, moved, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
        ok: false,
        reason: "chain-anchor-mismatch"
      });
    }
  });

  it("rejects a bundle about a different batch", () => {
    expect(verifyBatchProof({ ...batch, batchSeq: 4 }, bundle, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
      ok: false,
      reason: "chain-anchor-mismatch"
    });
    expect(verifyBatchProof({ ...batch, authorityId: "someone-else" }, bundle, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
      ok: false,
      reason: "chain-anchor-mismatch"
    });
    // The bundle's own coordinates and the value it proves disagree about the batch.
    const otherBatch = buildProof({ ...tuple, batchSeq: 4 });
    const spliced = { ...otherBatch.bundle, batchSeq: 3, key: bundle.key };
    expect(verifyBatchProof(batch, spliced, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
      ok: false,
      reason: "chain-anchor-mismatch"
    });
  });

  it("rejects a tampered proof, a tampered value and a proof for another store", () => {
    const flip = (b64: string, fromEnd: number): string => {
      const bytes = Buffer.from(b64, "base64");
      bytes[bytes.length - fromEnd] = (bytes[bytes.length - fromEnd] ?? 0) ^ 0xff;
      return bytes.toString("base64");
    };
    for (const tampered of [
      { ...bundle, iavlProof: flip(bundle.iavlProof, 5) },
      { ...bundle, simpleProof: flip(bundle.simpleProof, 5) },
      { ...bundle, value: batchValueOf({ ...tuple, merkleRoot: "ab".repeat(128) }).toString("base64") },
      { ...bundle, iavlProof: bundle.simpleProof },
      { ...bundle, simpleProof: buildProof(tuple, "bank").bundle.simpleProof }
    ]) {
      expect(verifyBatchProof(batch, tampered, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
        ok: false,
        reason: "chain-anchor-mismatch"
      });
    }
  });

  it("rejects a substituted key even when the proof itself is well-formed", () => {
    const substituted = { ...bundle, key: Buffer.from(batchStoreKey("ultidem", 99)).toString("base64") };
    expect(verifyBatchProof(batch, substituted, { mode: "consistency-only", expectedChainId: CHAIN })).toMatchObject({
      ok: false,
      reason: "chain-anchor-mismatch"
    });
  });

  it("refuses non-existence, batch and compressed proof variants, and a proof with none", () => {
    // Fields 2, 3 and 4. Accepting one as an existence proof would be a bypass.
    for (const field of [0x12, 0x1a, 0x22]) {
      expect(() => parseCommitmentProof(Uint8Array.from([field, 0x02, 0x08, 0x01]))).toThrow(/not an existence proof/u);
    }
    expect(() => parseCommitmentProof(new Uint8Array())).toThrow(/no proof variant/u);
    expect(() => parseCommitmentProof(Uint8Array.from([0x0a, 0x02, 0x0a, 0x00]))).toThrow(/no leaf op/u);
    expect(() => parseCommitmentProof(Uint8Array.from([0x0a, 0x7f, 0x01]))).toThrow(/overruns/u);
  });
});

describe("CometBFT encodings, against the specification written out a second time", () => {
  const validators = [makeValidator(10), makeValidator(10), makeValidator(10), makeValidator(10)];
  const signedHeader = signHeader({ chainId: CHAIN, height: 82001, appHash: built.appHash, validators });

  it("the Merkle tree is RFC 6962's: split at the largest power of two, no duplicated node", () => {
    const empty = createHash("sha256").update(Buffer.from([0x00])).digest("hex");
    // The RFC's own test value for the leaf hash of the empty string.
    expect(empty).toBe("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d");
    expect(Buffer.from(merkleRootFromByteSlices([new Uint8Array()])).toString("hex")).toBe(empty);
    expect(merkleRootFromByteSlices([])).toHaveLength(0);
    for (let count = 1; count <= 17; count += 1) {
      const items = Array.from({ length: count }, (_unused, index) => Buffer.from(`item ${index}`));
      expect(hex(merkleRootFromByteSlices(items)), `${count} items`).toBe(hex(rfc6962Root(items)));
    }
  });

  it("hashes a header to the root of its fourteen encoded fields", () => {
    expect(hex(hashHeader(signedHeader.header))).toBe(hex(headerHashOf(signedHeader.header)));
    expect(hex(hashHeader(signedHeader.header))).toBe(signedHeader.commit.block_id.hash);
    // Every field is in the hash.
    const base = hex(hashHeader(signedHeader.header));
    for (const changed of [
      { chain_id: "ultidem-3" },
      { height: "82002" },
      { time: "2026-12-04T12:00:05.123456788Z" },
      { app_hash: "22".repeat(32) },
      { validators_hash: "22".repeat(32) },
      { proposer_address: "22".repeat(20) },
      { version: { block: "12" } }
    ]) {
      expect(hex(hashHeader({ ...signedHeader.header, ...changed }))).not.toBe(base);
    }
  });

  it("hashes a validator set to the root of its SimpleValidators", () => {
    const set = validators.map((validator) => validator.json);
    expect(hex(hashValidatorSet(set))).toBe(hex(validatorsHashOf(set)));
    expect(hex(hashValidatorSet(set))).toBe(signedHeader.header.validators_hash);
    const [first] = set;
    expect(hex(hashValidatorSet([{ ...first!, voting_power: "11" }, ...set.slice(1)]))).not.toBe(hex(hashValidatorSet(set)));
  });

  it("builds the bytes a precommit signs, the zero round left out", () => {
    const sig = signedHeader.commit.signatures[0] as CommitSigJson;
    const bytes = Buffer.from(voteSignBytes(CHAIN, signedHeader.commit, sig));
    expect(bytes.equals(voteSignBytesOf(CHAIN, signedHeader.commit, sig.timestamp as string))).toBe(true);
    // type = precommit, then the height as sfixed64: the round's tag (0x19) is not there.
    const body = bytes.subarray(varint(bytes.length - 2).length);
    expect(body.subarray(0, 3).toString("hex")).toBe("080211");
    expect(body[11]).toBe(0x22);
    const round2 = Buffer.from(voteSignBytes(CHAIN, { ...signedHeader.commit, round: 2 }, sig));
    expect(round2.equals(voteSignBytesOf(CHAIN, { ...signedHeader.commit, round: 2 }, sig.timestamp as string))).toBe(true);
    expect(round2.includes(Buffer.from("190200000000000000", "hex"))).toBe(true);
    expect(() => voteSignBytes(CHAIN, signedHeader.commit, { block_id_flag: BLOCK_ID_FLAG_COMMIT })).toThrow(/no timestamp/u);
  });
});

describe("signed headers", () => {
  const validators = [makeValidator(10), makeValidator(10), makeValidator(10), makeValidator(10)];
  const set = validators.map((validator) => validator.json);
  const height = bundle.header.height;
  const signedHeader = signHeader({ chainId: CHAIN, height, appHash: built.appHash, validators });

  it("verifies a commit every validator signed", () => {
    const verdict = verifySignedHeader(signedHeader, set);
    expect(verdict).toMatchObject({ ok: true, signedPower: "40", totalPower: "40" });
    expect(verdict.headerHash).toBe(signedHeader.commit.block_id.hash);
  });

  it("needs strictly more than two thirds of the voting power", () => {
    const three = signHeader({ chainId: CHAIN, height, appHash: built.appHash, validators, signers: validators.slice(0, 3) });
    expect(verifySignedHeader(three, set)).toMatchObject({ ok: true, signedPower: "30", totalPower: "40" });
    const two = signHeader({ chainId: CHAIN, height, appHash: built.appHash, validators, signers: validators.slice(0, 2) });
    expect(verifySignedHeader(two, set)).toMatchObject({ ok: false, signedPower: "20" });
    // Exactly two thirds is not more than two thirds.
    const trio = validators.slice(0, 3);
    const exact = signHeader({ chainId: CHAIN, height, appHash: built.appHash, validators: trio, signers: trio.slice(0, 2) });
    const verdict = verifySignedHeader(exact, trio.map((validator) => validator.json));
    expect(verdict.ok).toBe(false);
    expect(verdict.reason).toMatch(/does not exceed 2\/3/u);
  });

  it("rejects a commit with no signing power", () => {
    const unsigned = { ...signedHeader, commit: { ...signedHeader.commit, signatures: [] } };
    const verdict = verifySignedHeader(unsigned, set);
    expect(verdict.ok).toBe(false);
    expect(verdict.reason).toMatch(/one vote slot/u);
  });

  it("rejects a validator set that does not hash to validators_hash", { timeout: 60_000 }, () => {
    const foreign = [makeValidator(10).json, ...set.slice(1)];
    const verdict = verifySignedHeader(signedHeader, foreign);
    expect(verdict.ok).toBe(false);
    expect(verdict.reason).toMatch(/validator set hashes to/u);
    // The same keys with more power for one of them are another set.
    expect(verifySignedHeader(signedHeader, [{ ...set[0]!, voting_power: "1000" }, ...set.slice(1)]).ok).toBe(false);
  });

  it("rejects a tampered app_hash: the header hash no longer matches the commit", () => {
    // The attack that matters: pointing app_hash at a forged state tree changes
    // the header hash, which cannot be repaired without the validators' keys.
    const tampered = { ...signedHeader, header: { ...signedHeader.header, app_hash: "00".repeat(32) } };
    const verdict = verifySignedHeader(tampered, set);
    expect(verdict.ok).toBe(false);
    expect(verdict.reason).toMatch(/commit is for block/u);
  });

  it("rejects a forged signature, and one validator's signature under another's name", () => {
    const signatures = signedHeader.commit.signatures;
    const withFirst = (first: CommitSigJson): typeof signedHeader => ({
      ...signedHeader,
      commit: { ...signedHeader.commit, signatures: [first, ...signatures.slice(1)] }
    });
    const forged = verifySignedHeader(withFirst({ ...signatures[0]!, signature: Buffer.alloc(64, 1).toString("base64") }), set);
    expect(forged.ok).toBe(false);
    expect(forged.reason).toMatch(/invalid precommit signature/u);
    const borrowed = verifySignedHeader(withFirst({ ...signatures[0]!, signature: signatures[1]!.signature! }), set);
    expect(borrowed.reason).toMatch(/invalid precommit signature/u);
    // A signature over another timestamp is over other bytes.
    const retimed = verifySignedHeader(withFirst({ ...signatures[0]!, timestamp: "2026-12-04T12:00:07Z" }), set);
    expect(retimed.reason).toMatch(/invalid precommit signature/u);
  });

  it("rejects a signature from outside the set, and a commit for another height", { timeout: 60_000 }, () => {
    const outsider = makeValidator(10);
    const withOutsider = signHeader({ chainId: CHAIN, height, appHash: built.appHash, validators: [...validators, outsider] });
    const spliced = {
      header: signedHeader.header,
      commit: { ...signedHeader.commit, signatures: [...signedHeader.commit.signatures, withOutsider.commit.signatures[4]!] }
    };
    expect(verifySignedHeader(spliced, set).reason).toMatch(/one vote slot/u);
    const otherHeight = { ...signedHeader, commit: { ...signedHeader.commit, height: String(height + 1) } };
    expect(verifySignedHeader(otherHeight, set).reason).toMatch(/commit height/u);
  });

  it("a signature made for another chain does not verify here", () => {
    const elsewhere = signHeader({ chainId: "ultidem-3", height, appHash: built.appHash, validators });
    // The same header under our chain id, carrying the other chain's votes.
    const header = { ...elsewhere.header, chain_id: CHAIN };
    const moved = {
      header,
      commit: { ...elsewhere.commit, block_id: { ...elsewhere.commit.block_id, hash: hex(hashHeader(header)) } }
    };
    expect(verifySignedHeader(moved, set).reason).toMatch(/invalid precommit signature/u);
  });
});

describe("batch proof trust levels", () => {
  const validators = [makeValidator(250), makeValidator(250)];
  const set = validators.map((validator) => validator.json);
  const signedHeader = signHeader({ chainId: CHAIN, height: bundle.header.height, appHash: built.appHash, validators });
  const signed = { ...bundle, signedHeader, validators: set };
  const validatorsHash = signedHeader.header.validators_hash as string;

  it("reaches signed-header when the bundle carries a verified header", () => {
    const result = verifyBatchProof(batch, signed, { mode: "signed-header", expectedChainId: CHAIN });
    expect(result.ok).toBe(true);
    expect(result.verdict?.trustLevel).toBe("signed-header");
    expect(result.verdict?.signedPower).toBe("500");
    expect(result.verdict?.totalPower).toBe("500");
  });

  it("rejects missing modes, malformed pins and conflicting requirements", () => {
    for (const policy of [{}, { mode: "app-hash", trustedAppHash: "" },
      { mode: "signed-header", trustedValidatorsHash: validatorsHash },
      { mode: "consensus", trustedValidatorsHash: validatorsHash, trustedAppHash: built.appHash }]) {
      expect(verifyBatchProof(batch, signed, { expectedChainId: CHAIN, ...policy } as Parameters<typeof verifyBatchProof>[2]))
        .toMatchObject({ ok: false, reason: "invalid-verification-policy" });
    }
  });

  it("binds summary time to the signed header", () => {
    const altered = { ...signed, header: { ...signed.header, time: "2026-12-04T12:00:05.123456788Z" } };
    expect(verifyBatchProof(batch, altered, { mode: "consensus", expectedChainId: CHAIN, trustedValidatorsHash: validatorsHash }))
      .toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
  });

  it("reaches consensus-verified when the validator set is pinned", () => {
    for (const trustedValidatorsHash of ["", "invalid", validatorsHash]) {
      expect(verifyBatchProof(batch, bundle, { mode: "consensus", expectedChainId: CHAIN, trustedValidatorsHash }).ok).toBe(false);
    }
    expect(verifyBatchProof(batch, signed, { mode: "consensus", expectedChainId: CHAIN, trustedValidatorsHash: "" }).ok).toBe(false);
    const result = verifyBatchProof(batch, signed, { mode: "consensus", expectedChainId: CHAIN, trustedValidatorsHash: validatorsHash.toLowerCase() });
    expect(result.ok).toBe(true);
    expect(result.verdict?.trustLevel).toBe("consensus-verified");
  });

  it("rejects a validator set that does not match the pinned hash", () => {
    const result = verifyBatchProof(batch, signed, { mode: "consensus", expectedChainId: CHAIN, trustedValidatorsHash: "11".repeat(32) });
    expect(result).toMatchObject({ ok: false, reason: "chain-sender-mismatch" });
  });

  it("rejects a signed header whose app hash is not the one the proof folds to", () => {
    // A valid signature over an UNRELATED block must not launder a forged app
    // hash into a verified verdict.
    const unrelated = signHeader({ chainId: CHAIN, height: bundle.header.height, appHash: "22".repeat(32), validators });
    expect(verifySignedHeader(unrelated, set).ok).toBe(true);
    const result = verifyBatchProof(batch, { ...signed, signedHeader: unrelated }, { mode: "signed-header", expectedChainId: CHAIN });
    expect(result).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
  });

  it("rejects a signed header at another height or of another chain, and one that does not verify", () => {
    const otherHeight = signHeader({ chainId: CHAIN, height: bundle.header.height + 1, appHash: built.appHash, validators });
    const otherChain = signHeader({ chainId: "ultidem-3", height: bundle.header.height, appHash: built.appHash, validators });
    const underSigned = signHeader({
      chainId: CHAIN,
      height: bundle.header.height,
      appHash: built.appHash,
      validators,
      signers: validators.slice(0, 1)
    });
    for (const header of [otherHeight, otherChain, underSigned]) {
      expect(verifyBatchProof(batch, { ...signed, signedHeader: header }, { mode: "signed-header", expectedChainId: CHAIN })).toMatchObject({
        ok: false,
        reason: "chain-anchor-mismatch"
      });
    }
  });

  it("refuses to silently downgrade when a signed header is required", () => {
    const result = verifyBatchProof(batch, bundle, { mode: "signed-header", expectedChainId: CHAIN });
    expect(result).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
    // A header with no validator set to check it against is no signed header either.
    expect(
      verifyBatchProof(batch, { ...bundle, signedHeader }, { mode: "signed-header", expectedChainId: CHAIN })
    ).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
    expect(verifyBatchProof(batch, signed, { mode: "signed-header", expectedChainId: CHAIN }).ok).toBe(true);
  });
});

describe("validator participation and header input", () => {
  const args = { chainId: CHAIN, height: bundle.header.height, appHash: built.appHash };
  const a = makeValidator(7, Buffer.alloc(32, 1));
  const b = makeValidator(3, Buffer.alloc(32, 2));
  const validators = [a, b];
  const set = validators.map(v => v.json);
  const signed = signHeader({ ...args, validators });
  const [first, second] = signed.commit.signatures;

  it("verifies nil votes without counting their power and preserves int64 heights", () => {
    const header = signHeader({ ...args, validators, nilVoter: b, height: (1n << 63n) - 1n });
    expect(verifySignedHeader(header, set)).toMatchObject({ ok: true, signedPower: "7", totalPower: "10" });
    header.commit.signatures[1]!.signature = second!.signature!;
    expect(verifySignedHeader(header, set).ok).toBe(false);
    const version = { block: "11", app: "18446744073709551615" };
    const large = { ...signed.header, version };
    expect(hex(hashHeader(large))).toBe(hex(headerHashOf(large)));
  });

  it("rejects noncanonical vote and validator encodings", () => {
    const changed = structuredClone(signed);
    changed.commit.signatures[0]!.signature += "!";
    expect(verifySignedHeader(changed, set).ok).toBe(false);
    const bad = structuredClone(set);
    bad[0]!.pub_key.value += "=";
    expect(verifySignedHeader(signed, bad).ok).toBe(false);
    for (const invalid of [null, [null], {}, bad]) {
      expect(verifyBatchProof(batch, { ...bundle, signedHeader: signed, validators: invalid as typeof set },
        { mode: "signed-header", expectedChainId: CHAIN })).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
    }
  });

  it("requires one slot per validator and complete evidence for participation", () => {
    for (const signatures of [[first!], [first!, first!], [second!, first!],
      [first!, { block_id_flag: 2 }], [first!, { ...second!, block_id_flag: 1 }],
      [first!, { block_id_flag: 3 }], [first!, { block_id_flag: 7 }]]) {
      expect(verifySignedHeader({ ...signed, commit: { ...signed.commit, signatures } }, set).ok).toBe(false);
    }
  });

  it("rejects duplicate keys and addresses unrelated to the key", () => {
    for (const group of [[a, a], [a, { ...b, json: { ...b.json, address: "FF".repeat(20) } }]]) {
      expect(verifySignedHeader(signHeader({ ...args, validators: group }), group.map(v => v.json)).ok).toBe(false);
    }
  });

  it("distinguishes one unit above two thirds beyond safe integers", { timeout: 60_000 }, () => {
    const unit = 2n ** 53n;
    for (const extra of [0n, 1n]) {
      const heavy = makeValidator(2n * unit + extra, Buffer.alloc(32, 3));
      const group = [heavy, makeValidator(unit, Buffer.alloc(32, 4))];
      const header = signHeader({ ...args, validators: group, signers: [heavy] });
      expect(verifySignedHeader(header, group.map(v => v.json))).toMatchObject({
        ok: extra === 1n, signedPower: String(2n * unit + extra), totalPower: String(3n * unit + extra)
      });
    }
  });

  it("refuses malformed JSON through both verifiers", () => {
    const { header, commit } = signed;
    for (const bad of [null, {}, { header, commit: null }, { header, commit: { ...commit, round: 0.1 } },
      { header, commit: { ...commit, signatures: [null, null] } },
      ...[{ height: "Infinity" }, { height: "0" + header.height }, { time: header.time.replace("12-04", "02-30") },
        { time: header.time.replace("Z", "0Z") }, { version: { block: "11e0" } },
        { data_hash: header.data_hash + "!" }, { last_block_id: [] }].map(change => ({ header: { ...header, ...change }, commit }))]) {
      const signedHeader = bad as typeof signed;
      expect(verifySignedHeader(signedHeader, set).ok).toBe(false);
      expect(verifyBatchProof(batch, { ...bundle, signedHeader, validators: set }, { mode: "signed-header", expectedChainId: CHAIN }))
        .toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
    }
    for (const voting_power of ["07", "7.0", "-1", "0", "9223372036854775808"]) {
      expect(verifySignedHeader(signed, [{ ...a.json, voting_power }, b.json]).ok).toBe(false);
    }
    for (const change of [{ header: null }, { value: {} }, { key: bundle.key + "!" }, { validators: set }]) {
      expect(verifyBatchProof(batch, { ...bundle, ...change } as typeof bundle, { mode: "signed-header", expectedChainId: CHAIN }).ok).toBe(false);
    }
  });
});

it("refuses missing modes and malformed transaction pins before fetching", async () => {
  const { verifyBatchTx } = await import("../src/verify/index.js");
  let fetched = false;
  for (const policy of [{}, { mode: "authorship", authorityPublicKey: "" },
    { mode: "key-list", writerKeys: ["bad"] }, { mode: "recovery", authorityPublicKey: "" }]) {
    const result = await verifyBatchTx({ merkleRoot: "0".repeat(256), txHash: "a".repeat(64) } as Parameters<typeof verifyBatchTx>[0],
      { ...policy, lcdUrl: "https://lcd.example", fetchFn: async () => { fetched = true; return Response.json({}); } } as Parameters<typeof verifyBatchTx>[1]);
    expect(result).toMatchObject({ ok: false, reason: "invalid-verification-policy" });
    expect(fetched).toBe(false);
  }
});
