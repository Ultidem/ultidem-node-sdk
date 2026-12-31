import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  envelopeLcdJson,
  makeEnvelope,
  makeWriterKey,
  rootOfEnvelopes,
  signBatch
} from "./helpers/ledger-batch.js";
import { verifyBatchTx, type VerifyFetch } from "../src/verify/batch-tx.js";
import {
  GOLDEN_MERKLE,
  GOLDEN_RECORD_COMMITMENT,
  GOLDEN_SUBJECT_ROOT_RECORD_COMMITMENT,
  GOLDEN_TICK_ROOT
} from "../src/verify/golden-vectors.js";
import { digestHex } from "../src/suite/hash.js";
import { EMPTY_BATCH_MARKER, TICK_ROOT } from "../src/verify/envelope.js";
import { canonicalManifestBytes, verifyChunkBytes } from "../src/verify/manifest.js";
import {
  computeMerkleRoot,
  inclusionDepth,
  leafFor,
  merkleProof,
  verifyInclusion,
  verifyRecordInclusion
} from "../src/verify/merkle.js";
import { computeRecordCommitment, recordEntry } from "../src/verify/record.js";
import type { ExportedBatch, InclusionProof } from "../src/verify/types.js";

/** The One digest from node:crypto, not from the SDK's helper: SHA-512, then SHA3-512, 128 bytes. */
const oneDigest = (input: string | Uint8Array): Buffer =>
  Buffer.concat([createHash("sha512").update(input).digest(), createHash("sha3-512").update(input).digest()]);

/** A SHA-256 hex digest: what a reader of this ledger must refuse. */
const sha256Hex = (input: string | Uint8Array): string => createHash("sha256").update(input).digest("hex");
const sha256Leaf = (commitment: string): string =>
  sha256Hex(Buffer.concat([Buffer.from([0x00]), Buffer.from(commitment, "utf8")]));

describe("record commitments and inclusion proofs against fixed vectors", () => {
  it("record commitments hash the fixed inputs to the fixed outputs", () => {
    for (const golden of [GOLDEN_RECORD_COMMITMENT, GOLDEN_SUBJECT_ROOT_RECORD_COMMITMENT]) {
      expect(Buffer.from(recordEntry(golden.input)).toString("hex")).toBe(golden.entryHex);
      expect(computeRecordCommitment(golden.input)).toBe(golden.output);
    }
  });

  it("record commitments recompute from first principles (documents the scheme)", () => {
    for (const golden of [GOLDEN_RECORD_COMMITMENT, GOLDEN_SUBJECT_ROOT_RECORD_COMMITMENT]) {
      const i = golden.input;
      const str = (text: string): Buffer => {
        const bytes = Buffer.from(text, "utf8");
        const length = Buffer.alloc(4);
        length.writeUInt32BE(bytes.length);
        return Buffer.concat([length, bytes]);
      };
      const seq = Buffer.alloc(8);
      seq.writeBigUInt64BE(BigInt(i.sequence));
      const entry = Buffer.concat([
        str(i.authorityId),
        str(i.recordStream),
        seq,
        str(i.version),
        str(i.payloadRef.cid),
        str(i.payloadRef.digest)
      ]);
      expect(entry.toString("hex")).toBe(golden.entryHex);
      expect(oneDigest(Buffer.concat([Buffer.from("ultidem-record/v1|"), entry])).toString("hex")).toBe(golden.output);
      expect(golden.output).toMatch(/^[0-9a-f]{256}$/u);
    }
    // The CID and digest are those of the payload bytes.
    expect(GOLDEN_RECORD_COMMITMENT.input.payloadRef.digest).toBe(oneDigest("abc").toString("hex"));
  });

  it("the Merkle vector recomputes from first principles", () => {
    const [a, b, c] = GOLDEN_MERKLE.recordCommitments;
    expect([a, b, c]).toEqual(["a", "b", "c"].map((text) => oneDigest(text).toString("hex")));
    const leaf = (commitment: string): Buffer =>
      oneDigest(Buffer.concat([Buffer.from([0x00]), Buffer.from(commitment, "utf8")]));
    const node = (left: Buffer, right: Buffer): Buffer => oneDigest(Buffer.concat([Buffer.from([0x01]), left, right]));
    expect(leaf(a).toString("hex")).toBe(GOLDEN_MERKLE.leafOfFirst);
    expect(node(node(leaf(a), leaf(b)), node(leaf(c), leaf(c))).toString("hex")).toBe(GOLDEN_MERKLE.root);
    expect(GOLDEN_MERKLE.proofForFirst).toEqual([leaf(b).toString("hex"), node(leaf(c), leaf(c)).toString("hex")]);
    expect(GOLDEN_MERKLE.proofForLast).toEqual([null, node(leaf(a), leaf(b)).toString("hex")]);
  });

  it("merkle root and count-aware proofs match the odd-sized tree", () => {
    const leaves = GOLDEN_MERKLE.recordCommitments.map(leafFor);
    expect(leaves[0]).toBe(GOLDEN_MERKLE.leafOfFirst);
    expect(computeMerkleRoot(leaves)).toBe(GOLDEN_MERKLE.root);
    expect(merkleProof(leaves, 0)).toEqual(GOLDEN_MERKLE.proofForFirst);
    expect(merkleProof(leaves, 2)).toEqual(GOLDEN_MERKLE.proofForLast);
    const [first, , last] = GOLDEN_MERKLE.recordCommitments;
    expect(verifyRecordInclusion(first, GOLDEN_MERKLE.proofForFirst, GOLDEN_MERKLE.root, 0, 3)).toBe(true);
    expect(verifyRecordInclusion(last, GOLDEN_MERKLE.proofForLast, GOLDEN_MERKLE.root, 2, 3)).toBe(true);
  });

  it("a plain SHA-512 or a SHA-256 of the same inputs is not accepted: half a digest is not one", () => {
    const sha512Leaf = (commitment: string): string =>
      createHash("sha512").update(Buffer.concat([Buffer.from([0x00]), Buffer.from(commitment, "utf8")])).digest("hex");
    for (const leafOf of [sha512Leaf, sha256Leaf]) {
      const leaves = GOLDEN_MERKLE.recordCommitments.map(leafOf);
      expect(() => computeMerkleRoot(leaves)).toThrow(/256 lowercase hex/u);
      expect(verifyInclusion(leaves[0] as string, [], leaves[0] as string, 0, 1)).toBe(false);
    }
    expect(verifyInclusion(GOLDEN_MERKLE.leafOfFirst, GOLDEN_MERKLE.proofForFirst, GOLDEN_MERKLE.root.slice(0, 128), 0, 3)).toBe(false);
  });

  it("the tick root is the One-digest leaf of EMPTY_BATCH_MARKER, and never an inclusion root", () => {
    expect(leafFor(EMPTY_BATCH_MARKER)).toBe(GOLDEN_TICK_ROOT);
    expect(TICK_ROOT).toBe(GOLDEN_TICK_ROOT);
    expect(oneDigest(Buffer.concat([Buffer.from([0x00]), Buffer.from(EMPTY_BATCH_MARKER, "utf8")])).toString("hex")).toBe(
      GOLDEN_TICK_ROOT
    );
    expect(GOLDEN_TICK_ROOT).not.toBe(sha256Leaf(EMPTY_BATCH_MARKER));
    // The marker's own leaf against the tick root: a count of 0 proves nothing, and 1 is not a tick.
    expect(verifyInclusion(GOLDEN_TICK_ROOT, [], GOLDEN_TICK_ROOT, 0, 0)).toBe(false);
    expect(verifyRecordInclusion(oneDigest(EMPTY_BATCH_MARKER).toString("hex"), [], GOLDEN_TICK_ROOT, 0, 0)).toBe(false);
  });
});

describe("merkle — count-aware inclusion", () => {
  const commitments = Array.from({ length: 17 }, (_unused, i) => oneDigest(`record ${i}`).toString("hex"));
  const leaves = commitments.map(leafFor);

  it.each([Infinity, -Infinity, NaN, -1, 0, 1.5, Number.MAX_SAFE_INTEGER + 1])(
    "rejects invalid leaf count %s", count => expect(() => inclusionDepth(count)).toThrow(RangeError),
  );

  it("proves every index of every count from 1 to 17, and the depth follows the count", { timeout: 60_000 }, () => {
    expect([1, 2, 3, 4, 5, 8, 9, 16, 17].map(inclusionDepth)).toEqual([0, 1, 2, 2, 3, 3, 4, 4, 5]);
    for (let count = 1; count <= 17; count++) {
      const set = leaves.slice(0, count);
      const root = computeMerkleRoot(set);
      for (let index = 0; index < count; index++) {
        const proof = merkleProof(set, index);
        expect(proof).toHaveLength(inclusionDepth(count));
        expect(verifyInclusion(set[index] as string, proof, root, index, count), `${index}/${count}`).toBe(true);
        expect(verifyRecordInclusion(commitments[index] as string, proof, root, index, count)).toBe(true);
      }
    }
  });

  it("a single-leaf tree has the leaf as root and an empty proof", () => {
    const leaf = leafFor(commitments[0] as string);
    expect(computeMerkleRoot([leaf])).toBe(leaf);
    expect(merkleProof([leaf], 0)).toEqual([]);
    expect(verifyRecordInclusion(commitments[0] as string, [], leaf, 0, 1)).toBe(true);
  });

  it("refuses the six forgeries: index == count, index > count, short, long, a wrong duplication flag, another count", () => {
    const set = leaves.slice(0, 5);
    const root = computeMerkleRoot(set);
    const proof = merkleProof(set, 4); // [null, null, sibling]
    expect(proof[0]).toBeNull();
    expect(proof[1]).toBeNull();
    expect(verifyInclusion(set[4] as string, proof, root, 4, 5)).toBe(true);
    // index == count, index > count
    expect(verifyInclusion(set[4] as string, proof, root, 5, 5)).toBe(false);
    expect(verifyInclusion(set[4] as string, proof, root, 6, 5)).toBe(false);
    // path too short, path too long
    expect(verifyInclusion(set[4] as string, proof.slice(0, 2), root, 4, 5)).toBe(false);
    expect(verifyInclusion(set[4] as string, [...proof, set[0] as string], root, 4, 5)).toBe(false);
    // a digest where the node must pair with itself
    expect(verifyInclusion(set[4] as string, [set[4] as string, ...proof.slice(1)], root, 4, 5)).toBe(false);
    // null where a real sibling exists
    const second = merkleProof(set, 0);
    expect(verifyInclusion(set[0] as string, [null, ...second.slice(1)], root, 0, 5)).toBe(false);
    // a proof valid for a different count: [a,b,c] vs [a,b,c,c] share the root
    const three = leaves.slice(0, 3);
    const four = [...three, three[2] as string];
    const sameRoot = computeMerkleRoot(three);
    expect(computeMerkleRoot(four)).toBe(sameRoot);
    const forThree = merkleProof(three, 2);
    const forFour = merkleProof(four, 2);
    expect(verifyInclusion(three[2] as string, forThree, sameRoot, 2, 3)).toBe(true);
    expect(verifyInclusion(three[2] as string, forFour, sameRoot, 2, 4)).toBe(true);
    expect(verifyInclusion(three[2] as string, forFour, sameRoot, 2, 3)).toBe(false);
    expect(verifyInclusion(three[2] as string, forThree, sameRoot, 2, 4)).toBe(false);
    expect(verifyInclusion(three[2] as string, forFour, sameRoot, 3, 3)).toBe(false);
  });

  it("is false, never a throw, for a count or index that is not an integer, or a malformed entry", () => {
    const set = leaves.slice(0, 3);
    const root = computeMerkleRoot(set);
    const proof = merkleProof(set, 0);
    for (const [index, count] of [[0, 0], [-1, 3], [0.5, 3], [0, 3.5], [0, Number.NaN], [0, Number.MAX_SAFE_INTEGER + 1]] as const) {
      expect(verifyInclusion(set[0] as string, proof, root, index, count), `${index}/${count}`).toBe(false);
    }
    const sibling = proof[0] as string;
    for (const bad of ["00".repeat(32), sibling.slice(0, 128), sibling.toUpperCase(), `${sibling}00`, "", 7, undefined]) {
      const withBad = [bad, ...proof.slice(1)] as unknown as InclusionProof;
      expect(verifyInclusion(set[0] as string, withBad, root, 0, 3)).toBe(false);
    }
    expect(verifyInclusion(set[0] as string, "nope" as unknown as InclusionProof, root, 0, 3)).toBe(false);
    for (const bad of [root.slice(0, 64), root.toUpperCase(), `${root}00`, ""]) {
      expect(verifyInclusion(set[0] as string, proof, bad, 0, 3)).toBe(false);
    }
  });

  it("rejects a tampered sibling, a wrong index, and a leaf passed off as a commitment", () => {
    const set = leaves.slice(0, 3);
    const root = computeMerkleRoot(set);
    const proof = merkleProof(set, 0);
    expect(verifyInclusion(set[0] as string, ["00".repeat(128), ...proof.slice(1)], root, 0, 3)).toBe(false);
    expect(verifyInclusion(set[0] as string, proof, root, 1, 3)).toBe(false);
    expect(verifyRecordInclusion(set[0] as string, proof, root, 0, 3)).toBe(false);
    expect(verifyRecordInclusion("not hex", proof, root, 0, 3)).toBe(false);
  });

  it("refuses a root over an empty leaf set, and a proof for an index outside the leaves", () => {
    expect(() => computeMerkleRoot([])).toThrow(/empty leaf set/u);
    expect(() => merkleProof(leaves.slice(0, 3), 3)).toThrow(RangeError);
    expect(() => merkleProof([], 0)).toThrow();
  });
});

describe("verifyChunkBytes", () => {
  it("accepts matching bytes and rejects a single flipped byte", () => {
    const bytes = Buffer.from('{"a":1}\n');
    const digest = digestHex(bytes);
    expect(digest).toBe(oneDigest(bytes).toString("hex"));
    expect(verifyChunkBytes(bytes, digest)).toBe(true);
    expect(verifyChunkBytes(Buffer.from('{"a":2}\n'), digest)).toBe(false);
  });

  it("refuses the SHA-256 and the plain SHA-512 of the same bytes: a chunk digest is 256 hex characters", () => {
    const bytes = Buffer.from('{"a":1}\n');
    expect(verifyChunkBytes(bytes, createHash("sha256").update(bytes).digest("hex"))).toBe(false);
    expect(verifyChunkBytes(bytes, createHash("sha512").update(bytes).digest("hex"))).toBe(false);
    expect(verifyChunkBytes(bytes, digestHex(bytes).toUpperCase())).toBe(false);
  });
});

// ── on-chain batch confirmation ──────────────────────────────────────────────

function lcdResponding(status: number, body: unknown): VerifyFetch {
  return async () => Response.json(body, { status });
}

describe("verifyBatchTx (the committing transaction, with its envelopes)", () => {
  // A one-record batch built here from the documented schemes; the writer's
  // key is generated for the run.
  const envelope = makeEnvelope({ sequence: 7 });
  const envelopeJson = envelopeLcdJson(envelope) as Record<string, unknown> & { payload_ref: Record<string, unknown> };
  const batch: ExportedBatch = {
    authorityId: "ultidem",
    batchSeq: 42,
    // Single-leaf batch: the leaf IS the root.
    merkleRoot: rootOfEnvelopes([envelope]),
    txHash: "A".repeat(64),
    txHeight: 1234,
    recordCount: 1
  };
  const writer = makeWriterKey();
  const tuple = {
    authorityId: batch.authorityId,
    batchSeq: batch.batchSeq,
    merkleRoot: batch.merkleRoot,
    recordCount: 1
  };
  const submitJson = {
    "@type": "/ultidem.anchor.v1.MsgSubmitBatch",
    signer: "cosmos1good",
    authority_id: batch.authorityId,
    batch_seq: String(batch.batchSeq),
    merkle_root: batch.merkleRoot,
    records: [envelopeJson],
    authority_kid: "cd14072bc4ee6642",
    authority_sig: signBatch(writer, tuple)
  };
  const goodBody = {
    tx: { body: { messages: [submitJson] } },
    tx_response: { code: 0, height: "1234" }
  };
  const withSubmit = (fields: Record<string, unknown>): unknown => ({
    ...goodBody,
    tx: { body: { messages: [{ ...submitJson, ...fields }] } }
  });
  const verify = (body: unknown, options: Record<string, unknown> = {}, status = 200) =>
    verifyBatchTx(batch, { lcdUrl: "https://lcd.example", fetchFn: lcdResponding(status, body),
      ...("authorityPublicKey" in options ? { mode: "authorship" as const, authorityPublicKey: options.authorityPublicKey as string } :
        { mode: "recovery" as const }), ...options });

  it("accepts a code-0 tx committing our tuple with folding envelopes, and returns them", async () => {
    const result = await verify(goodBody, { expectedSender: "cosmos1good" });
    expect(result).toMatchObject({ ok: true });
    expect(result.verified?.envelopes).toHaveLength(1);
    expect(result.verified?.envelopes[0]).toEqual(envelope);
    expect(result.verified?.recordCount).toBe(1);
    expect(result.verified?.authorityKid).toBe("cd14072bc4ee6642");
    expect(result.verified?.height).toBe(1234);
    expect(result.verified?.writerKey).toBeNull();
  });

  it("refuses a feed root that is not a One digest before asking the chain anything", async () => {
    const sha256Root = sha256Leaf(sha256Hex("record 7"));
    for (const merkleRoot of [sha256Root, batch.merkleRoot.slice(0, 128), batch.merkleRoot.toUpperCase()]) {
      let asked = false;
      const result = await verifyBatchTx(
        { ...batch, merkleRoot },
        {
          mode: "recovery", lcdUrl: "https://lcd.example",
          fetchFn: async () => {
            asked = true;
            return Response.json(withSubmit({ merkle_root: merkleRoot }));
          }
        }
      );
      expect(result).toMatchObject({ ok: false, reason: "batch-digest-invalid" });
      expect(asked).toBe(false);
    }
  });

  it("fails closed when the batch has no txHash", async () => {
    const result = await verifyBatchTx(
      { ...batch, txHash: null },
      { mode: "recovery", lcdUrl: "https://lcd.example", fetchFn: lcdResponding(200, goodBody) }
    );
    expect(result).toMatchObject({ ok: false, reason: "chain-anchor-missing" });
  });

  it("treats 404 as missing", async () => {
    expect(await verify({}, {}, 404)).toMatchObject({ ok: false, reason: "chain-anchor-missing" });
  });

  it("treats a 200 gRPC NotFound, or a 200 with no tx, as missing", async () => {
    expect(await verify({ code: 5 })).toMatchObject({ ok: false, reason: "chain-anchor-missing" });
    expect(await verify({})).toMatchObject({ ok: false, reason: "chain-anchor-missing" });
    expect(await verify(null)).toMatchObject({ ok: false, reason: "chain-anchor-missing" });
  });

  it("rejects a failed tx (non-zero code)", async () => {
    expect(await verify({ ...goodBody, tx_response: { code: 11 } })).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
    expect(await verify({ tx: goodBody.tx })).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
  });

  it("rejects a real tx committing a DIFFERENT tuple (hash alone is not provenance)", async () => {
    for (const fields of [
      { merkle_root: "f".repeat(256) },
      { merkle_root: "f".repeat(64) },
      { batch_seq: String(batch.batchSeq + 1) },
      { authority_id: "someone-else" }
    ]) {
      expect(await verify(withSubmit(fields))).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
    }
  });

  it("rejects a tx with no MsgSubmitBatch, with two, or with an ill-typed one", async () => {
    const messages = (list: unknown[]): unknown => ({ ...goodBody, tx: { body: { messages: list } } });
    expect(await verify(messages([{ "@type": "/cosmos.bank.v1beta1.MsgSend" }]))).toMatchObject({
      ok: false,
      reason: "chain-anchor-mismatch"
    });
    expect(await verify(messages([submitJson, submitJson]))).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
    expect(await verify(withSubmit({ merkle_root: 7 }))).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
    expect(await verify(withSubmit({ records: "none" }))).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
  });

  it("rejects a tuple-matching tx from the wrong sender", async () => {
    expect(await verify(goodBody, { expectedSender: "cosmos1expected" })).toMatchObject({
      ok: false,
      reason: "chain-sender-mismatch"
    });
  });

  it("rejects an envelope outside the record grammar, before the fold", async () => {
    for (const bad of [
      { ...envelopeJson, authority_id: "ultidem" },
      { ...envelopeJson, version: "2.0" },
      { ...envelopeJson, sequence: "0" }
    ]) {
      expect(await verify(withSubmit({ records: [bad] }))).toMatchObject({ ok: false, reason: "envelope-invalid" });
    }
  });

  it("rejects a message or an envelope carrying a field this format does not have", async () => {
    for (const fields of [
      { envelope_extras_root: "c".repeat(256) },
      { record_count: "1" },
      { block_height: "1234" },
      { memo: "" }
    ]) {
      expect(await verify(withSubmit(fields))).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
    }
    for (const extra of [
      { sidechain_commitment: `scr2_${"ab".repeat(128)}` },
      { anchor_commitment: "ab".repeat(128) },
      { schema_id: "ultidem.profile" },
      { locator: { record_id: "x", version: "2.0" } },
      { ext: "AQ==" },
      { payload_ref: { ...envelopeJson.payload_ref, content_encoding: "one-statement" } }
    ]) {
      expect(await verify(withSubmit({ records: [{ ...envelopeJson, ...extra }] }))).toMatchObject({
        ok: false,
        reason: "envelope-fold-mismatch"
      });
    }
  });

  it("the feed's record count must be the number of envelopes the tx carries", async () => {
    const result = await verifyBatchTx(
      { ...batch, recordCount: 2 },
      { mode: "recovery", lcdUrl: "https://lcd.example", fetchFn: lcdResponding(200, goodBody) }
    );
    expect(result).toMatchObject({ ok: false, reason: "envelope-fold-mismatch" });
  });

  it("fails closed when the feed gives no record count, or an ill-typed one", async () => {
    // [a,b,c] and [a,b,c,c] share a root: the count is half the identity.
    const { recordCount: _dropped, ...noCount } = batch;
    for (const feed of [noCount, { ...batch, recordCount: "1" }, { ...batch, recordCount: -1 }, { ...batch, recordCount: 1.5 }]) {
      const result = await verifyBatchTx(feed as unknown as ExportedBatch, {
        mode: "authorship", lcdUrl: "https://lcd.example",
        fetchFn: lcdResponding(200, goodBody),
        authorityPublicKey: writer.publicKey
      });
      expect(result).toMatchObject({ ok: false, reason: "envelope-fold-mismatch" });
    }
  });

  it("enforces the final transaction-body grammar on the LCD body", async () => {
    // The good body, as a v0.55 LCD prints it with every default emitted.
    const fullDefaults = {
      messages: [submitJson],
      memo: "",
      timeout_height: "0",
      unordered: false,
      timeout_timestamp: null,
      extension_options: [],
      non_critical_extension_options: []
    };
    const withBody = (body: Record<string, unknown>): unknown => ({ ...goodBody, tx: { body } });
    expect(await verify(withBody(fullDefaults), { authorityPublicKey: writer.publicKey })).toMatchObject({ ok: true });
    for (const change of [
      { memo: "hello" },
      { messages: [submitJson, { "@type": "/cosmos.bank.v1beta1.MsgSend", from_address: "a", to_address: "b", amount: [] }] },
      { messages: [{ "@type": "/cosmos.bank.v1beta1.MsgSend" }, submitJson] },
      { messages: [] },
      { timeout_height: "5" },
      { timeout_height: 5 },
      { timeout_timestamp: "1970-01-01T00:00:00Z" },
      { timeout_timestamp: "2030-01-01T00:00:00Z" },
      { unordered: true },
      { unordered: "false" },
      { extension_options: [{ "@type": "/x.Ext" }] },
      { non_critical_extension_options: [{ "@type": "/x.Ext" }] },
      { some_future_field: "x" }
    ]) {
      const result = await verify(withBody({ ...fullDefaults, ...change }), { authorityPublicKey: writer.publicKey });
      expect(result, JSON.stringify(change)).toMatchObject({ ok: false, reason: "chain-anchor-mismatch" });
    }
  });

  it("rejects envelopes that are ill-typed, or that do not fold to the committed root", async () => {
    expect(await verify(withSubmit({ records: [{ ...envelopeJson, sequence: "one" }] }))).toMatchObject({
      ok: false,
      reason: "envelope-fold-mismatch"
    });
    // Zero envelopes is not the feed's one record.
    expect(await verify(withSubmit({ records: [] }))).toMatchObject({ ok: false, reason: "envelope-fold-mismatch" });
    // A second copy of the one envelope is two leaves, not the single-leaf root.
    expect(await verify(withSubmit({ records: [envelopeJson, envelopeJson] }))).toMatchObject({
      ok: false,
      reason: "envelope-fold-mismatch"
    });
  });

  it("refuses an envelope whose payload digest is not a One digest", async () => {
    const records = [{ ...envelopeJson, payload_ref: { ...envelopeJson.payload_ref, digest: sha256Hex("ciphertext") } }];
    expect(await verify(withSubmit({ records }))).toMatchObject({ ok: false, reason: "envelope-invalid" });
  });

  it("a v3 signature binds the record count: one over another count fails", async () => {
    const otherCount = signBatch(writer, { ...tuple, recordCount: 2 });
    expect(await verify(withSubmit({ authority_sig: otherCount }), { authorityPublicKey: writer.publicKey })).toMatchObject({
      ok: false,
      reason: "authority-signature-invalid"
    });
  });

  it("verifies the authorship signature under a key the caller hands in", { timeout: 60_000 }, async () => {
    expect(await verify(goodBody, { authorityPublicKey: writer.publicKey })).toMatchObject({ ok: true });
    expect(await verify(goodBody, { authorityPublicKey: makeWriterKey().publicKey })).toMatchObject({
      ok: false,
      reason: "authority-signature-invalid"
    });
    expect(await verify(goodBody, { authorityPublicKey: `04${"ab".repeat(64)}` })).toMatchObject({
      ok: false,
      reason: "invalid-verification-policy"
    });
    const overAnotherSeq = signBatch(writer, { ...tuple, batchSeq: tuple.batchSeq + 1 });
    expect(await verify(withSubmit({ authority_sig: overAnotherSeq }), { authorityPublicKey: writer.publicKey })).toMatchObject({
      ok: false,
      reason: "authority-signature-invalid"
    });
  });

  it("requires an authorship signature when a key is supplied", async () => {
    const unsigned = { ...submitJson } as Record<string, unknown>;
    delete unsigned.authority_sig;
    const result = await verify(
      { ...goodBody, tx: { body: { messages: [unsigned] } } },
      { authorityPublicKey: writer.publicKey }
    );
    expect(result).toMatchObject({ ok: false, reason: "authority-signature-invalid" });
  });

  it("throws (does not pass) when the LCD errors: could-not-check is not a pass", async () => {
    await expect(verify({}, {}, 503)).rejects.toThrow(/HTTP 503/u);
  });
});

it("keeps canonical manifest bytes usable as a Node buffer", () => {
  const bytes = canonicalManifestBytes({ manifestSignature: {}, page: 1 });
  expect(Buffer.isBuffer(bytes)).toBe(true);
  expect(bytes.toString()).toBe('{"page":1}');
});
