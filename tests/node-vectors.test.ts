import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { BATCH_AUTH_PURPOSE, buildBatchAuthPreimage, verifyBatchAuthorship, type BatchAuthTuple } from "../src/verify/batch-authorship.js";
import { TICK_ROOT, checkRecordEnvelope, foldEnvelopes, parseEnvelopeJson, type RecordEnvelope } from "../src/verify/envelope.js";
import { computeMerkleRoot, leafFor, merkleProof, verifyInclusion, verifyRecordInclusion } from "../src/verify/merkle.js";
import { GOLDEN_RECORD_COMMITMENT, GOLDEN_SUBJECT_ROOT_RECORD_COMMITMENT } from "../src/verify/golden-vectors.js";
import { computeRecordCommitment, recordEntry } from "../src/verify/record.js";

/**
 * The ledger's shared vectors (`tests/vectors/node/`, copied byte for byte
 * into the ledger node and the ledger gateway): record commitments, batch
 * folds and count-aware inclusion proofs, written by
 * `scripts/generate-node-vectors.mjs` from node:crypto alone, and the sig-1
 * batch authorship cases the Go keeper verifies. This reader must give the
 * same answer on every one.
 */

const read = <T>(name: string): T =>
  JSON.parse(readFileSync(new URL(`./vectors/node/${name}`, import.meta.url), "utf8")) as T;

const envelopeOf = (json: unknown): RecordEnvelope => {
  const envelope = parseEnvelopeJson(json);
  if (envelope === null) throw new Error(`vector record does not parse: ${JSON.stringify(json).slice(0, 120)}`);
  return envelope;
};

describe("record-commitment.json", () => {
  const v = read<{
    domain: string;
    cases: { name: string; record: unknown; entry_hex: string; record_commitment: string; leaf: string }[];
    each_field_reaches_the_commitment: {
      base_record_commitment: string;
      cases: { name: string; record: unknown; record_commitment: string }[];
    };
  }>("record-commitment.json");

  it("is this domain", () => {
    expect(v.domain).toBe("ultidem-record/v1|");
  });

  for (const c of v.cases) {
    it(c.name, () => {
      const envelope = envelopeOf(c.record);
      expect(checkRecordEnvelope(envelope).ok).toBe(true);
      for (const changed of [{ ...envelope, extra: true }, { ...envelope, payloadRef: { ...envelope.payloadRef, extra: true } }]) {
        expect(checkRecordEnvelope(changed)).toMatchObject({ ok: false, reason: "envelope-invalid" });
      }
      expect(Buffer.from(recordEntry(envelope)).toString("hex")).toBe(c.entry_hex);
      expect(computeRecordCommitment(envelope)).toBe(c.record_commitment);
      expect(leafFor(c.record_commitment)).toBe(c.leaf);
    });
  }

  it("agrees with the SDK's golden vectors", () => {
    expect(v.cases[0]?.record_commitment).toBe(GOLDEN_RECORD_COMMITMENT.output);
    expect(v.cases[1]?.record_commitment).toBe(GOLDEN_SUBJECT_ROOT_RECORD_COMMITMENT.output);
  });

  for (const c of v.each_field_reaches_the_commitment.cases) {
    it(`${c.name} is another commitment`, () => {
      const commitment = computeRecordCommitment(envelopeOf(c.record));
      expect(commitment).toBe(c.record_commitment);
      expect(commitment).not.toBe(v.each_field_reaches_the_commitment.base_record_commitment);
    });
  }
});

describe("fold.json", () => {
  const v = read<{
    tick_root: string;
    tick: { record_count: number; merkle_root: string; batch_auth_preimage: string };
    pool: { record: unknown; record_commitment: string; leaf: string }[];
    cases: { name: string; record_count: number; merkle_root: string; batch_auth_preimage: string }[];
    duplicate_last: Record<"abc" | "abcc", { record_count: number; merkle_root: string; batch_auth_preimage: string }>;
  }>("fold.json");
  const envelopes = v.pool.map((p) => envelopeOf(p.record));
  const tupleOf = (merkleRoot: string, recordCount: number): BatchAuthTuple => ({
    authorityId: "ultidem",
    batchSeq: 42,
    merkleRoot,
    recordCount
  });

  it("the tick root is the format's, and a tick signs count 0", () => {
    expect(TICK_ROOT).toBe(v.tick_root);
    expect(v.tick.merkle_root).toBe(TICK_ROOT);
    expect(buildBatchAuthPreimage(tupleOf(TICK_ROOT, 0))).toBe(v.tick.batch_auth_preimage);
  });

  it("every pool record passes the grammar and derives its commitment and leaf", () => {
    envelopes.forEach((e, i) => {
      expect(checkRecordEnvelope(e).ok).toBe(true);
      expect(computeRecordCommitment(e)).toBe(v.pool[i]?.record_commitment);
      expect(leafFor(computeRecordCommitment(e))).toBe(v.pool[i]?.leaf);
    });
  });

  for (const c of v.cases) {
    it(`${c.name}: root and batch-auth preimage`, () => {
      const slice = envelopes.slice(0, c.record_count);
      expect(foldEnvelopes(slice)).toBe(c.merkle_root);
      expect(computeMerkleRoot(v.pool.slice(0, c.record_count).map((p) => p.leaf))).toBe(c.merkle_root);
      expect(buildBatchAuthPreimage(tupleOf(c.merkle_root, c.record_count))).toBe(c.batch_auth_preimage);
    });
  }

  it("[a,b,c] and [a,b,c,c]: one root, two counts, two preimages", () => {
    const { abc, abcc } = v.duplicate_last;
    const [a, b, c] = envelopes as [RecordEnvelope, RecordEnvelope, RecordEnvelope];
    expect(foldEnvelopes([a, b, c])).toBe(abc.merkle_root);
    expect(foldEnvelopes([a, b, c, c])).toBe(abcc.merkle_root);
    expect(abc.merkle_root).toBe(abcc.merkle_root);
    expect([abc.record_count, abcc.record_count]).toEqual([3, 4]);
    expect(buildBatchAuthPreimage(tupleOf(abc.merkle_root, 3))).toBe(abc.batch_auth_preimage);
    expect(buildBatchAuthPreimage(tupleOf(abcc.merkle_root, 4))).toBe(abcc.batch_auth_preimage);
    expect(abc.batch_auth_preimage).not.toBe(abcc.batch_auth_preimage);
  });
});

describe("inclusion.json", () => {
  const v = read<{
    sets: {
      count: number;
      root: string;
      proofs: { index: number; record_commitment: string; leaf: string; proof: (string | null)[] }[];
    }[];
    negatives: { name: string; leaf: string; proof: (string | null)[]; root: string; index: number; count: number }[];
  }>("inclusion.json");

  for (const set of v.sets) {
    it(`count ${set.count}: every index verifies, and this reader builds the same proofs`, () => {
      const leaves = set.proofs.map((p) => p.leaf);
      expect(computeMerkleRoot(leaves)).toBe(set.root);
      for (const p of set.proofs) {
        expect(merkleProof(leaves, p.index)).toEqual(p.proof);
        expect(verifyInclusion(p.leaf, p.proof, set.root, p.index, set.count)).toBe(true);
        expect(verifyRecordInclusion(p.record_commitment, p.proof, set.root, p.index, set.count)).toBe(true);
      }
    });
  }

  for (const n of v.negatives) {
    it(`refuses ${n.name}`, () => {
      expect(verifyInclusion(n.leaf, n.proof, n.root, n.index, n.count)).toBe(false);
    });
  }
});

describe("sig1-batch-auth.json", () => {
  const v = read<{
    purpose: string;
    key: { public_key: string };
    tuple: { authority_id: string; batch_seq: number; merkle_root: string; record_count: number };
    preimage: string;
    cases: { name: string; verdict: string; signature: string; public_key?: string }[];
  }>("sig1-batch-auth.json");
  const fold = read<{ duplicate_last: { abc: { merkle_root: string; record_count: number; batch_auth_preimage: string } } }>(
    "fold.json"
  );
  const tuple: BatchAuthTuple = {
    authorityId: v.tuple.authority_id,
    batchSeq: v.tuple.batch_seq,
    merkleRoot: v.tuple.merkle_root,
    recordCount: v.tuple.record_count
  };

  it("is this purpose and the v3 preimage over fold.json's [a,b,c]", () => {
    expect(v.purpose).toBe(BATCH_AUTH_PURPOSE);
    expect(buildBatchAuthPreimage(tuple)).toBe(v.preimage);
    expect(v.preimage).toBe(fold.duplicate_last.abc.batch_auth_preimage);
    expect(v.preimage.startsWith("ultidem-batch-auth/v3|")).toBe(true);
  });

  for (const c of v.cases) {
    it(`${c.verdict} ${c.name}`, () => {
      expect(verifyBatchAuthorship(tuple, c.signature, c.public_key ?? v.key.public_key)).toBe(c.verdict === "ACCEPT");
    });
  }

  it("the accepted signature does not carry over to [a,b,c,c]", () => {
    const good = v.cases.find((c) => c.name === "ts-signed");
    expect(good && verifyBatchAuthorship({ ...tuple, recordCount: 4 }, good.signature, v.key.public_key)).toBe(false);
  });
});
