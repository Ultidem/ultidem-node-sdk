import phoneFixture from "./vectors/envelope-phone.json" with { type: "json" };
import { createHash, generateKeyPairSync, sign } from "node:crypto";

import { describe, expect, it } from "vitest";

import { signWithSuite } from "../src/suite/index.js";

import {
  HANDLE,
  LABEL,
  cidOf,
  envelopeLcdJson,
  makeEnvelope,
  makeEnvelopes,
  makeSignedBatch,
  makeWriterKey,
  oneDigestHex,
  reasonOf,
  recordCommitmentOf,
  recordEntryOf,
  rootOfEnvelopes,
  signBatch,
  signedTextOf,
  tamperSig
} from "./helpers/ledger-batch.js";
import {
  BATCH_AUTH_DOMAIN,
  BATCH_AUTH_PURPOSE,
  buildBatchAuthPreimage,
  verifyBatchAuthorship
} from "../src/verify/batch-authorship.js";
import {
  EMPTY_BATCH_MARKER,
  MAX_BATCH_RECORDS,
  MAX_BATCH_STATEMENT_BYTES,
  MAX_STATEMENT_BYTES,
  TICK_ROOT,
  checkRecordEnvelope,
  foldEnvelopes,
  parseEnvelopeJson,
  verifyEnvelopesFoldToRoot,
  type RecordEnvelope
} from "../src/verify/envelope.js";
import { GOLDEN_TICK_ROOT } from "../src/verify/golden-vectors.js";
import { RECORD_COMMITMENT_DOMAIN, computeRecordCommitment, recordEntry } from "../src/verify/record.js";

/**
 * What a batch carries: record envelopes in a closed grammar, the record
 * commitments every reader derives from them, the fold, and the batch
 * author's signature over the root and the record count.
 *
 * The expected values come from `tests/helpers/ledger-batch.ts`, which
 * builds them from the documented schemes with `node:crypto` and calls none
 * of the functions under test. The node's own vectors are asserted in
 * `tests/vectors/node/` by `tests/node-vectors.test.ts`.
 */

const sha256Hex = (input: string | Uint8Array): string => createHash("sha256").update(input).digest("hex");

describe("the record commitment", () => {
  it("is D over the domain and the entry, as the documented encoding gives it", () => {
    expect(RECORD_COMMITMENT_DOMAIN).toBe("ultidem-record/v1|");
    for (const envelope of makeEnvelopes()) {
      expect(Buffer.from(recordEntry(envelope)).equals(recordEntryOf(envelope))).toBe(true);
      expect(computeRecordCommitment(envelope)).toBe(recordCommitmentOf(envelope));
      expect(computeRecordCommitment(envelope)).toMatch(/^[0-9a-f]{256}$/u);
    }
  });

  it("encodes an empty version as four zero bytes, and the sequence as eight big-endian bytes", () => {
    const profile = makeEnvelope({ sequence: 7 });
    const entry = Buffer.from(recordEntry(profile));
    const at = 4 + Buffer.byteLength(profile.authorityId) + 4 + Buffer.byteLength(profile.recordStream);
    expect(entry.subarray(at, at + 8).toString("hex")).toBe("0000000000000007");
    expect(entry.subarray(at + 8, at + 12).toString("hex")).toBe("00000000");
    const max = { ...profile, sequence: Number.MAX_SAFE_INTEGER };
    expect(Buffer.from(recordEntry(max)).subarray(at, at + 8).toString("hex")).toBe("001fffffffffffff");
    expect(computeRecordCommitment({ ...profile, sequence: "9007199254740993" })).toMatch(/^[0-9a-f]{256}$/u);
  });

  it("changes with every field it binds", () => {
    const [first] = makeEnvelopes() as [RecordEnvelope];
    const base = computeRecordCommitment(first);
    for (const changed of [
      { ...first, authorityId: `self-signed:${"5b".repeat(64)}` },
      { ...first, recordStream: LABEL },
      { ...first, sequence: first.sequence + 1 },
      { ...first, version: "4.0" },
      { ...first, payloadRef: { ...first.payloadRef, cid: cidOf("other") } },
      { ...first, payloadRef: { ...first.payloadRef, digest: oneDigestHex("other") } }
    ]) {
      expect(computeRecordCommitment(changed)).not.toBe(base);
    }
    // Field boundaries are length-prefixed: moving bytes between fields changes it.
    expect(computeRecordCommitment({ ...first, version: "a", recordStream: "profil" })).not.toBe(
      computeRecordCommitment({ ...first, version: "", recordStream: "profila" })
    );
  });

  it("throws for a sequence outside uint64", () => {
    const [first] = makeEnvelopes() as [RecordEnvelope];
    for (const sequence of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, "18446744073709551616", "01", "x"]) {
      expect(() => recordEntry({ ...first, sequence })).toThrow(RangeError);
    }
  });
});

describe("the envelope fold", () => {
  const envelopes = makeEnvelopes();

  it("zero envelopes fold to exactly the tick root, a One digest", () => {
    expect(TICK_ROOT).toBe(GOLDEN_TICK_ROOT);
    expect(TICK_ROOT).toBe(oneDigestHex(Buffer.concat([Buffer.from([0x00]), Buffer.from(EMPTY_BATCH_MARKER, "utf8")])));
    expect(foldEnvelopes([])).toBe(TICK_ROOT);
    // A count is required: none, or an ill-typed one, fails closed.
    expect(reasonOf(verifyEnvelopesFoldToRoot([], TICK_ROOT, undefined as unknown as number))).toBe("envelope-fold-mismatch");
    expect(verifyEnvelopesFoldToRoot([], TICK_ROOT, 0)).toEqual({ ok: true });
    const sha256Tick = sha256Hex(Buffer.concat([Buffer.from([0x00]), Buffer.from(EMPTY_BATCH_MARKER, "utf8")]));
    expect(reasonOf(verifyEnvelopesFoldToRoot([], sha256Tick, 0))).toBe("envelope-fold-mismatch");
  });

  it("folds the derived record commitments to the root the documented tree gives", () => {
    const root = rootOfEnvelopes(envelopes);
    expect(foldEnvelopes(envelopes)).toBe(root);
    for (const count of [undefined, "3", -1, 2.5, null]) {
      expect(reasonOf(verifyEnvelopesFoldToRoot(envelopes, root, count as unknown as number))).toBe("envelope-fold-mismatch");
    }
    expect(verifyEnvelopesFoldToRoot(envelopes, root, 3)).toEqual({ ok: true });
    expect(foldEnvelopes(envelopes.slice(0, 1))).toBe(rootOfEnvelopes(envelopes.slice(0, 1)));
  });

  it("an envelope set that does not fold to the committed root is envelope-fold-mismatch", () => {
    const root = foldEnvelopes(envelopes);
    expect(reasonOf(verifyEnvelopesFoldToRoot(envelopes.slice(0, 2), root, 2))).toBe("envelope-fold-mismatch");
    expect(reasonOf(verifyEnvelopesFoldToRoot([...envelopes].reverse(), root, 3))).toBe("envelope-fold-mismatch");
    expect(reasonOf(verifyEnvelopesFoldToRoot(envelopes, "ab".repeat(128), 3))).toBe("envelope-fold-mismatch");
    expect(reasonOf(verifyEnvelopesFoldToRoot(envelopes, root.slice(0, 128), 3))).toBe("envelope-fold-mismatch");
    const [first, second, third] = envelopes as [RecordEnvelope, RecordEnvelope, RecordEnvelope];
    expect(reasonOf(verifyEnvelopesFoldToRoot([{ ...first, sequence: 9 }, second, third], root, 3))).toBe(
      "envelope-fold-mismatch"
    );
  });

  it("[a,b,c] and [a,b,c,c] fold to one root, and only the record count tells them apart", () => {
    const duplicated = [...envelopes, envelopes[2] as RecordEnvelope];
    const root = foldEnvelopes(envelopes);
    expect(foldEnvelopes(duplicated)).toBe(root);
    expect(verifyEnvelopesFoldToRoot(duplicated, root, 4)).toEqual({ ok: true });
    expect(reasonOf(verifyEnvelopesFoldToRoot(duplicated, root, 3))).toBe("envelope-fold-mismatch");
    expect(reasonOf(verifyEnvelopesFoldToRoot(envelopes, root, 4))).toBe("envelope-fold-mismatch");
    const three = { authorityId: "ultidem", batchSeq: 1, merkleRoot: root, recordCount: 3 };
    expect(buildBatchAuthPreimage(three)).not.toBe(buildBatchAuthPreimage({ ...three, recordCount: 4 }));
  });

  it("holds a batch to 512 records and 1,048,576 statement bytes", { timeout: 60_000 }, () => {
    expect(MAX_BATCH_RECORDS).toBe(512);
    expect(MAX_STATEMENT_BYTES).toBe(49_152);
    expect(MAX_BATCH_STATEMENT_BYTES).toBe(1_048_576);
    const many = Array.from({ length: 513 }, (_unused, i) => makeEnvelope({ sequence: i + 1 }));
    expect(reasonOf(verifyEnvelopesFoldToRoot(many, foldEnvelopes(many), many.length))).toBe("envelope-invalid");
    expect(verifyEnvelopesFoldToRoot(many.slice(0, 512), foldEnvelopes(many.slice(0, 512)), 512)).toEqual({ ok: true });
    const big = (sequence: number, bytes: number): RecordEnvelope =>
      makeEnvelope({ recordStream: "subject-root", sequence, content: "x".repeat(bytes) });
    const full = [...Array.from({ length: 21 }, (_unused, i) => big(i + 1, MAX_STATEMENT_BYTES)), big(22, 16_384)];
    expect(full.reduce((n, e) => n + Buffer.byteLength(e.statement ?? ""), 0)).toBe(MAX_BATCH_STATEMENT_BYTES);
    expect(verifyEnvelopesFoldToRoot(full, foldEnvelopes(full), full.length)).toEqual({ ok: true });
    const over = [...full.slice(0, -1), big(22, 16_385)];
    expect(reasonOf(verifyEnvelopesFoldToRoot(over, foldEnvelopes(over), over.length))).toBe("envelope-invalid");
  });
});

describe("the closed record grammar", () => {
  const [profile, root, doc] = makeEnvelopes() as [RecordEnvelope, RecordEnvelope, RecordEnvelope];

  it("admits a profile, a subject root with its statement, and saved data in a slot", () => {
    for (const envelope of [profile, root, doc]) {
      expect(checkRecordEnvelope(envelope)).toEqual({ ok: true });
    }
    expect(checkRecordEnvelope({ ...profile, sequence: Number.MAX_SAFE_INTEGER })).toEqual({ ok: true });
  });

  it("refuses everything outside it as envelope-invalid", () => {
    const bad: Array<[string, RecordEnvelope]> = [
      ["the writer's authority", { ...profile, authorityId: "ultidem" }],
      ["a 64-hex handle", { ...profile, authorityId: `self-signed:${HANDLE.slice(0, 64)}` }],
      ["an upper-case handle", { ...profile, authorityId: `self-signed:${HANDLE.toUpperCase()}` }],
      ["an empty stream", { ...profile, recordStream: "" }],
      ["a named stream", { ...profile, recordStream: "credentials" }],
      ["a 63-hex label", { ...profile, recordStream: LABEL.slice(1) }],
      ["sequence 0", { ...profile, sequence: 0 }],
      ["a negative sequence", { ...profile, sequence: -1 }],
      ["a fraction", { ...profile, sequence: 1.5 }],
      ["a sequence above 2^53 - 1", { ...profile, sequence: Number.MAX_SAFE_INTEGER + 1 }],
      ["no payload_ref", { ...profile, payloadRef: null as unknown as RecordEnvelope["payloadRef"] }],
      ["a CIDv0", { ...profile, payloadRef: { ...profile.payloadRef, cid: "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG" } }],
      ["a dag-pb CID", { ...profile, payloadRef: { ...profile.payloadRef, cid: "bafybeigdyrztg5j4f6j2r5n6p4sfjhn4l2g3gpx4h6nxykn2q4q6v7k6te" } }],
      ["an upper-case CID", { ...profile, payloadRef: { ...profile.payloadRef, cid: profile.payloadRef.cid.toUpperCase() } }],
      ["a SHA-256 digest", { ...profile, payloadRef: { ...profile.payloadRef, digest: sha256Hex("x") } }],
      ["a 128-hex digest", { ...profile, payloadRef: { ...profile.payloadRef, digest: profile.payloadRef.digest.slice(0, 128) } }],
      ["a version on a profile", { ...profile, version: "2.0" }],
      ["a version on saved data", { ...doc, version: "3.0" }],
      ["a statement on a profile", { ...profile, statement: "{}" }],
      ["a statement on saved data", { ...doc, statement: "{}" }],
      ["a subject root without a version", { ...root, version: "" }],
      ["a version outside its grammar", { ...root, version: "4 0" }],
      ["a version of 17 characters", { ...root, version: "1".repeat(17) }],
      ["a subject root without a statement", { ...root, statement: "" }],
      ["a statement with NUL", { ...root, statement: "{\u0000}" }],
      ["an unpaired surrogate", { ...root, statement: "\ud800" }]
    ];
    for (const [why, envelope] of bad) {
      expect(reasonOf(checkRecordEnvelope(envelope)), why).toBe("envelope-invalid");
      expect(reasonOf(verifyEnvelopesFoldToRoot([envelope], TICK_ROOT, 1)), why).toBe("envelope-invalid");
    }
  });

  it("refuses a statement over 49,152 bytes, and admits one of exactly that size", () => {
    const at = makeEnvelope({ recordStream: "subject-root", sequence: 1, content: "x".repeat(MAX_STATEMENT_BYTES) });
    expect(checkRecordEnvelope(at)).toEqual({ ok: true });
    const over = makeEnvelope({ recordStream: "subject-root", sequence: 1, content: "x".repeat(MAX_STATEMENT_BYTES + 1) });
    expect(reasonOf(checkRecordEnvelope(over))).toBe("envelope-invalid");
  });

  it("a subject root's statement must have its envelope's CID and digest", () => {
    expect(reasonOf(checkRecordEnvelope({ ...root, statement: `${root.statement ?? ""} ` }))).toBe("commitment-mismatch");
    const otherCid = { ...root, payloadRef: { ...root.payloadRef, cid: cidOf("other") } };
    expect(reasonOf(checkRecordEnvelope(otherCid))).toBe("commitment-mismatch");
    const otherDigest = { ...root, payloadRef: { ...root.payloadRef, digest: oneDigestHex("other") } };
    expect(reasonOf(checkRecordEnvelope(otherDigest))).toBe("commitment-mismatch");
  });
});

describe("an envelope off the LCD's JSON", () => {
  it("reads the six fields, empty strings omitted", () => {
    const envelopes = makeEnvelopes();
    expect(envelopes.map((envelope) => parseEnvelopeJson(envelopeLcdJson(envelope)))).toEqual(envelopes);
  });

  it("refuses a sequence that is not canonical decimal text", () => {
    const json = envelopeLcdJson(makeEnvelopes()[0] as RecordEnvelope);
    const { sequence: _omitted, ...withoutSequence } = json;
    expect(parseEnvelopeJson(withoutSequence)).toBeNull();
    for (const sequence of [7, "07", " 7", "7 ", "+7", "7.0", "", "9007199254740993"]) {
      expect(parseEnvelopeJson({ ...json, sequence })).toBeNull();
    }
  });

  it("reads the statement as proto-JSON bytes: canonical standard base64 of UTF-8", () => {
    const root = makeEnvelopes()[1] as RecordEnvelope;
    const json = envelopeLcdJson(root);
    const text = root.statement ?? "";
    expect(json.statement).toBe(Buffer.from(text, "utf8").toString("base64"));
    expect(parseEnvelopeJson(json)?.statement).toBe(text);
    const b64 = json.statement as string;
    for (const bad of [
      text,
      // Unpadded, and the URL-safe alphabet ("{}" is "e30=", "~~" is "fn4=", ">?" is "Pj8=").
      "e30",
      "-_8=",
      ` ${b64}`,
      `${b64}\n`,
      // A last character whose unused bits are set: decodes, but is not how the bytes encode.
      "QR==",
      // Bytes that are not UTF-8.
      Buffer.from([0x7b, 0xc3, 0x28, 0x7d]).toString("base64"),
      Buffer.from([0xed, 0xa0, 0x80]).toString("base64")
    ]) {
      expect(parseEnvelopeJson({ ...json, statement: bad }), JSON.stringify(bad).slice(0, 30)).toBeNull();
    }
    expect(parseEnvelopeJson({ ...json, statement: "" })?.statement).toBeUndefined();
  });

  it("refuses a field this format does not have: every removed field, and any other", () => {
    const good = envelopeLcdJson(makeEnvelopes()[0] as RecordEnvelope);
    const ref = good.payload_ref as Record<string, unknown>;
    for (const [key, value] of [
      ["sidechain_commitment", `scr2_${"ab".repeat(128)}`],
      ["anchor_commitment", "ab".repeat(128)],
      ["schema_id", "ultidem.profile"],
      ["locator", { record_id: `ultidem:${HANDLE}:profile:7`, version: "2.0" }],
      ["ext", "AQ=="],
      ["epoch", "0"],
      ["record_id", "x"],
      ["extra", ""]
    ] as const) {
      expect(parseEnvelopeJson({ ...good, [key]: value }), key).toBeNull();
    }
    expect(parseEnvelopeJson({ ...good, payload_ref: { ...ref, content_encoding: "one-statement" } })).toBeNull();
    expect(parseEnvelopeJson({ ...good, payload_ref: { ...ref, sha256: "ab" } })).toBeNull();
  });

  it("is null, never an empty envelope, when a field is ill-typed or the payload_ref is missing", () => {
    const good = envelopeLcdJson(makeEnvelopes()[0] as RecordEnvelope);
    const { payload_ref: _ref, ...noRef } = good;
    for (const bad of [
      null,
      "envelope",
      [],
      noRef,
      { ...good, authority_id: 7 },
      { ...good, sequence: "1.5" },
      { ...good, sequence: "01" },
      { ...good, sequence: -1 },
      { ...good, version: 4 },
      { ...good, statement: {} },
      { ...good, payload_ref: "bafy" },
      { ...good, payload_ref: { cid: 7 } }
    ]) {
      expect(parseEnvelopeJson(bad)).toBeNull();
    }
  });
});

describe("batch authorship", () => {
  const signed = makeSignedBatch();
  const key = signed.writer.publicKey;

  it("signs one line of text: the domain, the batch, its root and its record count", () => {
    expect(BATCH_AUTH_DOMAIN).toBe("ultidem-batch-auth/v3");
    expect(BATCH_AUTH_PURPOSE).toBe("batch-auth");
    expect(buildBatchAuthPreimage(signed.tuple)).toBe(signedTextOf(signed.tuple));
    expect(buildBatchAuthPreimage({ authorityId: "ultidem", batchSeq: 129, merkleRoot: "r", recordCount: 0 })).toBe(
      "ultidem-batch-auth/v3|ultidem|129|r|0"
    );
  });

  it("verifies the writer's sig-1 signature, and not a tampered one", () => {
    expect(signed.signature.startsWith("sig-1.sig.")).toBe(true);
    expect(verifyBatchAuthorship(signed.tuple, signed.signature, key)).toBe(true);
    expect(verifyBatchAuthorship(signed.tuple, tamperSig(signed.signature), key)).toBe(false);
  });

  it("a signature valid for one tuple fails for any other", () => {
    const t = signed.tuple;
    for (const other of [
      { ...t, authorityId: "someone-else" },
      { ...t, batchSeq: t.batchSeq + 1 },
      { ...t, merkleRoot: "ab".repeat(128) },
      { ...t, recordCount: t.recordCount + 1 }
    ]) {
      expect(verifyBatchAuthorship(other, signed.signature, key)).toBe(false);
    }
    // And one over the tuple without the extras root (the v1 form).
    const withoutExtras = signWithSuite(
      signed.writer.secretKey,
      "batch-auth",
      new TextEncoder().encode(`ultidem-batch-auth/v1|${t.authorityId}|profile|${t.batchSeq}|${t.merkleRoot}`)
    );
    expect(verifyBatchAuthorship(t, withoutExtras, key)).toBe(false);
    // And one over the retired v2 text, which signed an envelope-extras root in place of the count.
    const v2 = signWithSuite(
      signed.writer.secretKey,
      "batch-auth",
      new TextEncoder().encode(`ultidem-batch-auth/v2|${t.authorityId}|${t.batchSeq}|${t.merkleRoot}|${t.recordCount}`)
    );
    expect(verifyBatchAuthorship(t, v2, key)).toBe(false);
  });

  it("refuses another key's signature, and the same bytes signed for another purpose", { timeout: 60_000 }, () => {
    const other = makeWriterKey();
    expect(verifyBatchAuthorship(signed.tuple, signBatch(other, signed.tuple), key)).toBe(false);
    expect(verifyBatchAuthorship(signed.tuple, signed.signature, other.publicKey)).toBe(false);
    const manifest = signWithSuite(signed.writer.secretKey, "manifest", new TextEncoder().encode(signedTextOf(signed.tuple)));
    expect(verifyBatchAuthorship(signed.tuple, manifest, key)).toBe(false);
  });

  it("refuses a sig-1p key and signature, an ES256 r||s and a P-256 key, before any cryptography", () => {
    const phone = phoneFixture;
    const phoneSig = signWithSuite(phone.secretKey, "batch-auth", new TextEncoder().encode(signedTextOf(signed.tuple)));
    expect(verifyBatchAuthorship(signed.tuple, phoneSig, phone.publicKey)).toBe(false);
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const es256 = sign("sha256", Buffer.from(signedTextOf(signed.tuple), "utf8"), { key: privateKey, dsaEncoding: "ieee-p1363" });
    const jwk = publicKey.export({ format: "jwk" });
    const sec1 = `04${Buffer.from(jwk.x ?? "", "base64url").toString("hex")}${Buffer.from(jwk.y ?? "", "base64url").toString("hex")}`;
    expect(verifyBatchAuthorship(signed.tuple, es256.toString("base64"), sec1)).toBe(false);
    expect(verifyBatchAuthorship(signed.tuple, es256.toString("base64"), key)).toBe(false);
  });

  it("is false, never a throw, on malformed text", () => {
    for (const bad of ["", "sig-1.sig.", "sig-1.sig.AAAA", signed.signature.slice(0, -4), `${signed.signature}AA`]) {
      expect(verifyBatchAuthorship(signed.tuple, bad, key)).toBe(false);
    }
    expect(verifyBatchAuthorship(signed.tuple, signed.signature, "nonsense")).toBe(false);
  });
});
