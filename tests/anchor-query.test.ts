import phoneFixture from "./vectors/anchor-query-phone.json" with { type: "json" };
import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import { signWithSuite } from "../src/suite/index.js";

import {
  BATCH_HEIGHT,
  BATCH_PATH,
  ENTRY_PATH,
  GREATEST_PATH,
  KID,
  LCD,
  SUBMITTER,
  VIEW_HEIGHT,
  blockPath,
  listKeyJson,
  makeSignedBatch,
  makeWriterKey,
  mockLcd,
  reasonOf,
  signBatch,
  tamperSig,
  type LcdOverrides
} from "./helpers/ledger-batch.js";
import { buildBatchAuthPreimage } from "../src/verify/batch-authorship.js";
import { checkBatchDigests, queryAnchorBatch, queryGreatestBatch, verifyBatchAnchored } from "../src/verify/anchor-query.js";
import { TICK_ROOT } from "../src/verify/envelope.js";

/**
 * Typed batch confirmation: the LCD lookups, and `verifyBatchAnchored`
 * end to end, each check in its order.
 *
 * The replies are shaped as `ultidemd`'s grpc-gateway serves them:
 * `QueryBatchResponse` under `batch`, `QueryAuthorityResponse` under `entry`,
 * uint64 as strings, bytes as standard base64.
 *
 * The batch, its roots and its signature come from
 * `tests/helpers/ledger-batch.ts`; the node's vectors are asserted in
 * `tests/node-vectors.test.ts`.
 */

const signed = makeSignedBatch();
const batch = signed.exported;
const { authorityId: AUTHORITY, batchSeq: BATCH_SEQ, merkleRoot: ROOT } = signed.tuple;
const WRITER = signed.writer.publicKey;
const OTHER_KEY = makeWriterKey().publicKey;

const lcd = (o: LcdOverrides = {}): ReturnType<typeof mockLcd> => mockLcd(signed, o);
const listKey = (fields: Record<string, unknown> = {}): Record<string, unknown> => listKeyJson(signed, fields);
const anchored = async (o: LcdOverrides = {}, options: Record<string, unknown> = {}): Promise<string | undefined> =>
  reasonOf(await verifyBatchAnchored(batch, { lcdUrl: LCD, fetchFn: lcd(o).fetchFn, ...options }));

describe("queryAnchorBatch", () => {
  const query = { lcdUrl: LCD, authorityId: AUTHORITY, batchSeq: BATCH_SEQ };

  it("parses a found batch, decoding proto-JSON uint64 strings and the base64 authorship signature", async () => {
    const { fetchFn, urls } = lcd();
    expect(await queryAnchorBatch({ ...query, fetchFn })).toEqual({
      kind: "found",
      batch: {
        authorityId: AUTHORITY,
        batchSeq: BATCH_SEQ,
        merkleRoot: ROOT,
        recordCount: 3,
        blockHeight: BATCH_HEIGHT,
        authorityKid: KID,
        authoritySig: signed.signature
      }
    });
    expect(urls).toEqual([`${LCD}/ultidem/anchor/v1/batch/${AUTHORITY}/${BATCH_SEQ}`]);
  });

  it("reads an absent signature as none", async () => {
    const lookup = await queryAnchorBatch({ ...query, fetchFn: lcd({ batch: { authority_sig: undefined } }).fetchFn });
    expect(lookup).toMatchObject({ kind: "found", batch: { authoritySig: null, recordCount: 3, blockHeight: BATCH_HEIGHT } });
  });

  it("reads a tick's explicit \"0\" record count", { timeout: 60_000 }, async () => {
    const tick = makeSignedBatch([]);
    const lookup = await queryAnchorBatch({ ...query, batchSeq: tick.tuple.batchSeq, fetchFn: mockLcd(tick).fetchFn });
    expect(lookup).toMatchObject({ kind: "found", batch: { recordCount: 0 } });
  });

  it("is an anomaly when a uint64 is omitted or not canonical decimal text", async () => {
    for (const field of ["batch_seq", "record_count", "block_height"]) {
      for (const value of [undefined, 3, 0, "03", "00", " 3", "3 ", "+3", "3.0", "", "0x3", "9007199254740993"]) {
        const lookup = await queryAnchorBatch({ ...query, fetchFn: lcd({ batch: { [field]: value } }).fetchFn });
        expect(lookup.kind, `${field}=${JSON.stringify(value)}`).toBe("anomaly");
      }
    }
  });

  it("is an anomaly when the batch carries a field this ledger does not have, or an ill-typed count", async () => {
    for (const batchFields of [
      { envelope_extras_root: "c".repeat(256) },
      { tick_root: TICK_ROOT },
      { batch_stream: "core" },
      { record_count: "three" },
      { record_count: "-1" }
    ]) {
      expect((await queryAnchorBatch({ ...query, fetchFn: lcd({ batch: batchFields }).fetchFn })).kind).toBe("anomaly");
    }
  });

  it("maps 404 and the gateway's 200 with code 5 to not_found", async () => {
    for (const o of [{ batch: null }, { batchBody: { code: 5, message: "not found" } }]) {
      expect(await queryAnchorBatch({ ...query, fetchFn: lcd(o).fetchFn })).toEqual({ kind: "not_found" });
    }
  });

  it("is an anomaly, never not_found, when the 200 carries no `batch` object or echoes a different batch", async () => {
    for (const o of [
      { batchBody: { hello: "not an anchor node" } },
      { batchBody: "ok" },
      { batch: { authority_id: "someone-else" } },
      { batch: { batch_seq: String(BATCH_SEQ + 1) } }
    ]) {
      expect((await queryAnchorBatch({ ...query, fetchFn: lcd(o).fetchFn })).kind).toBe("anomaly");
    }
  });

  it("throws on a 5xx rather than concluding anything about the batch", async () => {
    const { fetchFn } = lcd({ status: { path: BATCH_PATH(signed), code: 503 } });
    await expect(queryAnchorBatch({ ...query, fetchFn })).rejects.toThrow(/HTTP 503/u);
  });
});

describe("queryGreatestBatch", () => {
  const query = { lcdUrl: LCD, authorityId: AUTHORITY };

  it("reads the authority's greatest batch from its own route", async () => {
    const { fetchFn, urls } = lcd();
    expect(await queryGreatestBatch({ ...query, fetchFn })).toMatchObject({
      kind: "found",
      batch: { authorityId: AUTHORITY, batchSeq: BATCH_SEQ, merkleRoot: ROOT, recordCount: 3 }
    });
    expect(urls).toEqual([`${LCD}${GREATEST_PATH(signed)}`]);
  });

  it("maps 404 and code 5 to not_found, and a reply about another authority to an anomaly", async () => {
    for (const o of [{ batch: null }, { batchBody: { code: 5 } }]) {
      expect(await queryGreatestBatch({ ...query, fetchFn: lcd(o).fetchFn })).toEqual({ kind: "not_found" });
    }
    for (const o of [{ batch: { authority_id: "someone-else" } }, { batchBody: {} }, { batch: { envelope_extras_root: ROOT } }]) {
      expect((await queryGreatestBatch({ ...query, fetchFn: lcd(o).fetchFn })).kind).toBe("anomaly");
    }
  });

  it("throws on a 5xx", async () => {
    const { fetchFn } = lcd({ status: { path: GREATEST_PATH(signed), code: 503 } });
    await expect(queryGreatestBatch({ ...query, fetchFn })).rejects.toThrow(/HTTP 503/u);
  });
});

describe("checkBatchDigests", () => {
  const sha256 = createHash("sha256").update("root").digest("hex");
  const sha512 = createHash("sha512").update("root").digest("hex");

  it("passes a One digest with records, and the tick root with none", () => {
    expect(checkBatchDigests(ROOT, 3)).toBeNull();
    expect(checkBatchDigests(TICK_ROOT, 0)).toBeNull();
  });

  it("refuses a root of any other form: 64 characters, 128, upper case, one byte more, none", () => {
    for (const bad of [sha256, sha512, ROOT.slice(0, 64), ROOT.slice(0, 128), ROOT.toUpperCase(), `${ROOT}00`, "", "not hex"]) {
      expect(checkBatchDigests(bad, 3), bad).toMatchObject({ ok: false, reason: "batch-digest-invalid" });
    }
  });

  it("refuses a record-less batch whose root is not the tick root, and a count that is not an integer", () => {
    expect(checkBatchDigests(ROOT, 0)).toMatchObject({ ok: false, reason: "batch-digest-invalid" });
    for (const count of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      expect(checkBatchDigests(ROOT, count)).toMatchObject({ ok: false, reason: "batch-digest-invalid" });
    }
  });
});

describe("verifyBatchAnchored", () => {
  it("verifies a batch end to end: the stored root, the listed key the batch names, its signature, current state", async () => {
    const { fetchFn, urls } = lcd();
    expect(await verifyBatchAnchored(batch, { lcdUrl: LCD, fetchFn })).toEqual({ ok: true });
    expect(urls).toEqual([`${LCD}${BATCH_PATH(signed)}`, `${LCD}${ENTRY_PATH(signed)}`, `${LCD}${blockPath(VIEW_HEIGHT)}`]);
  });

  it("verifies a batch with no txHash", async () => {
    expect(reasonOf(await verifyBatchAnchored({ ...batch, txHash: null, txHeight: null }, { lcdUrl: LCD, fetchFn: lcd().fetchFn }))).toBeUndefined();
  });

  it("refuses a tampered signature, a sig-1p one, and the base64 r||s of the chains with different signature encodings", async () => {
    expect(await anchored({ batch: { authority_sig: tamperSig(signed.signature) } })).toBe("authority-signature-invalid");
    const phone = phoneFixture;
    const phoneSig = signWithSuite(phone.secretKey, "batch-auth", new TextEncoder().encode(buildBatchAuthPreimage(signed.tuple)));
    expect(await anchored({ batch: { authority_sig: phoneSig } })).toBe("authority-signature-invalid");
    expect(await anchored({ batch: { authority_sig: Buffer.alloc(64, 7).toString("base64") } })).toBe("authority-signature-invalid");
  });

  it("refuses a feed root that is not a One digest before asking the chain anything", async () => {
    const sha256Root = createHash("sha256").update("root").digest("hex");
    for (const merkleRoot of [sha256Root, ROOT.slice(0, 128), ROOT.toUpperCase(), ""]) {
      const { fetchFn, urls } = lcd({ batch: { merkle_root: merkleRoot } });
      expect(reasonOf(await verifyBatchAnchored({ ...batch, merkleRoot }, { lcdUrl: LCD, fetchFn }))).toBe("batch-digest-invalid");
      expect(urls).toEqual([]);
    }
  });

  it("reports chain-anchor-missing and chain-anchor-mismatch from the positional lookup", async () => {
    expect(await anchored({ batch: null })).toBe("chain-anchor-missing");
    expect(await anchored({ batchBody: { unrelated: true } })).toBe("chain-anchor-missing");
    expect(await anchored({ batch: { merkle_root: "b".repeat(256) } })).toBe("chain-anchor-mismatch");
    // The chain holds a SHA-256 root at this position: it is not ours.
    expect(await anchored({ batch: { merkle_root: "b".repeat(64) } })).toBe("chain-anchor-mismatch");
  });

  it("refuses a stored batch carrying an extras root: not a field of this ledger", async () => {
    expect(await anchored({ batch: { envelope_extras_root: "c".repeat(256) } })).toBe("chain-anchor-missing");
  });

  it("the stored record count must be the feed's, and a record-less batch must have the tick root", { timeout: 60_000 }, async () => {
    expect(await anchored({ batch: { record_count: "4" } })).toBe("chain-anchor-mismatch");
    // Omitted, a JSON number or a padded "03" is not the node's reply: nothing is confirmed.
    for (const recordCount of [undefined, 3, "03", " 3"]) {
      expect(await anchored({ batch: { record_count: recordCount } })).toBe("chain-anchor-missing");
    }
  });

  it("a tick whose stored count is omitted, a number or padded is not confirmed", { timeout: 60_000 }, async () => {
    const tick = makeSignedBatch([]);
    for (const recordCount of [undefined, 0, "00", ""]) {
      const fetchFn = mockLcd(tick, { batch: { record_count: recordCount } }).fetchFn;
      expect(reasonOf(await verifyBatchAnchored(tick.exported, { lcdUrl: LCD, fetchFn }))).toBe("chain-anchor-missing");
    }
  });

  it("fails closed when the feed gives no record count, or an ill-typed one", async () => {
    // A signed batch the chain holds: only the feed's count is missing or wrong-typed.
    const { recordCount: _dropped, ...noCount } = batch;
    for (const feed of [noCount, { ...batch, recordCount: String(batch.recordCount) }, { ...batch, recordCount: null }]) {
      const result = await verifyBatchAnchored(feed as unknown as typeof batch, { lcdUrl: LCD, fetchFn: lcd().fetchFn });
      expect(reasonOf(result)).toBe("chain-anchor-mismatch");
    }
  });

  it("verifies a liveness tick: no records, the tick root, a signature over count 0", { timeout: 60_000 }, async () => {
    const tick = makeSignedBatch([]);
    expect(tick.tuple.merkleRoot).toBe(TICK_ROOT);
    expect(reasonOf(await verifyBatchAnchored(tick.exported, { lcdUrl: LCD, fetchFn: mockLcd(tick).fetchFn }))).toBeUndefined();
  });

  it("fails closed when the batch carries no signature or names a kid the list does not hold", async () => {
    expect(await anchored({ batch: { authority_sig: "" } })).toBe("authority-signature-invalid");
    expect(await anchored({ batch: { authority_sig: undefined } })).toBe("authority-signature-invalid");
    expect(await anchored({ batch: { authority_kid: "nope" } })).toBe("authority-signature-invalid");
    expect(await anchored({ batch: { authority_kid: undefined } })).toBe("authority-signature-invalid");
  });

  it("rejects a signature over a different tuple, over another record count, by another key, or in another encoding", { timeout: 60_000 }, async () => {
    const t = signed.tuple;
    const sig = (tuple: typeof t, writer = signed.writer): string => signBatch(writer, tuple);
    expect(await anchored({ batch: { authority_sig: sig({ ...t, batchSeq: t.batchSeq + 1 }) } })).toBe("authority-signature-invalid");
    expect(await anchored({ batch: { authority_sig: sig({ ...t, authorityId: "someone-else" }) } })).toBe("authority-signature-invalid");
    expect(await anchored({ batch: { authority_sig: sig({ ...t, recordCount: t.recordCount + 1 }) } })).toBe(
      "authority-signature-invalid"
    );
    expect(await anchored({ batch: { authority_sig: sig(t, makeWriterKey()) } })).toBe("authority-signature-invalid");
    expect(await anchored({ batch: { authority_sig: signed.signature.slice(0, -4) } })).toBe(
      "authority-signature-invalid"
    );
    // The stored count is what was signed: the same count everywhere else does not save another one.
    const recount = makeSignedBatch([...signed.envelopes, signed.envelopes[2]!], signed.writer);
    expect(recount.tuple.merkleRoot).toBe(ROOT);
    expect(
      reasonOf(
        await verifyBatchAnchored(recount.exported, {
          lcdUrl: LCD,
          fetchFn: mockLcd(recount, { batch: { authority_sig: signed.signature } }).fetchFn
        })
      )
    ).toBe("authority-signature-invalid");
  });

  it("a revoked key disowns what it signed from its revocation height, and nothing before", async () => {
    const revoked = (height?: unknown): LcdOverrides => ({
      entry: {
        keys: [
          height === undefined ? { kid: KID, public_key: WRITER } : listKey({ revoked_at_height: height }),
          listKey({ kid: "next", public_key: OTHER_KEY })
        ]
      }
    });
    expect(await anchored(revoked(String(BATCH_HEIGHT)))).toBe("writer-key-revoked");
    expect(await anchored(revoked("100"))).toBe("writer-key-revoked");
    // Retired by rotation after this batch: what it signed before still verifies.
    expect(await anchored(revoked(String(BATCH_HEIGHT + 1)))).toBeUndefined();
    // 0, "0" and an omitted height are active.
    expect(await anchored(revoked("0"))).toBeUndefined();
    expect(await anchored(revoked(0))).toBeUndefined();
    expect(await anchored(revoked())).toBeUndefined();
    // A negative or malformed height is not a state: it reaches everything.
    expect(await anchored(revoked("-1"))).toBe("writer-key-revoked");
    expect(await anchored(revoked(-1))).toBe("writer-key-revoked");
    expect(await anchored(revoked("soon"))).toBe("writer-key-revoked");
    expect(await anchored(revoked("01"))).toBe("writer-key-revoked");
    expect(await anchored(revoked(1.5))).toBe("writer-key-revoked");
  });

  it("the same public key revoked under another kid disowns too", async () => {
    const result = await verifyBatchAnchored(batch, {
      lcdUrl: LCD,
      fetchFn: lcd({
        entry: {
          keys: [listKey(), listKey({ kid: "second-listing", public_key: WRITER, revoked_at_height: "10" })]
        }
      }).fetchFn
    });
    expect(result).toMatchObject({ ok: false, reason: "writer-key-revoked", detail: { revokedKid: "second-listing" } });
  });

  it("a revoked or missing entry is not an admission; an unreadable one is not a pass", async () => {
    expect(await anchored({ entry: { revoked_at_height: String(BATCH_HEIGHT) } })).toBe("authority-unregistered");
    expect(await anchored({ entry: { revoked_at_height: "-5" } })).toBe("authority-unregistered");
    expect(await anchored({ entry: { revoked_at_height: String(BATCH_HEIGHT + 1) } })).toBeUndefined();
    expect(await anchored({ entry: { revoked_at_height: "0" } })).toBeUndefined();
    // The retired boolean is not a field of this format: the entry cannot be read.
    expect(await anchored({ entry: { revoked: false } })).toBe("key-list-unavailable");
    expect(await anchored({ entry: { keys: [listKey({ revoked: false })] } })).toBe("key-list-unavailable");
    expect(await anchored({ entry: null })).toBe("authority-unregistered");
    expect(await anchored({ entryBody: { code: 5 } })).toBe("authority-unregistered");
    expect(await anchored({ entryBody: { unrelated: true } })).toBe("key-list-unavailable");
    await expect(anchored({ status: { path: ENTRY_PATH(signed), code: 503 } })).rejects.toThrow(/HTTP 503/u);
  });

  it("holds the key to pinned writer keys", async () => {
    expect(await anchored({}, { writerKeys: [WRITER] })).toBeUndefined();
    expect(await anchored({}, { writerKeys: [OTHER_KEY, WRITER] })).toBeUndefined();
    expect(await anchored({}, { writerKeys: [OTHER_KEY] })).toBe("writer-key-untrusted");
    expect(await anchored({}, { writerKeys: [] })).toBe("writer-key-untrusted");
  });

  it("checks expectedSubmitter against the entry's submitters", async () => {
    expect(await anchored({}, { expectedSubmitter: SUBMITTER })).toBeUndefined();
    expect(await anchored({}, { expectedSubmitter: "cosmos1someoneelse" })).toBe("chain-sender-mismatch");
  });

  it("a pass needs current list state; a rejection stands on any", async () => {
    expect(await anchored({ viewAgeMs: 11 * 60_000 })).toBe("chain-view-stale");
    expect(await anchored({ viewAgeMs: 11 * 60_000 }, { maxStateAgeMs: 12 * 60_000 })).toBeUndefined();
    expect(await anchored({ stateHeight: null })).toBe("chain-view-stale");
    expect(await anchored({ stateHeight: null }, { maxStateAgeMs: null })).toBeUndefined();
    expect(await anchored({}, { now: () => Date.now() + 3_600_000 })).toBe("chain-view-stale");
    expect(await anchored({ status: { path: blockPath(VIEW_HEIGHT), code: 404 } })).toBe("chain-view-stale");
    expect(
      await anchored({ viewAgeMs: 24 * 3_600_000, entry: { keys: [listKey({ revoked_at_height: "1" })] } })
    ).toBe("writer-key-revoked");
    expect(await anchored({ viewAgeMs: 24 * 3_600_000, batch: { authority_sig: "" } })).toBe("authority-signature-invalid");
  });

  it("the freshness of a pass is judged on the reply the key list came from", async () => {
    // The entry was served by a node an hour behind the one that answers about its own block.
    const lagging = VIEW_HEIGHT - 600;
    const { fetchFn, urls } = lcd({ entryStateHeight: lagging, viewAgeMs: 3_600_000 });
    expect(reasonOf(await verifyBatchAnchored(batch, { lcdUrl: LCD, fetchFn }))).toBe("chain-view-stale");
    expect(urls).toContain(`${LCD}${blockPath(lagging)}`);
  });

  it("a batch whose height is not canonical decimal text is not confirmed", async () => {
    for (const blockHeight of [undefined, "not-a-height", BATCH_HEIGHT, `0${BATCH_HEIGHT}`]) {
      expect(await anchored({ batch: { block_height: blockHeight } })).toBe("chain-anchor-missing");
    }
  });
});
