import phoneFixture from "./vectors/key-list-phone.json" with { type: "json" };
import { describe, expect, it } from "vitest";

import {
  BATCH_HEIGHT,
  ENTRY_PATH,
  KID,
  LCD,
  SUBMITTER,
  TX_PATH,
  VIEW_HEIGHT,
  blockPath,
  listKeyJson,
  makeSignedBatch,
  makeWriterKey,
  mockLcd,
  reasonOf,
  type LcdOverrides
} from "./helpers/ledger-batch.js";
import { verifyBatchTx } from "../src/verify/batch-tx.js";
import {
  DEFAULT_MAX_STATE_AGE_MS,
  checkAdmissionStateFresh,
  checkKeyListAdmission,
  checkStateFresh,
  keyListDisowns,
  normalizeListKey,
  queryAuthorityEntry,
  readRevokedAtHeight,
  queryBlockTime,
  resolveListAdmission,
  revocationReaches,
  type AuthorityRegistryEntry,
  type BlockTimeLookup
} from "../src/verify/key-list.js";

/**
 * Key-list admission, the one admission rule: the pure rules, the
 * reads of the chain's key list, the freshness of the state a pass rests on,
 * and `verifyBatchTx` end to end against a mocked LCD shaped as ultidemd's
 * grpc-gateway serves it.
 *
 * The batch, its roots and its signature come from
 * `tests/helpers/ledger-batch.ts`; the node's vectors are asserted in
 * `tests/node-vectors.test.ts`.
 */

const signed = makeSignedBatch();
const batch = signed.exported;
const WRITER = signed.writer.publicKey;
const OTHER_KEY = makeWriterKey().publicKey;
/** A P-256 point in SEC1 hex: a key form this ledger does not admit. */
const P256_SEC1 = `04${"2".repeat(128)}`;
const AUTHORITY = signed.tuple.authorityId;
const HEIGHT = BATCH_HEIGHT;

const lcd = (o: LcdOverrides = {}): ReturnType<typeof mockLcd> => mockLcd(signed, o);
const listKey = (fields: Record<string, unknown> = {}): Record<string, unknown> => listKeyJson(signed, fields);

// ---------------------------------------------------------------------------
// The pure rules

const entryOf = (fields: Partial<AuthorityRegistryEntry> = {}): AuthorityRegistryEntry => ({
  authorityId: AUTHORITY,
  keys: [{ kid: KID, publicKey: WRITER, revokedAtHeight: 0 }],
  submitters: [SUBMITTER],
  revokedAtHeight: 0,
  ...fields
});

describe("key encodings", () => {
  it("a listed key is a sig-1 public key, exactly as written", () => {
    expect(normalizeListKey(WRITER)).toBe(WRITER);
    expect(normalizeListKey(WRITER.toUpperCase())).toBeNull();
    expect(normalizeListKey(WRITER.slice(0, -2))).toBeNull();
    expect(normalizeListKey(P256_SEC1)).toBeNull();
    expect(normalizeListKey(phoneFixture.publicKey)).toBeNull();
    expect(normalizeListKey("")).toBeNull();
  });
});

describe("revocationReaches", () => {
  it("reaches a batch at or after the revocation height, never one before", () => {
    expect(revocationReaches(100, 100)).toBe(true);
    expect(revocationReaches(100, 101)).toBe(true);
    expect(revocationReaches(100, 99)).toBe(false);
  });

  it("0 is active and reaches nothing, whatever the batch height", () => {
    expect(revocationReaches(0, 5)).toBe(false);
    expect(revocationReaches(0, null)).toBe(false);
  });

  it("reaches everything when the revocation is not a height, or the batch height is unknown", () => {
    for (const bad of [-1, 1.5, Number.NaN]) {
      expect(revocationReaches(bad, 5)).toBe(true);
    }
    expect(revocationReaches(100, null)).toBe(true);
    expect(revocationReaches(100, 0)).toBe(true);
  });
});

describe("readRevokedAtHeight (int64 proto-JSON)", () => {
  it("omitted, 0 and \"0\" are active; positive decimal text or a positive integer is that height", () => {
    expect(readRevokedAtHeight(undefined)).toBe(0);
    expect(readRevokedAtHeight("0")).toBe(0);
    expect(readRevokedAtHeight(0)).toBe(0);
    expect(readRevokedAtHeight("5502")).toBe(5502);
    expect(readRevokedAtHeight(5502)).toBe(5502);
    expect(readRevokedAtHeight(String(Number.MAX_SAFE_INTEGER))).toBe(Number.MAX_SAFE_INTEGER);
  });

  it("a negative or malformed height fails closed as 1: revoked from the first block", () => {
    for (const bad of ["-1", -1, "-0", "01", "1.5", 1.5, "1e3", " 7", "", "soon", null, true, {}, "9007199254740993"]) {
      expect(readRevokedAtHeight(bad), String(bad)).toBe(1);
    }
  });
});

describe("checkKeyListAdmission", () => {
  const context = { authorityKid: KID, blockHeight: HEIGHT };

  it("admits the listed key the batch names", () => {
    const result = checkKeyListAdmission(entryOf(), context);
    expect(result.ok && result.listKey.kid).toBe(KID);
    expect(result.ok && result.key).toBe(WRITER);
  });

  it("refuses a kid that is not on the list, and a listed key that is no key", () => {
    expect(reasonOf(checkKeyListAdmission(entryOf(), { ...context, authorityKid: "nope" }))).toBe(
      "authority-signature-invalid"
    );
    expect(reasonOf(checkKeyListAdmission(entryOf(), { ...context, authorityKid: "" }))).toBe(
      "authority-signature-invalid"
    );
    const garbage = entryOf({ keys: [{ kid: KID, publicKey: P256_SEC1, revokedAtHeight: 0 }] });
    expect(reasonOf(checkKeyListAdmission(garbage, context))).toBe("authority-signature-invalid");
  });

  it("a rotated-out key keeps what it signed before; a compromised one loses what it signed from the height", () => {
    const revokedAt = (revokedAtHeight: number): AuthorityRegistryEntry =>
      entryOf({
        keys: [
          { kid: KID, publicKey: WRITER, revokedAtHeight },
          { kid: "next", publicKey: OTHER_KEY, revokedAtHeight: 0 }
        ]
      });
    expect(checkKeyListAdmission(revokedAt(HEIGHT + 1), context).ok).toBe(true);
    expect(checkKeyListAdmission(revokedAt(0), context).ok).toBe(true);
    expect(reasonOf(checkKeyListAdmission(revokedAt(HEIGHT), context))).toBe("writer-key-revoked");
    expect(reasonOf(checkKeyListAdmission(revokedAt(1), context))).toBe("writer-key-revoked");
    expect(reasonOf(checkKeyListAdmission(revokedAt(-1), context))).toBe("writer-key-revoked");
    // An unknown batch height cannot be placed before any revocation.
    expect(reasonOf(checkKeyListAdmission(revokedAt(HEIGHT + 1), { ...context, blockHeight: null }))).toBe(
      "writer-key-revoked"
    );
    // The key that replaced it is not touched by its revocation.
    expect(checkKeyListAdmission(revokedAt(1), { ...context, authorityKid: "next" }).ok).toBe(true);
  });

  it("disowns by public key: the same key revoked under a second kid", () => {
    const entry = entryOf({
      keys: [
        { kid: KID, publicKey: WRITER, revokedAtHeight: 0 },
        { kid: "again", publicKey: WRITER, revokedAtHeight: 10 }
      ]
    });
    const result = checkKeyListAdmission(entry, context);
    expect(reasonOf(result)).toBe("writer-key-revoked");
    expect(!result.ok && result.detail?.revokedKid).toBe("again");
  });

  it("a revoked entry stops at its height", () => {
    expect(reasonOf(checkKeyListAdmission(entryOf({ revokedAtHeight: HEIGHT }), context))).toBe(
      "authority-unregistered"
    );
    expect(checkKeyListAdmission(entryOf({ revokedAtHeight: HEIGHT + 1 }), context).ok).toBe(true);
    expect(reasonOf(checkKeyListAdmission(entryOf({ revokedAtHeight: -1 }), context))).toBe("authority-unregistered");
    expect(
      reasonOf(checkKeyListAdmission(entryOf({ revokedAtHeight: HEIGHT + 1 }), { ...context, blockHeight: null }))
    ).toBe("authority-unregistered");
  });

  it("holds the key to the reader's pins", () => {
    expect(checkKeyListAdmission(entryOf(), { ...context, writerKeys: [OTHER_KEY, WRITER] }).ok).toBe(
      true
    );
    expect(reasonOf(checkKeyListAdmission(entryOf(), { ...context, writerKeys: [OTHER_KEY] }))).toBe(
      "writer-key-untrusted"
    );
    expect(reasonOf(checkKeyListAdmission(entryOf(), { ...context, writerKeys: [] }))).toBe("writer-key-untrusted");
  });

  it("with nothing revoked, a batch whose height is unknown is admitted: there is nothing to place it against", () => {
    expect(checkKeyListAdmission(entryOf(), { ...context, blockHeight: null }).ok).toBe(true);
  });
});

describe("keyListDisowns", () => {
  it("names what disowns: the entry first, then a listing of the key", () => {
    expect(keyListDisowns(entryOf(), WRITER, HEIGHT)).toBeNull();
    expect(keyListDisowns(entryOf({ revokedAtHeight: 7 }), WRITER, HEIGHT)).toEqual({
      what: "authority",
      revokedAtHeight: 7
    });
    const revoked = entryOf({ keys: [{ kid: KID, publicKey: WRITER, revokedAtHeight: 9 }] });
    expect(keyListDisowns(revoked, WRITER, HEIGHT)).toEqual({ what: "key", kid: KID, revokedAtHeight: 9 });
    expect(keyListDisowns(revoked, OTHER_KEY, HEIGHT)).toBeNull();
    // A key that cannot be compared is every key.
    expect(keyListDisowns(revoked, "", HEIGHT)).not.toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Reading the list from the chain

describe("queryAuthorityEntry", () => {
  it("parses the entry from the LCD's `entry` field, and the height it was read at", async () => {
    const { fetchFn, urls } = lcd();
    expect(await queryAuthorityEntry(LCD, AUTHORITY, undefined, fetchFn)).toEqual({
      kind: "found",
      entry: entryOf(),
      stateHeight: VIEW_HEIGHT
    });
    expect(urls).toEqual([`${LCD}/ultidem/anchor/v1/authority/${AUTHORITY}`]);
    const unsaid = await queryAuthorityEntry(LCD, AUTHORITY, undefined, lcd({ stateHeight: null }).fetchFn);
    expect(unsaid).toEqual({ kind: "found", entry: entryOf() });
  });

  it("reads revoked_at_height as the whole revocation state: omitted, 0, positive, negative, malformed", async () => {
    const { fetchFn } = lcd({
      entry: {
        keys: [
          listKey(),
          listKey({ kid: "zero", revoked_at_height: "0" }),
          listKey({ kid: "zero-number", revoked_at_height: 0 }),
          listKey({ kid: "old", revoked_at_height: "4000" }),
          listKey({ kid: "odd", revoked_at_height: "-3" }),
          listKey({ kid: "garbled", revoked_at_height: "soon" })
        ],
        revoked_at_height: "5502"
      }
    });
    const lookup = await queryAuthorityEntry(LCD, AUTHORITY, undefined, fetchFn);
    if (lookup.kind !== "found") {
      throw new Error("expected the entry");
    }
    expect(lookup.entry.revokedAtHeight).toBe(5502);
    expect(lookup.entry.keys.map((key) => key.revokedAtHeight)).toEqual([0, 0, 0, 4000, 1, 1]);
    for (const [height, expected] of [[undefined, 0], ["0", 0], ["7", 7], ["-7", 1], ["x", 1]] as const) {
      const one = await queryAuthorityEntry(LCD, AUTHORITY, undefined, lcd({ entry: { revoked_at_height: height } }).fetchFn);
      expect(one.kind === "found" && one.entry.revokedAtHeight, String(height)).toBe(expected);
    }
  });

  it("an entry or a key carrying the retired revoked boolean, or any other field, is an anomaly", async () => {
    for (const entry of [{ revoked: false }, { revoked: true }, { stream: "core" }]) {
      expect((await queryAuthorityEntry(LCD, AUTHORITY, undefined, lcd({ entry }).fetchFn)).kind).toBe("anomaly");
    }
    for (const key of [listKey({ revoked: false }), listKey({ revoked: true }), listKey({ scope: "profile" })]) {
      const lookup = await queryAuthorityEntry(LCD, AUTHORITY, undefined, lcd({ entry: { keys: [key] } }).fetchFn);
      expect(lookup.kind).toBe("anomaly");
    }
  });

  it("an entry is not found only when the chain says so, at 404 or as a 200 carrying code 5", async () => {
    expect(await queryAuthorityEntry(LCD, AUTHORITY, undefined, lcd({ entry: null }).fetchFn)).toEqual({ kind: "not_found" });
    expect(
      await queryAuthorityEntry(LCD, AUTHORITY, undefined, lcd({ entryBody: { code: 5, message: "not found" } }).fetchFn)
    ).toEqual({ kind: "not_found" });
    // Another gRPC code is not "not found".
    expect(
      (await queryAuthorityEntry(LCD, AUTHORITY, undefined, lcd({ entryBody: { code: 13, message: "boom" } }).fetchFn)).kind
    ).toBe("anomaly");
  });

  it("a 200 that is not this authority's entry is an anomaly", async () => {
    for (const entryBody of ["ok", 7, [], { unrelated: true }]) {
      expect((await queryAuthorityEntry(LCD, AUTHORITY, undefined, lcd({ entryBody }).fetchFn)).kind).toBe("anomaly");
    }
    // The proto field is `entry`: a body keyed any other way is not one.
    const misKeyed = await queryAuthorityEntry(LCD, AUTHORITY, undefined, lcd({ entryBody: { authority: { authority_id: AUTHORITY } } }).fetchFn);
    expect(misKeyed).toMatchObject({ kind: "anomaly", reason: expect.stringMatching(/no `entry` object/u) });
    for (const entry of [{ keys: "not-an-array" }, { submitters: "cosmos1a" }, { authority_id: "someone-else" }]) {
      expect((await queryAuthorityEntry(LCD, AUTHORITY, undefined, lcd({ entry }).fetchFn)).kind).toBe("anomaly");
    }
    for (const badKey of [{ kid: 7, public_key: WRITER }, { kid: KID }, null]) {
      const lookup = await queryAuthorityEntry(LCD, AUTHORITY, undefined, lcd({ entry: { keys: [listKey(), badKey] } }).fetchFn);
      expect(lookup).toEqual({ kind: "anomaly", reason: "authority entry carries an ill-typed key" });
    }
  });

  it("could not read is never an answer: a 5xx throws", async () => {
    const { fetchFn } = lcd({ status: { path: ENTRY_PATH(signed), code: 500 } });
    await expect(queryAuthorityEntry(LCD, AUTHORITY, undefined, fetchFn)).rejects.toThrow(/HTTP 500/u);
  });
});

describe("resolveListAdmission", () => {
  const resolve = (o: LcdOverrides, options: Partial<Parameters<typeof resolveListAdmission>[0]> = {}) =>
    resolveListAdmission({
      lcdUrl: LCD,
      authorityId: AUTHORITY,
      authorityKid: KID,
      blockHeight: HEIGHT,
      fetchFn: lcd(o).fetchFn,
      ...options
    });

  it("returns the listed key ready to verify with, and the height the list was read at", async () => {
    const admitted = await resolve({});
    expect(admitted.ok).toBe(true);
    if (admitted.ok) {
      expect(admitted.listKey).toMatchObject({ kid: KID, publicKey: WRITER });
      expect(admitted.key).toBe(WRITER);
      expect(admitted.entry.submitters).toEqual([SUBMITTER]);
      expect(admitted.stateHeight).toBe(VIEW_HEIGHT);
    }
    const unsaid = await resolve({ stateHeight: null });
    expect(unsaid.ok && unsaid.stateHeight).toBeNull();
  });

  it("an authority with no entry is unregistered; an entry that cannot be read is unavailable, never a pass", async () => {
    expect(await resolve({ entry: null })).toMatchObject({
      ok: false,
      reason: "authority-unregistered",
      detail: { authorityId: AUTHORITY }
    });
    expect(reasonOf(await resolve({ entryBody: { unrelated: true } }))).toBe("key-list-unavailable");
    expect(reasonOf(await resolve({ entry: { authority_id: "someone-else" } }))).toBe("key-list-unavailable");
    await expect(resolve({ status: { path: ENTRY_PATH(signed), code: 503 } })).rejects.toThrow(/HTTP 503/u);
  });

  it("applies the list's rules: a kid it does not hold, a revoked key, a revoked entry, a key that is not pinned", async () => {
    expect(reasonOf(await resolve({}, { authorityKid: "not-on-the-list" }))).toBe("authority-signature-invalid");
    expect(reasonOf(await resolve({ entry: { keys: [listKey({ revoked_at_height: String(HEIGHT) })] } }))).toBe(
      "writer-key-revoked"
    );
    expect((await resolve({ entry: { keys: [listKey({ revoked_at_height: String(HEIGHT + 1) })] } })).ok).toBe(true);
    expect(await resolve({ entry: { revoked_at_height: String(HEIGHT) } })).toMatchObject({
      ok: false,
      reason: "authority-unregistered",
      detail: { authorityId: AUTHORITY, revokedAtHeight: HEIGHT, blockHeight: HEIGHT }
    });
    expect((await resolve({ entry: { revoked_at_height: String(HEIGHT + 1) } })).ok).toBe(true);
    // 0 is active; a negative height is not a state and reaches everything.
    expect((await resolve({ entry: { revoked_at_height: "0" } })).ok).toBe(true);
    expect(reasonOf(await resolve({ entry: { revoked_at_height: "-1" } }))).toBe("authority-unregistered");
    expect(reasonOf(await resolve({ entry: { keys: [listKey({ revoked_at_height: "-1" })] } }))).toBe("writer-key-revoked");
    expect(reasonOf(await resolve({}, { writerKeys: [OTHER_KEY] }))).toBe("writer-key-untrusted");
    expect((await resolve({}, { writerKeys: [WRITER] })).ok).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// A pass needs current state

describe("state freshness", () => {
  const NOW = Date.parse("2026-12-04T12:00:00.000Z");
  const at = (ageMs: number): string => new Date(NOW - ageMs).toISOString();
  const blockTimes =
    (times: Record<number, string>) =>
    async (height: number): Promise<BlockTimeLookup> => {
      const value = times[height];
      return value === undefined ? { kind: "not_found" } : { kind: "found", value };
    };
  const fresh = (
    heights: readonly (number | null)[],
    times: Record<number, string>,
    maxAgeMs = DEFAULT_MAX_STATE_AGE_MS
  ): Promise<string | undefined> =>
    checkStateFresh(heights, maxAgeMs, () => NOW, blockTimes(times)).then((failure) => failure?.reason);

  it("the default bound is ten minutes", () => {
    expect(DEFAULT_MAX_STATE_AGE_MS).toBe(600_000);
  });

  it("passes when the view block is recent, to the millisecond of the bound", async () => {
    expect(await fresh([100], { 100: at(5_000) })).toBeUndefined();
    expect(await fresh([100], { 100: at(600_000) })).toBeUndefined();
    expect(await fresh([100], { 100: at(600_001) })).toBe("chain-view-stale");
  });

  it("judges the oldest reply when a load-balanced LCD answers from a lagging node", async () => {
    const times = { 100: at(5_000), 40: at(3_600_000) };
    expect(await fresh([100, 100], times)).toBeUndefined();
    expect(await fresh([100, 40], times)).toBe("chain-view-stale");
    expect(await fresh([40, 100], times)).toBe("chain-view-stale");
  });

  it("fails closed when a reply does not say its height, or there is no reply to judge", async () => {
    expect(await fresh([null], { 100: at(5_000) })).toBe("chain-view-stale");
    expect(await fresh([100, null], { 100: at(5_000) })).toBe("chain-view-stale");
    expect(await fresh([], {})).toBe("chain-view-stale");
  });

  it("fails closed when the view block cannot be read or its time is not a time", async () => {
    expect(await fresh([100], {})).toBe("chain-view-stale");
    expect(await fresh([100], { 100: "yesterday" })).toBe("chain-view-stale");
    const anomaly = await checkStateFresh([100], 600_000, () => NOW, async () => ({ kind: "anomaly", reason: "odd" }));
    expect(anomaly?.reason).toBe("chain-view-stale");
  });

  it("rejects a view block from the future, past a minute of clock skew", async () => {
    expect(await fresh([100], { 100: at(-30_000) })).toBeUndefined();
    expect(await fresh([100], { 100: at(-61_000) })).toBe("chain-view-stale");
  });

  it("reads nanosecond block times", async () => {
    expect(await fresh([100], { 100: "2026-12-04T11:59:55.123456789Z" })).toBeUndefined();
    expect(await fresh([100], { 100: "2026-12-04T11:40:00.123456789Z" })).toBe("chain-view-stale");
  });

  it("queryBlockTime reads the header time of the block asked about, and only that block", async () => {
    const { fetchFn } = lcd();
    const found = await queryBlockTime(LCD, VIEW_HEIGHT, undefined, fetchFn);
    expect(found.kind).toBe("found");
    const serve = (body: unknown, status = 200) => async () => Response.json(body, { status });
    const header = { height: "77", time: "2026-12-04T11:59:55.5Z" };
    expect(await queryBlockTime(LCD, 77, undefined, serve({ block: { header } }))).toEqual({ kind: "found", value: header.time });
    expect(await queryBlockTime(LCD, 77, undefined, serve({ sdk_block: { header } }))).toEqual({ kind: "found", value: header.time });
    expect((await queryBlockTime(LCD, 78, undefined, serve({ block: { header } }))).kind).toBe("anomaly");
    expect((await queryBlockTime(LCD, 77, undefined, serve({ block: { header: { height: "77" } } }))).kind).toBe("anomaly");
    expect((await queryBlockTime(LCD, 77, undefined, serve({ block: { header: { height: "77", time: "noon" } } }))).kind).toBe("anomaly");
    expect((await queryBlockTime(LCD, 77, undefined, serve({}))).kind).toBe("anomaly");
    expect(await queryBlockTime(LCD, 77, undefined, serve({}, 404))).toEqual({ kind: "not_found" });
    expect(await queryBlockTime(LCD, 77, undefined, serve({ code: 5 }))).toEqual({ kind: "not_found" });
    await expect(queryBlockTime(LCD, 77, undefined, serve({}, 502))).rejects.toThrow(/HTTP 502/u);
  });

  it("checkAdmissionStateFresh reads the view block from the LCD, uses the injected clock, and can be turned off", async () => {
    const check = (o: LcdOverrides, options: Record<string, unknown> = {}, heights: (number | null)[] = [VIEW_HEIGHT]) =>
      checkAdmissionStateFresh({ lcdUrl: LCD, stateHeights: heights, fetchFn: lcd(o).fetchFn, ...options }).then(
        (failure) => failure?.reason
      );
    const { fetchFn, urls } = lcd();
    expect(await checkAdmissionStateFresh({ lcdUrl: LCD, stateHeights: [VIEW_HEIGHT], fetchFn })).toBeNull();
    expect(urls).toEqual([`${LCD}${blockPath(VIEW_HEIGHT)}`]);
    expect(await check({ viewAgeMs: 11 * 60_000 })).toBe("chain-view-stale");
    expect(await check({ viewAgeMs: 11 * 60_000 }, { maxStateAgeMs: 12 * 60_000 })).toBeUndefined();
    expect(await check({}, { maxStateAgeMs: 1_000 })).toBe("chain-view-stale");
    // The reader's clock, not the machine's: an hour on, the same view is stale.
    expect(await check({}, { now: () => Date.now() + 3_600_000 })).toBe("chain-view-stale");
    expect(await check({ viewAgeMs: 3_600_000 }, { now: () => Date.now() - 3_600_000 })).toBeUndefined();
    expect(await check({}, {}, [null])).toBe("chain-view-stale");
    // Off: nothing is read.
    const off = lcd({ viewAgeMs: 24 * 3_600_000 });
    expect(await checkAdmissionStateFresh({ lcdUrl: LCD, stateHeights: [null], maxStateAgeMs: null, fetchFn: off.fetchFn })).toBeNull();
    expect(off.urls).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// The committing transaction, checked against the key list

describe("verifyBatchTx against the key list", () => {
  const txReason = async (o: LcdOverrides = {}, options: Record<string, unknown> = {}): Promise<string | undefined> =>
    reasonOf(await verifyBatchTx(batch, { lcdUrl: LCD, fetchFn: lcd(o).fetchFn,
      ...("writerKeys" in options ? { mode: "key-list" as const, writerKeys: options.writerKeys as string[] } : { mode: "recovery" as const }), ...options }));

  it("checks the tx against the key list when writer keys are pinned, and returns the key and the envelopes", async () => {
    const { fetchFn, urls } = lcd();
    const result = await verifyBatchTx(batch, { mode: "key-list", lcdUrl: LCD, writerKeys: [WRITER], fetchFn });
    expect(result.ok).toBe(true);
    expect(result.verified?.writerKey?.kid).toBe(KID);
    expect(result.verified?.envelopes).toEqual(signed.envelopes);
    expect(result.verified?.recordCount).toBe(signed.envelopes.length);
    expect(result.verified?.height).toBe(HEIGHT);
    expect(urls).toEqual([`${LCD}${TX_PATH}`, `${LCD}${ENTRY_PATH(signed)}`, `${LCD}${blockPath(VIEW_HEIGHT)}`]);
  });

  it("reads no admission state when nothing is pinned", async () => {
    const { fetchFn, urls } = lcd();
    const result = await verifyBatchTx(batch, { mode: "recovery", lcdUrl: LCD, fetchFn });
    expect(result.ok).toBe(true);
    expect(result.verified?.writerKey).toBeNull();
    expect(urls).toEqual([`${LCD}${TX_PATH}`]);
  });

  it("refuses a key that is not pinned, a revoked key, a revoked entry and a missing or unreadable one", async () => {
    expect(await txReason({}, { writerKeys: [OTHER_KEY] })).toBe("writer-key-untrusted");
    expect(await txReason({}, { writerKeys: [] })).toBe("invalid-verification-policy");
    const revoked = (height: string): LcdOverrides => ({ entry: { keys: [listKey({ revoked_at_height: height })] } });
    expect(await txReason(revoked("1"), { writerKeys: [WRITER] })).toBe("writer-key-revoked");
    expect(await txReason(revoked(String(HEIGHT)), { writerKeys: [WRITER] })).toBe("writer-key-revoked");
    expect(await txReason(revoked(String(HEIGHT + 1)), { writerKeys: [WRITER] })).toBeUndefined();
    expect(await txReason({ entry: { revoked_at_height: "1" } }, { writerKeys: [WRITER] })).toBe(
      "authority-unregistered"
    );
    expect(await txReason({ entry: null }, { writerKeys: [WRITER] })).toBe("authority-unregistered");
    expect(await txReason({ entryBody: { unrelated: true } }, { writerKeys: [WRITER] })).toBe("key-list-unavailable");
  });

  it("a kid the list does not hold, or a signature that is not the key's, does not verify", async () => {
    expect(await txReason({ tx: { authority_kid: "nope" } }, { writerKeys: [WRITER] })).toBe(
      "authority-signature-invalid"
    );
    const forged = Buffer.alloc(64, 7).toString("base64");
    expect(await txReason({ tx: { authority_sig: forged } }, { writerKeys: [WRITER] })).toBe(
      "authority-signature-invalid"
    );
    expect(await txReason({ tx: { authority_sig: "" } }, { writerKeys: [WRITER] })).toBe("authority-signature-invalid");
    // The list names another key under the batch's kid: the signature is not that key's.
    expect(
      await txReason({ entry: { keys: [listKey({ public_key: OTHER_KEY })] } }, { writerKeys: [OTHER_KEY] })
    ).toBe("authority-signature-invalid");
  });

  it("does not hold an old batch's signer to the entry's current submitters", async () => {
    expect(await txReason({ entry: { submitters: ["cosmos1replacement"] } }, { writerKeys: [WRITER] })).toBeUndefined();
  });

  it("a pass needs current list state; a rejection stands on any", async () => {
    expect(await txReason({ viewAgeMs: 11 * 60_000 }, { writerKeys: [WRITER] })).toBe("chain-view-stale");
    expect(await txReason({ stateHeight: null }, { writerKeys: [WRITER] })).toBe("chain-view-stale");
    expect(await txReason({ stateHeight: null }, { writerKeys: [WRITER], maxStateAgeMs: null })).toBeUndefined();
    expect(await txReason({ viewAgeMs: 24 * 3_600_000 }, { writerKeys: [OTHER_KEY] })).toBe("writer-key-untrusted");
    // Without pins there is no list state to be stale.
    expect(await txReason({ viewAgeMs: 24 * 3_600_000 })).toBeUndefined();
  });
});
