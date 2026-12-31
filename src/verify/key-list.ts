import { deadline } from "../internal/http.js";
import { SIG_1, sigSuiteOf } from "../suite/index.js";

import { parseRfc3339 } from "./cometbft.js";
import {
  GRPC_CODE_NOT_FOUND,
  STATE_HEIGHT_HEADER,
  lcdBaseUrl,
  lcdGetJson,
  parseLcdUint,
  type LcdQueryFetch
} from "./lcd.js";
import { fail, type VerifyFailure } from "./reasons.js";

/**
 * Key-list admission, re-checked by a reader. This is the one
 * admission rule of the ledger.
 *
 * A batch is admitted by a key on the authority's entry in the x/anchor
 * registry (the key list), and only the chain authority changes that entry.
 * Nothing is presented and nothing expires. A batch names the key by `kid` in
 * `authority_kid` and is signed by it (`batch-authorship.ts`).
 *
 * The list never rewrites its past: a key is never removed or re-keyed, a
 * revocation is never undone, and `revoked_at_height` only ever moves
 * earlier. So one rule covers rotation and compromise alike:
 *
 *   **a batch is disowned when the key that signed it, or the whole entry, is
 *   revoked with `revoked_at_height` at or below the batch's height.**
 *
 * A key retired by rotation is revoked at the height it stopped signing, so
 * everything it signed before stays good. A compromised key is revoked with
 * the height it was compromised from, in the past, and everything from there
 * is disowned.
 *
 * `revoked_at_height` is the whole revocation state: 0 (omitted in the LCD's
 * JSON) is active, a positive height is revoked from that height. A negative
 * or unreadable height is not a state the chain can hold, so a reader treats
 * it as revoked from height 1: the key or entry disowns everything (fail
 * closed).
 *
 * Disowning goes by PUBLIC KEY, not by kid: the same key listed under a
 * second kid is the same compromised key.
 *
 * A listed key travels as `public_key`, a `sig-1` public key in its text form
 * (`sig-1.pub.<base64url>`), and the entry is served at
 * `/ultidem/anchor/v1/authority/{authority_id}` under `entry`. A key of any
 * other suite (a P-256 point included) cannot admit a batch.
 */

/** One key on an authority's key-list entry. */
export interface AuthorityRegistryKey {
  kid: string;
  /** `sig-1.pub.<base64url>`. */
  publicKey: string;
  /**
   * 0: active. Positive: revoked from that height, so it disowns every batch
   * it signed at or above it. A reader that read a negative or malformed
   * height holds 1 here: everything is disowned.
   */
  revokedAtHeight: number;
}

/**
 * One authority's entry on the key list (the x/anchor authority registry) as
 * the chain reports it. `submitters` are the CURRENT ones: an update replaces
 * them, so they say nothing about an old batch.
 */
export interface AuthorityRegistryEntry {
  authorityId: string;
  keys: AuthorityRegistryKey[];
  submitters: string[];
  /** As {@link AuthorityRegistryKey.revokedAtHeight}, for the whole entry. */
  revokedAtHeight: number;
}

/** Result of consulting the authority registry. */
export type AuthorityEntryLookup =
  /** `stateHeight`: the height the LCD answered at (`x-cosmos-block-height`), when it said. */
  | { kind: "found"; entry: AuthorityRegistryEntry; stateHeight?: number }
  | { kind: "not_found" }
  | { kind: "anomaly"; reason: string };

interface RawAuthorityKey {
  kid?: unknown;
  public_key?: unknown;
  revoked_at_height?: unknown;
}

interface RawAuthorityEntry {
  authority_id?: unknown;
  keys?: unknown;
  submitters?: unknown;
  revoked_at_height?: unknown;
}

const KEY_FIELDS = new Set(["kid", "public_key", "revoked_at_height"]);
const ENTRY_FIELDS = new Set(["authority_id", "keys", "submitters", "revoked_at_height"]);

const closedTo = (value: object, fields: ReadonlySet<string>): boolean =>
  Object.keys(value).every((key) => fields.has(key));

const stringArray = (value: unknown): string[] | null =>
  Array.isArray(value) && value.every((entry) => typeof entry === "string") ? (value) : null;

/**
 * Read an int64 `revoked_at_height` from proto-JSON: omitted, `0` or `"0"` is
 * 0 (active); positive decimal text or a positive safe integer is that
 * height. A negative or malformed value fails closed as 1: revoked from the
 * first block, so it disowns everything.
 */
export function readRevokedAtHeight(value: unknown): number {
  if (value === undefined) {
    return 0;
  }
  if (typeof value === "string" && !/^(0|[1-9][0-9]*)$/u.test(value)) {
    return 1;
  }
  const parsed = parseLcdUint(value);
  return parsed === null ? 1 : parsed;
}

/**
 * Read one authority's key-list entry: who the chain admits under that
 * `authority_id`, and from which height each revoked key (or the whole entry)
 * is disowned.
 *
 * The entry is required to echo the `authority_id` asked about: an `lcdUrl`
 * pointed at another chain, or a proxy serving a rewritten body, must not let
 * a different authority's keys stand in.
 */
export async function queryAuthorityEntry(
  lcdUrl: string,
  authorityId: string,
  timeoutMs = 15_000,
  fetchFn: LcdQueryFetch = globalThis.fetch,
  signal?: AbortSignal | undefined
): Promise<AuthorityEntryLookup> {
  const { status, payload, stateHeight } = await lcdGetJson(
    `${lcdBaseUrl(lcdUrl)}/ultidem/anchor/v1/authority/${encodeURIComponent(authorityId)}`,
    timeoutMs,
    fetchFn,
    signal
  );
  if (status === 404) {
    return { kind: "not_found" };
  }
  // `QueryAuthorityResponse` names its one field `entry`, so the LCD's
  // proto-JSON always serves `{"entry": {...}}`.
  const body = payload as { entry?: RawAuthorityEntry; code?: unknown } | null;
  if (body === null || typeof body !== "object") {
    return { kind: "anomaly", reason: "LCD returned 200 with a non-object body" };
  }
  if (body.code === GRPC_CODE_NOT_FOUND) {
    return { kind: "not_found" };
  }
  const raw = body.entry;
  if (raw === undefined || raw === null || typeof raw !== "object") {
    return { kind: "anomaly", reason: "LCD returned 200 with no `entry` object" };
  }
  if (raw.authority_id !== authorityId) {
    return {
      kind: "anomaly",
      reason: `LCD answered about a DIFFERENT authority (got ${String(raw.authority_id)}, asked ${authorityId})`
    };
  }
  const submitters = stringArray(raw.submitters);
  if (submitters === null || !Array.isArray(raw.keys)) {
    return { kind: "anomaly", reason: "authority entry present but keys/submitters are ill-typed" };
  }
  const keys: AuthorityRegistryKey[] = [];
  if (!closedTo(raw, ENTRY_FIELDS)) {
    return { kind: "anomaly", reason: "authority entry carries a field this ledger does not have" };
  }
  for (const rawKey of raw.keys as RawAuthorityKey[]) {
    if (
      rawKey === null ||
      typeof rawKey !== "object" ||
      typeof rawKey.kid !== "string" ||
      typeof rawKey.public_key !== "string"
    ) {
      return { kind: "anomaly", reason: "authority entry carries an ill-typed key" };
    }
    if (!closedTo(rawKey, KEY_FIELDS)) {
      return { kind: "anomaly", reason: "a listed key carries a field this ledger does not have" };
    }
    keys.push({
      kid: rawKey.kid,
      publicKey: rawKey.public_key,
      revokedAtHeight: readRevokedAtHeight(rawKey.revoked_at_height)
    });
  }
  return {
    kind: "found",
    entry: {
      authorityId,
      keys,
      submitters,
      revokedAtHeight: readRevokedAtHeight(raw.revoked_at_height)
    },
    ...(stateHeight !== null ? { stateHeight } : {})
  };
}

/**
 * The listed key as a comparable value: the `sig-1` public key text exactly
 * (base64url without padding has one spelling), or null when it is not one.
 */
export function normalizeListKey(value: string): string | null {
  return sigSuiteOf(value) === SIG_1 ? value : null;
}

/**
 * Whether `revokedAtHeight` reaches a batch at `blockHeight`. 0 is active and
 * reaches nothing. A positive height reaches every batch at or above it. A
 * height that is not a non-negative safe integer reaches everything, and so
 * does an unknown batch height under any revocation: a reader that cannot
 * place the two must not accept.
 */
export function revocationReaches(revokedAtHeight: number, blockHeight: number | null): boolean {
  if (revokedAtHeight === 0) {
    return false;
  }
  if (!Number.isSafeInteger(revokedAtHeight) || revokedAtHeight < 0) {
    return true;
  }
  if (blockHeight === null || !Number.isSafeInteger(blockHeight) || blockHeight <= 0) {
    return true;
  }
  return blockHeight >= revokedAtHeight;
}

/**
 * The revocation on `entry` that disowns a batch signed by `publicKey` at
 * `blockHeight`, or null when none does. Checks the entry itself, then every
 * key on it that IS that public key, whatever its kid.
 */
export function keyListDisowns(
  entry: AuthorityRegistryEntry,
  publicKey: string,
  blockHeight: number | null
): { what: "authority" | "key"; kid?: string; revokedAtHeight: number } | null {
  if (revocationReaches(entry.revokedAtHeight, blockHeight)) {
    return { what: "authority", revokedAtHeight: entry.revokedAtHeight };
  }
  const wanted = normalizeListKey(publicKey);
  for (const key of entry.keys) {
    if (key.revokedAtHeight === 0) {
      continue;
    }
    // A key that cannot be compared is treated as the same key: fail closed.
    const listed = normalizeListKey(key.publicKey);
    const same = wanted === null || listed === null || listed === wanted;
    if (same && revocationReaches(key.revokedAtHeight, blockHeight)) {
      return { what: "key", kid: key.kid, revokedAtHeight: key.revokedAtHeight };
    }
  }
  return null;
}

/** Chain evidence used to evaluate signing key admission. */
export interface KeyListCheckContext {
  /** The batch's `authority_kid`. */
  authorityKid: string;
  /** The batch's block height; null (unknown) is refused wherever a revocation is on file. */
  blockHeight: number | null;
  /**
   * Writer public keys the reader trusts from somewhere other than the chain
   * (`sig-1.pub.…`). When given, the key that signed must be one of
   * them. List every key that ever wrote what you read, not only the current
   * one.
   */
  writerKeys?: readonly string[];
}

/** Key accepted under the authority and revocation checks. */
export interface AdmittedListKey {
  ok: true;
  /** The listed key the batch names. */
  listKey: AuthorityRegistryKey;
  /** That key (`sig-1.pub.…`), ready to verify the authorship signature. */
  key: string;
}

/** Admission decision for a key list entry. */
export type KeyListCheckResult = AdmittedListKey | VerifyFailure;

/**
 * The pure admission check for one batch against its authority's key-list
 * entry (no I/O). In order:
 *
 *   1. the entry is not revoked at the batch's height (`authority-unregistered`);
 *   2. `authority_kid` names a key on it (`authority-signature-invalid`);
 *   3. neither that key nor another listing of the same public key is revoked
 *      at the batch's height (`writer-key-revoked`);
 *   4. when the reader pins writer keys, the key is one of them
 *      (`writer-key-untrusted`).
 *
 * The caller then verifies the signature under the returned key.
 */
export function checkKeyListAdmission(entry: AuthorityRegistryEntry, context: KeyListCheckContext): KeyListCheckResult {
  if (revocationReaches(entry.revokedAtHeight, context.blockHeight)) {
    return fail("authority-unregistered", {
      authorityId: entry.authorityId,
      revokedAtHeight: entry.revokedAtHeight,
      blockHeight: context.blockHeight
    });
  }
  const listKey = entry.keys.find((candidate) => candidate.kid === context.authorityKid);
  if (listKey === undefined) {
    return fail("authority-signature-invalid", {
      kid: context.authorityKid,
      why: "kid is not on the authority's key list"
    });
  }
  const disowned = keyListDisowns(entry, listKey.publicKey, context.blockHeight);
  if (disowned !== null) {
    return fail("writer-key-revoked", {
      kid: context.authorityKid,
      revokedKid: disowned.kid ?? null,
      revokedAtHeight: disowned.revokedAtHeight,
      blockHeight: context.blockHeight
    });
  }
  const key = normalizeListKey(listKey.publicKey);
  if (key === null) {
    return fail("authority-signature-invalid", { kid: listKey.kid, why: "the listed key is not a sig-1 public key" });
  }
  if (context.writerKeys !== undefined) {
    const pinned = context.writerKeys.some((pin) => normalizeListKey(pin) === key);
    if (!pinned) {
      return fail("writer-key-untrusted", {
        kid: listKey.kid,
        why: "the key that signed this batch is not one of the pinned writer keys"
      });
    }
  }
  return { ok: true, listKey, key };
}

// ---------------------------------------------------------------------------
// Reading the list from the chain

/** Trusted writer keys and chain coordinates for admission. */
export interface ResolveListAdmissionOptions {
  lcdUrl: string;
  authorityId: string;
  /** The batch's `authority_kid`. */
  authorityKid: string;
  blockHeight: number | null;
  /** Pinned writer keys; see {@link KeyListCheckContext.writerKeys}. */
  writerKeys?: readonly string[];
  timeoutMs?: number | undefined;
  signal?: AbortSignal | undefined;
  fetchFn?: LcdQueryFetch;
}

/** Admission evidence or the reason a writer was refused. */
export type ListAdmission =
  | {
      ok: true;
      entry: AuthorityRegistryEntry;
      /** The listed key the batch names. */
      listKey: AuthorityRegistryKey;
      /** That key (`sig-1.pub.…`), ready to verify the authorship signature. */
      key: string;
      /** The height the entry's reply came from; null when it did not say. Hand it to {@link checkAdmissionStateFresh}. */
      stateHeight: number | null;
    }
  | VerifyFailure;

/**
 * Read the authority's key-list entry and check a batch against it
 * ({@link checkKeyListAdmission}). An authority with no entry is
 * `authority-unregistered`; an entry that cannot be read is
 * `key-list-unavailable`, never a pass.
 *
 * The caller verifies the signature under the returned key, and then MUST
 * call {@link checkAdmissionStateFresh} before reporting a pass: the list
 * only widens, so a lagging LCD can only have missed a revocation.
 */
export async function resolveListAdmission(options: ResolveListAdmissionOptions): Promise<ListAdmission> {
  const timeoutMs = options.timeoutMs ?? 15_000;
  const fetchFn = options.fetchFn ?? globalThis.fetch;
  const lookup = await queryAuthorityEntry(options.lcdUrl, options.authorityId, timeoutMs, fetchFn, options.signal);
  if (lookup.kind === "not_found") {
    return fail("authority-unregistered", { authorityId: options.authorityId });
  }
  if (lookup.kind === "anomaly") {
    return fail("key-list-unavailable", { authorityId: options.authorityId, why: lookup.reason });
  }
  const admitted = checkKeyListAdmission(lookup.entry, {
    authorityKid: options.authorityKid,
    blockHeight: options.blockHeight,
    ...(options.writerKeys !== undefined ? { writerKeys: options.writerKeys } : {})
  });
  if (!admitted.ok) {
    return admitted;
  }
  return {
    ok: true,
    entry: lookup.entry,
    listKey: admitted.listKey,
    key: admitted.key,
    stateHeight: lookup.stateHeight ?? null
  };
}

// ---------------------------------------------------------------------------
// A pass needs current state

/** Maximum age of the chain state used to accept a proof. Defaults to ten minutes. */
export const DEFAULT_MAX_STATE_AGE_MS = 600_000;

/** How far ahead of the reader's clock a block time may sit before it is suspect. */
const FUTURE_SKEW_MS = 60_000;

/** Result of reading the timestamp at a chain height. */
export type BlockTimeLookup =
  | { kind: "found"; value: string }
  | { kind: "not_found" }
  | { kind: "anomaly"; reason: string };

/** A block header time (RFC 3339, UTC) in ms since the epoch, or null when it is not one. */
function blockTimeMs(value: string): number | null {
  try {
    const { seconds, nanos } = parseRfc3339(value);
    const ms = seconds * 1000 + Math.floor(nanos / 1_000_000);
    return Number.isFinite(ms) ? ms : null;
  } catch {
    return null;
  }
}

/**
 * Read a block's header time (`/cosmos/base/tendermint/v1beta1/blocks/{h}`),
 * the clock the freshness of a state reply is judged by. The header must
 * echo the height asked about.
 */
export async function queryBlockTime(
  lcdUrl: string,
  height: number,
  timeoutMs = 15_000,
  fetchFn: LcdQueryFetch = globalThis.fetch,
  signal?: AbortSignal | undefined
): Promise<BlockTimeLookup> {
  const { status, payload } = await lcdGetJson(
    `${lcdBaseUrl(lcdUrl)}/cosmos/base/tendermint/v1beta1/blocks/${encodeURIComponent(String(height))}`,
    timeoutMs,
    fetchFn,
    signal
  );
  if (status === 404) {
    return { kind: "not_found" };
  }
  const body = payload !== null && typeof payload === "object" ? (payload as Record<string, unknown>) : null;
  if (body?.code === GRPC_CODE_NOT_FOUND) {
    return { kind: "not_found" };
  }
  // cosmos-sdk ≥0.47 serves `sdk_block` beside the legacy `block`; both carry the header.
  const block = (body?.sdk_block ?? body?.block) as { header?: { height?: unknown; time?: unknown } } | undefined;
  const header = block?.header;
  if (header === undefined || header === null || typeof header.time !== "string") {
    return { kind: "anomaly", reason: "block reply carries no header time" };
  }
  if (parseLcdUint(header.height) !== height) {
    return {
      kind: "anomaly",
      reason: `LCD answered about a DIFFERENT block (got ${String(header.height)}, asked ${height})`
    };
  }
  if (blockTimeMs(header.time) === null) {
    return { kind: "anomaly", reason: "block header time is not RFC 3339" };
  }
  return { kind: "found", value: header.time };
}

/**
 * The state the replies came from must be recent. Judged on the OLDEST
 * reply, since a load-balanced LCD can answer each query from a different
 * node. Returns null when fresh.
 */
export async function checkStateFresh(
  stateHeights: readonly (number | null)[],
  maxStateAgeMs: number,
  now: () => number,
  blockTimeAt: (height: number) => Promise<BlockTimeLookup>
): Promise<VerifyFailure | null> {
  if (!Number.isFinite(maxStateAgeMs) || maxStateAgeMs < 0 || stateHeights.length === 0) {
    return fail("chain-view-stale", { why: "missing state heights or invalid age limit" });
  }
  let viewHeight = Number.MAX_SAFE_INTEGER;
  for (const height of stateHeights) {
    if (height === null || !Number.isSafeInteger(height) || height <= 0) {
      return fail("chain-view-stale", { why: `missing or invalid ${STATE_HEIGHT_HEADER}` });
    }
    viewHeight = Math.min(viewHeight, height);
  }
  const time = await blockTimeAt(viewHeight);
  if (time.kind !== "found") {
    return fail("chain-view-stale", {
      why: time.kind === "not_found" ? `block ${viewHeight} not found` : `block ${viewHeight} time: ${time.reason}`,
      viewHeight
    });
  }
  const viewTimeMs = blockTimeMs(time.value);
  if (viewTimeMs === null) {
    return fail("chain-view-stale", { why: "view block time is not RFC 3339", viewHeight });
  }
  let nowMs: number;
  try {
    nowMs = now();
  } catch {
    return fail("chain-view-stale", { why: "clock unavailable", viewHeight });
  }
  if (!Number.isFinite(nowMs)) return fail("chain-view-stale", { why: "invalid clock", viewHeight });
  if (viewTimeMs > nowMs + FUTURE_SKEW_MS) {
    return fail("chain-view-stale", { why: "view block time is in the future", viewHeight, viewTime: time.value });
  }
  if (nowMs - viewTimeMs > maxStateAgeMs) {
    return fail("chain-view-stale", {
      why: "key-list state is older than the freshness bound",
      viewHeight,
      viewTime: time.value,
      ageMs: nowMs - viewTimeMs,
      maxAgeMs: maxStateAgeMs
    });
  }
  return null;
}

/** Observed state heights, clock and age limit for freshness checks. */
export interface AdmissionStateFreshOptions {
  lcdUrl: string;
  /** The height each state reply the pass rests on was answered at; null for one that did not say. */
  stateHeights: readonly (number | null)[];
  /**
   * Bound on the age of the key-list state a pass rests on. Default
   * {@link DEFAULT_MAX_STATE_AGE_MS}. `null` turns the check off; do that
   * only when you read from a node you know is current.
   */
  maxStateAgeMs?: number | null;
  /** The reader's clock, in ms since the epoch. Default `Date.now`. */
  now?: () => number;
  timeoutMs?: number | undefined;
  signal?: AbortSignal | undefined;
  fetchFn?: LcdQueryFetch;
}

/**
 * A PASS needs current state. The list only widens, so a lagging
 * or stalled LCD can only err one way: it answers from before a revocation,
 * and a disowned batch passes. The oldest reply must say its height
 * (`x-cosmos-block-height`) and that block must be within `maxStateAgeMs` of
 * now, or the result is `chain-view-stale`. Null when fresh. Run it last: a
 * rejection stands whatever the state's age.
 *
 * This bounds an honest LCD that fell behind. It is not a proof: an LCD that
 * lies can lie about its height too, and only a proven state read closes
 * that.
 */
export async function checkAdmissionStateFresh(options: AdmissionStateFreshOptions): Promise<VerifyFailure | null> {
  const maxStateAgeMs = options.maxStateAgeMs === undefined ? DEFAULT_MAX_STATE_AGE_MS : options.maxStateAgeMs;
  if (maxStateAgeMs === null) {
    return null;
  }
  const remaining = deadline(options.timeoutMs ?? 15_000);
  const fetchFn = options.fetchFn ?? globalThis.fetch;
  return checkStateFresh(options.stateHeights, maxStateAgeMs, options.now ?? Date.now, (height) =>
    queryBlockTime(options.lcdUrl, height, remaining(), fetchFn, options.signal)
  );
}
