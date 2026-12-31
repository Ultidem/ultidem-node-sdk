import { digestHex, isDigestHex } from "../suite/hash.js";
import { SIG_1, sigKeyId, sigSuiteOf, verifyWithSuite } from "../suite/index.js";
import { sha256 } from "../suite/accelerator.js";
import { isStrictCid, ledgerCanonicalJson, parseCanonicalJson } from "./ledger/encoding.js";
import type { FeedRoot, FeedPage, FeedChunk, FeedRow, FeedHead, FeedErasure } from "./types.js";

/** Independently configured publisher and ledger network. */
export interface FeedPin { network: string; publicKey: string }

/** Load a relative path with a hard byte limit while streaming. */
export type FeedFetch = (path: string, limit: number) => Promise<Uint8Array>;

/** Purpose shared by signed roots and pages. */
export const MANIFEST_SIGNATURE_PURPOSE = "manifest";

/** Canonical signing bytes exclude only the signature descriptor. */
export function canonicalManifestBytes(manifest: object): Uint8Array {
  const { manifestSignature: _signature, ...body } = manifest as Partial<FeedRoot>;
  return Buffer.from(ledgerCanonicalJson(body));
}

function exact(value: unknown, ...keys: string[]): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k));
}

/** Authenticate the descriptor and signature only. Use the byte readers for grammar checks. */
export function verifyManifestSignature(manifest: object, publicKey: string): boolean {
  try {
    const signature = (manifest as Partial<FeedRoot>).manifestSignature;
    return exact(signature, "alg", "kid", "sig") && signature.alg === SIG_1 &&
      typeof signature.sig === "string" && sigSuiteOf(publicKey) === SIG_1 &&
      signature.kid === sigKeyId(publicKey) &&
      verifyWithSuite(publicKey, MANIFEST_SIGNATURE_PURPOSE, canonicalManifestBytes(manifest), signature.sig).ok;
  } catch {
    return false;
  }
}

/** Verify a chunk's exact file bytes against its signed page entry. */
export function verifyChunkBytes(bytes: Uint8Array, expectedDigest: string): boolean {
  return isDigestHex(expectedDigest) && digestHex(bytes) === expectedDigest;
}

const metadataLimit = 1048576;
const chunkLimit = 4194304;
const size = 1024;
const hex = (s: unknown): boolean => typeof s === "string" && /^[0-9a-f]{64}$/u.test(s);
const timestamp = (s: unknown): boolean => typeof s === "string" && Number.isFinite(Date.parse(s)) && new Date(s).toISOString() === s;
const integer = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;

function check(valid: unknown): asserts valid {
  if (!valid) throw new Error("Invalid ledger feed");
}

function metadata(bytes: Uint8Array, pin: FeedPin, ...fields: string[]): Record<string, unknown> {
  check(bytes.length <= metadataLimit);
  const parsed = parseCanonicalJson(bytes);
  check(parsed.ok && exact(parsed.value, "feedVersion", "network", "manifestSignature", ...fields));
  const value = parsed.value;
  check(value.feedVersion === 5 && typeof pin.network === "string" && pin.network.length &&
    value.network === pin.network && verifyManifestSignature(value, pin.publicKey));
  return value;
}

/** Authenticate canonical manifest.json bytes. This establishes no chain trust or freshness. */
export function readFeedRoot(bytes: Uint8Array, pin: FeedPin): FeedRoot {
  const root = metadata(bytes, pin, "head", "chunkPages", "erasurePages");
  const h = root.head;
  check(exact(h, "height", "hash", "time") && integer(h.height) && h.height > 0 && hex(h.hash) && timestamp(h.time));
  const paths = new Set<string>();
  for (const refs of [root.erasurePages, root.chunkPages]) {
    check(Array.isArray(refs));
    for (const r of refs) {
      check(exact(r, "path", "sha256") && hex(r.sha256) && r.path === "pages/" + r.sha256 + ".json" && !paths.has(r.path));
      paths.add(r.path);
    }
  }
  return root as unknown as FeedRoot;
}

/** Verify one page against a previously authenticated root. Directory readers also check continuity. */
export function readFeedPage(bytes: Uint8Array, pin: FeedPin, root: FeedRoot, kind: FeedPage["kind"], index: number): FeedPage {
  const refs = kind === "chunks" ? root.chunkPages : root.erasurePages;
  const ref = refs[index];
  check(integer(index) && ref && (kind === "chunks" || kind === "erasures") && root.network === pin.network);
  const page = metadata(bytes, pin, "kind", "index", "entries");
  const entries = page.entries;
  const hash = Buffer.from(sha256(canonicalManifestBytes(page))).toString("hex");
  check(hash === ref.sha256 && ref.path === "pages/" + hash + ".json" && page.kind === kind && page.index === index &&
    Array.isArray(entries) && entries.length > 0 && entries.length <= size && (index === refs.length - 1 || entries.length === size));
  const seen = new Set<string>();
  for (const [offset, entry] of entries.entries()) {
    if (kind === "chunks") {
      const i = index * size + offset;
      check(exact(entry, "path", "count", "digest") && i < 1000000 &&
        entry.path === "chunks/" + String(i).padStart(6, "0") + ".jsonl" &&
        integer(entry.count) && entry.count > 0 && entry.count <= size && isDigestHex(entry.digest));
      const final = index === refs.length - 1 && offset === entries.length - 1;
      check(final ? entry.count <= entries[0].count : entry.count === entries[0].count);
    } else {
      check(exact(entry, "cid", "fromHeight") && typeof entry.cid === "string" && isStrictCid(entry.cid) &&
        integer(entry.fromHeight) && !seen.has(entry.cid));
      seen.add(entry.cid);
    }
  }
  return page as unknown as FeedPage;
}

/** Authenticate the complete append-only erasure sequence before fetching any chunks. */
export async function readFeedErasures(root: FeedRoot, pin: FeedPin, fetch: FeedFetch,
  previous: readonly FeedErasure[]): Promise<FeedErasure[]> {
  pin = { ...pin };
  previous = previous.map(entry => ({ ...entry }));
  root = readFeedRoot(Buffer.from(ledgerCanonicalJson(root)), pin);
  const seen = new Set<string>();
  const result: FeedErasure[] = [];
  for (const [i, ref] of root.erasurePages.entries()) {
    const page = readFeedPage(await fetch(ref.path, metadataLimit), pin, root, "erasures", i);
    check(page.kind === "erasures");
    for (const entry of page.entries) {
      const prior = previous[result.length];
      check(!seen.has(entry.cid) && (result.length >= previous.length ||
        (prior && prior.cid === entry.cid && prior.fromHeight === entry.fromHeight)));
      seen.add(entry.cid);
      result.push(entry);
    }
  }
  check(result.length >= previous.length);
  return result;
}

function follows(a: FeedRow, b: FeedRow): boolean {
  return (b.blockHeight - a.blockHeight || b.locator.tx - a.locator.tx ||
    b.locator.msg - a.locator.msg || b.locator.rec - a.locator.rec) > 0;
}

function readRows(bytes: Uint8Array, chunk: FeedChunk, height: number, last?: FeedRow, prior?: FeedChunk): FeedRow[] {
  check(bytes.length <= chunkLimit && verifyChunkBytes(bytes, chunk.digest));
  const rows: FeedRow[] = [];
  let start = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 10) continue;
    const parsed = parseCanonicalJson(bytes.subarray(start, i));
    check(parsed.ok && exact(parsed.value, "blockHeight", "blockTime", "locator", "cid", "digest"));
    const r = parsed.value;
    check(integer(r.blockHeight) && r.blockHeight > 0 && r.blockHeight <= height && timestamp(r.blockTime) &&
      exact(r.locator, "tx", "msg", "rec") && integer(r.locator.tx) && integer(r.locator.msg) && integer(r.locator.rec) &&
      typeof r.cid === "string" && isStrictCid(r.cid) && isDigestHex(r.digest));
    const row = r as unknown as FeedRow;
    check(rows.length < chunk.count && (!last || follows(last, row)));
    rows.push(row);
    last = row;
    start = i + 1;
    if (prior && rows.length === prior.count) check(verifyChunkBytes(bytes.subarray(0, start), prior.digest));
  }
  check(start === bytes.length && rows.length === chunk.count);
  return rows;
}

/** Stage ordered rows chunk by chunk. Commit only after the whole directory succeeds. */
export async function readFeedChunks(root: FeedRoot, pin: FeedPin, fetch: FeedFetch, previous: readonly FeedChunk[],
  stage: (rows: readonly FeedRow[]) => void | Promise<void>): Promise<FeedChunk[]> {
  pin = { ...pin };
  previous = previous.map(entry => ({ ...entry }));
  root = readFeedRoot(Buffer.from(ledgerCanonicalJson(root)), pin);
  const result: FeedChunk[] = [];
  let last: FeedRow | undefined;
  for (const [i, ref] of root.chunkPages.entries()) {
    const page = readFeedPage(await fetch(ref.path, metadataLimit), pin, root, "chunks", i);
    check(page.kind === "chunks");
    for (const [offset, entry] of page.entries.entries()) {
      const final = i === root.chunkPages.length - 1 && offset === page.entries.length - 1;
      const count = result[0]?.count ?? entry.count;
      check(final ? entry.count <= count : entry.count === count);
      const prior = previous[result.length];
      if (result.length < previous.length) check(prior && integer(prior.count) && prior.count > 0 &&
        entry.path === prior.path && (entry.count === prior.count ||
        (result.length === previous.length - 1 && entry.count > prior.count)));
      const rows = readRows(await fetch(entry.path, chunkLimit), entry, root.head.height, last, prior);
      last = structuredClone(rows.at(-1));
      await stage(rows);
      result.push(entry);
    }
  }
  check(result.length >= previous.length);
  return result;
}

/** Time window only. Supply the authenticated successor of this exact head and the reader clock in ms. */
export function isFeedFresh(head: FeedHead, successorTimeMs: number, nowMs: number): boolean {
  if (!Number.isFinite(successorTimeMs) || !Number.isFinite(nowMs)) return false;
  const successor = Math.trunc(successorTimeMs);
  const now = Math.trunc(nowMs);
  return Number.isSafeInteger(successor) && Number.isSafeInteger(now) && timestamp(head.time) &&
    Date.parse(head.time) < successorTimeMs && successor >= now - 60000 && successor <= now + 10000;
}
