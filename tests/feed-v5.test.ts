import { createHash } from "node:crypto";
import { expect, it } from "vitest";
import { generateSigKeyPair, signWithSuite, sigKeyId, digestHex } from "../src/suite/index.js";
import { strictCidOf, readFeedRoot, readFeedErasures, readFeedChunks, isFeedFresh } from "../src/verify/index.js";

// Publisher replay fixture, independently encoded so a reader change cannot change its input.
const key = generateSigKeyPair(Buffer.alloc(80, 93));
const network = "ultidem-test|ultidem";
const time = (height: number) => new Date(1800000000000 + height * 1000).toISOString();
const head = { height: 50, hash: "fc".repeat(32), time: time(50) };
const wire = (value: unknown) => Buffer.from(JSON.stringify(value, (_, item) =>
  item && typeof item === "object" && !Array.isArray(item)
    ? Object.fromEntries(Object.keys(item).sort().map(k => [k, item[k]])) : item));
function signed(body: object) {
  const sig = signWithSuite(key.secretKey, "manifest", wire(body));
  return wire({ ...body, manifestSignature: { alg: "sig-1", kid: sigKeyId(key.publicKey), sig } });
}
const row = {
  blockHeight: 10, blockTime: time(10), locator: { tx: 0, msg: 0, rec: 0 },
  cid: "bafkreiazy7t3zjgvfydo4lrpgzkwemyzhx2xdcagutr67uewuup5itsm3e",
  digest: "35221a122e851d622d302e3fcfc4d0440789758c46dbf00fe2725837cc2674497e2ee3b21c28283b1d22d116d9419cda62bfb6dee7b8b24e6a03e0ed0eab092d4ea1456ebfa93c06774a801702f6f26d6123c64c902c0c95942d31f8e348b92415203767e9d812d8e5b0f56e91126ba3443154f3203c4d2d078f9fbdb3f2a404",
};
const second = {
  blockHeight: 11, blockTime: time(11), locator: { tx: 0, msg: 0, rec: 0 },
  cid: "bafkreifilytuvzpxh2arbueluvrxjqut5iciptmo4w7vfjd4ibjtnzry54",
  digest: "fd32eb9cce69f1ea7c420bfb38ad9f58311e117b50495bbb64ca3bfb11d4056b126ca9ab58677235de3daf40086032704fe8b620cf58f16e9ffbbc1221b0be8034383908883b30a46b35defe457256aaffbc273c6ec0e23ec76701184e2f1bd20f64c759907dab3cf7130c224cb531a004540e6c347cad9ea067d5179eb34302",
};
const erased = { cid: strictCidOf(Buffer.from("sealed profile")), fromHeight: 11 };
const pin = { network, publicKey: key.publicKey };
function fixture(rows = [row], erasures = [erased], page = {}, extra = {}, descriptor = {}) {
  const files = new Map<string, Buffer>();
  function ref(kind: string, entries: unknown[]) {
    const body = { feedVersion: 5, network, kind, index: 0, entries, ...page };
    const sha256 = createHash("sha256").update(wire(body)).digest("hex");
    const path = "pages/" + sha256 + ".json";
    files.set(path, signed(body));
    return { path, sha256 };
  }
  const path = "chunks/000000.jsonl";
  const bytes = Buffer.from(rows.map(r => wire(r) + "\n").join(""));
  files.set(path, bytes);
  const chunkPages = [ref("chunks", [{ path, count: rows.length, digest: digestHex(bytes), ...descriptor }])];
  const erasurePages = [ref("erasures", erasures)];
  const root = signed({ feedVersion: 5, network, head, chunkPages, erasurePages, ...extra });
  const fetch = async (name: string) => files.get(name)!;
  return { root, files, fetch };
}
it("authenticates publisher bytes separately from successor freshness and erasure continuity", { timeout: 60_000 }, async () => {
  const f = fixture();
  const root = readFeedRoot(f.root, pin);
  const now = Date.parse(time(51));
  expect(isFeedFresh(root.head, now, now + 60000)).toBe(true);
  expect(isFeedFresh(root.head, now, now - 10000)).toBe(true);
  expect(isFeedFresh(root.head, now, now + 60001)).toBe(false);
  expect(isFeedFresh(root.head, now, now - 10001)).toBe(false);
  expect(isFeedFresh(root.head, Date.parse(time(50)), now)).toBe(false);
  expect(await readFeedErasures(root, pin, f.fetch, [])).toEqual([erased]);
  await expect(readFeedErasures(root, pin, f.fetch, [{ ...erased, fromHeight: 2 }])).rejects.toThrow();
  const seen: unknown[] = [];
  const chunks = await readFeedChunks(root, pin, f.fetch, [], rows => { seen.push(...rows); });
  expect(seen).toEqual([row]);
  f.files.set(chunks[0]!.path, Buffer.alloc(0));
  await expect(readFeedChunks(root, pin, f.fetch, chunks, () => {})).rejects.toThrow();
});
it("rejects signed grammar errors, noncanonical bytes, wrong networks and reordered rows", { timeout: 60_000 }, async () => {
  const f = fixture();
  expect(() => readFeedRoot(f.root, { ...pin, network: "other" })).toThrow();
  expect(() => readFeedRoot(Buffer.concat([f.root, Buffer.from("\n")]), pin)).toThrow();
  expect(() => readFeedRoot(fixture(undefined, undefined, {}, { chunks: [] }).root, pin)).toThrow();
  for (const bad of [fixture([row, row]), fixture([row], [], { index: 1 }), fixture([{ ...row, blockHeight: 51 }])]) {
    await expect(readFeedChunks(readFeedRoot(bad.root, pin), pin, bad.fetch, [], () => {})).rejects.toThrow();
  }
  for (const descriptor of [{ count: 2 }, { count: 1025 }, { path: "chunks/000001.jsonl" }, { digest: "a".repeat(256) }]) {
    const bad = fixture([row], [], {}, {}, descriptor);
    await expect(readFeedChunks(readFeedRoot(bad.root, pin), pin, bad.fetch, [], () => {})).rejects.toThrow();
  }
  const dup = fixture([row], [erased, erased]);
  await expect(readFeedErasures(readFeedRoot(dup.root, pin), pin, dup.fetch, [])).rejects.toThrow();
});

it("checks directory identity, page signatures and the LF-terminated prefix of a growing tail", { timeout: 60_000 }, async () => {
  const old = fixture();
  const oldRoot = readFeedRoot(old.root, pin);
  const previous = await readFeedChunks(oldRoot, pin, old.fetch, [], () => {});
  const grown = fixture([row, second]);
  const changed = fixture([{ ...row, digest: "a".repeat(256) }, second]);
  expect(await readFeedChunks(readFeedRoot(grown.root, pin), pin, grown.fetch, previous, () => {}))
    .toMatchObject([{ count: 2 }]);
  await expect(readFeedChunks(readFeedRoot(changed.root, pin), pin, changed.fetch, previous, () => {})).rejects.toThrow();
  const path = oldRoot.chunkPages[0]!.path;
  const page = JSON.parse(old.files.get(path)!.toString());
  for (const manifestSignature of [{ ...page.manifestSignature, extra: 1 }, { ...page.manifestSignature, kid: "bad" }]) {
    old.files.set(path, wire({ ...page, manifestSignature }));
    await expect(readFeedChunks(oldRoot, pin, old.fetch, [], () => {})).rejects.toThrow();
  }
  old.files.set(path, await grown.fetch(readFeedRoot(grown.root, pin).chunkPages[0]!.path));
  await expect(readFeedChunks(oldRoot, pin, old.fetch, [], () => {})).rejects.toThrow();
  expect(await readFeedErasures(oldRoot, pin, old.fetch, [])).toEqual([erased]);
});

it("rejects invalid signed references and timestamps independent of the publisher signature", { timeout: 60_000 }, () => {
  const fields = { network, feedVersion: 5, head, chunkPages: [], erasurePages: [] };
  for (const edit of [{ feedVersion: 3 }, { head: { ...head, time: head.time.replace(".000", "") } },
    { chunkPages: [{ path: "../file", sha256: "0".repeat(64) }] }, { erasurePages: null }]) {
    expect(() => readFeedRoot(signed({ ...fields, ...edit }), pin)).toThrow();
  }
  const bytes = signed(fields);
  expect(() => readFeedRoot(Buffer.from(bytes.toString().replace("{", "{\"chunkPages\":[],")), pin)).toThrow();
  expect(isFeedFresh(head, Date.parse(head.time) + 0.5, Date.parse(head.time))).toBe(true);
  expect(isFeedFresh(head, NaN, 0)).toBe(false);
});
