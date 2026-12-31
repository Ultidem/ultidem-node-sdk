// The ledger's record-commitment, Merkle and inclusion vectors, shared with
// the ledger node (Go) and the ledger gateway: copied byte for byte into
// their test data. Written from the format's text alone with node:crypto: it
// imports nothing from src/ or dist/, so it is a second reading of the rules,
// not a replay of the SDK's code.
//
//   node scripts/generate-node-vectors.mjs
//
// Output (deterministic; a second run writes the same bytes):
//   tests/vectors/node/record-commitment.json
//   tests/vectors/node/fold.json
//   tests/vectors/node/inclusion.json
//
// The rules, as the format states them:
//   D(m)    = SHA-512(m) || SHA3-512(m), 128 bytes, written as 256 lowercase hex
//   str(x)  = u32be(byteLength(utf8(x))) || utf8(x)
//   entry   = str(authority_id) || str(record_stream) || u64be(sequence)
//             || str(version) || str(payload_ref.cid) || str(payload_ref.digest)
//   record commitment = hex(D(utf8("ultidem-record/v1|") || entry))
//   leaf    = D(0x00 || utf8(record commitment))
//   node    = D(0x01 || left || right), raw 128-byte digests; the last node of
//             an odd level is paired with itself
//   tick root = D(0x00 || utf8("ultidem-batch/tick/v1")), the root of every
//             batch with no records
//   batch-auth preimage = "ultidem-batch-auth/v3|" authority_id "|" batch_seq
//             "|" merkle_root "|" record_count
//   inclusion proof: one entry per level, leaf up; null where the node is the
//             last of an odd level (paired with itself), otherwise the sibling
//             digest (left when the index is odd, right when even)
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";

const DIR = new URL("../tests/vectors/node/", import.meta.url);

const D = (bytes) =>
  Buffer.concat([createHash("sha512").update(bytes).digest(), createHash("sha3-512").update(bytes).digest()]);
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const utf8 = (text) => Buffer.from(text, "utf8");

const u32be = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n, 0);
  return b;
};
const u64be = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n), 0);
  return b;
};
const str = (text) => Buffer.concat([u32be(utf8(text).length), utf8(text)]);

// CIDv1, raw codec (0x55), sha2-256 multihash (0x12, 32 bytes), RFC 4648
// base32 lower case without padding, multibase prefix "b".
const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";
function base32(bytes) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}
const cidOf = (bytes) =>
  `b${base32(Buffer.concat([Buffer.from([0x01, 0x55, 0x12, 0x20]), createHash("sha256").update(bytes).digest()]))}`;

const RECORD_DOMAIN = "ultidem-record/v1|";
const entryOf = (r) =>
  Buffer.concat([
    str(r.authority_id),
    str(r.record_stream),
    u64be(r.sequence),
    str(r.version),
    str(r.payload_ref.cid),
    str(r.payload_ref.digest),
  ]);
const recordCommitmentOf = (r) => hex(D(Buffer.concat([utf8(RECORD_DOMAIN), entryOf(r)])));
const leafOf = (rc) => D(Buffer.concat([Buffer.from([0x00]), utf8(rc)]));
const nodeOf = (left, right) => D(Buffer.concat([Buffer.from([0x01]), left, right]));
const TICK_ROOT = hex(leafOf("ultidem-batch/tick/v1"));

function rootOf(leaves) {
  let level = leaves;
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(nodeOf(level[i], level[i + 1] ?? level[i]));
    level = next;
  }
  return level[0];
}

function proofOf(leaves, index) {
  const proof = [];
  let level = leaves;
  let i = index;
  while (level.length > 1) {
    const w = level.length;
    if (i % 2 === 0 && i === w - 1) proof.push(null);
    else proof.push(hex(level[i % 2 === 1 ? i - 1 : i + 1]));
    const next = [];
    for (let j = 0; j < w; j += 2) next.push(nodeOf(level[j], level[j + 1] ?? level[j]));
    level = next;
    i = Math.floor(i / 2);
  }
  return proof;
}

const preimageOf = (t) =>
  ["ultidem-batch-auth/v3", t.authority_id, String(t.batch_seq), t.merkle_root, String(t.record_count)].join("|");

// ── records ────────────────────────────────────────────────────────────────

/** A record as the LCD serves it: sequence as text, statement as base64, defaults left out. */
function lcdJson(r) {
  return {
    authority_id: r.authority_id,
    record_stream: r.record_stream,
    sequence: String(r.sequence),
    payload_ref: r.payload_ref,
    ...(r.version !== "" ? { version: r.version } : {}),
    ...(r.statement ? { statement: utf8(r.statement).toString("base64") } : {}),
  };
}

function record({ holder, stream, sequence, content, version }) {
  const root = stream === "subject-root";
  const bytes = utf8(content);
  return {
    authority_id: `self-signed:${holder}`,
    record_stream: stream,
    sequence,
    version: root ? (version ?? "4.0") : "",
    payload_ref: { cid: cidOf(bytes), digest: hex(D(bytes)) },
    statement: root ? content : "",
  };
}

const holderOf = (k) => hex(createHash("sha512").update(`vector holder ${k}`).digest());
const labelOf = (k) => hex(createHash("sha256").update(`vector slot ${k}`).digest());

// record-commitment.json: each kind of record, the grammar's edges, and the
// two the SDK's golden vectors name.
const commitmentCases = [
  {
    name: "profile (the SDK's GOLDEN_RECORD_COMMITMENT)",
    record: record({ holder: "1".repeat(128), stream: "profile", sequence: 7, content: "abc" }),
  },
  {
    name: "subject root (the SDK's GOLDEN_SUBJECT_ROOT_RECORD_COMMITMENT)",
    record: record({ holder: "2".repeat(128), stream: "subject-root", sequence: 1, content: '{"t":"root"}' }),
  },
  {
    name: "saved data in a 64-hex slot",
    record: record({ holder: holderOf(1), stream: labelOf(1), sequence: 3, content: "saved bytes" }),
  },
  {
    name: "the largest sequence, 2^53 - 1",
    record: record({ holder: holderOf(2), stream: "profile", sequence: Number.MAX_SAFE_INTEGER, content: "max" }),
  },
  {
    name: "sequence 256: u64be is eight bytes, not a varint",
    record: record({ holder: holderOf(3), stream: labelOf(3), sequence: 256, content: "two bytes" }),
  },
  {
    name: "a subject root under a longer version",
    record: record({
      holder: holderOf(4),
      stream: "subject-root",
      sequence: 9,
      content: '{"t":"root","n":9}',
      version: "4.0-rc.1+b",
    }),
  },
].map(({ name, record: r }) => {
  const entry = entryOf(r);
  const rc = recordCommitmentOf(r);
  return { name, record: lcdJson(r), entry_hex: hex(entry), record_commitment: rc, leaf: hex(leafOf(rc)) };
});

// One record differs from another in one field: every field reaches the commitment.
const base = commitmentCases[2].record;
const baseRc = commitmentCases[2].record_commitment;
const tweaks = [
  ["authority_id", { authority_id: `self-signed:${holderOf(9)}` }],
  ["record_stream", { record_stream: labelOf(9) }],
  ["sequence", { sequence: "4" }],
  ["payload_ref.cid", { payload_ref: { ...base.payload_ref, cid: cidOf(utf8("other")) } }],
  ["payload_ref.digest", { payload_ref: { ...base.payload_ref, digest: hex(D(utf8("other"))) } }],
];
const fieldCases = tweaks.map(([field, change]) => {
  const changed = { ...base, ...change };
  const rc = recordCommitmentOf({ ...changed, sequence: Number(changed.sequence), version: changed.version ?? "" });
  if (rc === baseRc) throw new Error(`${field} does not reach the commitment`);
  return { name: `another ${field}`, record: changed, record_commitment: rc };
});

const recordCommitmentOut = {
  _comment:
    "Record commitments: hex(D(utf8(\"ultidem-record/v1|\") || entry)), entry = str(authority_id) || " +
    "str(record_stream) || u64be(sequence) || str(version) || str(payload_ref.cid) || str(payload_ref.digest), " +
    "str(x) = u32be(byteLength) || utf8(x), D = SHA-512 || SHA3-512. leaf = D(0x00 || utf8(record_commitment)). " +
    "Records are in LCD proto-JSON (sequence as text, statement as base64, defaults left out). " +
    "Generated with node:crypto alone.",
  domain: RECORD_DOMAIN,
  cases: commitmentCases,
  each_field_reaches_the_commitment: { base: base, base_record_commitment: baseRc, cases: fieldCases },
};

// ── fold.json ──────────────────────────────────────────────────────────────

const STREAMS = (k) => (k % 3 === 0 ? "profile" : k % 3 === 1 ? labelOf(k) : "subject-root");
const pool = Array.from({ length: 17 }, (_, k) => {
  const stream = STREAMS(k);
  const content = stream === "subject-root" ? `{"t":"root","k":${k}}` : `record ${k}`;
  return record({ holder: holderOf(100 + (k % 5)), stream, sequence: k + 1, content });
});
const poolRc = pool.map(recordCommitmentOf);
const poolLeaves = poolRc.map(leafOf);

const AUTHORITY = "ultidem";
const BATCH_SEQ = 42;
const foldCases = [1, 2, 3, 4, 5, 6, 7, 8, 9, 17].map((n) => {
  const merkleRoot = hex(rootOf(poolLeaves.slice(0, n)));
  const tuple = { authority_id: AUTHORITY, batch_seq: BATCH_SEQ, merkle_root: merkleRoot, record_count: n };
  return { name: `first ${n}`, record_count: n, merkle_root: merkleRoot, batch_auth_preimage: preimageOf(tuple) };
});

const abc = poolLeaves.slice(0, 3);
const abcc = [...abc, abc[2]];
const abcRoot = hex(rootOf(abc));
const abccRoot = hex(rootOf(abcc));
if (abcRoot !== abccRoot) throw new Error("[a,b,c] and [a,b,c,c] must fold to one root");
const abcTuple = { authority_id: AUTHORITY, batch_seq: BATCH_SEQ, merkle_root: abcRoot, record_count: 3 };
const abccTuple = { ...abcTuple, record_count: 4 };
const tickTuple = { authority_id: AUTHORITY, batch_seq: BATCH_SEQ, merkle_root: TICK_ROOT, record_count: 0 };

const foldOut = {
  _comment:
    "Batch folds: leaf_i = D(0x00 || utf8(record_commitment_i)), node = D(0x01 || left || right) over raw " +
    "128-byte digests, the last node of an odd level paired with itself; zero records fold to the tick root. " +
    "Case \"first n\" folds pool[0..n-1]. The batch identity is (authority_id, batch_seq, merkle_root, " +
    "record_count): [a,b,c] and [a,b,c,c] share a root but not a count, so not a preimage. " +
    "Generated with node:crypto alone.",
  tick_root: TICK_ROOT,
  tick: { record_count: 0, merkle_root: TICK_ROOT, batch_auth_preimage: preimageOf(tickTuple) },
  pool: pool.map((r, i) => ({ record: lcdJson(r), record_commitment: poolRc[i], leaf: hex(poolLeaves[i]) })),
  cases: foldCases,
  duplicate_last: {
    note: "pool[0..2] = [a,b,c], and [a,b,c,c]: one root, counts 3 and 4, two batch-auth preimages",
    abc: { record_count: 3, merkle_root: abcRoot, batch_auth_preimage: preimageOf(abcTuple) },
    abcc: { record_count: 4, merkle_root: abccRoot, batch_auth_preimage: preimageOf(abccTuple) },
  },
};

// ── inclusion.json ─────────────────────────────────────────────────────────

const COUNTS = [1, 2, 3, 4, 5, 6, 7, 9, 17];
const inclusionSets = COUNTS.map((count) => {
  const rcs = poolRc.slice(0, count);
  const leaves = poolLeaves.slice(0, count);
  return {
    count,
    root: hex(rootOf(leaves)),
    proofs: rcs.map((rc, index) => ({ index, record_commitment: rc, leaf: hex(leaves[index]), proof: proofOf(leaves, index) })),
  };
});

const five = inclusionSets.find((s) => s.count === 5);
const four = inclusionSets.find((s) => s.count === 4);
const p4 = five.proofs[4]; // the last of an odd level: [null, null, sibling]
const p1 = five.proofs[1]; // a real sibling at the first level
const negatives = [
  { name: "index equal to the count", leaf: p1.leaf, proof: p1.proof, root: five.root, index: 5, count: 5 },
  { name: "index past the count", leaf: p1.leaf, proof: p1.proof, root: five.root, index: 9, count: 5 },
  { name: "path too short", leaf: p1.leaf, proof: p1.proof.slice(0, -1), root: five.root, index: 1, count: 5 },
  { name: "path too long", leaf: p1.leaf, proof: [...p1.proof, p1.proof[0]], root: five.root, index: 1, count: 5 },
  {
    name: "null where a real sibling exists",
    leaf: p1.leaf,
    proof: [null, ...p1.proof.slice(1)],
    root: five.root,
    index: 1,
    count: 5,
  },
  {
    name: "a digest where the node must pair with itself",
    leaf: p4.leaf,
    proof: [p4.leaf, ...p4.proof.slice(1)],
    root: five.root,
    index: 4,
    count: 5,
  },
  {
    name: "a proof valid for another count",
    leaf: four.proofs[3].leaf,
    proof: four.proofs[3].proof,
    root: four.root,
    index: 3,
    count: 5,
  },
  { name: "the tick root, count 0", leaf: hex(leafOf("ultidem-batch/tick/v1")), proof: [], root: TICK_ROOT, index: 0, count: 0 },
];

const inclusionOut = {
  _comment:
    "Count-aware inclusion proofs over fold.json's pool: one entry per level from the leaf up, null where the " +
    "node is the last of an odd level and pairs with itself, otherwise the sibling digest (left when the index " +
    "is odd, right when even). Depth follows from the count; directions are never given. Every proof in sets " +
    "verifies; every negative is false. " +
    "Generated with node:crypto alone.",
  sets: inclusionSets,
  negatives,
};

const write = (name, value) => {
  writeFileSync(new URL(name, DIR), `${JSON.stringify(value, null, 2)}\n`);
  console.log(`wrote ${name}`);
};
write("record-commitment.json", recordCommitmentOut);
write("fold.json", foldOut);
write("inclusion.json", inclusionOut);
