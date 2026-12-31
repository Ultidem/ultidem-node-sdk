// Read the admitted transactions independently of the Go fixture writer.
//
// The decoder below reads the FINAL wire layout:
//   MsgSubmitBatch {1 signer, 2 authority_id, 3 batch_seq, 4 merkle_root,
//                   5 records, 6 authority_kid, 7 authority_sig}
//   RecordEnvelope {1 authority_id, 2 record_stream, 3 sequence,
//                   4 payload_ref {1 cid, 2 digest}, 5 version, 6 statement}
// and the v3 batch authorship tuple.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { BATCH_AUTH_DOMAIN, buildBatchAuthPreimage, verifyBatchAuthorship } from "../src/verify/batch-authorship.js";
import { merkleRootFromByteSlices } from "../src/verify/cometbft.js";
import { checkRecordEnvelope, foldEnvelopes, type RecordEnvelope } from "../src/verify/envelope.js";
import { evaluateLedgerHandle, type LedgerCandidate, type LedgerEnvelope } from "../src/verify/ledger/index.js";
import { vector, type Vec } from "./helpers/ledger.js";

const DIR = new URL("./vectors/ledger/", import.meta.url);
const rawFile = readFileSync(new URL("raw-tx.json", DIR));
const file = vector("raw-tx.json");
const scenarios: Vec[] = file.scenarios;
const base64 = (s: string): Buffer => Buffer.from(s, "base64");
const hash = (b: Buffer): Buffer => createHash("sha256").update(b).digest();
const merkle = (xs: Buffer[]): string => Buffer.from(merkleRootFromByteSlices(xs)).toString("hex");

/** Why the vector is stale, or null when it is the final format's. */
function staleness(): string | null {
  const sum = hash(rawFile).toString("hex");
  const sums = readFileSync(new URL("SHA256SUMS", DIR), "utf8").split("\n");
  if (!sums.includes(`${sum}  raw-tx.json`)) return "raw-tx.json does not match its SHA256SUMS line";
  const batches: Vec[] = scenarios.flatMap((s) => s.blocks.flatMap((b: Vec) => b.txs.flatMap((t: Vec) => t.batches)));
  if (batches.some((b) => "envelopeExtrasRoot" in b)) return "its batches carry an envelope-extras root";
  if (batches.some((b) => !("recordCount" in b))) return "its batches carry no record count";
  if (batches.some((b) => !String(b.authPreimage).startsWith(`${BATCH_AUTH_DOMAIN}|`))) return "its preimages are not v3";
  if (scenarios.some((s) => s.name === "D3 atomic rollback")) return "it has multi-message anchor transactions";
  return null;
}
const stale = staleness();

/**
 * A canonical proto3 reader for the two wire types these messages use.
 * Repeated fields are kept in order; a field this layout does not name, a
 * field out of order or repeated where singular, a default written out, or
 * a non-minimal varint throws.
 */
function fields(b: Buffer, layout: Record<number, "varint" | "bytes" | "repeated">) {
  let pos = 0;
  function uint(): number {
    let n = 0;
    for (let shift = 0; shift <= 49; shift += 7) {
      const at = pos;
      const byte = b.readUInt8(pos++);
      if (byte === 0 && at > 0 && shift > 0) throw new Error("Non-minimal varint");
      n += (byte & 127) * 2 ** shift;
      if (byte < 128) {
        if (!Number.isSafeInteger(n)) break;
        return n;
      }
    }
    throw new Error("Unsafe protobuf integer");
  }
  const numbers = new Map<number, number>();
  const values = new Map<number, Buffer[]>();
  let last = 0;
  while (pos < b.length) {
    const tag = uint();
    const id = Math.floor(tag / 8);
    const kind = layout[id];
    if (kind === undefined) throw new Error(`Field ${id} is not in this layout`);
    if (id < last || (id === last && kind !== "repeated")) throw new Error(`Field ${id} out of order or repeated`);
    last = id;
    if (tag % 8 === 0 && kind === "varint") {
      const n = uint();
      if (n === 0) throw new Error(`Field ${id} written with its default`);
      numbers.set(id, n);
    } else if (tag % 8 === 2 && kind !== "varint") {
      const len = uint();
      if (pos + len > b.length) throw new Error("Truncated bytes");
      if (len === 0 && kind !== "repeated") throw new Error(`Field ${id} written with its default`);
      values.set(id, [...(values.get(id) ?? []), b.subarray(pos, pos + len)]);
      pos += len;
    } else throw new Error(`Field ${id} has the wrong wire type`);
  }
  const all = (id: number): Buffer[] => values.get(id) ?? [];
  const bytes = (id: number): Buffer => all(id)[0] ?? Buffer.alloc(0);
  return { all, bytes, text: (id: number) => bytes(id).toString(), number: (id: number) => numbers.get(id) ?? 0 };
}

const TX_RAW = { 1: "bytes", 2: "bytes", 3: "repeated" } as const;
const ANY = { 1: "bytes", 2: "bytes" } as const;
const SUBMIT_BATCH = { 1: "bytes", 2: "bytes", 3: "varint", 4: "bytes", 5: "repeated", 6: "bytes", 7: "bytes" } as const;
const RECORD = { 1: "bytes", 2: "bytes", 3: "varint", 4: "bytes", 5: "bytes", 6: "bytes" } as const;
const PAYLOAD_REF = { 1: "bytes", 2: "bytes" } as const;

/** One RecordEnvelope in the ledger layer's form. */
function envelope(raw: Buffer): LedgerEnvelope {
  const e = fields(raw, RECORD);
  const p = fields(e.bytes(4), PAYLOAD_REF);
  return {
    authority_id: e.text(1),
    record_stream: e.text(2),
    sequence: e.number(3),
    version: e.text(5),
    payload_ref: { cid: p.text(1), digest: p.text(2) },
    statement: new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(e.bytes(6))
  };
}

const recordOf = (e: LedgerEnvelope): RecordEnvelope => ({
  authorityId: e.authority_id,
  recordStream: e.record_stream,
  sequence: Number(e.sequence),
  version: e.version,
  payloadRef: { cid: e.payload_ref!.cid, digest: e.payload_ref!.digest },
  ...(e.statement !== "" ? { statement: e.statement } : {})
});

/** The messages of a transaction: TxRaw.body_bytes, then TxBody.messages (field 1). */
const messagesOf = (tx: string): Buffer[] => {
  const body = fields(base64(tx), TX_RAW).bytes(1);
  // TxBody carries only messages in this vector: no memo, no timeouts, no extensions.
  return fields(body, { 1: "repeated" }).all(1);
};

describe("Raw transaction decoding", () => {
  it("the vector is the final format's and matches its SHA256SUMS line (drift fails, never skips)", () => {
    expect(
      stale,
      "tests/vectors/ledger/raw-tx.json is stale. Check the checksum and transaction grammar."
    ).toBeNull();
  });

  it("pins every raw transaction, including decoder refusals", () => {
    const codes = new Set<string>();
    for (const s of scenarios) for (const block of s.blocks) for (const t of block.txs) {
      expect(hash(base64(t.tx)).toString("hex")).toBe(t.txHash);
      codes.add(t.codespace + "/" + t.code);
      if (t.code !== 0) expect(t.batches).toEqual([]);
    }
    // ErrInvalidBatch, ErrUnauthorizedSubmitter, ErrBadSignatureEncoding, ErrUnsafeNumber,
    // ErrBadText, ErrStatementShape, ErrStatementTooLarge, ErrBatchStatementsTooLarge,
    // ErrVersionNotAllowed, ErrBatchSeqUsed, ErrRecordGrammar, ErrStatementGrammar, ErrTxShape.
    for (const code of [2, 4, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27]) expect(codes).toContain("anchor/" + code);
    expect(codes).toContain("sdk/2");
    // The retired codes are gone.
    for (const code of [49, 50, 51, 52, 53, 54, 55]) expect(codes).not.toContain("anchor/" + code);
  });

  it.each(scenarios)("reads every successful candidate in order and checks D3 in $name", (s) => {
    const candidates: LedgerCandidate[] = [];
    const used = new Set<string>();
    for (const [bi, block] of s.blocks.entries()) {
      expect(block.height).toBe(bi + 2);
      for (const [tx, t] of block.txs.entries()) {
        if (t.code !== 0 && t.code !== 24) continue;
        const messages = messagesOf(t.tx);
        const batches = [];
        let reused = false;
        for (const [msg, raw] of messages.entries()) {
          const any = fields(raw, ANY);
          if (any.text(1) === "/cosmos.bank.v1beta1.MsgSend") continue;
          expect(any.text(1)).toBe("/ultidem.anchor.v1.MsgSubmitBatch");
          // One message per anchor transaction.
          expect(messages).toHaveLength(1);
          const b = fields(any.bytes(2), SUBMIT_BATCH);
          const records = b.all(5);
          const tuple = {
            authorityId: b.text(2),
            batchSeq: b.number(3),
            merkleRoot: b.text(4),
            recordCount: records.length
          };
          const key = tuple.authorityId + "|" + tuple.batchSeq;
          reused ||= used.has(key);
          const authority = file.anchorGenesis.authorities.find((a: Vec) => a.authority_id === tuple.authorityId);
          const writer = authority.keys.find((k: Vec) => k.kid === b.text(6));
          expect(verifyBatchAuthorship(tuple, b.text(7), writer.public_key)).toBe(true);
          if (t.code !== 0) continue;
          used.add(key);
          const envelopes = records.map(envelope);
          const parsed = envelopes.map((e) => {
            const record = recordOf(e);
            expect(checkRecordEnvelope(record).ok).toBe(true);
            return record;
          });
          expect(foldEnvelopes(parsed)).toBe(tuple.merkleRoot);
          const out = envelopes.map((e, rec) => {
            const coord = { height: block.height, tx, msg, rec };
            const batch = { author: tuple.authorityId, batchSeq: tuple.batchSeq, merkleRoot: tuple.merkleRoot, recordCount: tuple.recordCount, disowned: false };
            candidates.push({ coord, batch, envelope: e });
            return { ...coord, envelope: records[rec]!.toString("base64") };
          });
          batches.push({ ...tuple, msg, records: out, authPreimage: buildBatchAuthPreimage(tuple) });
        }
        expect(reused, t.name).toBe(t.code === 24);
        expect(batches).toEqual(t.batches);
      }
    }
    if (s.name === "limits") {
      const totals = [2, 3].map((height) => candidates
        .filter((c) => c.coord.height === height)
        .reduce((n, c) => n + Buffer.byteLength(c.envelope.statement), 0));
      expect(totals).toEqual([49152, 1048576]);
      expect(candidates.at(-1)!.batch.batchSeq).toBe(Number.MAX_SAFE_INTEGER);
      expect(candidates.at(-1)!.envelope.sequence).toBe(Number.MAX_SAFE_INTEGER);
    }
    if (s.name === "checkpoint") {
      const handle = candidates[0]!.envelope.authority_id.slice("self-signed:".length);
      const report = evaluateLedgerHandle(handle, candidates, {
        network: file.chainId + "|ultidem",
        fetch: (cid) => file.store[cid] && Buffer.from(file.store[cid]),
      });
      expect(report.verdicts.map((v) => [v.coord, v.code])).toEqual([
        ["2:0:0:0", "VALID"], ["3:0:0:0", "VALID"], ["3:2:0:0", "VALID"], ["4:0:0:0", "VALID"],
      ]);
      expect(JSON.parse(candidates[3]!.envelope.statement).heads[0].ref).toMatchObject(candidates[2]!.coord);
    }
  });

  it("refuses off-shape anchor transactions, and a refused number stays free", () => {
    const results = (name: string): string[] => scenarios.find((s) => s.name === name)!.blocks
      .flatMap((b: Vec) => b.txs.map((t: Vec) => t.codespace + "/" + t.code));
    expect(results("tx shape")).toEqual([...Array(7).fill("anchor/27"), "/0", "/0"]);
    expect(results("D3 duplicate")).toEqual([
      "/0", "anchor/24", "anchor/24", "anchor/24", "anchor/24", "/0",
      "anchor/19", "sdk/2", "sdk/11", "sdk/32",
    ]);
  });

  it("binds the ordered transaction hashes and the next header's full result commitments", () => {
    const block = scenarios.find((s) => s.name === "authenticated replay")!.blocks[0];
    expect(block.nextHeader.height).toBe(block.header.height + 1);
    const used = block.txs.filter((t: Vec) => t.code === 0).map((t: Vec) => t.result.gasUsed);
    expect(used).toHaveLength(2);
    for (const gas of used) expect(gas).toBeGreaterThan(0);
    expect(merkle(block.txs.map((t: Vec) => hash(base64(t.tx))))).toBe(block.header.dataHash);
    expect(merkle(block.txs.map((t: Vec) => {
      expect(t.result.code).toBe(t.code);
      return resultBytes(t.result);
    }))).toBe(block.nextHeader.lastResultsHash);
  });
});

// The final-format reader itself, on bytes built here: it runs whatever the vector's state.
describe("the final-format reader", () => {
  const tag = (field: number, wire: number): number[] => [field * 8 + wire];
  const str = (field: number, s: string): number[] => [...tag(field, 2), Buffer.byteLength(s), ...Buffer.from(s)];
  const record = Buffer.from([
    ...str(1, "self-signed:" + "a".repeat(8)),
    ...str(2, "profile"),
    ...tag(3, 0), 7,
    ...tag(4, 2), 6, ...str(1, "c"), ...str(2, "d"),
  ]);

  it("reads a record at the final numbers", () => {
    expect(envelope(record)).toEqual({
      authority_id: "self-signed:" + "a".repeat(8), record_stream: "profile", sequence: 7, version: "",
      payload_ref: { cid: "c", digest: "d" }, statement: "",
    });
  });

  it("refuses the retired numbers, a default written out, a repeated field, order and a non-minimal varint", () => {
    for (const [name, bytes] of [
      ["sequence at the retired field 4 (varint)", Buffer.from([...str(1, "x"), ...tag(4, 0), 7])],
      ["sidechain_commitment at 5 as text over version", Buffer.concat([record, Buffer.from(str(5, "scr2_x")), Buffer.from(str(5, "y"))])],
      ["schema_id (7)", Buffer.concat([record, Buffer.from(str(7, "ultidem.profile"))])],
      ["locator (9)", Buffer.concat([record, Buffer.from(str(9, "x"))])],
      ["statement at the retired 11", Buffer.concat([record, Buffer.from(str(11, "{}"))])],
      ["an empty version written out", Buffer.concat([record, Buffer.from([...tag(5, 2), 0])])],
      ["sequence 0 written out", Buffer.from([...str(1, "x"), ...tag(3, 0), 0])],
      ["out of order", Buffer.from([...str(2, "profile"), ...str(1, "x")])],
      ["non-minimal sequence", Buffer.from([...str(1, "x"), ...tag(3, 0), 0x87, 0x00])],
    ] as const) {
      expect(() => envelope(bytes as Buffer), name).toThrow();
    }
    expect(() => fields(Buffer.from(str(3, "x")), { 1: "bytes", 2: "bytes" }), "content_encoding (3)").toThrow();
    expect(() => fields(Buffer.from(str(9, "ab")), SUBMIT_BATCH), "envelope_extras_root (9)").toThrow();
    expect(() => fields(Buffer.from([...tag(4, 0), 3]), SUBMIT_BATCH), "batch_seq at the retired 4").toThrow();
  });
});

// Comet commits only these four ExecTxResult fields, omitting defaults.
function resultBytes(r: Vec): Buffer {
  function uint(n: number): number[] {
    return n < 128 ? [n] : [128 + n % 128, ...uint(Math.floor(n / 128))];
  }
  const data = base64(r.data);
  return Buffer.from([
    ...(r.code ? [8, ...uint(r.code)] : []),
    ...(data.length ? [18, ...uint(data.length), ...data] : []),
    ...(r.gasWanted ? [40, ...uint(r.gasWanted)] : []),
    ...(r.gasUsed ? [48, ...uint(r.gasUsed)] : []),
  ]);
}
