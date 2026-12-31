// Check statement grammar against the node fixtures.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ledgerStatementKind, parseLedgerStatement } from "../src/verify/ledger/index.js";
import { parseStoredStatement } from "../src/verify/ledger/statements.js";
import { rows, utf8, vector, type Vec } from "./helpers/ledger.js";

const grammar = JSON.parse(readFileSync(new URL("./vectors/node/statement-grammar.json", import.meta.url), "utf8"));
const statements = vector("statements.json");

describe("statement-grammar.json", () => {
  it("covers valid statements of every op, single faults, removed fields, the type field and multi-fault order", () => {
    const names = grammar.cases.map((c: Vec) => c.name).join("\n");
    for (const op of ["genesis", "enroll", "revoke", "leave", "rekey", "checkpoint", "migrate"]) expect(names).toMatch(new RegExp(`valid ${op}`));
    for (const needle of ["policyBits", "enrol targets", "head seq", "ref.cid", "ref.digest", "missing t", "multi-fault", "bytes: not JSON"]) expect(names).toContain(needle);
    expect(grammar.cases.filter((c: Vec) => c.expected.ok).length).toBeGreaterThanOrEqual(8);
    expect(grammar.cases.filter((c: Vec) => !c.expected.ok).length).toBeGreaterThanOrEqual(60);
  });

  it.each(rows(grammar.cases, (c: Vec) => c.name))("%s", (_n, c: Vec) => {
    const parsed = parseLedgerStatement("subject-root", Buffer.from(c.statementHex, "hex"));
    expect(parsed.ok).toBe(c.expected.ok);
    if (!parsed.ok) expect(parsed.code).toBe(c.expected.code);
  });
});

describe("ledgerStatementKind", () => {
  it("reads t from canonical statement bytes", () => {
    expect(ledgerStatementKind(utf8(statements.history[0].statement))).toBe("subject-root");
    expect(ledgerStatementKind(utf8(statements.docs[0].statement))).toBe("doc");
    expect(ledgerStatementKind(utf8(statements.profiles[0].statement))).toBe("profile");
  });

  it("is null for bytes that are not canonical, not an object, or carry no known t", () => {
    const doc = JSON.parse(statements.docs[0].statement);
    const canon = (v: unknown): Uint8Array => utf8(JSON.stringify(v, Object.keys(v as object).sort()));
    expect(ledgerStatementKind(utf8("{"))).toBeNull();
    expect(ledgerStatementKind(utf8("[]"))).toBeNull();
    expect(ledgerStatementKind(utf8(statements.docs[0].statement.replace(":", ": ")))).toBeNull();
    const { t: _t, ...noT } = doc;
    expect(ledgerStatementKind(canon(noT))).toBeNull();
    expect(ledgerStatementKind(canon({ ...doc, t: "subject-root" }))).toBeNull();
    expect(ledgerStatementKind(canon({ ...doc, t: 1 }))).toBeNull();
  });
});

it("limits public statement helpers by UTF-8 byte length", () => {
  const statement = (size: number): Uint8Array => {
    const base = '{"handle":"0x","pad":"é","t":"doc"}';
    return utf8(base.replace("é", "é" + "a".repeat(size - utf8(base).length)));
  };
  const atLimit = statement(49152);
  const over = statement(49153);
  expect(ledgerStatementKind(atLimit)).toBe("doc");
  expect(parseLedgerStatement("doc", atLimit)).toEqual({ ok: false, code: "HEX_PREFIXED" });
  expect(ledgerStatementKind(over)).toBeNull();
  expect(parseStoredStatement("doc", over)).toEqual({ ok: false, code: "HEX_PREFIXED" });
  expect(parseLedgerStatement("doc", over)).toEqual({ ok: false, code: "PAYLOAD_MALFORMED" });
});
