import { expect, it, vi } from "vitest";
import { isLedgerIntegerText, ledgerCanonicalJson, parseCanonicalJson } from "../src/verify/ledger/encoding.js";

const refused = { ok: false, code: "PAYLOAD_NOT_CANONICAL" };

it.each([48 * 1024, 1024 * 1024])("rejects %i malformed bytes in one parse with no scan", size => {
  const text = '\\"'.repeat(size / 2).slice(1) + "x";
  const bytes = Buffer.from(text);
  // Stop a regression before it spends minutes scanning the larger sample.
  const scan = vi.spyOn(String.prototype, "matchAll").mockImplementation(() => { throw new Error(); });
  const parse = vi.spyOn(JSON, "parse");
  try {
    const result = parseCanonicalJson(bytes);
    expect(parse.mock.calls.map(([s]) => s.length)).toEqual([size]);
    expect(scan).not.toHaveBeenCalled();
    expect(result).toEqual(refused);
  } finally {
    parse.mockRestore();
    scan.mockRestore();
  }
});

it("checks original integer digits outside strings only", () => {
  for (const digits of ["9007199254740992", "9007199254740993", "10000000000000000", "9".repeat(400)]) {
    expect(parseCanonicalJson(Buffer.from(digits))).toEqual(refused);
    expect(parseCanonicalJson(Buffer.from('{"n":' + digits + '}'))).toEqual(refused);
    const value = ['a"\\' + digits, Number.MAX_SAFE_INTEGER];
    expect(parseCanonicalJson(Buffer.from(JSON.stringify(value)))).toEqual({ ok: true, value });
  }
});

// Frozen scan order for small differential cases only.
function previous(text: string): unknown {
  try {
    for (const [token] of text.matchAll(/"(?:[^"\\]|\\.)*"|[0-9]{16,}/gu)) {
      if (token[0] !== '"' && !isLedgerIntegerText(token)) return refused;
    }
    const value: unknown = JSON.parse(text);
    if (ledgerCanonicalJson(value) === text) return { ok: true, value };
  } catch {
    return refused;
  }
  return refused;
}

it("preserves results for generated JSON and malformed variants", () => {
  const atoms = ["null", "true", "-0", "1e2", "0", "9007199254740993", '"\\ud800"', '"\\u0061"',
    JSON.stringify('𝄞\u2028\\"9007199254740992')];
  for (const a of atoms) for (const b of atoms) {
    for (const json of ["[" + a + "," + b + "]", '{"a":' + a + ',"b":' + b + '}', '{"a":' + a + ',"a":' + b + '}']) {
      for (const text of [json, " " + json, json.slice(0, -1), json + '"']) {
        expect(parseCanonicalJson(Buffer.from(text)), text).toEqual(previous(text));
      }
    }
  }
});

it("bounds nesting and preserves lexical ordering for many keys", () => {
  const nested = (n: number): Buffer => Buffer.from("[".repeat(n) + "0" + "]".repeat(n));
  expect(parseCanonicalJson(nested(8)).ok).toBe(true);
  expect(parseCanonicalJson(nested(50000))).toEqual(refused);
  const keys = Array.from({ length: 4096 }, (_, i) => JSON.stringify(String(i)) + ":0");
  expect(parseCanonicalJson(Buffer.from("{" + keys.join(",") + "}"))).toEqual(refused);
  expect(parseCanonicalJson(Buffer.from("{" + keys.sort().join(",") + "}")).ok).toBe(true);
});
