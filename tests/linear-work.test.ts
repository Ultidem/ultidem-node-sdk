import { expect, it, vi } from "vitest";
import { bytesToBigInt } from "../src/credentials/encoding.js";
import { recordEntry } from "../src/verify/record.js";

for (const n of [512, 4096]) {
  it(`converts ${n} bytes with a bounded number of BigInt conversions`, () => {
    const bytes = Uint8Array.from({ length: n }, (_, i) => i % 256);
    const expected = BigInt("0x" + Buffer.from(bytes).toString("hex"));
    const convert = vi.spyOn(globalThis, "BigInt");
    try {
      expect(bytesToBigInt(bytes)).toBe(expected);
      expect(convert.mock.calls.length).toBeLessThanOrEqual(1);
    } finally { convert.mockRestore(); }
  });
}

it("only sends uint64-width decimal strings to BigInt", () => {
  const convert = vi.spyOn(globalThis, "BigInt");
  try {
    const entry = { authorityId: "", recordStream: "", version: "", payloadRef: { cid: "", digest: "" } };
    expect(() => recordEntry({ ...entry, sequence: "1".repeat(21) })).toThrow("Sequence is outside uint64");
    expect(() => recordEntry({ ...entry, sequence: "1".repeat(21) + "." })).toThrow("Sequence is not decimal text");
    expect(convert).not.toHaveBeenCalled();
  } finally { convert.mockRestore(); }
});
