import { expect, it } from "vitest";
import { checkStateFresh, revocationReaches } from "../src/verify/key-list.js";

const time = async () => ({ kind: "found" as const, value: "2026-01-01T00:00:00Z" });
const now = () => Date.UTC(2026, 0, 1);
it("requires finite clocks and nonnegative finite limits", async () => {
  for (const n of [NaN, Infinity, -Infinity]) {
    expect(await checkStateFresh([1], 0, () => n, time)).toMatchObject({ reason: "chain-view-stale" });
  }
  for (const n of [NaN, Infinity, -1]) {
    expect(await checkStateFresh([1], n, now, time)).toMatchObject({ reason: "chain-view-stale" });
  }
});
it("treats invalid heights as unknown and scans large views", async () => {
  for (const h of [NaN, Infinity, 0, -1, 1.5, 2 ** 53]) {
    expect(revocationReaches(10, h)).toBe(true);
    expect(await checkStateFresh([h], 0, now, time)).toMatchObject({ reason: "chain-view-stale" });
  }
  expect(await checkStateFresh(Array(200_000).fill(2), 0, now, time)).toBeNull();
});
