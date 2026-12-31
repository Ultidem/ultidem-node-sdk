import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { hashHeader, type HeaderJson } from "../src/verify/cometbft.js";

/**
 * Block 1 has no predecessor: its `last_block_id` is the empty BlockID, which
 * CometBFT still marshals with its non-nullable part_set_header (0x12 0x00).
 * Recorded from height 1 of a one-validator ultidemd (`/commit?height=1`).
 */
const fixture = JSON.parse(
  readFileSync(new URL("./vectors/cometbft-block-one-header.json", import.meta.url), "utf8"),
) as { header: HeaderJson; blockIdHash: string };

describe("hashHeader at block 1", () => {
  it("recomputes the node's block 1 hash", () => {
    expect(fixture.header.height).toBe("1");
    expect(Buffer.from(hashHeader(fixture.header)).toString("hex").toUpperCase()).toBe(fixture.blockIdHash);
  });
});
