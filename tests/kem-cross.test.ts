// Check cross-platform wraps against the pinned SDK, extension and phone fixtures.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { kemPublicKey, unwrapAsRecipient } from "../src/suite/index.js";

const DIR = new URL("./vectors/kem-1-cross/", import.meta.url);
const ME = "sdk";

/** sha256 of each fixture copied in from another repo. */
const PINS: Record<string, string> = {
  "extension.json": "5bef6df41686c857bfceb0014a05f2964afb2418085916eb906c456dec41e296",
  "phone.json": "b3c483b130e7707952fd7bfd7df49cd26aea433f652be2e86ef60bc657ee4454",
};

interface Fixture {
  implementation: string;
  purpose: string;
  plaintextHex: string;
  key: { publicKey: string; secretKey: string };
  wraps: Record<string, string>;
}

const names = readdirSync(DIR).filter((name) => name.endsWith(".json"));
const load = (name: string): Fixture =>
  JSON.parse(readFileSync(new URL(name, DIR), "utf8")) as Fixture;
const mine = load(`${ME}.json`);

describe("kem-1 across implementations", { timeout: 60_000 }, () => {
  it("has this SDK's fixture and a pin for every copied one", () => {
    expect(names).toContain(`${ME}.json`);
    for (const name of names.filter((n) => n !== `${ME}.json`)) {
      expect(PINS[name], `${name} has no pin`).toBeDefined();
      expect(
        createHash("sha256").update(readFileSync(new URL(name, DIR))).digest("hex"),
        name,
      ).toBe(PINS[name]);
    }
  });

  for (const name of names) {
    const fixture = load(name);
    const plaintext = Buffer.from(fixture.plaintextHex, "hex");

    it(`${fixture.implementation}: its key derives the same here, and its wrap to itself opens`, () => {
      expect(kemPublicKey(fixture.key.secretKey)).toBe(fixture.key.publicKey);
      const opened = unwrapAsRecipient(
        fixture.key.secretKey,
        fixture.purpose,
        fixture.wraps[fixture.implementation] ?? "",
      );
      expect(opened.ok && Buffer.from(opened.plaintext)).toEqual(plaintext);
    });

    if (fixture.implementation !== ME) {
      it(`${fixture.implementation}: its wrap to this SDK's key opens with this SDK's secret`, () => {
        const wrap = fixture.wraps[ME];
        expect(wrap, `${name} seals nothing to ${ME}`).toBeDefined();
        const opened = unwrapAsRecipient(mine.key.secretKey, fixture.purpose, wrap ?? "");
        expect(opened.ok && Buffer.from(opened.plaintext)).toEqual(plaintext);
      });
    }
  }
});
