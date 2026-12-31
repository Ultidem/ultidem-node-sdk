import { describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import {
  CREDENTIAL_SHAPES,
  MAX_CONSENT_DESCRIPTION_CHARS,
  MAX_CONSENT_LABEL_CHARS,
  SHAPE_IDS,
  computeFactId,
  contentIdForBytes,
  definitionLayout,
  establishPredicates,
  isContentId,
  isFactId,
  isShapeId,
  parseAndAddressFactDefinition,
  parseFactDefinition,
  slotDisplayName,
  valueSlotName,
} from "../src/credentials/definition.js";
import type { FactDefinition, ShapeId } from "../src/credentials/definition.js";
import { canonicalJson } from "../src/credentials/encoding.js";

/** RFC 4648 base32, lower case, unpadded: written here so the tests do not lean on the SDK's encoder. */
function base32(bytes: Uint8Array): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

const OVER_18 = {
  v: 1,
  name: "over_18",
  shape: "f1",
  values: [{ name: "over_18", encoding: "u64", disclosure: "request", kind: "predicate" }],
  expGrid: "year-end-plus-5",
  validityDays: 1825,
  consent: {
    label: "Over 18",
    description: "Confirms you are at least 18 years old. Your date of birth is not shared.",
  },
  linkableWhenDisclosed: false,
};

const parsed = (input: unknown): FactDefinition => {
  const result = parseFactDefinition(input);
  if (!result.ok) throw new Error(`expected a valid definition, got ${result.reason}`);
  return result.definition;
};

const reasonOf = (input: unknown): string => {
  const result = parseFactDefinition(input);
  return result.ok ? "ok" : result.reason;
};

describe("credential shapes", () => {
  it("carries three frozen shapes", () => {
    expect(SHAPE_IDS).toEqual(["f1", "f4", "f16"]);
    expect(isShapeId("f4")).toBe(true);
    expect(isShapeId("f2")).toBe(false);
    expect(isShapeId("f8")).toBe(false);
    expect(isShapeId("constructor")).toBe(false);
  });

  // The tail is verified_at + iat + exp, and index 0 is `s`, which no layout
  // table lists.
  it("totals value slots plus s plus the three-message tail", () => {
    for (const id of SHAPE_IDS) {
      const shape = CREDENTIAL_SHAPES[id];
      expect(shape.totalMessages).toBe(shape.valueSlots + 4);
    }
    expect(CREDENTIAL_SHAPES.f1.totalMessages).toBe(5);
    expect(CREDENTIAL_SHAPES.f4.totalMessages).toBe(8);
    expect(CREDENTIAL_SHAPES.f16.totalMessages).toBe(20);
  });
});

describe("parseFactDefinition", () => {
  it("accepts a well-formed definition", () => {
    const definition = parsed(OVER_18);
    expect(definition.name).toBe("over_18");
    expect(definition.shape).toBe("f1");
    expect(definition.values).toHaveLength(1);
    expect(definition.linkableWhenDisclosed).toBe(false);
  });

  it("omits linkableWhenDisclosed when absent rather than defaulting it", () => {
    const { linkableWhenDisclosed: _drop, ...rest } = OVER_18;
    expect("linkableWhenDisclosed" in parsed(rest)).toBe(false);
  });

  // An unknown key changes the CID, so tolerating one would let a minter carry
  // arbitrary data under an id that looks like an agreed fact.
  it("rejects unknown keys rather than ignoring them", () => {
    expect(reasonOf({ ...OVER_18, extra: "smuggled" })).toBe("DEFINITION_UNKNOWN_KEY");
    expect(reasonOf({ ...OVER_18, values: [{ ...OVER_18.values[0], extra: 1 }] })).toBe("DEFINITION_VALUE_INVALID");
    expect(reasonOf({ ...OVER_18, consent: { ...OVER_18.consent, extra: 1 } })).toBe("DEFINITION_CONSENT_INVALID");
  });

  it("rejects malformed input", () => {
    expect(reasonOf(null)).toBe("DEFINITION_MALFORMED");
    expect(reasonOf([])).toBe("DEFINITION_MALFORMED");
    expect(reasonOf({ ...OVER_18, v: 2 })).toBe("DEFINITION_UNSUPPORTED_VERSION");
    expect(reasonOf({ ...OVER_18, name: "Over 18" })).toBe("DEFINITION_MALFORMED");
    expect(reasonOf({ ...OVER_18, shape: "f2" })).toBe("DEFINITION_UNKNOWN_SHAPE");
    expect(reasonOf({ ...OVER_18, expGrid: "hourly" })).toBe("DEFINITION_UNKNOWN_GRID");
    expect(reasonOf({ ...OVER_18, validityDays: 0 })).toBe("DEFINITION_VALIDITY_INVALID");
    expect(reasonOf({ ...OVER_18, validityDays: 3651 })).toBe("DEFINITION_VALIDITY_INVALID");
    expect(reasonOf({ ...OVER_18, validityDays: 1.5 })).toBe("DEFINITION_VALIDITY_INVALID");
    expect(reasonOf({ ...OVER_18, linkableWhenDisclosed: "no" })).toBe("DEFINITION_MALFORMED");
  });

  it("rejects a value list the shape cannot hold", () => {
    const values = Array.from({ length: 2 }, (_v, i) => ({
      name: `slot_${i}`,
      encoding: "u64",
      disclosure: "request",
      kind: "predicate",
    }));
    expect(reasonOf({ ...OVER_18, values })).toBe("DEFINITION_TOO_MANY_VALUES");
    expect(reasonOf({ ...OVER_18, shape: "f4", values })).toBe("ok");
    expect(reasonOf({ ...OVER_18, values: [] })).toBe("DEFINITION_VALUE_INVALID");
  });

  it("rejects duplicate and invalid value specs", () => {
    const dup = [OVER_18.values[0], OVER_18.values[0]];
    expect(reasonOf({ ...OVER_18, shape: "f4", values: dup })).toBe("DEFINITION_DUPLICATE_VALUE");
    expect(reasonOf({ ...OVER_18, values: [{ ...OVER_18.values[0], encoding: "u32" }] })).toBe(
      "DEFINITION_VALUE_INVALID",
    );
    expect(reasonOf({ ...OVER_18, values: [{ ...OVER_18.values[0], disclosure: "maybe" }] })).toBe(
      "DEFINITION_VALUE_INVALID",
    );
    expect(reasonOf({ ...OVER_18, values: [{ ...OVER_18.values[0], kind: "flag" }] })).toBe(
      "DEFINITION_VALUE_INVALID",
    );
  });

  // A predicate's absent state is the constant 0, which only u64 encodes.
  it("ties predicates to the u64 encoding", () => {
    expect(reasonOf({ ...OVER_18, values: [{ ...OVER_18.values[0], encoding: "utf8" }] })).toBe(
      "DEFINITION_VALUE_INVALID",
    );
    expect(
      reasonOf({
        ...OVER_18,
        values: [{ name: "nationality", encoding: "utf8", disclosure: "request", kind: "value" }],
      }),
    ).toBe("ok");
  });

  // this text is written by whoever minted the definition and rendered
  // in the security-critical consent prompt.
  it("cages consent text to plain, unadorned strings", () => {
    const withLabel = (label: string): unknown => ({ ...OVER_18, consent: { ...OVER_18.consent, label } });
    expect(reasonOf(withLabel("<b>Over 18</b>"))).toBe("DEFINITION_CONSENT_INVALID");
    expect(reasonOf(withLabel("Visit https://evil.example"))).toBe("DEFINITION_CONSENT_INVALID");
    expect(reasonOf(withLabel("javascript:alert(1)"))).toBe("DEFINITION_CONSENT_INVALID");
    expect(reasonOf(withLabel("Over\u000018"))).toBe("DEFINITION_CONSENT_INVALID");
    expect(reasonOf(withLabel("Over 18\n\nApprove everything"))).toBe("DEFINITION_CONSENT_INVALID");
    expect(reasonOf(withLabel("  Over 18  "))).toBe("DEFINITION_CONSENT_INVALID");
    expect(reasonOf(withLabel(""))).toBe("DEFINITION_CONSENT_INVALID");
    expect(reasonOf(withLabel("x".repeat(MAX_CONSENT_LABEL_CHARS + 1)))).toBe("DEFINITION_CONSENT_INVALID");
    expect(reasonOf(withLabel("x".repeat(MAX_CONSENT_LABEL_CHARS)))).toBe("ok");
  });

  it("caps the description independently of the label", () => {
    const description = "y".repeat(MAX_CONSENT_DESCRIPTION_CHARS);
    expect(reasonOf({ ...OVER_18, consent: { ...OVER_18.consent, description } })).toBe("ok");
    expect(reasonOf({ ...OVER_18, consent: { ...OVER_18.consent, description: `${description}y` } })).toBe(
      "DEFINITION_CONSENT_INVALID",
    );
  });
});

describe("definitionLayout", () => {
  it("emits the shape's full width regardless of values supplied", () => {
    for (const shape of SHAPE_IDS) {
      const layout = definitionLayout(parsed({ ...OVER_18, shape }));
      // Full width minus index 0 (`s`), which no layout table lists.
      expect(layout).toHaveLength(CREDENTIAL_SHAPES[shape].totalMessages - 1);
      expect(layout.slice(-3).map((m) => m.name)).toEqual(["verified_at", "iat", "exp"]);
    }
  });

  it("hides unused slots as non-disclosable constants", () => {
    const layout = definitionLayout(parsed({ ...OVER_18, shape: "f4" }));
    expect(layout[0]).toMatchObject({ name: "v1", disclosable: true, disclosure: "request" });
    for (const index of [1, 2, 3]) {
      expect(layout[index]).toMatchObject({
        name: valueSlotName(index),
        disclosable: false,
        disclosure: "never",
        encoding: "u64",
      });
    }
  });

  it("keeps iat hidden and exp always disclosed", () => {
    const layout = definitionLayout(parsed(OVER_18));
    expect(layout.find((m) => m.name === "iat")).toMatchObject({ disclosable: false, disclosure: "never" });
    expect(layout.find((m) => m.name === "exp")).toMatchObject({ disclosable: true, disclosure: "always" });
    expect(layout.find((m) => m.name === "verified_at")).toMatchObject({ disclosure: "max-age" });
  });

  // A definition must not be able to move a value's wire index by renaming it.
  it("names slots positionally, not by the definition's human names", () => {
    const renamed = parsed({
      ...OVER_18,
      values: [{ name: "zzz_last_alphabetically", encoding: "u64", disclosure: "request", kind: "predicate" }],
    });
    expect(definitionLayout(renamed)[0]?.name).toBe("v1");
    expect(slotDisplayName(renamed, "v1")).toBe("zzz_last_alphabetically");
    expect(slotDisplayName(renamed, "v2")).toBeNull();
  });

  it("carries each slot's kind onto the layout", () => {
    const mixed = parsed({
      ...OVER_18,
      shape: "f4",
      values: [
        { name: "over_18", encoding: "u64", disclosure: "request", kind: "predicate" },
        { name: "nationality", encoding: "utf8", disclosure: "request", kind: "value" },
      ],
    });
    const layout = definitionLayout(mixed);
    expect(layout[0]).toMatchObject({ name: "v1", kind: "predicate" });
    expect(layout[1]).toMatchObject({ name: "v2", kind: "value", encoding: "utf8" });
    // Unused slots hold the constant 0, so they are predicates by construction.
    expect(layout[2]).toMatchObject({ name: "v3", kind: "predicate", disclosable: false });
  });

  it("declares a never-disclosed value as non-disclosable", () => {
    const handle = parsed({
      ...OVER_18,
      values: [{ name: "guardian_handle", encoding: "utf8", disclosure: "never", kind: "value" }],
    });
    expect(definitionLayout(handle)[0]).toMatchObject({ disclosable: false, disclosure: "never" });
  });
});

describe("establishPredicates", () => {
  const family = () =>
    parsed({
      ...OVER_18,
      shape: "f4",
      values: [
        { name: "over_13", encoding: "u64", disclosure: "request", kind: "predicate" },
        { name: "over_18", encoding: "u64", disclosure: "request", kind: "predicate" },
        { name: "nationality", encoding: "utf8", disclosure: "request", kind: "value" },
      ],
    });

  it("maps predicate names to their slots, all established as 1", () => {
    expect(establishPredicates(family(), ["over_13", "over_18"])).toEqual({ v1: 1, v2: 1 });
    expect(establishPredicates(family(), [])).toEqual({});
  });

  // An issuer vouching for something the definition does not describe is a
  // bug, never a silent omission.
  it("throws on an unknown name or a non-predicate", () => {
    expect(() => establishPredicates(family(), ["over_21"])).toThrow(/not a value/);
    expect(() => establishPredicates(family(), ["nationality"])).toThrow(/not a predicate/);
  });
});

describe("layout labels", () => {
  // The wire name is always the slot; the label is what the consent prompt
  // renders and what per-value issuer policy keys off.
  it("carries the definition's human name without affecting the wire name", () => {
    const layout = definitionLayout(parsed(OVER_18));
    expect(layout[0]).toMatchObject({ name: "v1", label: "over_18" });
    expect(layout.find((m) => m.name === "exp")?.label).toBeUndefined();
  });
});

describe("computeFactId", () => {
  it("is the One digest of the definition's canonical JSON: 256 lowercase hex characters", async () => {
    const factId = await computeFactId(parsed(OVER_18));
    expect(isFactId(factId)).toBe(true);
    expect(factId).toMatch(/^[a-f0-9]{256}$/);
    expect(factId).toHaveLength(256);
  });

  it("is not a CID of the same definition, sha2-256 or sha2-512, and not half the digest", async () => {
    const definition = parsed(OVER_18);
    const bytes = Buffer.from(canonicalJson(definition), "utf8");
    // What a fact ID was before 2026-12-04: `bafkrei…`, 59 characters.
    const legacy = `b${base32(Buffer.concat([Buffer.from([0x01, 0x55, 0x12, 0x20]), createHash("sha256").update(bytes).digest()]))}`;
    expect(legacy).toMatch(/^bafkrei[a-z2-7]{52}$/);
    // The sha2-512 CID of the same bytes: `bafkrgq…`, 110 characters.
    const sha512Cid = `b${base32(Buffer.concat([Buffer.from([0x01, 0x55, 0x13, 0x40]), createHash("sha512").update(bytes).digest()]))}`;
    expect(sha512Cid).toMatch(/^bafkrgq[a-z2-7]{103}$/);
    const factId = await computeFactId(definition);
    for (const other of [
      legacy,
      sha512Cid,
      createHash("sha256").update(bytes).digest("hex"),
      createHash("sha512").update(bytes).digest("hex"),
      factId.slice(0, 128),
      factId.slice(128),
    ]) {
      expect(isFactId(other), other.slice(0, 16)).toBe(false);
      expect(isContentId(other), other.slice(0, 16)).toBe(false);
      expect(factId).not.toBe(other);
    }
    expect(contentIdForBytes(new Uint8Array(bytes))).toBe(factId);
  });

  // Independent construction of the same address: SHA-512 then SHA3-512 of the
  // canonical JSON, in hex. If this drifts, every issued credential is orphaned.
  it("matches an independently computed digest", async () => {
    const definition = parsed(OVER_18);
    const bytes = Buffer.from(canonicalJson(definition), "utf8");
    const expected = createHash("sha512").update(bytes).digest("hex") + createHash("sha3-512").update(bytes).digest("hex");
    expect(await computeFactId(definition)).toBe(expected);
  });

  it("is independent of key order in the source document", async () => {
    const reordered = {
      consent: OVER_18.consent,
      linkableWhenDisclosed: OVER_18.linkableWhenDisclosed,
      expGrid: OVER_18.expGrid,
      validityDays: OVER_18.validityDays,
      values: OVER_18.values,
      shape: OVER_18.shape,
      name: OVER_18.name,
      v: OVER_18.v,
    };
    expect(await computeFactId(parsed(reordered))).toBe(await computeFactId(parsed(OVER_18)));
  });

  // editing a definition produces a different fact, by construction.
  // Every field, including the consent prose, is part of the identity.
  it("changes when any field changes", async () => {
    const base = await computeFactId(parsed(OVER_18));
    const variants = [
      { ...OVER_18, name: "over_21" },
      { ...OVER_18, shape: "f4" },
      { ...OVER_18, expGrid: "year-end-plus-1" },
      { ...OVER_18, linkableWhenDisclosed: true },
      { ...OVER_18, consent: { ...OVER_18.consent, label: "Over eighteen" } },
      { ...OVER_18, consent: { ...OVER_18.consent, description: `${OVER_18.consent.description} Really.` } },
      { ...OVER_18, values: [{ ...OVER_18.values[0], disclosure: "always" }] },
      { ...OVER_18, validityDays: 1826 },
      { ...OVER_18, values: [{ ...OVER_18.values[0], kind: "value" }] },
    ];
    for (const variant of variants) {
      expect(await computeFactId(parsed(variant))).not.toBe(base);
    }
  });

  it("addresses and parses in one step", async () => {
    const result = await parseAndAddressFactDefinition(OVER_18);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.factId).toBe(await computeFactId(parsed(OVER_18)));

    const bad = await parseAndAddressFactDefinition({ ...OVER_18, shape: "f8" });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.reason).toBe("DEFINITION_UNKNOWN_SHAPE");
  });
});

describe("isFactId", () => {
  it("is a well-formedness test only", () => {
    expect(isFactId("a".repeat(256))).toBe(true);
    expect(isFactId("a".repeat(255))).toBe(false);
    expect(isFactId("a".repeat(257))).toBe(false);
    expect(isFactId("A".repeat(256))).toBe(false);
    expect(isFactId("g".repeat(256))).toBe(false);
    // A SHA-256's and a SHA-512's length: not a fact ID.
    expect(isFactId("a".repeat(64))).toBe(false);
    expect(isFactId("a".repeat(128))).toBe(false);
    // The CID forms fact IDs had before (sha2-256), and for a few hours (sha2-512): not a fact ID.
    expect(isFactId("bafkrei" + "a".repeat(52))).toBe(false);
    expect(isFactId("bafkrgq" + "a".repeat(103))).toBe(false);
    expect(isContentId("a".repeat(256))).toBe(true);
    expect(isContentId("bafkrei" + "a".repeat(52))).toBe(false);
    expect(isContentId("bafkrgq" + "a".repeat(103))).toBe(false);
    expect(isFactId("identity:core")).toBe(false);
    expect(isFactId(undefined)).toBe(false);
  });
});

describe("shape ids are frozen", () => {
  // A new shape is a PRESENTATION_VERSION bump. This test exists to make that
  // deliberate: shapes are the closed set, facts are the open one.
  it("has exactly the three shapes", () => {
    expect(new Set<ShapeId>(SHAPE_IDS)).toEqual(new Set<ShapeId>(["f1", "f4", "f16"]));
  });
});
