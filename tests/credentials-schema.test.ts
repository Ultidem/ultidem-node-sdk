import { describe, expect, it } from "vitest";
import {
  computeFactId,
  parseFactDefinition,
} from "../src/credentials/definition.js";
import type { FactDefinition, FactId } from "../src/credentials/definition.js";
import {
  createTrustedSchemaResolver,
  createVerifiedSchemaResolver,
  identitySchema,
  schemaFromDefinition,
  schemaMessageCount,
  schemaShapeId,
} from "../src/credentials/schema.js";
import { CREDENTIAL_REGISTRY, IDENTITY_CREDENTIAL_TYPE } from "../src/credentials/registry.js";

const define = (overrides: Record<string, unknown> = {}): FactDefinition => {
  const result = parseFactDefinition({
    v: 1,
    name: "over_18",
    shape: "f1",
    values: [{ name: "over_18", encoding: "u64", disclosure: "request", kind: "predicate" }],
    expGrid: "year-end-plus-5",
    validityDays: 1825,
    consent: { label: "Over 18", description: "Confirms you are at least 18 years old." },
    ...overrides,
  });
  if (!result.ok) throw new Error(`bad fixture: ${result.reason}`);
  return result.definition;
};

const addressed = async (overrides: Record<string, unknown> = {}): Promise<readonly [FactId, FactDefinition]> => {
  const definition = define(overrides);
  return [await computeFactId(definition), definition] as const;
};

describe("identitySchema", () => {
  it("lifts identity:core out of the enumerated registry unchanged", () => {
    const schema = identitySchema();
    const entry = CREDENTIAL_REGISTRY[IDENTITY_CREDENTIAL_TYPE];
    expect(schema.id).toBe(IDENTITY_CREDENTIAL_TYPE);
    expect(schema.messages).toBe(entry?.messages);
    expect(schema.expGrid).toBe(entry?.expGrid);
    expect(schema.validitySeconds).toBe(entry?.defaultValiditySeconds);
  });

  // acceptance is the verifier's decision, defaulting to published
  // admissions and overridable. Baking it into the layout is what would make
  // the SDK a mandatory chokepoint.
  it("carries no acceptedIssuers", () => {
    expect("acceptedIssuers" in identitySchema()).toBe(false);
  });
});

describe("schemaFromDefinition", () => {
  it("turns validityDays into seconds and keeps the grid", () => {
    const schema = schemaFromDefinition("a".repeat(256), define());
    expect(schema.validitySeconds).toBe(1825 * 86_400);
    expect(schema.expGrid).toBe("year-end-plus-5");
    expect(schema.consent.label).toBe("Over 18");
    expect(schema.linkableWhenDisclosed).toBe(false);
  });

  it("defaults linkableWhenDisclosed to false rather than undefined", () => {
    expect(schemaFromDefinition("x", define()).linkableWhenDisclosed).toBe(false);
    expect(schemaFromDefinition("x", define({ linkableWhenDisclosed: true })).linkableWhenDisclosed).toBe(true);
  });

  // The id is passed in, not recomputed: a schema built from an unchecked
  // pair would reach the header binding, which is the one place it must match.
  it("takes the caller's id verbatim", () => {
    expect(schemaFromDefinition("bafkreitest", define()).id).toBe("bafkreitest");
  });
});

describe("createTrustedSchemaResolver", () => {
  it("resolves identity:core without being given it", async () => {
    const result = createTrustedSchemaResolver([await addressed()]);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.resolver.resolve(IDENTITY_CREDENTIAL_TYPE)?.id).toBe(IDENTITY_CREDENTIAL_TYPE);
    expect(result.resolver.factIds()).toHaveLength(1);
    expect(result.resolver.factIds()).not.toContain(IDENTITY_CREDENTIAL_TYPE);
  });

  it("resolves a fact by its id and nothing else", async () => {
    const [factId, definition] = await addressed();
    const result = createTrustedSchemaResolver([[factId, definition]]);
    if (!result.ok) throw new Error(result.reason);
    expect(result.resolver.resolve(factId)?.messages).toHaveLength(4);
    expect(result.resolver.resolve("b".repeat(256))).toBeNull();
    expect(result.resolver.resolve("age")).toBeNull();
  });

  it("rejects ids that are not well-formed fact IDs", async () => {
    const [, definition] = await addressed();
    const result = createTrustedSchemaResolver([["age", definition]]);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe("SCHEMA_ID_NOT_A_FACT");
  });

  it("rejects a duplicate id rather than letting the last one win", async () => {
    const [factId, definition] = await addressed();
    const result = createTrustedSchemaResolver([
      [factId, definition],
      [factId, define({ name: "over_21" })],
    ]);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe("SCHEMA_DUPLICATE_ID");
  });

  it("keeps two facts of the same shape distinct", async () => {
    const a = await addressed();
    const b = await addressed({ name: "over_21" });
    expect(a[0]).not.toBe(b[0]);
    const result = createTrustedSchemaResolver([a, b]);
    if (!result.ok) throw new Error(result.reason);
    expect(result.resolver.resolve(a[0])?.consent.label).toBe("Over 18");
    expect(result.resolver.factIds()).toHaveLength(2);
  });
});

describe("schema width", () => {
  it("counts s, which no layout table lists", async () => {
    const [factId, definition] = await addressed();
    expect(schemaMessageCount(schemaFromDefinition(factId, definition))).toBe(5);
  });

  // Equal widths give equal proof lengths for equal disclosure counts.
  it("reports the shape bucket a width lands in", async () => {
    for (const [shape, total] of [
      ["f1", 5],
      ["f4", 8],
      ["f16", 20],
    ] as const) {
      const [factId, definition] = await addressed({
        shape,
        values: [{ name: "over_18", encoding: "u64", disclosure: "request", kind: "predicate" }],
      });
      const schema = schemaFromDefinition(factId, definition);
      expect(schemaMessageCount(schema)).toBe(total);
      expect(schemaShapeId(schema)).toBe(shape);
    }
  });

  // identity:core is in EVERY presentation, so it is the largest crowd in the
  // system. f1 sharing its width means a one-value fact proof is
  // indistinguishable in length from the one proof everybody sends.
  it("puts identity:core and f1 in the same width bucket", () => {
    const schema = identitySchema();
    expect(schemaMessageCount(schema)).toBe(5);
    expect(schemaShapeId(schema)).toBe("f1");
  });
});

it("authenticates every advertised definition before exposing a resolver", async () => {
  const pair = await addressed();
  const [id, definition] = pair;
  const other = await addressed({ name: "over_21" });
  for (const changed of [other[1], { ...definition, name: "adult" },
    { ...definition, values: [{ ...definition.values[0], disclosure: "never" }] }]) {
    expect(await createVerifiedSchemaResolver([[id, changed]])).toMatchObject({ ok: false, reason: "SCHEMA_ID_MISMATCH" });
  }
  expect((await createVerifiedSchemaResolver([[id, {}]])).ok).toBe(false);
  expect(await createVerifiedSchemaResolver([pair, pair])).toMatchObject({ reason: "SCHEMA_DUPLICATE_ID" });
  const built = await createVerifiedSchemaResolver([pair, other]);
  expect(built.ok).toBe(true);
  if (built.ok) expect(Object.isFrozen(built.resolver.resolve(id)!.consent)).toBe(true);
});
