/**
 * Assurance downgrade through the readers a relying party calls after
 * verification: `readVerifiedClaims` (OIDC) and `factAssuranceLevel` /
 * `assuranceLevel` (direct presentations).
 *
 * The existing suites cover the level tables and the default minimum. These
 * are the ways a caller's own option, or a value of the wrong type, could
 * turn "substantial or better" into "anything".
 */
import { describe, expect, it } from "vitest";
import { readVerifiedClaims } from "../src/identity/index.js";
import type { ReadVerifiedClaimsOptions } from "../src/identity/index.js";
import {
  ASSURANCE_BIT,
  ASSURANCE_FACT,
  ASSURANCE_ISSUER,
  assuranceLevel,
  factAssuranceLevel,
  hasReservedBits,
  meetsAssuranceLevel,
  type AssuranceBitName,
} from "../src/mrtd/index.js";

const DOCUMENT = "https://ultidem.com/trust-framework/document/v1";
const ESTIMATE = "https://ultidem.com/trust-framework/age-estimate/v1";

const set = (framework: unknown, level: unknown, claims: Record<string, unknown>): Record<string, unknown> => ({
  verification: { trust_framework: framework, assurance_level: level },
  claims,
});

const lowOnly = set(ESTIMATE, "low", { age_over_18: true });
const high = set(DOCUMENT, "high", { age_over_18: true });

describe("readVerifiedClaims: the minimum cannot be talked down", () => {
  it("accepts nothing when `minimum` is not one of the three levels", () => {
    // A JavaScript caller, or a config value, can put anything here. An
    // unknown minimum must not fall through to "accept everything".
    for (const minimum of ["none", "LOW", "Low", " low", "", "constructor", "__proto__", "toString", 0, 1, true, {}, ["high", "low"]]) {
      const options = { minimum } as unknown as ReadVerifiedClaimsOptions;
      expect(readVerifiedClaims(lowOnly, options).isOver(18), String(minimum)).toBe(false);
      expect(readVerifiedClaims(high, options).isOver(18), String(minimum)).toBe(false);
    }
  });

  it("keeps the substantial default when `minimum` is absent, undefined or null", () => {
    for (const options of [undefined, {}, { minimum: undefined }, { minimum: null }]) {
      const reading = readVerifiedClaims([lowOnly, high], options as ReadVerifiedClaimsOptions | undefined);
      expect(reading.accepted).toHaveLength(1);
      expect(reading.weakestLevel).toBe("high");
      expect(readVerifiedClaims(lowOnly, options as ReadVerifiedClaimsOptions | undefined).isOver(18)).toBe(false);
    }
  });

  it("does not read a level that is spelled, typed or nested differently", () => {
    for (const level of ["HIGH", "High", " high", "high ", "substantial+", "very_high", ["high"], { level: "high" }, 3, true, null, undefined, "__proto__"]) {
      const reading = readVerifiedClaims(set(DOCUMENT, level, { age_over_18: true }), { minimum: "low" });
      expect(reading.isOver(18), String(level)).toBe(false);
      expect(reading.accepted).toHaveLength(0);
    }
  });

  it("does not let a low object borrow a stronger object's level", () => {
    // Two objects in one response: the claim comes from the low one, and a
    // high one is present with nothing in it.
    const reading = readVerifiedClaims([lowOnly, set(DOCUMENT, "high", {})]);
    expect(reading.isOver(18)).toBe(false);
    expect(reading.weakestLevel).toBeNull();
    // With low accepted, the level reported is the low one's, not the empty high.
    expect(readVerifiedClaims([lowOnly, set(DOCUMENT, "high", {})], { minimum: "low" }).weakestLevel).toBe("low");
  });

  it("ignores a level or claims placed outside the object that states them", () => {
    const shapes: unknown[] = [
      // The level beside the object rather than in its verification.
      { ...set(DOCUMENT, "low", { age_over_18: true }), assurance_level: "high" },
      // Claims beside `verified_claims` at the top of an ID token.
      { age_over_18: true, verified_claims: set(DOCUMENT, "high", {}) },
      // A verification with no claims, claims as an array, claims as a string.
      { verification: { trust_framework: DOCUMENT, assurance_level: "high" } },
      { verification: { trust_framework: DOCUMENT, assurance_level: "high" }, claims: [{ age_over_18: true }] },
      { verification: { trust_framework: DOCUMENT, assurance_level: "high" }, claims: "age_over_18" },
      // No trust framework.
      set(undefined, "high", { age_over_18: true }),
      set("", "high", { age_over_18: true }),
      // A wrapper that carries both members reads as one (malformed) object.
      { verified_claims: high, verification: {} },
    ];
    for (const shape of shapes) {
      expect(readVerifiedClaims(shape).isOver(18), JSON.stringify(shape)).toBe(false);
    }
  });

  it("answers isOver only for a finite number of years", () => {
    const reading = readVerifiedClaims(high);
    expect(reading.isOver(18)).toBe(true);
    for (const years of [Number.NaN, Number.POSITIVE_INFINITY, undefined, null, "18", [18], {}]) {
      expect(reading.isOver(years as number), String(years)).toBe(false);
    }
    expect(reading.isOver(19)).toBe(false);
  });

  it("with an empty framework list accepts nothing", () => {
    expect(readVerifiedClaims(high, { trustFrameworks: [] }).isOver(18)).toBe(false);
    expect(readVerifiedClaims(high, { trustFrameworks: [ESTIMATE] }).isOver(18)).toBe(false);
    expect(readVerifiedClaims(high, { trustFrameworks: [DOCUMENT] }).isOver(18)).toBe(true);
  });
});

describe("factAssuranceLevel and assuranceLevel: values of the wrong shape", () => {
  const bit = (name: AssuranceBitName): number => 2 ** ASSURANCE_BIT[name];
  const HIGH = (
    ["EVIDENCE_CHIP", "PASSIVE_AUTH", "TRUST_ANCHOR_PKD", "DS_VALID_AT_SIGNING", "DOC_NOT_EXPIRED", "CHIP_AUTH_ACTIVE", "HOLDER_FACE_MATCH", "HOLDER_LIVENESS"] as const
  ).reduce((value, name) => value + bit(name), 0);

  it("the fixture reads high, so the refusals below are the malformation", () => {
    expect(assuranceLevel(HIGH)).toBe("high");
    expect(factAssuranceLevel({ factName: ASSURANCE_FACT.AGE, issuer: ASSURANCE_ISSUER.DOCUMENT, assurance: HIGH })).toBe("high");
  });

  it("reads an assurance value that is not a non-negative integer as none", () => {
    for (const assurance of [String(HIGH), -1, HIGH + 0.5, Number.NaN, Number.POSITIVE_INFINITY, [HIGH], true, {}, undefined]) {
      const level = factAssuranceLevel({
        factName: ASSURANCE_FACT.AGE,
        issuer: ASSURANCE_ISSUER.DOCUMENT,
        assurance: assurance as number,
      });
      expect(level, String(assurance)).toBe("none");
    }
  });

  it("matches fact and issuer names exactly", () => {
    for (const [factName, issuer] of [
      ["AGE", ASSURANCE_ISSUER.DOCUMENT],
      ["age ", ASSURANCE_ISSUER.DOCUMENT],
      ["age\n", ASSURANCE_ISSUER.DOCUMENT],
      ["citizen_us\n", ASSURANCE_ISSUER.DOCUMENT],
      ["citizen_USA", ASSURANCE_ISSUER.DOCUMENT],
      ["citizen_", ASSURANCE_ISSUER.DOCUMENT],
      [ASSURANCE_FACT.AGE, "Ultidem-Document"],
      [ASSURANCE_FACT.AGE, `${ASSURANCE_ISSUER.DOCUMENT} `],
      [ASSURANCE_FACT.AGE, "__proto__"],
      ["__proto__", "constructor"],
      ["constructor", ASSURANCE_ISSUER.DOCUMENT],
    ] as const) {
      expect(factAssuranceLevel({ factName, issuer, assurance: HIGH }), `${JSON.stringify(factName)} / ${issuer}`).toBe("none");
    }
  });

  it("never reads the low issuer's facts above low, and never the strong fact under it", () => {
    for (const factName of [ASSURANCE_FACT.AGE_LOW, ASSURANCE_FACT.DOCUMENT_IDENTITY_LOW]) {
      const level = factAssuranceLevel({ factName, issuer: ASSURANCE_ISSUER.DOCUMENT_LOW, assurance: HIGH });
      expect(meetsAssuranceLevel(level, "substantial"), factName).toBe(false);
    }
    expect(factAssuranceLevel({ factName: ASSURANCE_FACT.AGE, issuer: ASSURANCE_ISSUER.DOCUMENT_LOW, assurance: HIGH })).toBe("none");
    expect(factAssuranceLevel({ factName: ASSURANCE_FACT.AGE_LOW, issuer: ASSURANCE_ISSUER.DOCUMENT, assurance: HIGH })).toBe("none");
    expect(factAssuranceLevel({ factName: ASSURANCE_FACT.AGE_ESTIMATE, issuer: ASSURANCE_ISSUER.DOCUMENT, assurance: HIGH })).toBe("none");
  });

  it("does not let bits above 2^31 change a level or hide from hasReservedBits", () => {
    // JavaScript bitwise operators see only the low 32 bits. A value with
    // high-order bits set must read as its low bits do, be reported as
    // carrying reserved bits, and not turn a weak reading into a strong one.
    const weak = bit("EVIDENCE_CHIP") + bit("PASSIVE_AUTH");
    expect(assuranceLevel(weak)).toBe("low");
    for (const extra of [2 ** 31, 2 ** 32, 2 ** 40, 2 ** 52]) {
      expect(assuranceLevel(weak + extra), String(extra)).toBe("low");
      expect(assuranceLevel(HIGH + extra), String(extra)).toBe("high");
      expect(assuranceLevel(extra), String(extra)).toBe("none");
      expect(hasReservedBits(weak + extra), String(extra)).toBe(true);
    }
  });
});
