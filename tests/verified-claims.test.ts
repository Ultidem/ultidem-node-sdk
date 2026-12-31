/**
 * A relying party reading `verified_claims`. These are the mistakes the reader
 * exists to prevent: accepting weaker evidence than was asked for, reading a
 * missing age threshold as "under", tripping over the one-object / list-of-
 * objects shapes, and trusting an object that states no level.
 */
import { describe, expect, it } from "vitest";

import { parseVerifiedClaims, readVerifiedClaims } from "../src/identity/index.js";

const DOCUMENT = "https://ultidem.com/trust-framework/document/v1";
const PRINTED = "https://ultidem.com/trust-framework/printed-document/v1";
const ESTIMATE = "https://ultidem.com/trust-framework/age-estimate/v1";

const set = (framework: string, level: string, claims: Record<string, unknown>) => ({
  verification: { trust_framework: framework, assurance_level: level },
  claims,
});

const passport = set(DOCUMENT, "substantial", {
  given_name: "GIVEN",
  family_name: "FAMILY",
  birthdate: "1990-04-15",
  nationalities: ["DEU"],
  age_over_18: true,
});

describe("readVerifiedClaims", () => {
  it("reads one object, from the member or from the whole claims set", () => {
    for (const source of [passport, { sub: "nym_x", verified_claims: passport }]) {
      const reading = readVerifiedClaims(source);
      expect(reading.givenName).toBe("GIVEN");
      expect(reading.familyName).toBe("FAMILY");
      expect(reading.birthdate).toBe("1990-04-15");
      expect(reading.nationalities).toEqual(["DEU"]);
      expect(reading.isOver(18)).toBe(true);
      expect(reading.weakestLevel).toBe("substantial");
      expect(reading.accepted).toHaveLength(1);
    }
  });

  it("reads a list of objects, and merges what each carries", () => {
    const reading = readVerifiedClaims([
      set(DOCUMENT, "high", { given_name: "Given", family_name: "Family" }),
      set(DOCUMENT, "substantial", { nationalities: ["FRA", "deu"], age_over_21: true }),
    ]);
    expect(reading.givenName).toBe("Given");
    expect(reading.nationalities).toEqual(["DEU", "FRA"]);
    expect(reading.isNational("fra")).toBe(true);
    expect(reading.isNational("USA")).toBe(false);
    expect(reading.isOver(21)).toBe(true);
    expect(reading.weakestLevel).toBe("substantial");
  });

  it("over 21 is over 18; a missing threshold is not proven, and is never 'under'", () => {
    const over21 = readVerifiedClaims(set(DOCUMENT, "substantial", { age_over_21: true }));
    expect([13, 16, 18, 21].map((y) => over21.isOver(y))).toEqual([true, true, true, true]);
    expect(over21.isOver(25)).toBe(false);

    const over16 = readVerifiedClaims(set(DOCUMENT, "substantial", { age_over_16: true }));
    expect(over16.isOver(16)).toBe(true);
    expect(over16.isOver(18)).toBe(false);

    // Nothing but `true` is a proof.
    for (const value of [false, 1, "true", null, {}]) {
      expect(readVerifiedClaims(set(DOCUMENT, "substantial", { age_over_18: value })).isOver(18)).toBe(false);
    }
    expect(readVerifiedClaims(set(DOCUMENT, "substantial", { age_over_18: true })).isOver(Number.NaN)).toBe(false);
  });

  it("does not accept weaker evidence than was asked for", () => {
    const estimate = set(ESTIMATE, "low", { age_over_18: true });
    const printed = set(PRINTED, "low", { given_name: "PRINTED", family_name: "SPECIMEN", birthdate: "1990-04-15" });

    // Default minimum is substantial: a face estimate and a printed license are ignored.
    const strict = readVerifiedClaims([estimate, printed]);
    expect(strict.isOver(18)).toBe(false);
    expect(strict.givenName).toBeNull();
    expect(strict.accepted).toHaveLength(0);
    expect(strict.ignored).toHaveLength(2);
    expect(strict.weakestLevel).toBeNull();

    // An app that said it accepts low gets them.
    const soft = readVerifiedClaims([estimate, printed], { minimum: "low" });
    expect(soft.isOver(18)).toBe(true);
    expect(soft.givenName).toBe("PRINTED");
    expect(soft.weakestLevel).toBe("low");

    // And one that needs high does not take substantial.
    expect(readVerifiedClaims(passport, { minimum: "high" }).isOver(18)).toBe(false);
    expect(readVerifiedClaims(set(DOCUMENT, "high", { age_over_18: true }), { minimum: "high" }).isOver(18)).toBe(true);
  });

  it("prefers the strongest evidence for a value two objects both carry", () => {
    const reading = readVerifiedClaims(
      [set(PRINTED, "low", { given_name: "PRINTED", birthdate: "1991-01-01" }), set(DOCUMENT, "high", { given_name: "VERIFIED" })],
      { minimum: "low" },
    );
    expect(reading.givenName).toBe("VERIFIED");
    // Only the weaker object has a birth date, so that is the one there is.
    expect(reading.birthdate).toBe("1991-01-01");
    expect(reading.weakestLevel).toBe("low");
  });

  it("can be held to named trust frameworks", () => {
    const reading = readVerifiedClaims([passport, set("https://elsewhere.example/tf", "high", { age_over_21: true })], {
      trustFrameworks: [DOCUMENT],
    });
    expect(reading.isOver(18)).toBe(true);
    expect(reading.isOver(21)).toBe(false);
    expect(reading.ignored).toHaveLength(1);
  });

  it("an object that states no framework or no recognised level is not evidence", () => {
    for (const bad of [
      { claims: { age_over_18: true } },
      { verification: { trust_framework: DOCUMENT }, claims: { age_over_18: true } },
      { verification: { trust_framework: DOCUMENT, assurance_level: "none" }, claims: { age_over_18: true } },
      { verification: { trust_framework: DOCUMENT, assurance_level: "very high" }, claims: { age_over_18: true } },
      { verification: { assurance_level: "high" }, claims: { age_over_18: true } },
      { verification: { trust_framework: DOCUMENT, assurance_level: "high" } },
      "verified",
      42,
      [passport],
    ]) {
      expect(parseVerifiedClaims([bad])).toEqual([]);
      expect(readVerifiedClaims([bad], { minimum: "low" }).isOver(18)).toBe(false);
    }
  });

  it("nothing released reads as nothing proven, without throwing", () => {
    for (const nothing of [undefined, null, {}, [], { sub: "nym_x" }, { verified_claims: null }, "", 0]) {
      const reading = readVerifiedClaims(nothing);
      expect(reading.accepted).toEqual([]);
      expect(reading.isOver(13)).toBe(false);
      expect(reading.givenName).toBeNull();
      expect(reading.nationalities).toEqual([]);
      expect(reading.weakestLevel).toBeNull();
    }
  });

  it("drops values that are not what they should be, and keeps the rest of the object", () => {
    const reading = readVerifiedClaims(
      set(DOCUMENT, "substantial", {
        given_name: 42,
        family_name: "",
        birthdate: "1990-02-30",
        nationalities: ["DEU", 7, "GERMANY", "fr", null],
        age_over_18: true,
        age_over_abc: true,
      }),
    );
    expect(reading.givenName).toBeNull();
    expect(reading.familyName).toBeNull();
    expect(reading.birthdate).toBeNull();
    expect(reading.nationalities).toEqual(["DEU", "FR"]);
    expect(reading.isOver(18)).toBe(true);
    for (const birthdate of ["1990", "1990-04-15T00:00:00Z", "15/04/1990"]) {
      expect(readVerifiedClaims(set(DOCUMENT, "substantial", { birthdate })).birthdate).toBeNull();
    }
  });

  it("an accepted object that carries nothing does not set the level", () => {
    const reading = readVerifiedClaims([set(DOCUMENT, "high", { age_over_18: true }), set(PRINTED, "low", {})], { minimum: "low" });
    expect(reading.weakestLevel).toBe("high");
  });
});
