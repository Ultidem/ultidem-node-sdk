import { describe, expect, it } from "vitest";
import {
  CREDENTIAL_REGISTRY,
  IDENTITY_ACCEPTED_EXP_GRIDS,
  IDENTITY_CREDENTIAL_TYPE,
  IDENTITY_DEFAULT_EXP,
  ISO_3166_1_ALPHA_2,
  ISO_3166_1_COUNTRY_NAMES,
  countryName,
  requestableMessages,
} from "../src/credentials/registry.js";

// Fact definitions have separate layout tests.
describe("registry", () => {
  it("holds exactly one enumerated credential", () => {
    expect(Object.keys(CREDENTIAL_REGISTRY)).toEqual([IDENTITY_CREDENTIAL_TYPE]);
    expect(Object.isFrozen(CREDENTIAL_REGISTRY)).toBe(true);
  });

  it("pins the identity:core layout", () => {
    const entry = CREDENTIAL_REGISTRY[IDENTITY_CREDENTIAL_TYPE];
    // Index positions are frozen: moving one invalidates every credential
    // ever issued, since the layout is what the signature covers.
    expect(entry.messages.map((m) => m.name)).toEqual(["sidc", "iat", "exp", "assurance"]);
    // One day on the daily grid (24-48 h): a removed device stops signing in
    // within two days. The pre-2026-12-09 pair stays exported for issuers.
    expect(entry.expGrid).toBe("daily");
    expect(entry.defaultValiditySeconds).toBe(86_400);
    expect(IDENTITY_DEFAULT_EXP).toEqual({ expGrid: "weekly-sunday", validitySeconds: 7 * 86_400 });
    expect(IDENTITY_ACCEPTED_EXP_GRIDS).toEqual(["daily"]);
    expect(Object.isFrozen(entry.messages)).toBe(true);
  });

  it("discloses identity `assurance` ALWAYS", () => {
    // An RP that cannot tell "no assurance bits" from "assurance withheld"
    // cannot gate step-up on it at all.
    const assurance = CREDENTIAL_REGISTRY[IDENTITY_CREDENTIAL_TYPE].messages.find((m) => m.name === "assurance");
    expect(assurance?.disclosure).toBe("always");
    expect(assurance?.disclosable).toBe(true);
  });

  it("never lets sidc or iat be disclosed; exp is always disclosed", () => {
    for (const m of CREDENTIAL_REGISTRY[IDENTITY_CREDENTIAL_TYPE].messages) {
      if (m.name === "sidc" || m.name === "iat") {
        expect(m.disclosable, m.name).toBe(false);
        expect(m.disclosure, m.name).toBe("never");
      }
      if (m.name === "exp") expect(m.disclosure).toBe("always");
    }
  });

  // identity:core is mandatory in every presentation and discloses nothing a
  // request can choose, so it has no requestable messages at all.
  it("exposes no requestable message on identity:core", () => {
    expect(requestableMessages(CREDENTIAL_REGISTRY[IDENTITY_CREDENTIAL_TYPE])).toEqual([]);
  });

  // The ISO tables no longer generate 498 registry entries. They are
  // reference data for MINTING citizenship and residency definitions, and a
  // definition's consent label is the only place a country name now appears.
  it("keeps the ISO 3166-1 tables frozen, complete and alphabetical", () => {
    expect(ISO_3166_1_ALPHA_2.length).toBe(249);
    expect([...ISO_3166_1_ALPHA_2].sort()).toEqual([...ISO_3166_1_ALPHA_2]);
    expect(Object.keys(ISO_3166_1_COUNTRY_NAMES)).toEqual([...ISO_3166_1_ALPHA_2]);
    expect(Object.isFrozen(ISO_3166_1_COUNTRY_NAMES)).toBe(true);
    for (const code of ISO_3166_1_ALPHA_2) {
      const name = ISO_3166_1_COUNTRY_NAMES[code] as string;
      expect(name, code).toBeTruthy();
      // A bare alpha-2 is not something a user can consent to — "(BQ)" names
      // nothing — so every code must carry a real name.
      expect(name, code).not.toBe(code);
    }
    expect(ISO_3166_1_COUNTRY_NAMES.BQ).toBe("Bonaire, Sint Eustatius and Saba");
    expect(countryName("ZW")).toBe("Zimbabwe");
    expect(countryName("ZZ")).toBe("ZZ");
  });
});
