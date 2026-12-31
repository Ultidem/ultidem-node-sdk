import { describe, expect, it } from "vitest";
import {
  ASSURANCE_BIT,
  ASSURANCE_BIT_DESCRIPTIONS,
  ASSURANCE_FACT,
  ASSURANCE_ISSUER,
  ASSURANCE_LEVEL_ORDER,
  factAssuranceLevel,
  meetsAssuranceLevel,
  ASSURANCE_HIGHEST_BIT,
  ASSURANCE_LEVEL_SUMMARIES,
  assuranceBitNames,
  assuranceLevel,
  hasAssuranceBit,
  hasReservedBits,
  holderBindingIsAttestedOnly,
  type AssuranceBitName,
} from "../src/mrtd/index.js";

/**
 * The bitfield, read the way every consumer reads it.
 *
 * This is the one value a relying party acts on and a holder is shown, so the
 * cases that matter are the ones where a generous reading would be wrong:
 * `high` without a holder binding, `high` resting entirely on one device
 * attestation, and a bitfield from a newer issuer.
 */

const bit = (name: AssuranceBitName): number => 2 ** ASSURANCE_BIT[name];
const bits = (...names: AssuranceBitName[]): number =>
  names.reduce((value, name) => value | bit(name), 0);

/** Everything `substantial` needs, with the server-verified anti-clone check. */
const SUBSTANTIAL = bits(
  "EVIDENCE_CHIP",
  "PASSIVE_AUTH",
  "TRUST_ANCHOR_PKD",
  "DS_VALID_AT_SIGNING",
  "DOC_NOT_EXPIRED",
  "CHIP_AUTH_ACTIVE",
);

describe("assuranceLevel", () => {
  it("is none without a chip read that passed", () => {
    expect(assuranceLevel(0)).toBe("none");
    expect(assuranceLevel(bit("EVIDENCE_CHIP"))).toBe("none");
    // Every other bit set, and the one that says the signature verified is not.
    expect(assuranceLevel(SUBSTANTIAL & ~bit("PASSIVE_AUTH"))).toBe("none");
  });

  it("checks every combination of chip requirements and binding sources", () => {
    const common = SUBSTANTIAL & ~bit("CHIP_AUTH_ACTIVE");
    for (const base of [common, ...assuranceBitNames(common).map((name) => common & ~bit(name))]) {
      for (const anti of [0, bit("CHIP_AUTH_ACTIVE"), bit("CHIP_AUTH_DEVICE_ATTESTED"), bits("CHIP_AUTH_ACTIVE", "CHIP_AUTH_DEVICE_ATTESTED")]) {
        for (const face of [0, bit("HOLDER_FACE_MATCH"), bit("HOLDER_FACE_MATCH_ATTESTED"), bits("HOLDER_FACE_MATCH", "HOLDER_FACE_MATCH_ATTESTED")]) {
          for (const live of [0, bit("HOLDER_LIVENESS"), bit("HOLDER_LIVENESS_ATTESTED"), bits("HOLDER_LIVENESS", "HOLDER_LIVENESS_ATTESTED")]) {
            const value = base | anti | face | live;
            const expected = !hasAssuranceBit(base, "EVIDENCE_CHIP") || !hasAssuranceBit(base, "PASSIVE_AUTH")
              ? "none"
              : base !== common || (!anti && !(face && live)) ? "low"
              : hasAssuranceBit(anti, "CHIP_AUTH_ACTIVE") && face && live ? "high" : "substantial";
            expect(assuranceLevel(value), assuranceBitNames(value).join(", ")).toBe(expected);
          }
        }
      }
    }
  });

  it("is low without trust or either binding", () => {
    expect(assuranceLevel(bits("EVIDENCE_CHIP", "PASSIVE_AUTH"))).toBe("low");
    // Anchored and in date, but nothing proved the chip was not a copy.
    expect(assuranceLevel(SUBSTANTIAL & ~bit("CHIP_AUTH_ACTIVE"))).toBe("low");
  });

  it("accepts either form of the anti-clone check for substantial", () => {
    expect(assuranceLevel(SUBSTANTIAL)).toBe("substantial");
    const deviceAttested =
      (SUBSTANTIAL & ~bit("CHIP_AUTH_ACTIVE")) | bit("CHIP_AUTH_DEVICE_ATTESTED");
    expect(assuranceLevel(deviceAttested)).toBe("substantial");
  });

  it("does not reach high without the holder bound to the document", () => {
    expect(assuranceLevel(SUBSTANTIAL)).toBe("substantial");
    // A face match with no liveness is a photograph held up to a camera.
    expect(assuranceLevel(SUBSTANTIAL | bit("HOLDER_FACE_MATCH_ATTESTED"))).toBe("substantial");
    expect(assuranceLevel(SUBSTANTIAL | bit("HOLDER_LIVENESS_ATTESTED"))).toBe("substantial");
  });

  it("accepts either form of the holder binding for high", () => {
    const issuerVerified = SUBSTANTIAL | bits("HOLDER_FACE_MATCH", "HOLDER_LIVENESS");
    const attested = SUBSTANTIAL | bits("HOLDER_FACE_MATCH_ATTESTED", "HOLDER_LIVENESS_ATTESTED");
    expect(assuranceLevel(issuerVerified)).toBe("high");
    expect(assuranceLevel(attested)).toBe("high");
    // Mixed is fine too: the issuer checked one half, the device the other.
    expect(assuranceLevel(SUBSTANTIAL | bits("HOLDER_FACE_MATCH", "HOLDER_LIVENESS_ATTESTED"))).toBe("high");
  });

  it("refuses high when the whole claim rests on one device attestation", () => {
    // Anti-clone device-attested AND holder binding device-attested: one
    // compromised device carries everything, so the policy keeps bit 5
    // required underneath.
    const allAttested =
      (SUBSTANTIAL & ~bit("CHIP_AUTH_ACTIVE")) |
      bits("CHIP_AUTH_DEVICE_ATTESTED", "HOLDER_FACE_MATCH_ATTESTED", "HOLDER_LIVENESS_ATTESTED");
    expect(assuranceLevel(allAttested)).toBe("substantial");
  });
});

describe("holderBindingIsAttestedOnly", () => {
  it.each([false, true])("classifies both sources with device face match=%s", deviceFace => {
    for (const deviceLive of [false, true]) {
      const value = SUBSTANTIAL | bits(deviceFace ? "HOLDER_FACE_MATCH_ATTESTED" : "HOLDER_FACE_MATCH",
        deviceLive ? "HOLDER_LIVENESS_ATTESTED" : "HOLDER_LIVENESS");
      expect(assuranceLevel(value)).toBe("high");
      expect(holderBindingIsAttestedOnly(value)).toBe(deviceFace || deviceLive);
    }
  });

  it("answers the question the level cannot", () => {
    // Both forms reach `high`, so a relying party with a real policy has to be
    // able to tell them apart.
    expect(holderBindingIsAttestedOnly(SUBSTANTIAL)).toBeNull();
    expect(
      holderBindingIsAttestedOnly(SUBSTANTIAL | bits("HOLDER_FACE_MATCH", "HOLDER_LIVENESS")),
    ).toBe(false);
    expect(
      holderBindingIsAttestedOnly(
        SUBSTANTIAL | bits("HOLDER_FACE_MATCH_ATTESTED", "HOLDER_LIVENESS_ATTESTED"),
      ),
    ).toBe(true);
  });
});

describe("the bit table itself", () => {
  it("assigns every bit a distinct position and a sentence", () => {
    const positions = Object.values(ASSURANCE_BIT);
    expect(new Set(positions).size).toBe(positions.length);
    for (const name of Object.keys(ASSURANCE_BIT) as AssuranceBitName[]) {
      expect(ASSURANCE_BIT_DESCRIPTIONS[name]).toBeTruthy();
    }
    for (const level of Object.keys(ASSURANCE_LEVEL_SUMMARIES)) {
      expect(ASSURANCE_LEVEL_SUMMARIES[level as keyof typeof ASSURANCE_LEVEL_SUMMARIES]).toBeTruthy();
    }
  });

  it("keeps HIGHEST_BIT in step with the table", () => {
    expect(ASSURANCE_HIGHEST_BIT).toBe(Math.max(...Object.values(ASSURANCE_BIT)));
    expect(hasReservedBits(2 ** ASSURANCE_HIGHEST_BIT)).toBe(false);
    expect(hasReservedBits(2 ** (ASSURANCE_HIGHEST_BIT + 1))).toBe(true);
  });

  it("lists set bits in bit order", () => {
    expect(assuranceBitNames(SUBSTANTIAL)).toEqual([
      "EVIDENCE_CHIP",
      "PASSIVE_AUTH",
      "TRUST_ANCHOR_PKD",
      "DS_VALID_AT_SIGNING",
      "CHIP_AUTH_ACTIVE",
      "DOC_NOT_EXPIRED",
    ]);
  });

  it("never lets an unknown future bit change a level", () => {
    // Append-only: a reader that refused here would break every holder
    // the day a new check ships.
    const future = SUBSTANTIAL | 2 ** 30;
    expect(assuranceLevel(future)).toBe("substantial");
    expect(hasReservedBits(future)).toBe(true);
    expect(hasAssuranceBit(future, "PASSIVE_AUTH")).toBe(true);
  });
});

describe("the mobile driving licence branch", () => {
  const bit = (name: AssuranceBitName): number => 2 ** ASSURANCE_BIT[name];
  const MDL_SUBSTANTIAL =
    bit("EVIDENCE_MDL") |
    bit("MDL_ISSUER_SIGNED") |
    bit("MDL_TRUST_ANCHOR") |
    bit("MDL_DEVICE_BOUND") |
    bit("DS_VALID_AT_SIGNING") |
    bit("DOC_NOT_EXPIRED");

  it("does not call an mDL `none` for lacking the chip bits", () => {
    // The branch is taken FIRST for exactly this reason: an mDL sets none of
    // bits 0–5, so falling through to the chip test would report every genuine
    // license as having established nothing.
    expect(hasAssuranceBit(MDL_SUBSTANTIAL, "EVIDENCE_CHIP")).toBe(false);
    expect(hasAssuranceBit(MDL_SUBSTANTIAL, "PASSIVE_AUTH")).toBe(false);
    expect(assuranceLevel(MDL_SUBSTANTIAL)).not.toBe("none");
  });

  it.each([
    "MDL_ISSUER_SIGNED",
    "MDL_TRUST_ANCHOR",
    "MDL_DEVICE_BOUND",
    "DS_VALID_AT_SIGNING",
    "DOC_NOT_EXPIRED",
  ] as const)("drops to low without %s", (name) => {
    expect(assuranceLevel(MDL_SUBSTANTIAL & ~bit(name))).toBe("low");
  });

  it("reaches high on the verified conjunction alone, with no face match", () => {
    // The issuing authority proofed the holder at provisioning and the wallet
    // gates presentation; a face match of ours adds a fact, not a level.
    expect(assuranceLevel(MDL_SUBSTANTIAL)).toBe("high");
    expect(
      assuranceLevel(MDL_SUBSTANTIAL | bit("HOLDER_FACE_MATCH_ATTESTED") | bit("HOLDER_LIVENESS_ATTESTED")),
    ).toBe("high");
    expect(assuranceLevel(MDL_SUBSTANTIAL | bit("HOLDER_FACE_MATCH"))).toBe("high");
  });

  it("treats the online-presentation bit as a fact, never as strength", () => {
    // Recorded because the two flows have different threat models, not
    // because one is worth more.
    expect(assuranceLevel(MDL_SUBSTANTIAL | bit("MDL_ONLINE_PRESENTATION"))).toBe(
      assuranceLevel(MDL_SUBSTANTIAL),
    );
  });

  it("does not mark an mDL credential as from a newer version", () => {
    // A credential minted before these bits existed must not suddenly read as
    // "from a newer version".
    expect(hasReservedBits(MDL_SUBSTANTIAL)).toBe(false);
  });

  it("gives every new bit a sentence a person can read", () => {
    for (const name of ["EVIDENCE_MDL", "MDL_ISSUER_SIGNED", "MDL_TRUST_ANCHOR", "MDL_DEVICE_BOUND", "MDL_ONLINE_PRESENTATION"] as const) {
      expect(ASSURANCE_BIT_DESCRIPTIONS[name]).toMatch(/\S/u);
    }
  });

  it("leaves the passport path exactly as it was", () => {
    // The mDL branch is additive. A chip credential minted yesterday must read
    // identically today.
    const chipSubstantial =
      bit("EVIDENCE_CHIP") |
      bit("PASSIVE_AUTH") |
      bit("TRUST_ANCHOR_PKD") |
      bit("DS_VALID_AT_SIGNING") |
      bit("CHIP_AUTH_ACTIVE") |
      bit("DOC_NOT_EXPIRED");
    expect(assuranceLevel(chipSubstantial)).toBe("substantial");
    expect(assuranceLevel(chipSubstantial | bit("HOLDER_FACE_MATCH") | bit("HOLDER_LIVENESS"))).toBe("high");
    expect(assuranceLevel(bit("EVIDENCE_CHIP"))).toBe("none");
  });
});

describe("the printed document branch", () => {
  const LOW = bits(
    "EVIDENCE_PRINTED_DOCUMENT",
    "PRINTED_BARCODE_DECODED",
    "DOC_NOT_EXPIRED",
    "HOLDER_FACE_MATCH_ATTESTED",
    "HOLDER_LIVENESS_ATTESTED",
  );

  it("reads low when the barcode, expiry, face match and liveness all held", () => {
    expect(assuranceLevel(LOW)).toBe("low");
    // Uniqueness is recorded, and changes nothing about the level.
    expect(assuranceLevel(LOW | bit("UNIQUE_DOCUMENT"))).toBe("low");
  });

  it.each([
    "PRINTED_BARCODE_DECODED",
    "DOC_NOT_EXPIRED",
    "HOLDER_FACE_MATCH_ATTESTED",
    "HOLDER_LIVENESS_ATTESTED",
  ] as const)("reads none without %s", (name) => {
    expect(assuranceLevel(LOW & ~bit(name))).toBe("none");
  });

  it("does not accept the issuer-verified face bits in place of the attested ones", () => {
    // The printed flow has no issuer-side face check; bits 8/9 on a printed
    // card are a writer bug, and a bug must not complete the conjunction.
    const swapped =
      (LOW & ~bits("HOLDER_FACE_MATCH_ATTESTED", "HOLDER_LIVENESS_ATTESTED")) |
      bits("HOLDER_FACE_MATCH", "HOLDER_LIVENESS");
    expect(assuranceLevel(swapped)).toBe("none");
  });

  it("never rises above low, whatever chip or mDL bits are also set", () => {
    const everyChipBit = bits(
      "EVIDENCE_CHIP",
      "PASSIVE_AUTH",
      "TRUST_ANCHOR_PKD",
      "DS_VALID_AT_SIGNING",
      "REVOCATION_CHECKED",
      "CHIP_AUTH_ACTIVE",
      "HOLDER_FACE_MATCH",
      "HOLDER_LIVENESS",
    );
    const everyMdlBit = bits("EVIDENCE_MDL", "MDL_ISSUER_SIGNED", "MDL_TRUST_ANCHOR", "MDL_DEVICE_BOUND");
    expect(assuranceLevel(LOW | everyChipBit)).toBe("low");
    expect(assuranceLevel(LOW | everyMdlBit)).toBe("low");
    // And a printed card missing its own conditions is not rescued by them.
    expect(assuranceLevel((LOW & ~bit("PRINTED_BARCODE_DECODED")) | everyChipBit | everyMdlBit)).toBe("none");
  });

  it("moves the highest assigned bit to 19", () => {
    expect(ASSURANCE_HIGHEST_BIT).toBe(19);
    expect(hasReservedBits(LOW)).toBe(false);
    for (const name of ["EVIDENCE_PRINTED_DOCUMENT", "PRINTED_BARCODE_DECODED"] as const) {
      expect(ASSURANCE_BIT_DESCRIPTIONS[name]).toMatch(/\S/u);
    }
  });
});

describe("ASSURANCE_LEVEL_ORDER and meetsAssuranceLevel", () => {
  it("orders the levels weakest first", () => {
    expect(ASSURANCE_LEVEL_ORDER).toEqual(["none", "low", "substantial", "high"]);
  });

  it("compares by order, not by spelling", () => {
    // "high" < "low" as strings; that is the bug this function exists to stop.
    expect(meetsAssuranceLevel("high", "low")).toBe(true);
    expect(meetsAssuranceLevel("low", "high")).toBe(false);
    expect(meetsAssuranceLevel("substantial", "substantial")).toBe(true);
    expect(meetsAssuranceLevel("substantial", "high")).toBe(false);
    expect(meetsAssuranceLevel("low", "none")).toBe(true);
  });

  it("never lets none meet anything, including none", () => {
    for (const minimum of ASSURANCE_LEVEL_ORDER) {
      expect(meetsAssuranceLevel("none", minimum)).toBe(false);
    }
  });

  it("fails closed on a value outside the order", () => {
    expect(meetsAssuranceLevel("high", "extreme" as never)).toBe(false);
    expect(meetsAssuranceLevel("extreme" as never, "low")).toBe(false);
  });
});

describe("factAssuranceLevel", () => {
  const { DOCUMENT, DOCUMENT_LOW, AGE_ESTIMATE } = ASSURANCE_ISSUER;
  const CHIP_HIGH = SUBSTANTIAL | bits("HOLDER_FACE_MATCH_ATTESTED", "HOLDER_LIVENESS_ATTESTED");
  const PRINTED_LOW = bits(
    "EVIDENCE_PRINTED_DOCUMENT",
    "PRINTED_BARCODE_DECODED",
    "DOC_NOT_EXPIRED",
    "HOLDER_FACE_MATCH_ATTESTED",
    "HOLDER_LIVENESS_ATTESTED",
  );

  it("reads age and document_identity from their bits under the document issuer", () => {
    for (const factName of [ASSURANCE_FACT.AGE, ASSURANCE_FACT.DOCUMENT_IDENTITY]) {
      expect(factAssuranceLevel({ factName, issuer: DOCUMENT, assurance: CHIP_HIGH })).toBe("high");
      expect(factAssuranceLevel({ factName, issuer: DOCUMENT, assurance: SUBSTANTIAL })).toBe("substantial");
      expect(factAssuranceLevel({ factName, issuer: DOCUMENT, assurance: 0 })).toBe("none");
    }
  });

  it("reads a strong fact without an assurance value as none", () => {
    // No bit-less revision was ever accepted, so there is nothing to honour.
    expect(factAssuranceLevel({ factName: "age", issuer: DOCUMENT, assurance: null })).toBe("none");
    expect(factAssuranceLevel({ factName: "document_identity", issuer: DOCUMENT, assurance: null })).toBe("none");
  });

  it("reads a malformed assurance value on a strong fact as none", () => {
    expect(factAssuranceLevel({ factName: "age", issuer: DOCUMENT, assurance: -1 })).toBe("none");
    expect(factAssuranceLevel({ factName: "age", issuer: DOCUMENT, assurance: 1.5 })).toBe("none");
  });

  it("reads citizenship as substantial, and only under the document issuer", () => {
    expect(factAssuranceLevel({ factName: "citizen_gb", issuer: DOCUMENT, assurance: null })).toBe("substantial");
    expect(factAssuranceLevel({ factName: "citizen_gb", issuer: DOCUMENT_LOW, assurance: PRINTED_LOW })).toBe("none");
    expect(factAssuranceLevel({ factName: "citizen_gbr", issuer: DOCUMENT, assurance: null })).toBe("none");
    expect(factAssuranceLevel({ factName: "citizen_", issuer: DOCUMENT, assurance: null })).toBe("none");
  });

  it("caps the low facts at low, even when their bits read high", () => {
    for (const factName of [ASSURANCE_FACT.AGE_LOW, ASSURANCE_FACT.DOCUMENT_IDENTITY_LOW]) {
      expect(factAssuranceLevel({ factName, issuer: DOCUMENT_LOW, assurance: PRINTED_LOW })).toBe("low");
      // The cap is the point: a writer bug putting chip bits here promotes nothing.
      expect(factAssuranceLevel({ factName, issuer: DOCUMENT_LOW, assurance: CHIP_HIGH })).toBe("low");
      expect(factAssuranceLevel({ factName, issuer: DOCUMENT_LOW, assurance: SUBSTANTIAL })).toBe("low");
    }
  });

  it("reads a low fact as none when its bits read none or are absent", () => {
    expect(
      factAssuranceLevel({ factName: "age_low", issuer: DOCUMENT_LOW, assurance: PRINTED_LOW & ~bit("DOC_NOT_EXPIRED") }),
    ).toBe("none");
    expect(factAssuranceLevel({ factName: "age_low", issuer: DOCUMENT_LOW, assurance: null })).toBe("none");
  });

  it("reads age_estimate as low under its own issuer", () => {
    expect(factAssuranceLevel({ factName: "age_estimate", issuer: AGE_ESTIMATE, assurance: null })).toBe("low");
    // It carries no bits; any value present changes nothing.
    expect(factAssuranceLevel({ factName: "age_estimate", issuer: AGE_ESTIMATE, assurance: CHIP_HIGH })).toBe("low");
  });

  it("reads any fact under the wrong issuer as none", () => {
    // Strong names under weak keys: the weak key's leak must not forge them.
    expect(factAssuranceLevel({ factName: "age", issuer: DOCUMENT_LOW, assurance: CHIP_HIGH })).toBe("none");
    expect(factAssuranceLevel({ factName: "document_identity", issuer: AGE_ESTIMATE, assurance: CHIP_HIGH })).toBe(
      "none",
    );
    expect(factAssuranceLevel({ factName: "age", issuer: AGE_ESTIMATE, assurance: null })).toBe("none");
    // Weak names under the strong key are not strong either.
    expect(factAssuranceLevel({ factName: "age_low", issuer: DOCUMENT, assurance: CHIP_HIGH })).toBe("none");
    expect(factAssuranceLevel({ factName: "age_estimate", issuer: DOCUMENT, assurance: null })).toBe("none");
  });

  it("reads unknown facts and unknown issuers as none", () => {
    expect(factAssuranceLevel({ factName: "email", issuer: DOCUMENT, assurance: CHIP_HIGH })).toBe("none");
    expect(factAssuranceLevel({ factName: "age", issuer: "someone-else", assurance: CHIP_HIGH })).toBe("none");
  });
});
