/**
 * Determining the assurance level of a proof.
 *
 * `assuranceLevel` reads bits. A relying party deciding whether to accept a
 * presented fact needs something stricter, because the bits are written by an
 * issuer route and an issuer route can have bugs. So the level of a proof is a
 * function of three things the verifier already holds and the holder cannot
 * change:
 *
 *   (fact name, issuer, assurance value)
 *
 * and it is **capped by the fact name first, then read from the bits**. An
 * `age_low` whose bits would read `high` is `low`. That cap is what makes a
 * bug in a bit writer unable to promote weak evidence: the weak facts are
 * signed under their own key, carry their own names, and no value inside them
 * can talk their way past either.
 *
 * Anything this table does not name — an unknown fact, or a known fact under
 * the wrong issuer — is `none`. The failure mode of a new fact nobody added
 * here is "no relying party can gate on it", never "it reads as strong".
 */

import { assuranceLevel, meetsAssuranceLevel, type AssuranceLevel } from "./assurance.js";

const ASSURANCE_ISSUER_VALUES = {
  /** Chip and mDL evidence: a state signature was verified. */
  DOCUMENT: "ultidem-document",
  /** A physical document examined by the phone's camera. Signs only the
   *  `_low` facts, so a leak of it forges nothing a strong request accepts. */
  DOCUMENT_LOW: "ultidem-document-low",
  /** Facial age estimation. */
  AGE_ESTIMATE: "ultidem-age",
} as const;

/** Issuer key IDs whose facts have a defined level. */
export const ASSURANCE_ISSUER: Readonly<typeof ASSURANCE_ISSUER_VALUES> = Object.freeze(ASSURANCE_ISSUER_VALUES);

const ASSURANCE_FACT_VALUES = {
  AGE: "age",
  DOCUMENT_IDENTITY: "document_identity",
  AGE_LOW: "age_low",
  DOCUMENT_IDENTITY_LOW: "document_identity_low",
  /** citizenship from a chip that cannot reach `substantial`.
   *  ONE fact carrying the country as a value, not one per country. */
  CITIZENSHIP_LOW: "citizenship_low",
  AGE_ESTIMATE: "age_estimate",
} as const;

/** Fact names whose level is defined. `citizen_xx` is a prefix,
 *  one fact per country, so it is matched by `CITIZEN_FACT_PREFIX`. */
export const ASSURANCE_FACT: Readonly<typeof ASSURANCE_FACT_VALUES> = Object.freeze(ASSURANCE_FACT_VALUES);

/** Prefix of a country-specific citizenship fact. */
export const CITIZEN_FACT_PREFIX = "citizen_";

/** `citizen_` followed by an ISO 3166-1 alpha-2 code, lowercase — the only
 *  form the fact generator writes. */
const CITIZEN_FACT = /^citizen_[a-z]{2}$/u;

/** Fact, issuer and evidence used to determine the effective level. */
export interface FactAssuranceInput {
  /** The definition's `name`. Revisions share it. */
  factName: string;
  /** The key ID the proof verified under. */
  issuer: string;
  /** The proof's disclosed `assurance` value, or null when the proof carries
   *  none. */
  assurance: number | null;
}

const lowest = (a: AssuranceLevel, b: AssuranceLevel): AssuranceLevel =>
  meetsAssuranceLevel(a, b) ? b : a;

/**
 * Read the level of a verified fact.
 *
 * | fact | issuer | level |
 * |---|---|---|
 * | `age`, `document_identity` | `ultidem-document` | from the bits; `none` without them |
 * | `citizen_xx` | `ultidem-document` | `substantial` |
 * | `age_low`, `document_identity_low`, `citizenship_low` | `ultidem-document-low` | the bits' level, never above `low`; `none` without bits |
 * | `age_estimate` | `ultidem-age` | `low` |
 * | anything else | — | `none` |
 *
 * Missing required assurance bits give no assurance.
 */
export function factAssuranceLevel({ factName, issuer, assurance }: FactAssuranceInput): AssuranceLevel {
  const bitsLevel = (): AssuranceLevel => assurance === null ? "none" : assuranceLevel(assurance);

  switch (issuer) {
    case ASSURANCE_ISSUER.DOCUMENT: {
      if (factName === ASSURANCE_FACT.AGE || factName === ASSURANCE_FACT.DOCUMENT_IDENTITY) {
        return bitsLevel();
      }
      if (CITIZEN_FACT.test(factName)) return "substantial";
      return "none";
    }
    case ASSURANCE_ISSUER.DOCUMENT_LOW: {
      if (
        factName !== ASSURANCE_FACT.AGE_LOW &&
        factName !== ASSURANCE_FACT.DOCUMENT_IDENTITY_LOW &&
        factName !== ASSURANCE_FACT.CITIZENSHIP_LOW
      ) {
        return "none";
      }
      return lowest(bitsLevel(), "low");
    }
    case ASSURANCE_ISSUER.AGE_ESTIMATE:
      return factName === ASSURANCE_FACT.AGE_ESTIMATE ? "low" : "none";
    default:
      return "none";
  }
}
