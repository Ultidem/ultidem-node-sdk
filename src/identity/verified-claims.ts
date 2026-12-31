import { ASSURANCE_LEVEL_ORDER } from "../mrtd/assurance.js";
/**
 * Reading `verified_claims` (OpenID Connect for Identity Assurance) out of an
 * ID token or a userinfo response, for a relying party.
 *
 * What a sign-in hands back is easy to read wrongly:
 *
 *   - it is ONE object when everything released came from one kind of
 *     evidence at one level, and a LIST of objects when it did not (a name
 *     from a passport and an age from a face estimate arrive separately);
 *   - each object states its own `assurance_level`, and an app that asked for
 *     a minimum should check it got one rather than assume;
 *   - an age is a set of thresholds (`age_over_18: true`), never a number, and
 *     a threshold that is absent says nothing: it is not "under 18";
 *   - `nationalities` are ICAO three-letter codes.
 *
 * `readVerifiedClaims` does that reading once. It verifies nothing
 * cryptographically: check the ID token's signature, issuer, audience and
 * nonce with your OIDC library first, and pass its claims here.
 */

/** The levels a released object can state. */
export type VerifiedAssuranceLevel = "low" | "substantial" | "high";


/** One released object, as sent, after shape checks. */
export interface VerifiedClaimsSet {
  readonly trustFramework: string;
  readonly assuranceLevel: VerifiedAssuranceLevel;
  readonly givenName?: string;
  readonly familyName?: string;
  /** `YYYY-MM-DD`. */
  readonly birthdate?: string;
  /** ICAO three-letter codes, upper case. */
  readonly nationalities: readonly string[];
  /** Thresholds proven true, ascending. A threshold not listed is unknown, not false. */
  readonly ageOver: readonly number[];
}

/** Minimum assurance and accepted frameworks for released claims. */
export interface ReadVerifiedClaimsOptions {
  /**
   * The lowest assurance level to accept. Default `substantial`: an object at
   * `low` (a printed license, a face age estimate) is ignored unless you say
   * you accept it. Ask for the same level in the authorization request; this
   * is the check that you got it.
   */
  readonly minimum?: VerifiedAssuranceLevel;
  /** Accept only these trust frameworks. Default: any. */
  readonly trustFrameworks?: readonly string[];
}

/** Accepted and ignored evidence with policy-filtered claim helpers. */
export interface VerifiedClaimsReading {
  /** The objects that met `minimum` (and `trustFrameworks`), strongest first. */
  readonly accepted: readonly VerifiedClaimsSet[];
  /** Objects that were well formed but below `minimum` or outside `trustFrameworks`. */
  readonly ignored: readonly VerifiedClaimsSet[];
  /** From the strongest accepted object that carries each. */
  readonly givenName: string | null;
  readonly familyName: string | null;
  readonly birthdate: string | null;
  /** Every nationality any accepted object carries, sorted. */
  readonly nationalities: readonly string[];
  /**
   * Was the person proven to be at least `years` old? True when an accepted
   * object carries a threshold at or above it (over 21 is over 18). False
   * means NOT PROVEN, never "proven younger".
   */
  isOver(years: number): boolean;
  /** Does an accepted object name this nationality? ICAO three-letter code, any case. */
  isNational(code: string): boolean;
  /** The level of the weakest accepted object that contributed anything, or null if none did. */
  readonly weakestLevel: VerifiedAssuranceLevel | null;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const isLevel = (value: unknown): value is VerifiedAssuranceLevel =>
  value === "low" || value === "substantial" || value === "high";

const text = (value: unknown, max: number): string | undefined =>
  typeof value === "string" && value.length > 0 && value.length <= max ? value : undefined;

const isCalendarDate = (value: string): boolean => {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/u.exec(value);
  if (!match) return false;
  const [year, month, day] = [Number(match[1]), Number(match[2]), Number(match[3])];
  const real = new Date(Date.UTC(year, month - 1, day));
  return real.getUTCFullYear() === year && real.getUTCMonth() + 1 === month && real.getUTCDate() === day;
};

/** One object off the wire, or null when it is not one we can read. */
const parseSet = (value: unknown): VerifiedClaimsSet | null => {
  if (!isRecord(value) || !isRecord(value.verification) || !isRecord(value.claims)) return null;
  const trustFramework = text(value.verification.trust_framework, 512);
  const assuranceLevel = value.verification.assurance_level;
  // No stated level is no level: it cannot meet any minimum.
  if (!trustFramework || !isLevel(assuranceLevel)) return null;
  const claims = value.claims;
  const birthdate = text(claims.birthdate, 10);
  const ageOver: number[] = [];
  for (const [name, claim] of Object.entries(claims)) {
    const match = /^age_over_(\d{1,3})$/u.exec(name);
    // `true` only: `false`, 1 and "true" are not a proof of anything.
    if (match && claim === true) ageOver.push(Number(match[1]));
  }
  const nationalities = Array.isArray(claims.nationalities)
    ? [...new Set(claims.nationalities.filter((code): code is string => typeof code === "string" && /^[A-Za-z]{2,3}$/u.test(code)).map((code) => code.toUpperCase()))].sort()
    : [];
  const givenName = text(claims.given_name, 1024);
  const familyName = text(claims.family_name, 1024);
  return Object.freeze({
    trustFramework,
    assuranceLevel,
    ...(givenName ? { givenName } : {}),
    ...(familyName ? { familyName } : {}),
    ...(birthdate && isCalendarDate(birthdate) ? { birthdate } : {}),
    nationalities: Object.freeze(nationalities),
    ageOver: Object.freeze(ageOver.sort((a, b) => a - b)),
  });
};

const carriesAnything = (set: VerifiedClaimsSet): boolean =>
  set.givenName !== undefined ||
  set.familyName !== undefined ||
  set.birthdate !== undefined ||
  set.nationalities.length > 0 ||
  set.ageOver.length > 0;

/**
 * The released objects in `verified_claims`, whether it arrived as one object,
 * a list, or not at all. Anything malformed is dropped: an object without a
 * trust framework and a recognized level is not evidence.
 */
export function parseVerifiedClaims(verifiedClaims: unknown): VerifiedClaimsSet[] {
  const items = Array.isArray(verifiedClaims) ? verifiedClaims : verifiedClaims === undefined || verifiedClaims === null ? [] : [verifiedClaims];
  return items.map(parseSet).filter((set): set is VerifiedClaimsSet => set !== null);
}

/**
 * Read `verified_claims` against the level you require.
 *
 * Pass verified ID token claims, matching UserInfo claims or their
 * `verified_claims` member. The default minimum is substantial. Restrict
 * the trust framework as well when a policy requires document evidence.
 *
 * ```ts
 * import { readVerifiedClaims } from "@ultidem/sdk/identity";
 *
 * // A missing claim cannot satisfy an age gate.
 * const reading = readVerifiedClaims({ sub: "example" }, {
 *   minimum: "substantial",
 *   trustFrameworks: ["https://ultidem.com/trust-framework/document/v1"],
 * });
 * if (reading.isOver(18)) throw new Error("Missing evidence accepted");
 * ```
 */
export function readVerifiedClaims(source: unknown, options: ReadVerifiedClaimsOptions = {}): VerifiedClaimsReading {
  const member = isRecord(source) && "verified_claims" in source && !("verification" in source) ? source.verified_claims : source;
  const minimum = ASSURANCE_LEVEL_ORDER.indexOf(options.minimum ?? "substantial");
  const frameworks = options.trustFrameworks;
  const accepted: VerifiedClaimsSet[] = [];
  const ignored: VerifiedClaimsSet[] = [];
  for (const set of parseVerifiedClaims(member)) {
    const meets = minimum > 0 && ASSURANCE_LEVEL_ORDER.indexOf(set.assuranceLevel) >= minimum && (!frameworks || frameworks.includes(set.trustFramework));
    (meets ? accepted : ignored).push(set);
  }
  accepted.sort((a, b) => ASSURANCE_LEVEL_ORDER.indexOf(b.assuranceLevel) - ASSURANCE_LEVEL_ORDER.indexOf(a.assuranceLevel));
  const first = <K extends "givenName" | "familyName" | "birthdate">(key: K): string | null =>
    accepted.find((set) => set[key] !== undefined)?.[key] ?? null;
  const nationalities = [...new Set(accepted.flatMap((set) => set.nationalities))].sort();
  const thresholds = accepted.flatMap((set) => set.ageOver);
  const contributing = accepted.filter(carriesAnything);
  const weakestLevel = contributing.length === 0 ? null : contributing[contributing.length - 1]!.assuranceLevel;
  return Object.freeze({
    accepted: Object.freeze(accepted),
    ignored: Object.freeze(ignored),
    givenName: first("givenName"),
    familyName: first("familyName"),
    birthdate: first("birthdate"),
    nationalities: Object.freeze(nationalities),
    isOver: (years: number): boolean => Number.isFinite(years) && thresholds.some((threshold) => threshold >= years),
    isNational: (code: string): boolean => typeof code === "string" && nationalities.includes(code.toUpperCase()),
    weakestLevel,
  });
}
