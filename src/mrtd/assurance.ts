/**
 * Reading the assurance bitfield.
 *
 * A `document_identity` credential carries this as an always-disclosed `u64`,
 * so **everyone downstream has to be able to interpret it**: the relying party
 * deciding whether a check was strong enough, and the person being shown what
 * their own passport actually established. That is why the reader is public
 * and only issuers compute the bits from evidence.
 *
 * Every bit is a **fact about the check that was performed**, never a policy
 * conclusion. That distinction is the whole design: policy changes, and a
 * credential signed today is still being presented in a year. A bit meaning
 * "we were satisfied" would rot; a bit meaning "the DS chained to a CSCA we
 * held" does not.
 *
 * Bits are append-only and their meanings are frozen. Reserved bits MUST be
 * zero, and a verifier MUST NOT reject a credential because bits it does not
 * recognize are set — that rule is what lets `HOLDER_FACE_MATCH` arrive
 * without a `PRESENTATION_VERSION` bump.
 */

const ASSURANCE_BIT_VALUES = {
  /** Read from an ICAO 9303 contactless chip, not from OCR of the page. */
  EVIDENCE_CHIP: 0,
  /** Every read data group hashed to the SOD's value, and the SOD verified. */
  PASSIVE_AUTH: 1,
  /** The Document Signer chained to a CSCA in the issuer's trust store. */
  TRUST_ANCHOR_PKD: 2,
  /** The DS was inside its validity window at the SOD's signing time. */
  DS_VALID_AT_SIGNING: 3,
  /** Fresh, clean revocation evidence for the DS. */
  REVOCATION_CHECKED: 4,
  /** Active Authentication verified server-side over the issuer's nonce. */
  CHIP_AUTH_ACTIVE: 5,
  /** Chip Authentication reported by the device. Device attestation, not chip. */
  CHIP_AUTH_DEVICE_ATTESTED: 6,
  /** The document's own expiry was in the future at check time. */
  DOC_NOT_EXPIRED: 7,
  /** A live capture matched DG2, verified BY THE ISSUER. */
  HOLDER_FACE_MATCH: 8,
  /** The live capture passed a liveness test, verified BY THE ISSUER. */
  HOLDER_LIVENESS: 9,
  /** No other identity holds a credential from this document. */
  UNIQUE_DOCUMENT: 10,
  /**
   * The DEVICE matched the live capture to DG2, and platform attestation
   * vouched that an unmodified build did it.
   *
   * A separate bit from 8 rather than a redefinition of it, because the two
   * are genuinely different guarantees and a credential lives a year: an
   * attestation says what binary ran, never what a camera was pointed at.
   */
  HOLDER_FACE_MATCH_ATTESTED: 11,
  /** The device's liveness check passed, under the same attestation. */
  HOLDER_LIVENESS_ATTESTED: 12,

  // --- the mobile driving license ---------------------------------
  //
  // A second evidence class, not a variant of the first. An mDL carries the
  // same two guarantees a passport chip does — a state signature to a pinned
  // list, and binding to the device it was provisioned to — but from different
  // bodies, over a different format, with different anchors. Reusing bits 0–5
  // would make "the DS chained to a CSCA we held" mean two different things
  // depending on a bit elsewhere, which is precisely what this bitfield exists
  // to prevent.

  /** An ISO 18013-5 `mso_mdoc` presentation via the platform credential API. */
  EVIDENCE_MDL: 13,
  /** `IssuerAuth` verified over the MSO, and every disclosed element matched
   *  its digest. */
  MDL_ISSUER_SIGNED: 14,
  /** The Document Signer chained to an IACA in the pinned trust list. Separate
   *  from `TRUST_ANCHOR_PKD`, which names the ICAO store: a relying party may
   *  trust one list and not the other. */
  MDL_TRUST_ANCHOR: 15,
  /** `DeviceAuth` verified with the MSO's device key over a session transcript
   *  carrying our nonce and our origin — the anti-clone check, and mandatory
   *  in 18013-5 rather than optional per country. */
  MDL_DEVICE_BOUND: 16,
  /** Obtained through the 18013-7 / OpenID4VP online flow rather than
   *  proximity. Recorded because the two have different threat models and a
   *  policy may care. NOT a strength claim. */
  MDL_ONLINE_PRESENTATION: 17,

  // --- the physical document, examined by a camera -----------------
  //
  // A third evidence class, and the first with NO state signature under it. It
  // gets bits of its own for the reason the mDL did — so no chip or mDL bit
  // ever has to mean two things — and one more: `assuranceLevel` caps this
  // class at `low` on bit 18 alone, so a writer that also set chip bits by
  // mistake still could not promote a printed card.

  /** The evidence was a physical document examined by the phone's camera, with
   *  no state signature verified. Mutually exclusive with `EVIDENCE_CHIP` and
   *  `EVIDENCE_MDL` in practice. */
  EVIDENCE_PRINTED_DOCUMENT: 18,
  /** The data came from the document's machine-readable barcode (AAMVA
   *  PDF417), decoded BY THE ISSUER from the raw payload the phone forwarded,
   *  and the phone's attestation bound that payload's hash. Says where the
   *  data came from, not that anybody vouched for it: a barcode is printed by
   *  whoever printed the card. */
  PRINTED_BARCODE_DECODED: 19,
} as const;

/** Bit positions of signed document evidence. */
export const ASSURANCE_BIT: Readonly<typeof ASSURANCE_BIT_VALUES> = Object.freeze(ASSURANCE_BIT_VALUES);

/** Name of a defined evidence bit. */
export type AssuranceBitName = keyof typeof ASSURANCE_BIT;

/** The highest bit this version assigns. Everything above it is reserved. */
export const ASSURANCE_HIGHEST_BIT: typeof ASSURANCE_BIT.PRINTED_BARCODE_DECODED = ASSURANCE_BIT.PRINTED_BARCODE_DECODED;

/** Ordered evidence strength for authorization checks. */
export type AssuranceLevel = "none" | "low" | "substantial" | "high";

const bit = (n: number): number => 2 ** n;

const validBits = (value: number): boolean => Number.isSafeInteger(value) && value >= 0;

/** Invalid bitfields have no interpretable bits. */
export const hasAssuranceBit = (value: number, name: AssuranceBitName): boolean =>
  validBits(value) && (value & bit(ASSURANCE_BIT[name])) !== 0;

/**
 * The levels, weakest first. OIDC4IDA orders `low < substantial < high`.
 * `none` sits below them all and is never a level a relying
 * party can ask for — it is what a check that established nothing reads as.
 *
 * Compare levels through this, or `meetsAssuranceLevel`, never with string
 * comparison: `"high" < "low"` alphabetically, and a gate written that way
 * can admit the wrong levels.
 */
export const ASSURANCE_LEVEL_ORDER: readonly AssuranceLevel[] = Object.freeze([
  "none",
  "low",
  "substantial",
  "high",
] as const);

/**
 * Whether `level` is at least `minimum`.
 *
 * `none` never meets anything, including a minimum of `none`: a gate that asks
 * "is this at least nothing?" is a gate that has forgotten to ask, and the
 * answer that fails closed is the safe one to give it.
 */
export function meetsAssuranceLevel(level: AssuranceLevel, minimum: AssuranceLevel): boolean {
  const have = ASSURANCE_LEVEL_ORDER.indexOf(level);
  const need = ASSURANCE_LEVEL_ORDER.indexOf(minimum);
  if (have <= 0 || need < 0) return false;
  return have >= need;
}

/**
 * OIDC4IDA `assurance_level` from the bitfield.
 *
 * A trusted, in-date chip with verified data and a valid signer reaches
 * `substantial` with either an anti-clone check or a live face match.
 * Only the issuer can tell whether the chip offered an anti-clone check.
 * It must require that check when offered.
 *
 * `high` needs the holder actually bound to the document, and either form of
 * that binding counts — the issuer-verified one (bits 8, 9) or the
 * device-attested one (bits 11, 12). That mirrors what bit 6 already does for
 * the anti-clone check: two forms, both real, and the bitfield says which, so
 * a relying party that will only accept the stronger one reads the bit rather
 * than the level.
 *
 * Bit 5 stays required, and is the one asymmetry. Without it a `high`
 * credential could rest entirely on ONE device attestation — the anti-clone
 * check and the holder binding both — so a single compromised device would
 * carry the whole claim. Server-verified Active Authentication keeps one
 * independently-verified leg underneath.
 *
 * This reads the BITS only. The level of a proof is capped by its fact name
 * first, and `factAssuranceLevel` is what applies that cap — a
 * relying party deciding whether to accept a proof wants that, not this.
 */
export function assuranceLevel(value: number): AssuranceLevel {
  const faceMatched =
    hasAssuranceBit(value, "HOLDER_FACE_MATCH") || hasAssuranceBit(value, "HOLDER_FACE_MATCH_ATTESTED");
  const live =
    hasAssuranceBit(value, "HOLDER_LIVENESS") || hasAssuranceBit(value, "HOLDER_LIVENESS_ATTESTED");

  // the printed-document branch. Taken BEFORE every other branch,
  // and it returns from here whatever else is set: nothing a state signed was
  // verified, so no combination of other bits may lift it above `low`. A bug
  // that also set chip or mDL bits on a printed card must not be able to
  // promote it, and ordering is the whole of that guarantee.
  if (hasAssuranceBit(value, "EVIDENCE_PRINTED_DOCUMENT")) {
    const low =
      hasAssuranceBit(value, "PRINTED_BARCODE_DECODED") &&
      hasAssuranceBit(value, "DOC_NOT_EXPIRED") &&
      hasAssuranceBit(value, "HOLDER_FACE_MATCH_ATTESTED") &&
      hasAssuranceBit(value, "HOLDER_LIVENESS_ATTESTED");
    return low ? "low" : "none";
  }

  // the mDL branch. Taken before the
  // chip branch because the two evidence classes are mutually exclusive in
  // practice and an mDL sets none of the chip bits, so falling through to the
  // chip test would call every genuine license "none".
  if (hasAssuranceBit(value, "EVIDENCE_MDL")) {
    const verified =
      hasAssuranceBit(value, "MDL_ISSUER_SIGNED") &&
      hasAssuranceBit(value, "MDL_TRUST_ANCHOR") &&
      hasAssuranceBit(value, "MDL_DEVICE_BOUND") &&
      hasAssuranceBit(value, "DS_VALID_AT_SIGNING") &&
      hasAssuranceBit(value, "DOC_NOT_EXPIRED");
    // The wallet binds the holder to the device. A separate face match does not affect this level.
    return verified ? "high" : "low";
  }

  if (!hasAssuranceBit(value, "EVIDENCE_CHIP") || !hasAssuranceBit(value, "PASSIVE_AUTH")) return "none";
  const antiClone =
    hasAssuranceBit(value, "CHIP_AUTH_ACTIVE") || hasAssuranceBit(value, "CHIP_AUTH_DEVICE_ATTESTED");
  const substantial =
    hasAssuranceBit(value, "TRUST_ANCHOR_PKD") &&
    hasAssuranceBit(value, "DS_VALID_AT_SIGNING") &&
    hasAssuranceBit(value, "DOC_NOT_EXPIRED") &&
    (antiClone || (faceMatched && live));
  if (!substantial) return "low";

  if (hasAssuranceBit(value, "CHIP_AUTH_ACTIVE") && faceMatched && live) return "high";
  return "substantial";
}

/**
 * True if any part of a complete holder binding relies on device attestation,
 * including mixed evidence. False if the issuer verified both checks. Null if
 * either face matching or liveness is missing from both sources.
 */
export function holderBindingIsAttestedOnly(value: number): boolean | null {
  const face = hasAssuranceBit(value, "HOLDER_FACE_MATCH");
  const live = hasAssuranceBit(value, "HOLDER_LIVENESS");
  if (!face && !hasAssuranceBit(value, "HOLDER_FACE_MATCH_ATTESTED")) return null;
  if (!live && !hasAssuranceBit(value, "HOLDER_LIVENESS_ATTESTED")) return null;
  return !(face && live);
}

/** Which named bits are set, in bit order. */
export function assuranceBitNames(value: number): readonly AssuranceBitName[] {
  return (Object.keys(ASSURANCE_BIT) as AssuranceBitName[])
    .sort((a, b) => ASSURANCE_BIT[a] - ASSURANCE_BIT[b])
    .filter((name) => hasAssuranceBit(value, name));
}

/** Reserved bits are set: this credential was minted by a newer version. */
export function hasReservedBits(value: number): boolean {
  return validBits(value) && value >= 2 ** (ASSURANCE_HIGHEST_BIT + 1);
}

/**
 * One plain sentence per bit, for showing a person what their own check
 * established.
 *
 * Written in the second person and about the CHECK, not about them: "the chip
 * proved it was not a copy" is a fact someone can act on; "assurance bit 5" is
 * not. These are the strings a UI renders, so they live beside the bit
 * definitions rather than in whichever UI got there first.
 */
export const ASSURANCE_BIT_DESCRIPTIONS: Readonly<Record<AssuranceBitName, string>> = Object.freeze({
  EVIDENCE_CHIP: "Read from the chip in your document, not from a photo of it.",
  PASSIVE_AUTH: "The data matched your government's signature over it.",
  TRUST_ANCHOR_PKD: "That signature chained to the issuing country's root certificate.",
  DS_VALID_AT_SIGNING: "The certificate that signed your document was valid when it did.",
  REVOCATION_CHECKED: "That certificate had not been revoked.",
  CHIP_AUTH_ACTIVE: "The chip proved it was the original, not a copy.",
  CHIP_AUTH_DEVICE_ATTESTED: "Your phone reported the chip proved itself; the issuer could not check that directly.",
  DOC_NOT_EXPIRED: "The document itself had not expired.",
  HOLDER_FACE_MATCH: "Your face matched the photo in the document.",
  HOLDER_LIVENESS: "That photo was taken of a live person.",
  UNIQUE_DOCUMENT: "No other One ID has been verified with this document.",
  HOLDER_FACE_MATCH_ATTESTED:
    "Your phone matched your face to the photo in the document, and proved it was running genuine One software. Your face never left the phone.",
  HOLDER_LIVENESS_ATTESTED:
    "Your phone checked that it was looking at a live person, under the same proof.",
  EVIDENCE_MDL: "Presented from the driving licence in your phone's wallet.",
  MDL_ISSUER_SIGNED: "The licence data matched the signature your issuing authority put over it.",
  MDL_TRUST_ANCHOR: "That signature chained to a root certificate we hold for your issuing authority.",
  MDL_DEVICE_BOUND:
    "Your phone proved the licence was the one issued to it, not a copy — signed freshly for this check.",
  MDL_ONLINE_PRESENTATION: "The licence was presented over the internet rather than in person.",
  EVIDENCE_PRINTED_DOCUMENT:
    "Your phone's camera examined the physical card. No government signature was checked, so a good forgery could pass.",
  PRINTED_BARCODE_DECODED:
    "The details were read from the barcode on the back of the card, and your phone proved which barcode it scanned.",
});

/**
 * What an `assurance_level` actually means, stated so nobody has to infer it.
 *
 * Each level now spans more than one kind of evidence, and the
 * wording names the weakest thing a level admits rather than the strongest:
 * `low` includes a plastic card a forger could print and an estimate a model
 * made, and a summary that described only the signed-document case would be
 * the one a person believed.
 */
export const ASSURANCE_LEVEL_SUMMARIES: Readonly<Record<AssuranceLevel, string>> = Object.freeze({
  none: "This check did not establish that the document was genuine.",
  low: "This can be a camera check of a printed card, a facial age estimate or a document check recorded at low assurance.",
  substantial:
    "The government signature on your unexpired document was verified. The chip passed an anti-copy check or your live face matched the signed photo. Either check can be enough, and your phone may have performed it.",
  high: "A genuine government document was bound to the person presenting it: either a passport chip that proved it was not a copy and whose photo matched a live face, or a driving licence from a phone wallet, which only the phone it was issued to can present.",
});
