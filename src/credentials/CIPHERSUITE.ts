/**
 * Fixed cryptographic choices.
 *
 * Everything in this file is WIRE FORMAT. Changing any value changes what a
 * holder produces and what a verifier accepts, and must ship to every issuer,
 * holder and verifier together under a new `PRESENTATION_VERSION`.
 */

/** IETF CFRG drafts this module implements. */
export const BBS_DRAFT = "draft-irtf-cfrg-bbs-signatures-07" as const;
/** Blind issuance draft pinned by this wire format. */
export const BBS_BLIND_DRAFT = "draft-irtf-cfrg-bbs-blind-signatures-01" as const;
/** Pseudonym draft pinned by this wire format. */
export const BBS_PSEUDONYM_DRAFT = "draft-irtf-cfrg-bbs-per-verifier-linkability-01" as const;

/**
 * Reference engine for the pinned vectors. New randomized proofs may differ in bytes.
 */
export const REFERENCE_ENGINE = {
  name: "@digitalbazaar/bbs-signatures",
  version: "3.1.0",
} as const;

/** BBS ciphersuite. */
export const CIPHERSUITE_ID = "BLS12-381-SHA-256" as const;

/**
 * The draft's `api_id` for the pseudonym extension of this ciphersuite. It is
 * the domain-separation tag of every hash-to-curve and hash-to-scalar call,
 * including `H2C(context)` for the pseudonym base point.
 */
export const BBS_API_ID = "BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_PSEUDONYM_" as const;

/**
 * issuers contribute no entropy to the nym secret. The pseudonym draft's
 * `signer_nym_entropy` is the fixed public constant 1 everywhere, so
 * `nym_secret = s + 1` is identical across every issuer and re-issuance.
 * Zero is rejected by the curve arithmetic; 1 is the smallest valid value.
 */
export const SIGNER_NYM_ENTROPY = 1n;

/**
 * Domain separation for the pseudonym context. The draft fixes
 * the hash-to-curve DST to `api_id`, so the Ultidem tag enters as a prefix of
 * the context bytes: `context = utf8(PSEUDONYM_DST) || 0x00 || utf8(O)`.
 */
export const PSEUDONYM_DST = "ULTIDEM-NYM-V1" as const;

/** `sub` prefix. */
export const SUBJECT_PREFIX = "nym_" as const;

/**
 * Presentation envelope version. Proof headers bind each fact ID.
 */
export const PRESENTATION_VERSION = 2 as const;

/**
 * Counts request entries — an entry accepting three
 * revisions of one fact is one proof and one consent row.
 */
export const MAX_PROOFS_PER_REQUEST = 8;

/** A presentation body above this is rejected unread. */
export const MAX_PRESENTATION_BYTES: number = 64 * 1024;

/** `ts` must be within this many seconds of the verifier's clock. */
export const PRESENTATION_TS_SKEW_SECONDS = 300;

/** Presentation-request nonce bounds: ≥128 bits of RP entropy, bounded length. */
export const MIN_NONCE_CHARS = 22;
/** Maximum nonce length accepted in a presentation request. */
export const MAX_NONCE_CHARS = 512;

/** BLS12-381 sizes under this ciphersuite. */
export const SCALAR_BYTES = 32;
/** Byte length of a compressed G1 point. */
export const G1_POINT_BYTES = 48;
/** Byte length of a compressed G2 point. */
export const G2_POINT_BYTES = 96;
/** Byte length of a credential signature. */
export const SIGNATURE_BYTES = 80;
/** Blind commitment to exactly one committed scalar (`s`): C ‖ s^ ‖ m^ ‖ challenge. */
export const COMMITMENT_BYTES = 144;
/** Proof length floor; every hidden scalar (known or committed) adds SCALAR_BYTES. */
export const PROOF_FLOOR_BYTES: number = 3 * G1_POINT_BYTES + 4 * SCALAR_BYTES;

/** Order of the BLS12-381 scalar field `r`. */
export const SCALAR_FIELD_ORDER =
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

/**
 * The compressed G1 point at infinity (ZCash flags: compression bit 0x80 +
 * infinity bit 0x40, then zeros). A pseudonym equal to this point means
 * `nym_secret = 0` (a holder that chose `s = r − 1` outside this SDK), whose
 * pseudonym — and therefore `sub` — is IDENTICAL at every origin and shared
 * by every such holder. Verifiers reject it as `MALFORMED_PROOF`; the SDK
 * holder never generates such an `s` (`generateNymSecret`).
 *
 * This is the CANONICAL encoding only. The verifier does not test equality
 * with it — it refuses any pseudonym whose first byte has the infinity bit
 * (`0x40`) set, so a non-canonical infinity cannot slip past. Use this
 * constant for building the canonical form (vectors, tests), never as the
 * gate.
 */
export const G1_COMPRESSED_IDENTITY: Uint8Array = (() => {
  const bytes = new Uint8Array(G1_POINT_BYTES);
  bytes[0] = 0xc0;
  return bytes;
})();
