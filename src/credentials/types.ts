/**
 * Credential wire shapes. Byte strings are base64url without padding;
 * scalars held by the holder are 64-char lowercase hex. Every shape here is
 * JSON.
 *
 * `fact` is the credential's schema ID — `identity:core`, or a `fact_id`
 * (the content address of a fact definition).
 */

import type { PRESENTATION_VERSION } from "./CIPHERSUITE.js";
import type { MessageValue } from "./encoding.js";
import type { FactDefinition } from "./definition.js";
import type { CredentialSchemaId } from "./schema.js";
import type { ExpGrid, IssuerId, IssuerKeyId } from "./registry.js";

// ---------------------------------------------------------------------------
// Issuance
// ---------------------------------------------------------------------------

/** Holder → issuer. The transport authenticates it with the enclave-held identity key. */
export interface IssuanceRequest {
  v: typeof PRESENTATION_VERSION;
  fact: CredentialSchemaId;
  /** base64url of the 144-byte `commitment_with_proof` over `s`. */
  commitment: string;
  /**
   * Fact-specific request data the issuer's own policy needs (e.g. which
   * verified email to issue for). Never a message value the issuer would
   * otherwise establish itself.
   */
  claims?: Record<string, unknown>;
  /**
   * The `exp` grids this holder accepts for `fact` beyond the default.
   * For `identity:core`, the issuer uses the default seven-day
   * `weekly-sunday` grid unless the request lists `daily`.
   * `beginIssuance` fills it for `identity:core`. Values an issuer does not
   * know are ignored, not refused, so a newer holder can list more.
   */
  expGrids?: readonly ExpGrid[];
}

/** Issuer → holder. */
export interface IssuanceResponse {
  v: typeof PRESENTATION_VERSION;
  fact: CredentialSchemaId;
  kid: IssuerKeyId;
  /** base64url of the 80-byte blind signature. */
  signature: string;
  /**
   * Every known message by layout name (`v1`… for a fact). Integer encodings
   * are JSON numbers; `utf8` messages are strings exactly as signed. Where the layout
   * carries `iat`/`exp` the values here equal the fields below.
   */
  messages: Record<string, MessageValue>;
  /** Issuance time, unix seconds. Drives the holder's 50 % refresh clock. */
  iat: number;
  /** Grid-snapped expiry; equals `messages.exp`. */
  exp: number;
  /**
   * The fact's definition document, for every fact (absent only for
   * `identity:core`, whose layout is enumerated).
   *
   * A holder cannot function without layouts — it needs one to
   * unblind-verify this signature, to choose disclosures, and to render the
   * consent prompt — and it has no registry to look one up in. Sending the
   * document with the credential costs a few hundred bytes once and removes a
   * network dependency from every later presentation.
   *
   * It is self-verifying and MUST be verified: the holder rehashes it and
   * requires its content address to equal the `fact` it asked for. An issuer therefore
   * cannot substitute a different layout for the one the holder requested.
   */
  definition?: FactDefinition;
}

// ---------------------------------------------------------------------------
// Holder storage
// ---------------------------------------------------------------------------

/** Completed credential and blind retained by a test holder. */
export interface HolderCredential {
  fact: CredentialSchemaId;
  /**
   * The definition this credential was issued under, verified against `fact`
   * at issuance. Stored so the holder can rebuild its own resolver from its
   * credential set alone — no registry, no fetch, no issuer online.
   */
  definition?: FactDefinition;
  kid: IssuerKeyId;
  /**
   * base64url 96-byte G2 key of `kid`, captured at issuance so proof
   * generation needs no discovery fetch at sign-in time.
   */
  issuerPublicKey: string;
  /** base64url, 80 bytes. */
  signature: string;
  messages: Record<string, MessageValue>;
  /** From the issuance response; the refresh clock starts here. */
  iat: number;
  /** Equals `messages.exp`. */
  exp: number;
  /** 64-char hex scalar; the blind chosen at commitment time. */
  secretProverBlind: string;
}

// ---------------------------------------------------------------------------
// Presentation
// ---------------------------------------------------------------------------

/** One issuer proof with its client pseudonym and disclosures. */
export interface PresentationProof {
  fact: CredentialSchemaId;
  kid: IssuerKeyId;
  /** Disclosed messages by layout name. */
  disclosed: Record<string, MessageValue>;
  /** base64url BBS proof. */
  proof: string;
  /** base64url 48-byte compressed G1 pseudonym `Nym_O`. */
  nym: string;
}

/** Versioned sign-in response containing one or more proofs. */
export interface Presentation {
  v: typeof PRESENTATION_VERSION;
  /** `"nym_" + base64url(Nym_O)`. */
  sub: string;
  /** Unix seconds at generation. */
  ts: number;
  proofs: PresentationProof[];
}

// ---------------------------------------------------------------------------
// Issuer key discovery
// ---------------------------------------------------------------------------

/** Issuer key, validity interval and facts it may sign. */
export interface IssuerKeyRecord {
  kid: IssuerKeyId;
  issuer: IssuerId;
  /**
   * Facts this key may sign — `fact_id`s, plus the literal `identity:core`.
   * A proof under a key that does not list its fact is rejected.
   *
   * This list IS the default acceptance: a verifier given no
   * override accepts any issuer whose key lists the fact. An RP that wants to
   * narrow passes its own set.
   */
  facts: CredentialSchemaId[];
  /** base64url 96-byte compressed G2 point. */
  publicKey: string;
  /** Unix seconds. */
  notBefore: number;
  notAfter: number;
}

/** `GET https://oauth.ultidem.com/.well-known/ultidem-credential-issuers`. */
export interface CredentialIssuerDiscoveryDocument {
  v: typeof PRESENTATION_VERSION;
  ciphersuite: string;
  /** Decimal string of the fixed signer entropy; always `"1"`. */
  signerNymEntropy: string;
  pseudonymDst: string;
  keys: IssuerKeyRecord[];
}
