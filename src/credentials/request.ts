/**
 * Presentation requests.
 *
 * Each entry names a SET of acceptable definitions for one slot rather than a
 * single type ID. That is how a definition revision is expressed: content
 * addressing is unforgiving, so editing a definition produces a different
 * fact, and a relying party that will take either lists both.
 *
 * The 8-entry cap counts ENTRIES, not definitions — an entry listing three
 * acceptable revisions of one fact is still one proof and one consent row.
 * The cap bounds the consent prompt to a length a user will actually read,
 * which is also what bounds combination fingerprinting; it was never a bytes
 * or compute limit.
 */

import { isUnicodeText } from "../internal/utf8.js";
import { MAX_NONCE_CHARS, MAX_PROOFS_PER_REQUEST, MIN_NONCE_CHARS, PRESENTATION_VERSION } from "./CIPHERSUITE.js";
import { isFactId } from "./definition.js";
import type { FactId } from "./definition.js";
import { canonicalOrigin } from "./encoding.js";
import { IDENTITY_CREDENTIAL_TYPE } from "./registry.js";
import type { CredentialSchema, SchemaResolver } from "./schema.js";
import { decodeClientBinding, isClientId } from "./client-binding.js";
import type { PresentationRequestClient } from "./client-binding.js";

/** Alternative fact IDs and the disclosures requested from one of them. */
export interface PresentationRequestCredential {
  /**
   * Acceptable definitions for this slot, most preferred first. One to 64 facts.
   * Every one must agree on the disclosability of every requested name, so
   * whichever the holder presents, the relying party gets the same shape.
   */
  facts: FactId[];
  /** Slot names to disclose (`v1`…`v16`). Only `disclosure: "request"` slots. */
  disclose: string[];
  /** Also disclose `verified_at` and bound its age. */
  maxAgeDays?: number;
}

/** Versioned request binding the origin, client, nonce and requested facts. */
export interface PresentationRequest {
  v: typeof PRESENTATION_VERSION;
  /**
   * The canonical origin the presentation is made on, exactly as
   * `canonicalOrigin` renders it. Every proof is bound to it (the presentation
   * header), and it must be one of the origins the client binding lists.
   */
  origin: string;
  /**
   * The relying-party client the subject is for (client-keyed pseudonyms). The
   * pseudonym context is `clientPseudonymContext(client.issuer, client.id)`, so
   * every origin one client owns sees the same `sub`. See client-binding.ts.
   */
  client: PresentationRequestClient;
  /** RP-generated, ≥128 bits, single use. */
  nonce: string;
  /** `identity:core` is always included and never listed. */
  credentials: PresentationRequestCredential[];
}

/** Reason a request failed validation. */
export type PresentationRequestError =
  | "MALFORMED_REQUEST"
  | "UNSUPPORTED_VERSION"
  | "ORIGIN_NOT_CANONICAL"
  | "NONCE_INVALID"
  | "TOO_MANY_PROOFS"
  | "FACTS_EMPTY"
  | "FACT_ID_MALFORMED"
  | "UNKNOWN_FACT"
  | "IDENTITY_CORE_NOT_REQUESTABLE"
  | "DUPLICATE_FACT"
  | "UNKNOWN_MESSAGE"
  | "MESSAGE_NOT_DISCLOSABLE"
  | "ACCEPT_SET_DISAGREES"
  | "MAX_AGE_INVALID"
  // `client` is missing or malformed.
  | "CLIENT_INVALID"
  // The binding is for another issuer or client, or does not list `origin`.
  // (A consistency check on the decoded binding; its SIGNATURE is the holder's
  // to verify, against the IdP's JWKS — see verifyClientBinding.)
  | "CLIENT_BINDING_MISMATCH";

/** Checked request or the reason for refusal. */
export type ValidatePresentationRequestResult =
  | { ok: true; request: PresentationRequest }
  | { ok: false; reason: PresentationRequestError; detail?: string | undefined };

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const NONCE_RE = /^[!-~]+$/u;

const REQUEST_KEYS = ["v", "origin", "client", "nonce", "credentials"];
// Allow many revisions while bounding resolver calls and consent work per entry.
const MAX_FACTS_PER_ENTRY = 64;
const ENTRY_KEYS = ["facts", "disclose", "maxAgeDays"];

/**
 * Holder validation can omit unknown facts. Relying parties must resolve every requested layout.
 */
export interface ValidateWalletRequestOptions {
  /**
   * Accept an entry naming a fact the resolver cannot answer for, instead of
   * failing the whole request with `UNKNOWN_FACT`.
   *
   * For a HOLDER, which resolves only the facts it actually holds. A
   * request may name a fact the user does not have. That is an
   * OMITTED proof, never a rejected request — a verifier must not be able to
   * tell "declined" from "not held", and refusing the whole request would
   * announce it loudly. The disclose-name checks are skipped for the
   * unresolvable members, because there is no layout to check against; the
   * holder reports the entry as unavailable instead.
   *
   * A VERIFIER must leave this off: it built the request, so a fact it cannot
   * resolve is its own misconfiguration.
   */
  allowUnresolved?: boolean;
}

/** Validate request fields and resolve the requested facts under the supplied policy. */
export function validateWalletRequest(
  input: unknown,
  resolver: SchemaResolver,
  options: ValidateWalletRequestOptions = {},
): ValidatePresentationRequestResult {
  if (!isRecord(input)) return { ok: false, reason: "MALFORMED_REQUEST" };
  if (Object.keys(input).some((k) => !REQUEST_KEYS.includes(k))) {
    return { ok: false, reason: "MALFORMED_REQUEST" };
  }
  if (input.v !== PRESENTATION_VERSION) return { ok: false, reason: "UNSUPPORTED_VERSION" };
  if (typeof input.origin !== "string" || canonicalOrigin(input.origin) !== input.origin) {
    return { ok: false, reason: "ORIGIN_NOT_CANONICAL" };
  }
  const nonce = input.nonce;
  if (
    typeof nonce !== "string" ||
    nonce.length < MIN_NONCE_CHARS ||
    nonce.length > MAX_NONCE_CHARS ||
    !NONCE_RE.test(nonce)
  ) {
    return { ok: false, reason: "NONCE_INVALID" };
  }
  const client = input.client;
  if (
    !isRecord(client) ||
    Object.keys(client).length !== 3 ||
    typeof client.issuer !== "string" ||
    canonicalOrigin(client.issuer) !== client.issuer ||
    !isClientId(client.id) ||
    typeof client.binding !== "string"
  ) {
    return { ok: false, reason: "CLIENT_INVALID" };
  }
  const binding = decodeClientBinding(client.binding);
  if (!binding) return { ok: false, reason: "CLIENT_INVALID" };
  if (
    binding.payload.iss !== client.issuer ||
    binding.payload.sub !== client.id ||
    !binding.payload.origins.includes(input.origin)
  ) {
    return { ok: false, reason: "CLIENT_BINDING_MISMATCH" };
  }
  if (!Array.isArray(input.credentials)) return { ok: false, reason: "MALFORMED_REQUEST" };
  // Entries, not definitions: an accept-set of three revisions is one row.
  if (input.credentials.length > MAX_PROOFS_PER_REQUEST) return { ok: false, reason: "TOO_MANY_PROOFS" };

  const seen = new Set<string>();
  const credentials: PresentationRequestCredential[] = [];

  for (const item of input.credentials as unknown[]) {
    if (!isRecord(item)) return { ok: false, reason: "MALFORMED_REQUEST" };
    if (Object.keys(item).some((k) => !ENTRY_KEYS.includes(k))) {
      return { ok: false, reason: "MALFORMED_REQUEST" };
    }

    if (!Array.isArray(item.facts) || item.facts.length > MAX_FACTS_PER_ENTRY) return { ok: false, reason: "MALFORMED_REQUEST" };
    if (item.facts.length === 0) return { ok: false, reason: "FACTS_EMPTY" };
    const facts: FactId[] = [];
    const schemas: CredentialSchema[] = [];
    for (const raw of item.facts as unknown[]) {
      if (raw === IDENTITY_CREDENTIAL_TYPE) return { ok: false, reason: "IDENTITY_CORE_NOT_REQUESTABLE" };
      if (!isFactId(raw)) return { ok: false, reason: "FACT_ID_MALFORMED", detail: typeof raw === "string" ? raw : undefined };
      // A fact may not appear twice, in this entry or any other: two entries
      // over one fact would be two proofs from one credential, which the
      // verifier rejects anyway and which double-counts the consent row.
      if (seen.has(raw)) return { ok: false, reason: "DUPLICATE_FACT", detail: raw };
      seen.add(raw);
      const schema = resolver.resolve(raw);
      if (!schema && !options.allowUnresolved) return { ok: false, reason: "UNKNOWN_FACT", detail: raw };
      facts.push(raw);
      if (schema) schemas.push(schema);
    }

    const disclose = Object.hasOwn(item, "disclose") ? item.disclose : [];
    if (!Array.isArray(disclose) || !disclose.every(isUnicodeText)) {
      return { ok: false, reason: "MALFORMED_REQUEST" };
    }
    const names = [...disclose] as string[];
    if (new Set(names).size !== names.length) return { ok: false, reason: "MALFORMED_REQUEST" };

    // With `allowUnresolved`, an entry whose members are all unknown has no
    // layout to check names against. It is carried through as-is; the holder
    // reports it unavailable, which is what "not held" looks like anyway.
    for (const name of names) {
      if (schemas.length === 0) break;
      // The first schema decides whether the name is requestable at all; the
      // rest must agree, or the relying party's result would depend on which
      // revision the holder happened to hold.
      const first = schemas[0] as CredentialSchema;
      const spec = first.messages.find((m) => m.name === name);
      if (!spec) return { ok: false, reason: "UNKNOWN_MESSAGE", detail: name };
      if (spec.disclosure !== "request") return { ok: false, reason: "MESSAGE_NOT_DISCLOSABLE", detail: name };
      for (const other of schemas.slice(1)) {
        const alt = other.messages.find((m) => m.name === name);
        if (!alt || alt.disclosure !== "request" || alt.encoding !== spec.encoding || alt.kind !== spec.kind) {
          return { ok: false, reason: "ACCEPT_SET_DISAGREES", detail: name };
        }
      }
    }

    let maxAgeDays: number | undefined;
    if (item.maxAgeDays !== undefined) {
      // Every shape carries verified_at, so freshness is askable of
      // any fact.
      if (!Number.isSafeInteger(item.maxAgeDays) || (item.maxAgeDays as number) <= 0) {
        return { ok: false, reason: "MAX_AGE_INVALID" };
      }
      maxAgeDays = item.maxAgeDays as number;
    }

    credentials.push(
      maxAgeDays === undefined ? { facts, disclose: names } : { facts, disclose: names, maxAgeDays },
    );
  }

  return {
    ok: true,
    request: {
      v: PRESENTATION_VERSION,
      origin: input.origin,
      client: { issuer: client.issuer, id: client.id, binding: client.binding },
      nonce,
      credentials,
    },
  };
}

/** The entry, if any, whose accept-set contains `factId`. */
export function requestEntryFor(
  request: PresentationRequest,
  factId: string,
): PresentationRequestCredential | undefined {
  return request.credentials.find((entry) => entry.facts.includes(factId));
}
