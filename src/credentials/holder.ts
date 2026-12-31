/** Construct fixture credentials and presentations without storage or transport. */

import { COMMITMENT_BYTES, G2_POINT_BYTES, PRESENTATION_VERSION, SIGNATURE_BYTES } from "./CIPHERSUITE.js";
import {
  canonicalOrigin,
  computePresentationHeader,
  computeRequestHash,
  credentialHeader,
  encodeSubject,
  fromBase64Url,
  monthNumberEnd,
  pseudonymContext,
  scalarFromHex,
  scalarToHex,
  toBase64Url,
  bytesEqual,
} from "./encoding.js";
import { clientPseudonymContext } from "./client-binding.js";
import type { MessageValue } from "./encoding.js";
import { deriveNymSecret, getDefaultEngine, randomScalar } from "./engine.js";
import { SCALAR_FIELD_ORDER } from "./CIPHERSUITE.js";
import type { BbsEngine } from "./engine.js";
import { encodeCredentialMessages } from "./layout.js";
import { IDENTITY_ACCEPTED_EXP_GRIDS, IDENTITY_CREDENTIAL_TYPE } from "./registry.js";
import { computeFactId, parseFactDefinition } from "./definition.js";
import type { FactDefinition } from "./definition.js";
import { schemaFromDefinition } from "./schema.js";
import { validateWalletRequest } from "./request.js";
import type {
  PresentationRequest,
  PresentationRequestCredential,
  PresentationRequestError,
} from "./request.js";
import type { CredentialSchema, CredentialSchemaId, SchemaResolver } from "./schema.js";
import type {
  HolderCredential,
  IssuanceRequest,
  Presentation,
  PresentationProof,
} from "./types.js";

// ---------------------------------------------------------------------------
// The nym secret
// ---------------------------------------------------------------------------

/** A fresh `s`. Call once per identity (or on explicit rotation). */
export function generateNymSecret(): bigint {
  // Exclude s = r - 1: it would make nym_secret = s + SIGNER_NYM_ENTROPY = 0,
  // whose pseudonym is the identity point at every origin. Only self-harming
  // (a colluder-chosen global subject), but cheap to rule out — and the
  // verifier independently rejects an identity-point pseudonym as
  // MALFORMED_PROOF, so a holder that skips this exclusion gains nothing.
  for (;;) {
    const s = randomScalar();
    if (s !== SCALAR_FIELD_ORDER - 1n) return s;
  }
}

// ---------------------------------------------------------------------------
// Issuance, client side
// ---------------------------------------------------------------------------

/** Commitment request and the local blind needed to complete issuance. */
export interface PendingIssuance {
  /** Send this (authenticated by the identity key) to the issuer. */
  request: IssuanceRequest;
  /** Keep beside the request until the response arrives; never sent. */
  secretProverBlind: string;
}

/** Test holder secret, requested fact and commitment options. */
export interface BeginIssuanceInput {
  s: bigint;
  fact: CredentialSchemaId;
  claims?: Record<string, unknown>;
  engine?: BbsEngine;
}

/** Step 1: commit to `s` with a fresh blind. Rejects with code ENGINE_UNAVAILABLE on load failure. */
export async function beginIssuance(input: BeginIssuanceInput): Promise<PendingIssuance> {
  const engine = input.engine ?? await getDefaultEngine().catch(() => undefined);
  if (!engine) throw Object.assign(new Error("Credential engine temporarily unavailable"), { code: "ENGINE_UNAVAILABLE" });
  const { commitmentWithProof, secretProverBlind } = await engine.nymCommit(input.s);
  const request: IssuanceRequest = {
    v: PRESENTATION_VERSION,
    fact: input.fact,
    commitment: toBase64Url(commitmentWithProof),
    ...(input.claims ? { claims: input.claims } : {}),
    // Tell the issuer this holder checks identity:core against the current
    // registry grid; without it the issuer falls back to the default weekly
    // lifetime.
    ...(input.fact === IDENTITY_CREDENTIAL_TYPE ? { expGrids: [...IDENTITY_ACCEPTED_EXP_GRIDS] } : {}),
  };
  return { request, secretProverBlind: scalarToHex(secretProverBlind) };
}

/** Reason a test holder refused an issuance response. */
export type CompleteIssuanceError =
  | "ENGINE_UNAVAILABLE"
  | "ISSUANCE_MALFORMED"
  | "ISSUANCE_FACT_MISMATCH"
  | "ISSUANCE_FACT_UNKNOWN"
  | "ISSUANCE_DEFINITION_MISMATCH"
  | "ISSUANCE_LAYOUT_INVALID"
  | "ISSUANCE_SIGNATURE_INVALID";

/** Completed credential or issuance failure. */
export type CompleteIssuanceResult =
  | { ok: true; credential: HolderCredential }
  | { ok: false; reason: CompleteIssuanceError };

/** Local commitment state, response and expected issuer key. */
export interface CompleteIssuanceInput {
  s: bigint;
  pending: PendingIssuance;
  response: unknown;
  /** The issuer's 96-byte G2 key for `response.kid`, from the discovery document. */
  issuerPublicKey: Uint8Array;
  resolver: SchemaResolver;
  engine?: BbsEngine;
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Step 3: unblind-verify the signature and produce the stored credential. */
export async function completeIssuance(input: CompleteIssuanceInput): Promise<CompleteIssuanceResult> {
  const r = input.response;
  if (
    !isRecord(r) ||
    r.v !== PRESENTATION_VERSION ||
    typeof r.kid !== "string" ||
    r.kid.length === 0 ||
    typeof r.signature !== "string" ||
    !isRecord(r.messages) ||
    !Number.isSafeInteger(r.iat) ||
    !Number.isSafeInteger(r.exp)
  ) {
    return { ok: false, reason: "ISSUANCE_MALFORMED" };
  }
  if (typeof r.fact !== "string" || r.fact !== input.pending.request.fact) {
    return { ok: false, reason: "ISSUANCE_FACT_MISMATCH" };
  }
  // The issuer sends the definition; the holder verifies it
  // rather than trusting it. Rehashing must reproduce the fact the holder
  // asked for, so an issuer cannot answer a request for one layout with
  // another. Once verified it is a resolvable schema even when the caller's
  // resolver has never heard of the fact, which is what lets a holder accept
  // a credential for a fact it is meeting for the first time.
  let entry = input.resolver.resolve(r.fact);
  let definition: FactDefinition | undefined;
  if (r.definition !== undefined) {
    const parsedDefinition = parseFactDefinition(r.definition);
    if (!parsedDefinition.ok) return { ok: false, reason: "ISSUANCE_DEFINITION_MISMATCH" };
    if ((await computeFactId(parsedDefinition.definition)) !== r.fact) {
      return { ok: false, reason: "ISSUANCE_DEFINITION_MISMATCH" };
    }
    definition = parsedDefinition.definition;
    entry = schemaFromDefinition(r.fact, definition);
  }
  if (!entry) return { ok: false, reason: "ISSUANCE_FACT_UNKNOWN" };
  const signature = fromBase64Url(r.signature);
  if (!signature || signature.length !== SIGNATURE_BYTES) return { ok: false, reason: "ISSUANCE_MALFORMED" };
  const commitment = fromBase64Url(input.pending.request.commitment);
  if (!commitment || commitment.length !== COMMITMENT_BYTES) return { ok: false, reason: "ISSUANCE_MALFORMED" };

  const messages = r.messages as Record<string, MessageValue>;
  const encoded = encodeCredentialMessages(entry, messages);
  if (!encoded.ok) return { ok: false, reason: "ISSUANCE_LAYOUT_INVALID" };
  if (messages.exp !== r.exp) return { ok: false, reason: "ISSUANCE_LAYOUT_INVALID" };
  if ("iat" in messages && messages.iat !== r.iat) return { ok: false, reason: "ISSUANCE_LAYOUT_INVALID" };
  if ((r.iat as number) >= (r.exp as number)) return { ok: false, reason: "ISSUANCE_LAYOUT_INVALID" };

  const secretProverBlind = scalarFromHex(input.pending.secretProverBlind);
  if (secretProverBlind === null) return { ok: false, reason: "ISSUANCE_MALFORMED" };

  if (input.issuerPublicKey.length !== G2_POINT_BYTES) return { ok: false, reason: "ISSUANCE_MALFORMED" };
  const engine = input.engine ?? await getDefaultEngine().catch(() => undefined);
  if (!engine) return { ok: false, reason: "ENGINE_UNAVAILABLE" };
  const { verified } = await engine.blindVerifyWithNym({
    publicKey: input.issuerPublicKey,
    signature,
    header: credentialHeader(entry.id),
    messages: encoded.messages,
    s: input.s,
    secretProverBlind,
  });
  if (!verified) return { ok: false, reason: "ISSUANCE_SIGNATURE_INVALID" };

  return {
    ok: true,
    credential: {
      fact: entry.id,
      ...(definition ? { definition } : {}),
      kid: r.kid,
      issuerPublicKey: toBase64Url(input.issuerPublicKey),
      signature: r.signature,
      messages: { ...messages },
      iat: r.iat as number,
      exp: r.exp as number,
      secretProverBlind: input.pending.secretProverBlind,
    },
  };
}

/** Check expiration at the supplied Unix second. */
export function isExpired(credential: Pick<HolderCredential, "exp">, now: number): boolean {
  return now >= credential.exp;
}

// ---------------------------------------------------------------------------
// Disclosure rules and planning
// ---------------------------------------------------------------------------

/** Why a requested fact was omitted from a plan. */
export type OmitReason =
  | "NOT_HELD"
  | "EXPIRED"
  | "VERIFIED_AT_TOO_OLD"
  | "MEMBER_NOT_HELD"
  | "DECLINED";

/** Selected credential, schema and disclosures. */
export interface PlannedProof {
  fact: CredentialSchemaId;
  schema: CredentialSchema;
  credential: HolderCredential;
  /** Layout message names to disclose, in layout order. */
  disclose: string[];
}

/** Selected proofs and omissions for a request. */
export interface PresentationPlan {
  proofs: PlannedProof[];
  /**
   * Reasons for local omissions. The relying party sees only the missing proofs.
   */
  omitted: { facts: CredentialSchemaId[]; reason: OmitReason }[];
}

/**
 * Names the holder discloses for one credential against one request entry.
 * Returns `null` when the credential cannot satisfy the entry — a requested
 * predicate is held as 0, i.e. was never established. The holder omits the
 * proof entirely rather than disclosing the 0, which is what makes "not
 * established" indistinguishable from "declined".
 */
export function disclosureFor(
  schema: CredentialSchema,
  credential: HolderCredential,
  requested: Pick<PresentationRequestCredential, "disclose" | "maxAgeDays"> | undefined,
): string[] | null {
  const names: string[] = [];
  const wanted = new Set(requested?.disclose ?? []);
  for (const spec of schema.messages) {
    const selected = spec.disclosure === "always" ||
      (spec.disclosure === "max-age" && requested?.maxAgeDays !== undefined) ||
      (spec.disclosure === "request" && wanted.has(spec.name));
    if (!selected) continue;
    if (spec.kind === "predicate" && credential.messages[spec.name] !== 1) return null;
    names.push(spec.name);
  }
  return names;
}

/** Available credentials and consent choices for one request. */
export interface PlanPresentationInput {
  request: PresentationRequest;
  credentials: readonly HolderCredential[];
  now: number;
  /**
   * Facts the user declined in consent; their proofs are dropped. An
   * entry is declined when ANY fact in its accept-set is named, since consent
   * is one row per entry however many revisions that row accepts.
   */
  declined?: readonly CredentialSchemaId[];
  resolver: SchemaResolver;
}

/** Proof plan or a refusal when the identity proof is unavailable. */
export type PlanPresentationResult =
  | { ok: true; plan: PresentationPlan }
  | { ok: false; reason: "IDENTITY_CREDENTIAL_UNAVAILABLE" };

function selectOne(
  input: Pick<PlanPresentationInput, "credentials" | "now" | "resolver">,
  fact: CredentialSchemaId,
  requested: PresentationRequestCredential | undefined,
): PlannedProof | Exclude<OmitReason, "DECLINED"> {
  const schema = input.resolver.resolve(fact);
  if (!schema) return "NOT_HELD";
  let held = false;
  let live = false;
  // Prefer the freshest credential that satisfies the request.
  let best: PlannedProof | undefined;
  let stale = false;
  for (const credential of input.credentials) {
    if (credential.fact !== fact) continue;
    held = true;
    if (isExpired(credential, input.now)) continue;
    live = true;
    if (best && (credential.exp - best.credential.exp || credential.iat - best.credential.iat) <= 0) continue;
    const disclose = disclosureFor(schema, credential, requested);
    if (!disclose) continue;
    if (requested?.maxAgeDays !== undefined) {
      const month = credential.messages.verified_at;
      const end = typeof month === "number" ? monthNumberEnd(month) : NaN;
      if (!Number.isFinite(end) || input.now - end > requested.maxAgeDays * 86_400) {
        stale = true;
        continue;
      }
    }
    best = { fact, schema, credential, disclose };
  }
  if (best) return best;
  if (!held) return "NOT_HELD";
  if (!live) return "EXPIRED";
  return stale ? "VERIFIED_AT_TOO_OLD" : "MEMBER_NOT_HELD";
}

/**
 * Select one consent row without requiring an identity credential. Success
 * returns the exact proof inputs. Failure identifies the relevant member
 * (null when none is held), for local display only.
 */
export function selectPresentationCredential(
  input: Omit<PlanPresentationInput, "request"> & { requested: PresentationRequestCredential },
): PlannedProof | { fact: CredentialSchemaId | null; reason: OmitReason } {
  const { requested, declined } = input;
  const refused = requested.facts.find(fact => declined?.includes(fact));
  if (refused !== undefined) return { fact: refused, reason: "DECLINED" };

  let failure: { fact: CredentialSchemaId | null; reason: OmitReason } = { fact: null, reason: "NOT_HELD" };
  for (const fact of requested.facts) {
    const chosen = selectOne(input, fact, requested);
    if (typeof chosen !== "string") return chosen;
    if (chosen === "NOT_HELD") continue;
    if (chosen === "VERIFIED_AT_TOO_OLD" || failure.reason === "NOT_HELD" ||
        (chosen === "MEMBER_NOT_HELD" && failure.reason === "EXPIRED")) {
      failure = { fact, reason: chosen };
    }
  }
  return failure;
}

/** Choose, per request entry, a held, unexpired credential that satisfies it. */
export function planPresentation(input: PlanPresentationInput): PlanPresentationResult {
  const proofs: PlannedProof[] = [];
  const omitted: PresentationPlan["omitted"] = [];

  const identity = selectOne(input, IDENTITY_CREDENTIAL_TYPE, undefined);
  if (typeof identity === "string") return { ok: false, reason: "IDENTITY_CREDENTIAL_UNAVAILABLE" };
  proofs.push(identity);

  for (const requested of input.request.credentials) {
    const chosen = selectPresentationCredential({ ...input, requested });
    if ("reason" in chosen) omitted.push({ facts: [...requested.facts], reason: chosen.reason });
    else proofs.push(chosen);
  }
  return { ok: true, plan: { proofs, omitted } };
}

// ---------------------------------------------------------------------------
// buildPresentation
// ---------------------------------------------------------------------------

/** Reason a fixture presentation could not be built. */
export type BuildPresentationError =
  | "ENGINE_UNAVAILABLE"
  | "ORIGIN_MISMATCH"
  | PresentationRequestError
  | "IDENTITY_CREDENTIAL_UNAVAILABLE"
  | "CREDENTIAL_CORRUPT"
  | "PSEUDONYM_MISMATCH";

/** Generated presentation with omissions or a refusal. */
export type BuildPresentationResult =
  | { ok: true; presentation: Presentation; omitted: PresentationPlan["omitted"] }
  | { ok: false; reason: BuildPresentationError };

/** Holder credentials, request and signing context for a fixture. */
export interface BuildPresentationInput {
  /** Real page origin from the wallet's trusted browser context. For a brokered
   * sign-in, use the RP origin vouched for by the trusted provider. */
  origin: string;
  /** Confirm the wallet verified this client's binding for that origin, or
   * a trusted provider is vouching for its own client. Parsing alone is insufficient. */
  clientBindingVerified: true;
  /** The RP's request, exactly as received. */
  request: unknown;
  credentials: readonly HolderCredential[];
  s: bigint;
  /** Unix seconds; becomes the presentation `ts`. */
  now: number;
  declined?: readonly CredentialSchemaId[];
  resolver: SchemaResolver;
  engine?: BbsEngine;
}

/**
 * Produce the presentation for a validated request. Every proof is bound to
 * `presentation_header(origin, nonce, ts, request_hash)` and carries the
 * pseudonym for the request's client; `sub` is that pseudonym encoded.
 */
export async function buildPresentation(input: BuildPresentationInput): Promise<BuildPresentationResult> {
  // A holder resolves only what it holds, and a request may name a
  // fact it does not have. That is an omitted proof, not a rejected
  // request — refusing outright would tell the RP "not held" out loud.
  const validated = validateWalletRequest(input.request, input.resolver, { allowUnresolved: true });
  if (!validated.ok) return validated;
  const request = validated.request;
  if (typeof input.origin !== "string" || canonicalOrigin(input.origin) !== input.origin) {
    return { ok: false, reason: "ORIGIN_NOT_CANONICAL" };
  }
  if (input.origin !== request.origin) return { ok: false, reason: "ORIGIN_MISMATCH" };
  if (input.clientBindingVerified !== true) return { ok: false, reason: "CLIENT_BINDING_MISMATCH" };

  const planned = planPresentation({
    request,
    credentials: input.credentials,
    now: input.now,
    ...(input.declined ? { declined: input.declined } : {}),
    resolver: input.resolver,
  });
  if (!planned.ok) return planned;

  const engine = input.engine ?? await getDefaultEngine().catch(() => undefined);
  if (!engine) return { ok: false, reason: "ENGINE_UNAVAILABLE" };
  const requestHash = await computeRequestHash(request);
  const presentationHeader = await computePresentationHeader({
    origin: request.origin,
    nonce: request.nonce,
    ts: input.now,
    requestHash,
  });
  // Client-keyed: the same subject on every origin this client owns.
  const context = pseudonymContext(clientPseudonymContext(request.client.issuer, request.client.id));

  const nymSecret = deriveNymSecret(input.s);
  const proofs: PresentationProof[] = [];
  let pseudonym: Uint8Array | undefined;
  for (const item of planned.plan.proofs) {
    const encoded = encodeCredentialMessages(item.schema, item.credential.messages);
    const signature = fromBase64Url(item.credential.signature);
    const secretProverBlind = scalarFromHex(item.credential.secretProverBlind);
    if (!encoded.ok || !signature || signature.length !== SIGNATURE_BYTES || secretProverBlind === null) {
      return { ok: false, reason: "CREDENTIAL_CORRUPT" };
    }
    const disclosedIndexes = item.disclose.map((name) => item.schema.messages.findIndex((m) => m.name === name));
    const issuerPublicKey = fromBase64Url(item.credential.issuerPublicKey);
    if (!issuerPublicKey || issuerPublicKey.length !== G2_POINT_BYTES) {
      return { ok: false, reason: "CREDENTIAL_CORRUPT" };
    }
    const { proof, pseudonym: nym } = await engine.proofGenWithPseudonym({
      publicKey: issuerPublicKey,
      signature,
      header: credentialHeader(item.fact),
      presentationHeader,
      nymSecret,
      context,
      messages: encoded.messages,
      disclosedIndexes,
      secretProverBlind,
    }).catch(() => ({ proof: undefined, pseudonym: undefined }));
    if (!proof || !nym) return { ok: false, reason: "CREDENTIAL_CORRUPT" };
    if (pseudonym && !bytesEqual(pseudonym, nym)) return { ok: false, reason: "PSEUDONYM_MISMATCH" };
    pseudonym = nym;
    const disclosed: Record<string, MessageValue> = {};
    for (const name of item.disclose) disclosed[name] = item.credential.messages[name] as MessageValue;
    proofs.push({
      fact: item.fact,
      kid: item.credential.kid,
      disclosed,
      proof: toBase64Url(proof),
      nym: toBase64Url(nym),
    });
  }
  if (!pseudonym) return { ok: false, reason: "IDENTITY_CREDENTIAL_UNAVAILABLE" };

  return {
    ok: true,
    presentation: { v: PRESENTATION_VERSION, sub: encodeSubject(pseudonym), ts: input.now, proofs },
    omitted: planned.plan.omitted,
  };
}
