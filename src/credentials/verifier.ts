import { isUnicodeText } from "../internal/utf8.js";
import { factAssuranceLevel } from "../mrtd/fact-level.js";
import type { AssuranceLevel } from "../mrtd/assurance.js";
/** Validate structure before pairings. Within each phase the first encountered failure wins. */

import {
  G1_POINT_BYTES,
  G2_POINT_BYTES,
  MAX_PRESENTATION_BYTES,
  PRESENTATION_TS_SKEW_SECONDS,
  PRESENTATION_VERSION,
} from "./CIPHERSUITE.js";
import {
  bytesEqual,
  canonicalOrigin,
  computePresentationHeader,
  computeRequestHash,
  credentialHeader,
  decodeSubject,
  encodeMessage,
  fromBase64Url,
  isOnExpGrid,
  isValidMessageValue,
  monthNumberEnd,
  pseudonymContext,
} from "./encoding.js";
import { clientPseudonymContext } from "./client-binding.js";
import type { MessageValue } from "./encoding.js";
import { expectedProofLength } from "./proof-length.js";
import { snapshotPoint } from "./discovery.js";
import { getDefaultEngine } from "./engine.js";
import type { ProofVerifyInput } from "./engine.js";

/** The only engine operation a relying party needs to implement. */
export interface BbsEngine {
  /** Verify a proof against the supplied public inputs. */
  proofVerifyWithPseudonym(input: ProofVerifyInput): Promise<boolean>;
}
import { IDENTITY_CREDENTIAL_TYPE } from "./registry.js";
import type { IssuerId } from "./registry.js";
import { validatePresentationRequest } from "./strict-request.js";
import type { PresentationRequestCredential } from "./request.js";
import type {
  CredentialSchema,
  CredentialSchemaId,
  SchemaResolver,
} from "./schema.js";
import type { IssuerKeyRecord } from "./types.js";

/** Every reason `verifySignInPresentation` can return, grouped by verification phase. */
export const VERIFY_PRESENTATION_REASONS = [
  // Step 0: body above MAX_PRESENTATION_BYTES; rejected unread.
  "PRESENTATION_TOO_LARGE",
  // Step 1: the RP's own request does not validate (see `validatePresentationRequest`).
  "INVALID_REQUEST",
  // The `origin` argument is not canonical, or differs from the request's.
  "ORIGIN_NOT_CANONICAL",
  // Not a JSON object of the presentation format.
  "MALFORMED_PRESENTATION",
  "UNSUPPORTED_VERSION",
  // `ts` outside ±PRESENTATION_TS_SKEW_SECONDS of `now`.
  "TIMESTAMP_OUT_OF_WINDOW",
  // Replay protection was missing, ambiguous or refused the nonce.
  "NONCE_REPLAYED",
  // Step 2: structure against the request.
  "PROOF_FACT_NOT_REQUESTED",
  "DUPLICATE_PROOF_FACT",
  // Two proofs drawn from ONE request entry's accept-set: one slot, one proof.
  "DUPLICATE_PROOF_SLOT",
  "DISCLOSURE_NOT_REQUESTED",
  "IAT_DISCLOSED",
  "VERIFIED_AT_UNEXPECTED",
  "EXP_MISSING",
  // An `always`-rule message other than `exp` (identity `assurance`) absent.
  "ASSURANCE_MISSING",
  "VERIFIED_AT_MISSING",
  // Proof bytes of the wrong length for the layout, or not decodable.
  "MALFORMED_PROOF",
  // Zero or more than one `identity:core` proof.
  "IDENTITY_PROOF_MISSING",
  // Step 4 (byte equality, before any pairing).
  "PSEUDONYM_MISMATCH",
  "SUBJECT_MISMATCH",
  // Step 3: per proof.
  "ENGINE_UNAVAILABLE",
  "UNKNOWN_ISSUER_KEY",
  "ISSUER_NOT_ACCEPTED",
  "ISSUER_KEY_NOT_VALID",
  "EXP_OFF_GRID",
  "CREDENTIAL_EXPIRED",
  "VERIFIED_AT_TOO_OLD",
  // A predicate disclosed with a value other than 1. Absent is the constant
  // 0, and disclosing it would prove a negative.
  "FACT_VALUE_INVALID",
  "INVALID_PROOF",
] as const;

/** Stable reason for a failed presentation verification. */
export type VerifyPresentationReason =
  (typeof VERIFY_PRESENTATION_REASONS)[number];

/** Disclosures and expiration of a verified proof. */
export interface VerifiedCredential {
  /** The schema ID proved: `identity:core`, or the `fact_id`. */
  fact: CredentialSchemaId;
  disclosed: Record<string, MessageValue>;
  exp: number;
}

/** Verified subject, disclosures and omissions, or a refusal. */
export type VerifyPresentationResult =
  | {
      ok: true;
      sub: string;
      credentials: VerifiedCredential[];
      /**
       * Unanswered sets of fact IDs. A successful presentation can omit
       * a requested fact. Require the verified disclosures your policy needs.
       */
      omitted: CredentialSchemaId[][];
    }
  | { ok: false; reason: VerifyPresentationReason };

/** Choose exactly one way to spend the server's single-use nonce. */
export type NonceProtection =
  | {
      /** Atomically spend the nonce. Only literal true succeeds. Errors refuse the request. */
      consumeNonce: (nonce: string) => Promise<boolean>;
      nonceAlreadyConsumed?: never;
    }
  | {
      /** Set only after atomically retrieving and deleting the stored request. */
      nonceAlreadyConsumed: true;
      consumeNonce?: never;
    };

/** Server-owned request and policy, presentation and required replay protection. */
export type VerifySignInPresentationInput = NonceProtection & {
  /**
   * The presentation: the raw request body (string or bytes) for the step-0
   * ceiling to apply before parsing, or an already-parsed object.
   */
  presentation: unknown;
  /** The RP's OWN copy of the request it sent — never taken from the presentation. */
  request: unknown;
  /** The RP's canonical origin. Must equal `request.origin`. */
  origin: string;
  /** Issuer keys from the discovery document, cached by the RP. */
  issuerKeys: readonly IssuerKeyRecord[];
  /** Unix seconds. Defaults to the system clock. */
  now?: number;
  /**
   * Local, verified layouts for every fact in the saved request.
   */
  resolver: SchemaResolver;
  /**
   * Which issuers this RP accepts per fact. OMIT to accept any issuer whose
   * discovery-document key lists the fact. A map can only narrow this set.
   * An empty entry accepts nobody for that fact.
   */
  acceptedIssuers?: ReadonlyMap<CredentialSchemaId, readonly IssuerId[]>;
  engine?: BbsEngine;
};

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const fail = (
  reason: VerifyPresentationReason,
): { ok: false; reason: VerifyPresentationReason } => ({ ok: false, reason });

function snapshotKeys(records: readonly IssuerKeyRecord[]) {
  const keys = new Map<string, ReturnType<typeof prepareKey>>();
  for (const record of records) {
    // Preserve first-match lookup for caller-supplied lists.
    if (!keys.has(record.kid)) keys.set(record.kid, prepareKey(record));
  }
  return keys;
}

function prepareKey(record: IssuerKeyRecord) {
  const { kid, issuer, notBefore, notAfter, facts } = record;
  return {
    kid,
    issuer,
    notBefore,
    notAfter,
    facts: new Set(facts),
    decode: snapshotPoint(record),
  };
}

interface ParsedProof {
  fact: CredentialSchemaId;
  schema: CredentialSchema;
  kid: string;
  disclosed: Record<string, MessageValue>;
  proof: Uint8Array;
  nym: Uint8Array;
}

function parsePresentation(
  input: string | Uint8Array | unknown,
):
  | { ok: true; value: unknown }
  | { ok: false; reason: VerifyPresentationReason } {
  if (typeof input === "string" || input instanceof Uint8Array) {
    // A string's UTF-8 byte length is never below its UTF-16 code-unit
    // length, so an over-long string is rejected before it is even encoded.
    if (typeof input === "string" && input.length > MAX_PRESENTATION_BYTES) {
      return { ok: false, reason: "PRESENTATION_TOO_LARGE" };
    }
    if (typeof input === "string" && !isUnicodeText(input))
      return fail("MALFORMED_PRESENTATION");
    const bytes =
      typeof input === "string" ? new TextEncoder().encode(input) : input;
    if (bytes.length > MAX_PRESENTATION_BYTES)
      return { ok: false, reason: "PRESENTATION_TOO_LARGE" };
    try {
      return {
        ok: true,
        value: JSON.parse(
          new TextDecoder("utf-8", { fatal: true }).decode(bytes),
        ),
      };
    } catch {
      return { ok: false, reason: "MALFORMED_PRESENTATION" };
    }
  }
  // Verify the same JSON snapshot that passed the byte ceiling.
  try {
    const json = JSON.stringify(input);
    if (new TextEncoder().encode(json).length > MAX_PRESENTATION_BYTES) {
      return { ok: false, reason: "PRESENTATION_TOO_LARGE" };
    }
    return { ok: true, value: JSON.parse(json) };
  } catch {
    return { ok: false, reason: "MALFORMED_PRESENTATION" };
  }
}

/**
 * Verify a sign-in against the server's request and issuer policy. A nonce
 * hook spends the nonce after timestamp validation, even if a later check fails.
 */
export async function verifySignInPresentation(
  input: VerifySignInPresentationInput,
): Promise<VerifyPresentationResult> {
  const result = await verifySignInPresentationWithProvenance(input);
  if (!result.ok) return result;
  const credentials = result.credentials.map(({ fact, disclosed, exp }) => ({
    fact,
    disclosed,
    exp,
  }));
  return { ...result, credentials };
}

/** Verified disclosures with the signing key and issuer. */
export interface VerifiedFact extends VerifiedCredential {
  factName: string;
  issuer: string;
  kid: string;
  assuranceLevel: AssuranceLevel;
}

/** Verification result retaining issuer provenance for policy checks. */
export type VerifyPresentationWithProvenanceResult =
  | {
      ok: true;
      sub: string;
      credentials: VerifiedFact[];
      omitted: CredentialSchemaId[][];
    }
  | { ok: false; reason: VerifyPresentationReason };

/**
 * Verify once and retain each proof's signing identity and assurance level.
 * Use a verified schema resolver and require the fact your policy depends on.
 * @example
 * const result = await verifySignInPresentationWithProvenance(input);
 * if (result.ok) {
 *   const age = result.credentials.find(c => c.fact === ageId);
 *   if (!age || !meetsAssuranceLevel(age.assuranceLevel, "substantial")) throw Error("Missing evidence");
 * }
 */
export async function verifySignInPresentationWithProvenance(
  input: VerifySignInPresentationInput,
): Promise<VerifyPresentationWithProvenanceResult> {
  const now = input.now ?? Math.floor(Date.now() / 1000);

  // ---- 0. Byte ceiling, before parsing.
  const parsed = parsePresentation(input.presentation);
  if (!parsed.ok) return fail(parsed.reason);

  // ---- 1. The RP's own request and origin; version; timestamp window.
  // Use the layouts actually checked by request validation, even for a
  // caller-supplied resolver backed by a mutable catalog.
  const schemas = new Map<CredentialSchemaId, CredentialSchema>();
  const resolve = (id: CredentialSchemaId): CredentialSchema | null => {
    const entry = input.resolver.resolve(id);
    if (!entry) return null;
    const snapshot = {
      ...entry,
      messages: entry.messages.map((message) => ({ ...message })),
    };
    schemas.set(id, snapshot);
    return snapshot;
  };
  const validated = validatePresentationRequest(input.request, {
    resolve,
    factIds: () => input.resolver.factIds(),
  });
  if (!validated.ok) return fail("INVALID_REQUEST");
  const request = validated.request;
  const origin = canonicalOrigin(input.origin);
  if (origin === null || origin !== input.origin || origin !== request.origin)
    return fail("ORIGIN_NOT_CANONICAL");

  const p = parsed.value;
  if (
    !isRecord(p) ||
    Object.keys(p).some((k) => !["v", "sub", "ts", "proofs"].includes(k))
  ) {
    return fail("MALFORMED_PRESENTATION");
  }
  if (p.v !== PRESENTATION_VERSION) return fail("UNSUPPORTED_VERSION");
  if (typeof p.sub !== "string" || !Array.isArray(p.proofs))
    return fail("MALFORMED_PRESENTATION");
  if (!Number.isSafeInteger(p.ts)) return fail("MALFORMED_PRESENTATION");
  const ts = p.ts as number;
  // Written as "not within", so a clock that is not a number refuses. `NaN`
  // compares false both ways: `> skew` would let it through here, and through
  // every key-window and expiry comparison below.
  if (!(Math.abs(ts - now) <= PRESENTATION_TS_SKEW_SECONDS))
    return fail("TIMESTAMP_OUT_OF_WINDOW");
  // A store or engine can suspend verification while the caller updates its policy.
  const sub = p.sub;
  const issuerKeys = snapshotKeys(input.issuerKeys);
  const acceptedIssuers = new Map(
    Array.from(
      input.acceptedIssuers ?? [],
      ([id, list]) => [id, [...list]] as const,
    ),
  );
  resolve(IDENTITY_CREDENTIAL_TYPE);
  const { engine: suppliedEngine, consumeNonce, nonceAlreadyConsumed } = input;
  if (consumeNonce === undefined) {
    if (nonceAlreadyConsumed !== true) return fail("NONCE_REPLAYED");
  } else {
    if (
      nonceAlreadyConsumed !== undefined ||
      typeof consumeNonce !== "function"
    )
      return fail("NONCE_REPLAYED");
    try {
      if ((await consumeNonce(request.nonce)) !== true)
        return fail("NONCE_REPLAYED");
    } catch {
      return fail("NONCE_REPLAYED");
    }
  }
  const expectedNym = decodeSubject(sub);
  if (!expectedNym) return fail("MALFORMED_PRESENTATION");

  // ---- 2. Structure against the request, before any cryptography.
  // One entry may accept several definitions of a fact, so the map is
  // fact -> entry and several facts can point at the same entry.
  const requested = new Map<
    CredentialSchemaId,
    PresentationRequestCredential
  >();
  for (const c of request.credentials)
    for (const fact of c.facts) requested.set(fact, c);

  const proofs: ParsedProof[] = [];
  const seenFacts = new Set<CredentialSchemaId>();
  const seenEntries = new Set<PresentationRequestCredential>();
  let identityCount = 0;
  for (const raw of p.proofs as unknown[]) {
    if (
      !isRecord(raw) ||
      Object.keys(raw).some(
        (k) => !["fact", "kid", "disclosed", "proof", "nym"].includes(k),
      )
    ) {
      return fail("MALFORMED_PRESENTATION");
    }
    if (
      typeof raw.kid !== "string" ||
      raw.kid.length === 0 ||
      !isRecord(raw.disclosed)
    ) {
      return fail("MALFORMED_PRESENTATION");
    }
    if (typeof raw.proof !== "string" || typeof raw.nym !== "string")
      return fail("MALFORMED_PRESENTATION");
    const fact = raw.fact;
    if (typeof fact !== "string") return fail("MALFORMED_PRESENTATION");
    const ask = requested.get(fact);
    if (fact === IDENTITY_CREDENTIAL_TYPE) identityCount += 1;
    else if (!ask) return fail("PROOF_FACT_NOT_REQUESTED");
    if (seenFacts.has(fact)) return fail("DUPLICATE_PROOF_FACT");
    seenFacts.add(fact);
    // One request entry is one slot, so two proofs drawn from the same
    // accept-set are two answers to one question.
    if (ask) {
      if (seenEntries.has(ask)) return fail("DUPLICATE_PROOF_SLOT");
      seenEntries.add(ask);
    }

    const entry = schemas.get(fact);
    if (!entry) return fail("PROOF_FACT_NOT_REQUESTED");
    const allowed = new Set(ask?.disclose ?? []);
    const disclosed: Record<string, MessageValue> = {};
    for (const [name, value] of Object.entries(raw.disclosed)) {
      const spec = entry.messages.find((m) => m.name === name);
      if (!spec) return fail("DISCLOSURE_NOT_REQUESTED");
      if (spec.name === "iat") return fail("IAT_DISCLOSED");
      if (!spec.disclosable) return fail("DISCLOSURE_NOT_REQUESTED");
      if (spec.disclosure === "request" && !allowed.has(name))
        return fail("DISCLOSURE_NOT_REQUESTED");
      if (spec.disclosure === "max-age" && ask?.maxAgeDays === undefined)
        return fail("VERIFIED_AT_UNEXPECTED");
      if (!isValidMessageValue(spec.encoding, value))
        return fail("MALFORMED_PRESENTATION");
      disclosed[name] = value;
    }

    // Required disclosures are structural: every `always`-rule message
    // (`exp`; identity `assurance`) must be present — the holder discloses
    // them unconditionally, so absence is malformation, not choice — and
    // `verified_at` exactly when the request asked for a freshness bound.
    // (Presence in `disclosed` implies the value already passed
    // `isValidMessageValue` above.)
    for (const spec of entry.messages) {
      if (spec.disclosure !== "always" || spec.name in disclosed) continue;
      return fail(spec.name === "exp" ? "EXP_MISSING" : "ASSURANCE_MISSING");
    }
    // A requested name must be answered. The honest holder discloses every
    // requested name or omits the whole proof (a predicate held as 0),
    // so a proof that keeps one hidden is not the presentation format. Without this a
    // modified holder could send a valid proof over a fact while hiding the
    // predicate it does not hold, and the fact would be missing from
    // `omitted` as though the question had been answered.
    for (const name of allowed) {
      if (!Object.prototype.hasOwnProperty.call(disclosed, name))
        return fail("MALFORMED_PRESENTATION");
    }
    // Every shape carries verified_at, so a freshness bound is
    // answerable by any fact. identity:core has no such message and is never
    // in the request, so `ask` is undefined for it and this does not apply.
    if (
      ask?.maxAgeDays !== undefined &&
      typeof disclosed.verified_at !== "number"
    ) {
      return fail("VERIFIED_AT_MISSING");
    }

    const proof = fromBase64Url(raw.proof);
    const nym = fromBase64Url(raw.nym);
    if (!proof || !nym || nym.length !== G1_POINT_BYTES)
      return fail("MALFORMED_PROOF");
    const disclosedCount = Object.keys(disclosed).length;
    if (
      !expectedProofLength(entry.messages.length, disclosedCount, proof.length)
    )
      return fail("MALFORMED_PROOF");
    proofs.push({ fact, schema: entry, kid: raw.kid, disclosed, proof, nym });
  }
  if (identityCount !== 1) return fail("IDENTITY_PROOF_MISSING");

  // ---- 4 (byte equality only; the zero-knowledge check is inside each proof
  //         verification below). Runs here because it is free and a
  //         mismatched set needs no pairing to reject.
  const first = proofs[0] as ParsedProof;
  // The G1 point at infinity is `nym_secret = 0` (a holder that committed
  // `s = r − 1` outside this SDK): its pseudonym is the same at every origin,
  // so colluding holders could share one `sub`. Reject it before the pairing
  // — checking `first` suffices because any other proof carrying it either
  // equals `first` or fails the equality below.
  //
  // The test is the zcash-serialization INFINITY BIT, not equality with the
  // one canonical encoding (`G1_COMPRESSED_IDENTITY`). A non-canonical
  // infinity — the flag set with junk in the remaining bytes, or with the
  // compression bit cleared — is the same point to any decoder lenient
  // enough to accept it, and a byte-equality gate would wave it through to
  // the engine. Every byte with bit 0x40 set is refused here.
  if (((first.nym[0] as number) & 0x40) !== 0) return fail("MALFORMED_PROOF");
  for (const proof of proofs) {
    if (!bytesEqual(proof.nym, first.nym)) return fail("PSEUDONYM_MISMATCH");
  }
  if (!bytesEqual(first.nym, expectedNym)) return fail("SUBJECT_MISMATCH");

  // ---- 3. Per proof: issuer key, temporal rules, then the pairing.
  let engine = suppliedEngine;
  const requestHash = await computeRequestHash(request);
  const presentationHeader = await computePresentationHeader({
    origin,
    nonce: request.nonce,
    ts,
    requestHash,
  });
  // Client-keyed pseudonym, from the RP's OWN request copy.
  const context = pseudonymContext(
    clientPseudonymContext(request.client.issuer, request.client.id),
  );
  const credentials: VerifiedFact[] = [];

  for (const proof of proofs) {
    const entry = proof.schema;
    const key = issuerKeys.get(proof.kid);
    if (!key) return fail("UNKNOWN_ISSUER_KEY");
    // Two gates, both required. The key's own `facts` list is the published
    // default; an RP-supplied set narrows it per fact. An RP that
    // names a fact with an empty issuer list accepts nobody for it, which is
    // a deliberate way to switch one off.
    if (!key.facts.has(proof.fact)) return fail("ISSUER_NOT_ACCEPTED");
    const narrowed = acceptedIssuers.get(proof.fact);
    if (narrowed !== undefined && !narrowed.includes(key.issuer))
      return fail("ISSUER_NOT_ACCEPTED");
    if (
      !Number.isSafeInteger(key.notBefore) ||
      !Number.isSafeInteger(key.notAfter) ||
      now < key.notBefore ||
      now >= key.notAfter
    ) {
      return fail("ISSUER_KEY_NOT_VALID");
    }
    const publicKey = key.decode();
    if (!publicKey || publicKey.length !== G2_POINT_BYTES)
      return fail("ISSUER_KEY_NOT_VALID");

    const exp = proof.disclosed.exp as number;
    if (!isOnExpGrid(entry.expGrid, exp)) return fail("EXP_OFF_GRID");
    if (exp <= now) return fail("CREDENTIAL_EXPIRED");

    const ask = requested.get(proof.fact);
    if (ask?.maxAgeDays !== undefined) {
      // The month is good until its last instant; age from the month's end.
      const monthEnd = monthNumberEnd(proof.disclosed.verified_at as number);
      if (
        !Number.isFinite(monthEnd) ||
        now - monthEnd > ask.maxAgeDays * 86_400
      )
        return fail("VERIFIED_AT_TOO_OLD");
    }
    // A predicate's only meaningful disclosed value is 1: absent is the
    // constant 0, and disclosing 0 would prove a negative. Applies per
    // message now rather than per credential, so a mixed f16 holding a
    // predicate beside a plain value is checked correctly.
    for (const spec of entry.messages) {
      if (spec.kind !== "predicate") continue;
      if (spec.name in proof.disclosed && proof.disclosed[spec.name] !== 1)
        return fail("FACT_VALUE_INVALID");
    }

    const { disclosedIndexes, disclosedMessages } = disclosedInputs(proof);
    engine ??= await getDefaultEngine().catch(() => undefined);
    if (!engine) return fail("ENGINE_UNAVAILABLE");
    const ok = await engine.proofVerifyWithPseudonym({
      publicKey,
      proof: proof.proof,
      header: credentialHeader(proof.fact),
      presentationHeader,
      pseudonym: proof.nym,
      context,
      messageCount: entry.messages.length,
      disclosedMessages,
      disclosedIndexes,
    });
    if (!ok) return fail("INVALID_PROOF");

    const slot = entry.messages.find(
      (message) => message.label === "assurance",
    );
    const bits = slot && proof.disclosed[slot.name];
    const factName = entry.name;
    const issuer = key.issuer;
    credentials.push({
      fact: proof.fact,
      disclosed: proof.disclosed,
      exp,
      factName,
      issuer,
      kid: key.kid,
      assuranceLevel: factAssuranceLevel({
        factName,
        issuer,
        assurance: typeof bits === "number" ? bits : null,
      }),
    });
  }

  // ---- 5.
  const omitted = request.credentials
    .filter((c) => !c.facts.some((fact) => seenFacts.has(fact)))
    .map((c) => [...c.facts]);
  return { ok: true, sub, credentials, omitted };
}

function disclosedInputs(proof: ParsedProof) {
  const disclosedIndexes: number[] = [];
  const disclosedMessages: Uint8Array[] = [];
  proof.schema.messages.forEach((spec, index) => {
    if (spec.name in proof.disclosed) {
      disclosedIndexes.push(index);
      disclosedMessages.push(
        encodeMessage(spec, proof.disclosed[spec.name] as MessageValue),
      );
    }
  });

  return { disclosedIndexes, disclosedMessages };
}
