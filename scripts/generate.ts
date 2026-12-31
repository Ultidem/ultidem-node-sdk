/**
 * Conformance-vector generator.
 *
 * Deterministic inputs: seeded issuer keys, a fixed nym secret `s`, fixed
 * clocks and nonces. Proof bytes are randomized by the BBS proof itself, so
 * regenerating produces different — equally valid — bytes; every vector's
 * VERDICT is stable. Regenerate with `npm run vectors:generate`.
 *
 * One positive vector per fact shape and one negative vector per verifier
 * reason code, each built by mutating a positive vector in exactly one way.
 *
 * The file carries the DEFINITIONS these vectors use, not a registry patch: a
 * verifier rebuilds the resolver from them and re-derives each `fact_id`, so
 * a vector file whose definitions do not hash to the ids it claims is caught
 * before any proof is checked.
 */

import {
  CIPHERSUITE_ID,
  G1_COMPRESSED_IDENTITY,
  PRESENTATION_VERSION,
  PSEUDONYM_DST,
  SIGNER_NYM_ENTROPY,
} from "../dist/credentials/CIPHERSUITE.js";
import { computeFactId, parseFactDefinition } from "../dist/credentials/definition.js";
import type { FactDefinition, FactId } from "../dist/credentials/definition.js";
import { fromBase64Url, toBase64Url, encodeSubject } from "../dist/credentials/encoding.js";
import type { MessageValue } from "../dist/credentials/encoding.js";
import { getDefaultEngine } from "../dist/credentials/engine.js";
import { beginIssuance, buildPresentation, completeIssuance, establishedBySlot, type HolderCredential } from "@ultidem/sdk/credentials/protocol";
import { createTestIssuer } from "@ultidem/sdk/credentials/issuer-testkit";
import type { TestIssuer } from "@ultidem/sdk/credentials/issuer-testkit";
import { IDENTITY_CREDENTIAL_TYPE } from "../dist/credentials/registry.js";
import { CLIENT_BINDING_TYPE } from "../dist/credentials/client-binding.js";
import { JWS_1_ALG, JWS_1_LENGTHS } from "../dist/suite/index.js";
import type { PresentationRequest } from "../dist/credentials/request.js";
import { createTrustedSchemaResolver } from "../dist/credentials/schema.js";
import type { CredentialSchemaId, SchemaResolver } from "../dist/credentials/schema.js";
import type { IssuerKeyRecord, Presentation } from "../dist/credentials/types.js";
import { VERIFY_PRESENTATION_REASONS } from "../dist/credentials/verifier.js";
import type { VerifyPresentationReason } from "../dist/credentials/verifier.js";
import { HOOK_ONLY_REASONS } from "./vector-reasons.js";
import { type VectorDefinition, type CredentialVectorFile, type PositiveVector, type NegativeVector } from "../dist/credentials/vectors/index.js";

/** Fixed verification time in Unix seconds. */
export const VECTOR_NOW = 1_755_900_000; // 2025-08-22T22:00:00Z
/** Canonical relying-party origin for fixtures. */
export const VECTOR_ORIGIN = "https://rp.example";
/** Single attempt nonce used in conformance runs. */
export const VECTOR_NONCE = "vec-nonce-0123456789abcdefghijkl";
/** Synthetic provider for fixture bindings. */
export const VECTOR_ISSUER = "https://idp.example";
/** Registered client identifier in test bindings. */
export const VECTOR_CLIENT_ID = "cli_vector_client";

/**
 * A client binding for the vectors. Its signature is a constant (zeros of an
 * ML-DSA-87 signature's length), not a real signature: a VERIFIER never checks the binding (it verifies against its
 * own request copy), so the vectors pin the client-keyed pseudonym and the
 * request shape without an IdP key. Holders verify bindings; see
 * client-binding.ts and its tests.
 */
const vectorClient = (clientId = VECTOR_CLIENT_ID): PresentationRequest["client"] => {
  const part = (value: unknown): string => toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
  const header = part({ alg: JWS_1_ALG, typ: CLIENT_BINDING_TYPE, kid: "vector-idp" });
  const payload = part({
    iss: VECTOR_ISSUER,
    sub: clientId,
    origins: [VECTOR_ORIGIN, "https://other.example"],
    iat: 1_700_000_000,
    exp: 4_102_444_800,
  });
  return { issuer: VECTOR_ISSUER, id: clientId, binding: `${header}.${payload}.${toBase64Url(new Uint8Array(JWS_1_LENGTHS.signature))}` };
};
const S = 0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefn;
// Preserve the conformance inputs shared by all implementations.
const fixtureValue = (label: string): string => [label, "example.com"].join("@");

const KEY_WINDOW = { notBefore: VECTOR_NOW - 30 * 86_400, notAfter: VECTOR_NOW + 365 * 86_400 };

const seed = (n: number): Uint8Array => new Uint8Array(32).fill(n);
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

const define = (input: Record<string, unknown>): FactDefinition => {
  const parsed = parseFactDefinition(input);
  if (!parsed.ok) throw new Error(`vector definition invalid: ${parsed.reason} ${parsed.detail ?? ""}`);
  return parsed.definition;
};

const value = (name: string, encoding: "utf8" | "u64"): Record<string, unknown> => ({
  name,
  encoding,
  disclosure: "request",
  kind: "value",
});
const predicate = (name: string): Record<string, unknown> => ({
  name,
  encoding: "u64",
  disclosure: "request",
  kind: "predicate",
});

/** The definitions these vectors exercise: one per shape, plus a revision. */
export const VECTOR_DEFINITIONS: {
  readonly email: FactDefinition;
  readonly emailRevised: FactDefinition;
  readonly phone: FactDefinition;
  readonly age: FactDefinition;
  readonly citizenUs: FactDefinition;
  readonly citizenCa: FactDefinition;
  readonly residentDe: FactDefinition;
} = {
  email: define({
    v: 1,
    name: "email",
    shape: "f1",
    values: [value("email", "utf8")],
    expGrid: "month-end-next",
    validityDays: 30,
    consent: { label: "Verified email address", description: "An email address you have proven you control." },
    linkableWhenDisclosed: true,
  }),
  // A revision of the same fact: identical layout, different prose, so a
  // different id. Exists so a vector can exercise an accept-set.
  emailRevised: define({
    v: 1,
    name: "email",
    shape: "f1",
    values: [value("email", "utf8")],
    expGrid: "month-end-next",
    validityDays: 30,
    consent: { label: "Verified email address", description: "An email address you have proven that you control." },
    linkableWhenDisclosed: true,
  }),
  phone: define({
    v: 1,
    name: "phone",
    shape: "f1",
    values: [value("phone_e164", "utf8")],
    expGrid: "month-end-next",
    validityDays: 30,
    consent: { label: "Verified phone number", description: "A phone number you have proven you control." },
    linkableWhenDisclosed: true,
  }),
  age: define({
    v: 1,
    name: "age",
    shape: "f4",
    values: [predicate("over_13"), predicate("over_16"), predicate("over_18"), predicate("over_21")],
    expGrid: "year-end-plus-5",
    validityDays: 1825,
    consent: { label: "Age", description: "Confirms you are older than a threshold. Your date of birth is not shared." },
  }),
  citizenUs: define({
    v: 1,
    name: "citizen_us",
    shape: "f1",
    values: [predicate("citizen")],
    expGrid: "year-end-plus-1",
    validityDays: 365,
    consent: { label: "Citizen of the United States", description: "Confirms United States citizenship." },
  }),
  citizenCa: define({
    v: 1,
    name: "citizen_ca",
    shape: "f1",
    values: [predicate("citizen")],
    expGrid: "year-end-plus-1",
    validityDays: 365,
    consent: { label: "Citizen of Canada", description: "Confirms Canadian citizenship." },
  }),
  residentDe: define({
    v: 1,
    name: "resident_de",
    shape: "f1",
    values: [predicate("resident")],
    expGrid: "year-end-plus-1",
    validityDays: 365,
    consent: { label: "Resident of Germany", description: "Confirms German residency." },
  }),
} as const;

/** Names of generated fact definitions. */
export type VectorFactName = keyof typeof VECTOR_DEFINITIONS;

/** Address every vector definition, then build the resolver over them. */
export async function addressGeneratorDefinitions(): Promise<{
  ids: Record<VectorFactName, FactId>;
  definitions: VectorDefinition[];
  resolver: SchemaResolver;
}> {
  const entries = Object.entries(VECTOR_DEFINITIONS) as [VectorFactName, FactDefinition][];
  const addressed = await Promise.all(
    entries.map(async ([name, definition]) => [name, await computeFactId(definition), definition] as const),
  );
  const ids = Object.fromEntries(addressed.map(([name, factId]) => [name, factId])) as Record<VectorFactName, FactId>;
  const definitions = addressed.map(([, factId, definition]) => ({ factId, definition }));
  const built = createTrustedSchemaResolver(definitions.map((d) => [d.factId, d.definition] as const));
  if (!built.ok) throw new Error(`vector resolver invalid: ${built.reason} ${built.detail ?? ""}`);
  return { ids, definitions, resolver: built.resolver };
}

/** Produce the signed fixture inputs and expected verdicts. */
export async function generateCredentialVectors(): Promise<CredentialVectorFile> {
  const engine = await getDefaultEngine();
  const { ids, definitions, resolver } = await addressGeneratorDefinitions();

  const mk = (issuer: string, kid: string, facts: CredentialSchemaId[], n: number): Promise<TestIssuer> =>
    createTestIssuer({ issuer, kid, facts, seed: seed(n), ...KEY_WINDOW, resolver, engine });

  const issuers = {
    identity: await mk("ultidem-identity", "ultidem-identity-2026-08", [IDENTITY_CREDENTIAL_TYPE], 1),
    email: await mk("ultidem-email", "ultidem-email-2026-08", [ids.email, ids.emailRevised], 2),
    phone: await mk("ultidem-phone", "ultidem-phone-2026-08", [ids.phone], 3),
    age: await mk("ultidem-age", "ultidem-age-2026", [ids.age], 4),
    citizen: await mk("partner-citizen-test", "partner-citizen-test-2026", [ids.citizenUs, ids.citizenCa], 5),
    resident: await mk("partner-resident-test", "partner-resident-test-2026", [ids.residentDe], 6),
  };
  const issuerKeys = Object.values(issuers).map((i) => i.record);

  /** Establish by definition name; the wire is slot-addressed (`v1`…). */
  const establish = (fact: VectorFactName, byName: Record<string, MessageValue>): Record<string, MessageValue> => {
    const mapped = establishedBySlot(VECTOR_DEFINITIONS[fact], byName);
    if (!mapped.ok) throw new Error(`unknown value ${mapped.unknown} for ${fact}`);
    return mapped.established;
  };

  const issue = async (
    issuer: TestIssuer,
    fact: CredentialSchemaId,
    established: Record<string, MessageValue>,
    iat: number,
  ): Promise<HolderCredential> => {
    const pending = await beginIssuance({ s: S, fact, engine });
    // The committed vectors predate identity:core's `daily` grid and are
    // pinned in other repos, so they are never regenerated into new values:
    // omit `expGrids` from the request, which keeps the identity
    // credential on `weekly-sunday` / 7 days. Daily-grid verifiers accept it,
    // since every Sunday 00:00 is a midnight.
    const defaultRequest = {
      v: pending.request.v,
      fact: pending.request.fact,
      commitment: pending.request.commitment,
      ...(pending.request.claims ? { claims: pending.request.claims } : {}),
    };
    const response = await issuer.issue({ request: defaultRequest, established, iat });
    const done = await completeIssuance({
      s: S,
      pending,
      response,
      issuerPublicKey: fromBase64Url(issuer.record.publicKey) as Uint8Array,
      resolver,
      engine,
    });
    if (!done.ok) throw new Error(`issuance failed: ${done.reason}`);
    return done.credential;
  };

  const twoDaysAgo = VECTOR_NOW - 2 * 86_400;
  const credentials: HolderCredential[] = [
    await issue(issuers.identity, IDENTITY_CREDENTIAL_TYPE, { sidc: "0".repeat(256), assurance: 3 }, twoDaysAgo),
    await issue(issuers.email, ids.email, { ...establish("email", { email: fixtureValue("someone") }), verified_at: 679 }, twoDaysAgo),
    await issue(issuers.email, ids.emailRevised, { ...establish("emailRevised", { email: fixtureValue("someone") }), verified_at: 679 }, twoDaysAgo),
    await issue(issuers.phone, ids.phone, { ...establish("phone", { phone_e164: "+15555550100" }), verified_at: 678 }, twoDaysAgo),
    await issue(issuers.age, ids.age, { ...establish("age", { over_13: 1, over_16: 1, over_18: 1 }), verified_at: 679 }, twoDaysAgo),
    await issue(issuers.citizen, ids.citizenUs, { ...establish("citizenUs", { citizen: 1 }), verified_at: 679 }, twoDaysAgo),
    await issue(issuers.citizen, ids.citizenCa, { ...establish("citizenCa", { citizen: 1 }), verified_at: 679 }, twoDaysAgo),
    await issue(issuers.resident, ids.residentDe, { ...establish("residentDe", { resident: 1 }), verified_at: 679 }, twoDaysAgo),
  ];
  // A stale email verification for the max-age negative vector.
  const staleEmail = await issue(
    issuers.email,
    ids.email,
    { ...establish("email", { email: fixtureValue("old") }), verified_at: 600 },
    twoDaysAgo,
  );

  const request = (
    credentialsList: PresentationRequest["credentials"],
    nonce = VECTOR_NONCE,
  ): PresentationRequest => ({
    v: PRESENTATION_VERSION,
    origin: VECTOR_ORIGIN,
    client: vectorClient(),
    nonce,
    credentials: credentialsList,
  });

  const present = async (
    req: PresentationRequest,
    creds: HolderCredential[] = credentials,
    now = VECTOR_NOW,
  ): Promise<Presentation> => {
    const built = await buildPresentation({ origin: req.origin, clientBindingVerified: true, request: req, credentials: creds, s: S, now, resolver, engine });
    if (!built.ok) throw new Error(`presentation failed: ${built.reason}`);
    if (built.omitted.length > 0) throw new Error(`unexpected omissions: ${JSON.stringify(built.omitted)}`);
    return built.presentation;
  };

  const expectedFor = (p: Presentation, req: PresentationRequest): PositiveVector["expected"] => ({
    sub: p.sub,
    credentials: p.proofs.map((proof) => ({
      fact: proof.fact,
      disclosed: proof.disclosed,
      exp: proof.disclosed.exp as number,
    })),
    omitted: req.credentials
      .filter((c) => !c.facts.some((fact) => p.proofs.some((proof) => proof.fact === fact)))
      .map((c) => [...c.facts]),
  });

  const positiveSpecs: { name: string; fact: CredentialSchemaId; req: PresentationRequest }[] = [
    { name: "identity-only", fact: IDENTITY_CREDENTIAL_TYPE, req: request([]) },
    {
      name: "email-disclosed-with-max-age",
      fact: ids.email,
      req: request([{ facts: [ids.email], disclose: ["v1"], maxAgeDays: 365 }]),
    },
    { name: "phone-held-only", fact: ids.phone, req: request([{ facts: [ids.phone], disclose: [] }]) },
    { name: "age-over-18", fact: ids.age, req: request([{ facts: [ids.age], disclose: ["v3"] }]) },
    { name: "citizen-us", fact: ids.citizenUs, req: request([{ facts: [ids.citizenUs], disclose: [] }]) },
    { name: "resident-de", fact: ids.residentDe, req: request([{ facts: [ids.residentDe], disclose: [] }]) },
    // one entry, two acceptable revisions. The holder picks the first
    // it can satisfy; the RP gets one proof and one consent row either way.
    {
      name: "email-accept-set",
      fact: ids.email,
      req: request([{ facts: [ids.email, ids.emailRevised], disclose: ["v1"] }]),
    },
    {
      name: "combined-email-age-citizen",
      fact: ids.age,
      req: request([
        { facts: [ids.email], disclose: ["v1"] },
        { facts: [ids.age], disclose: ["v1", "v3"] },
        { facts: [ids.citizenUs], disclose: [] },
        { facts: [ids.citizenCa], disclose: [] },
      ]),
    },
  ];

  const positive: PositiveVector[] = [];
  for (const spec of positiveSpecs) {
    const presentation = await present(spec.req);
    positive.push({
      name: spec.name,
      fact: spec.fact,
      origin: VECTOR_ORIGIN,
      request: spec.req,
      now: VECTOR_NOW,
      presentation,
      expected: expectedFor(presentation, spec.req),
    });
  }

  // ---- Negative vectors: one per reason, one mutation each.
  const base = positive.find((v) => v.name === "combined-email-age-citizen") as PositiveVector;
  const emailVec = positive.find((v) => v.name === "email-disclosed-with-max-age") as PositiveVector;
  const identityVec = positive.find((v) => v.name === "identity-only") as PositiveVector;
  const acceptSetVec = positive.find((v) => v.name === "email-accept-set") as PositiveVector;

  const neg = (
    name: string,
    reason: VerifyPresentationReason,
    from: PositiveVector,
    mutate: (v: NegativeVector) => void,
  ): NegativeVector => {
    const v: NegativeVector = {
      name,
      reason,
      origin: from.origin,
      request: clone(from.request),
      now: from.now,
      presentation: clone(from.presentation),
    };
    mutate(v);
    return v;
  };
  const proofsOf = (v: NegativeVector): Presentation["proofs"] => (v.presentation as Presentation).proofs;
  const proofOf = (v: NegativeVector, fact: CredentialSchemaId): Presentation["proofs"][number] =>
    proofsOf(v).find((p) => p.fact === fact) as Presentation["proofs"][number];

  // Presentations at another origin / nonce / client: valid bytes, wrong binding.
  // Another origin of the SAME client yields the same pseudonym (client-keyed),
  // so only the presentation header differs; another client differs in both.
  const otherOriginPresentation = await present({ ...base.request, origin: "https://other.example" });
  const otherClientPresentation = await present({ ...base.request, client: vectorClient("cli_other_client") });
  const otherNoncePresentation = await present(request(base.request.credentials, "other-nonce-0123456789abcdefghij"));
  const staleRequest = request([{ facts: [ids.email], disclose: ["v1"], maxAgeDays: 30 }]);
  const stalePresentation = await present(staleRequest, [credentials[0] as HolderCredential, staleEmail]);
  const otherNym = fromBase64Url(otherClientPresentation.sub.slice("nym_".length)) as Uint8Array;
  const nymFromBase = (fact: CredentialSchemaId): string =>
    (base.presentation.proofs.find((p) => p.fact === fact) as Presentation["proofs"][number]).nym;
  // A proof over emailRevised, for the accept-set slot vector.
  const revisedProof = (
    (await present(request([{ facts: [ids.emailRevised], disclose: ["v1"] }]))).proofs.find(
      (p) => p.fact === ids.emailRevised,
    ) as Presentation["proofs"][number]
  );

  const negative: NegativeVector[] = [
    neg("body-over-64kb", "PRESENTATION_TOO_LARGE", base, (v) => {
      (v.presentation as Record<string, unknown>).pad = "x".repeat(65_536);
    }),
    neg("request-unknown-fact", "INVALID_REQUEST", base, (v) => {
      (v.request as PresentationRequest).credentials.push({ facts: ["attr:fax"], disclose: [] });
    }),
    neg("origin-with-path", "ORIGIN_NOT_CANONICAL", base, (v) => {
      v.origin = "https://rp.example/";
    }),
    neg("proofs-not-array", "MALFORMED_PRESENTATION", base, (v) => {
      (v.presentation as Record<string, unknown>).proofs = {};
    }),
    neg("version-3", "UNSUPPORTED_VERSION", base, (v) => {
      (v.presentation as Record<string, unknown>).v = 3;
    }),
    neg("ts-301s-old", "TIMESTAMP_OUT_OF_WINDOW", base, (v) => {
      v.now = base.now + 301;
    }),
    neg("unrequested-phone-proof", "PROOF_FACT_NOT_REQUESTED", base, (v) => {
      const phone = positive.find((p) => p.name === "phone-held-only") as PositiveVector;
      proofsOf(v).push(clone(phone.presentation.proofs[1] as Presentation["proofs"][number]));
    }),
    neg("email-proof-twice", "DUPLICATE_PROOF_FACT", base, (v) => {
      proofsOf(v).push(clone(proofOf(v, ids.email)));
    }),
    // Two DIFFERENT facts drawn from ONE accept-set: one slot, two answers.
    neg("both-revisions-of-one-slot", "DUPLICATE_PROOF_SLOT", acceptSetVec, (v) => {
      proofsOf(v).push(clone(revisedProof));
    }),
    neg("email-disclosed-unasked", "DISCLOSURE_NOT_REQUESTED", base, (v) => {
      (v.request as PresentationRequest).credentials[0] = { facts: [ids.email], disclose: [] };
    }),
    neg("iat-disclosed", "IAT_DISCLOSED", base, (v) => {
      proofOf(v, IDENTITY_CREDENTIAL_TYPE).disclosed.iat = twoDaysAgo;
    }),
    neg("verified-at-without-max-age", "VERIFIED_AT_UNEXPECTED", base, (v) => {
      proofOf(v, ids.email).disclosed.verified_at = 679;
    }),
    neg("proof-truncated", "MALFORMED_PROOF", base, (v) => {
      const p = proofOf(v, ids.age);
      p.proof = toBase64Url((fromBase64Url(p.proof) as Uint8Array).slice(0, -32));
    }),
    // A pseudonym equal to the compressed G1 identity point (nym_secret = 0,
    // i.e. a holder that committed s = r − 1 outside this SDK) would be one
    // global subject shared by every such holder at every origin.
    neg("nym-is-identity-point", "MALFORMED_PROOF", base, (v) => {
      const infinity = toBase64Url(G1_COMPRESSED_IDENTITY);
      for (const p of proofsOf(v)) p.nym = infinity;
      (v.presentation as Presentation).sub = encodeSubject(G1_COMPRESSED_IDENTITY);
    }),
    // The SAME point in a NON-CANONICAL encoding: the infinity flag set with
    // the compression bit cleared and junk in the trailing bytes. A verifier
    // that gates on byte-equality with the canonical encoding waves this
    // through to its engine; the gate is the infinity bit itself.
    neg("nym-is-non-canonical-infinity", "MALFORMED_PROOF", base, (v) => {
      const junk = new Uint8Array(G1_COMPRESSED_IDENTITY);
      junk[0] = 0x40;
      junk[junk.length - 1] = 0x01;
      const encoded = toBase64Url(junk);
      for (const p of proofsOf(v)) p.nym = encoded;
      (v.presentation as Presentation).sub = encodeSubject(junk);
    }),
    neg("identity-proof-absent", "IDENTITY_PROOF_MISSING", base, (v) => {
      (v.presentation as Presentation).proofs = proofsOf(v).filter((p) => p.fact !== IDENTITY_CREDENTIAL_TYPE);
    }),
    neg("nym-differs-between-proofs", "PSEUDONYM_MISMATCH", base, (v) => {
      proofOf(v, ids.age).nym = toBase64Url(otherNym);
    }),
    neg("sub-is-another-nym", "SUBJECT_MISMATCH", base, (v) => {
      (v.presentation as Presentation).sub = encodeSubject(otherNym);
    }),
    neg("kid-unknown", "UNKNOWN_ISSUER_KEY", base, (v) => {
      proofOf(v, ids.email).kid = "ultidem-email-1999-01";
    }),
    // A key must explicitly list the signed fact.
    neg("issuer-not-listed-for-fact", "ISSUER_NOT_ACCEPTED", base, (v) => {
      v.issuerKeys = issuerKeys.map((k) =>
        k.kid === issuers.email.record.kid ? { ...k, facts: k.facts.filter((f) => f !== ids.email) } : k,
      );
    }),
    neg("issuer-key-expired", "ISSUER_KEY_NOT_VALID", base, (v) => {
      v.issuerKeys = issuerKeys.map((k) => (k.kid === issuers.age.record.kid ? { ...k, notAfter: VECTOR_NOW - 1 } : k));
    }),
    neg("exp-absent", "EXP_MISSING", base, (v) => {
      delete proofOf(v, ids.citizenUs).disclosed.exp;
    }),
    // `assurance` is an `always`-rule message: the holder discloses it in
    // every identity proof, so its absence is malformation, not choice.
    neg("assurance-absent", "ASSURANCE_MISSING", base, (v) => {
      delete proofOf(v, IDENTITY_CREDENTIAL_TYPE).disclosed.assurance;
    }),
    neg("exp-off-grid", "EXP_OFF_GRID", base, (v) => {
      const p = proofOf(v, IDENTITY_CREDENTIAL_TYPE);
      p.disclosed.exp = (p.disclosed.exp as number) + 1;
    }),
    neg("identity-credential-expired", "CREDENTIAL_EXPIRED", identityVec, (v) => {
      const exp = proofOf(v, IDENTITY_CREDENTIAL_TYPE).disclosed.exp as number;
      v.now = exp + 10;
      (v.presentation as Presentation).ts = exp + 10;
    }),
    neg("verified-at-absent-with-max-age", "VERIFIED_AT_MISSING", emailVec, (v) => {
      delete proofOf(v, ids.email).disclosed.verified_at;
    }),
    {
      name: "verified-at-older-than-max-age",
      reason: "VERIFIED_AT_TOO_OLD",
      origin: VECTOR_ORIGIN,
      request: staleRequest,
      now: VECTOR_NOW,
      presentation: stalePresentation,
    },
    // Absent is the constant 0, and disclosing it would prove a negative.
    neg("predicate-disclosed-as-zero", "FACT_VALUE_INVALID", base, (v) => {
      proofOf(v, ids.age).disclosed.v3 = 0;
    }),
    neg("proof-byte-flipped", "INVALID_PROOF", base, (v) => {
      const p = proofOf(v, ids.email);
      const bytes = fromBase64Url(p.proof) as Uint8Array;
      bytes[100] = (bytes[100] as number) ^ 0x01;
      p.proof = toBase64Url(bytes);
    }),
    {
      name: "replayed-at-another-origin",
      reason: "INVALID_PROOF",
      origin: VECTOR_ORIGIN,
      request: base.request,
      now: VECTOR_NOW,
      // Built for https://other.example under the same client, so its
      // pseudonym already matches; the failure is the proof's binding to the
      // origin in the presentation header.
      presentation: otherOriginPresentation,
    },
    {
      name: "replayed-for-another-client",
      reason: "INVALID_PROOF",
      origin: VECTOR_ORIGIN,
      request: base.request,
      now: VECTOR_NOW,
      // Built for another client. Its pseudonym is rewritten to this client's
      // so the byte checks pass and the failure is the proof's binding to the
      // pseudonym context, which no rewrite can fix.
      presentation: {
        ...otherClientPresentation,
        sub: base.presentation.sub,
        proofs: otherClientPresentation.proofs.map((p) => ({ ...p, nym: nymFromBase(p.fact) })),
      },
    },
    {
      name: "replayed-with-another-nonce",
      reason: "INVALID_PROOF",
      origin: VECTOR_ORIGIN,
      request: base.request,
      now: VECTOR_NOW,
      presentation: otherNoncePresentation,
    },
    neg("disclosed-value-altered", "INVALID_PROOF", base, (v) => {
      proofOf(v, ids.email).disclosed.v1 = fixtureValue("someone-else");
    }),
  ];

  const covered = new Set(negative.map((n) => n.reason));
  for (const reason of VERIFY_PRESENTATION_REASONS) {
    if (HOOK_ONLY_REASONS.has(reason)) continue;
    if (!covered.has(reason)) throw new Error(`no negative vector for ${reason}`);
  }

  return {
    engine: { name: engine.name, version: engine.version },
    ciphersuite: CIPHERSUITE_ID,
    signerNymEntropy: SIGNER_NYM_ENTROPY.toString(),
    pseudonymDst: PSEUDONYM_DST,
    nymSecret: S.toString(16).padStart(64, "0"),
    definitions,
    issuerKeys,
    positive,
    negative,
  };
}
