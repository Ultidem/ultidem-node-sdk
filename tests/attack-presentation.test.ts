/**
 * Attack scenarios against `verifySignInPresentation`.
 *
 * Each test runs the real verifier against something a malicious holder, a
 * replaying relying party or an issuer impersonator would send. The holder
 * here does not use `buildPresentation`: `forge` drives the BBS engine
 * directly, so it can do what an honest holder refuses to (disclose less than
 * asked, relabel a credential, lend one to another identity).
 *
 * The conformance vectors already cover one case per reason code, including
 * replay at another origin, client or nonce. These are the cases beside them.
 */
import { beforeAll, describe, expect, it } from "vitest";

import { MAX_PRESENTATION_BYTES, PRESENTATION_VERSION, SIGNATURE_BYTES } from "../src/credentials/CIPHERSUITE.js";
import { clientPseudonymContext } from "../src/credentials/client-binding.js";
import { computeFactId, parseFactDefinition } from "../src/credentials/definition.js";
import type { FactDefinition, FactId } from "../src/credentials/definition.js";
import {
  computePresentationHeader,
  computeRequestHash,
  credentialHeader,
  encodeSubject,
  fromBase64Url,
  pseudonymContext,
  scalarFromHex,
  snapExp,
  toBase64Url,
} from "../src/credentials/encoding.js";
import type { MessageValue } from "../src/credentials/encoding.js";
import { deriveNymSecret, getDefaultEngine } from "../src/credentials/engine.js";
import { beginIssuance, buildPresentation, completeIssuance } from "../src/credentials/holder.js";
import { createTestClientBindingIssuer, createTestIssuer } from "../src/credentials/issuer-testkit.js";
import type { TestIssuer } from "../src/credentials/issuer-testkit.js";
import { encodeCredentialMessages } from "../src/credentials/layout.js";
import { IDENTITY_CREDENTIAL_TYPE } from "../src/credentials/registry.js";
import type { PresentationRequest } from "../src/credentials/request.js";
import { createTrustedSchemaResolver } from "../src/credentials/schema.js";
import type { CredentialSchemaId, SchemaResolver } from "../src/credentials/schema.js";
import type { HolderCredential, IssuerKeyRecord, Presentation } from "../src/credentials/types.js";
import { VERIFY_PRESENTATION_REASONS, verifySignInPresentation, verifySignInPresentationWithProvenance } from "../src/credentials/verifier.js";
import type { VerifyPresentationResult, VerifySignInPresentationInput } from "../src/credentials/verifier.js";

const NOW = 1_755_900_000;
const NONCE = "attack-test-nonce-0123456789abcdef";
const ORIGIN = "https://rp.example";
const SECOND_ORIGIN = "https://www.rp.example";
const FIRST_SECRET = 0x1111111111111111111111111111111111111111111111111111111111111111n;
const SECOND_SECRET = 0x2222222222222222222222222222222222222222222222222222222222222222n;
const seed = (n: number): Uint8Array => new Uint8Array(32).fill(n);
const window = { notBefore: NOW - 86_400, notAfter: NOW + 86_400 * 400 };

const define = (input: Record<string, unknown>): FactDefinition => {
  const parsed = parseFactDefinition(input);
  if (!parsed.ok) throw new Error(`bad fixture: ${parsed.reason} ${parsed.detail ?? ""}`);
  return parsed.definition;
};

const agePredicates = (["over_13", "over_16", "over_18", "over_21"] as const).map((name) => ({
  name,
  encoding: "u64",
  disclosure: "request",
  kind: "predicate",
}));

// `age` and `age_low` share one layout on purpose: the only
// things that tell them apart are the fact ID and the key that signs it.
const DEFINITIONS = {
  email: define({
    v: 1,
    name: "email",
    shape: "f1",
    values: [{ name: "email", encoding: "utf8", disclosure: "request", kind: "value" }],
    expGrid: "month-end-next",
    validityDays: 30,
    consent: { label: "Verified email address", description: "An email address you have proven you control." },
  }),
  age: define({
    v: 1,
    name: "age",
    shape: "f4",
    values: agePredicates,
    expGrid: "year-end-plus-5",
    validityDays: 1825,
    consent: { label: "Age", description: "Confirms you are older than a threshold." },
  }),
  ageWithAssurance: define({
    v: 1,
    name: "age",
    shape: "f4",
    values: [agePredicates[2], { name: "assurance", encoding: "u64", disclosure: "always", kind: "value" }],
    expGrid: "year-end-plus-5",
    validityDays: 1825,
    consent: { label: "Age", description: "Confirms age with an assurance level." },
  }),
  ageLow: define({
    v: 1,
    name: "age_low",
    shape: "f4",
    values: agePredicates,
    expGrid: "year-end-plus-5",
    validityDays: 1825,
    consent: { label: "Age (printed document)", description: "Confirms you are older than a threshold." },
  }),
} as const;

type FactName = keyof typeof DEFINITIONS;

let ids: Record<FactName, FactId>;
let resolver: SchemaResolver;
let client: PresentationRequest["client"];
let otherClient: PresentationRequest["client"];
let foreignIdpClient: PresentationRequest["client"];

let identityIssuer: TestIssuer;
let emailIssuer: TestIssuer;
let documentIssuer: TestIssuer;
let lowIssuer: TestIssuer;
/** One key that lists BOTH age facts: only the BBS header can tell them apart. */
let bothAgesIssuer: TestIssuer;
/** An issuer the relying party has never heard of. */
let rogueIssuer: TestIssuer;
let trustedKeys: IssuerKeyRecord[];

let firstHolderIdentity: HolderCredential;
let firstHolderEmail: HolderCredential;
/** the first holder is 19: over 13, 16 and 18, NOT over 21. */
let firstHolderAge: HolderCredential;
let firstHolderAgeLow: HolderCredential;
let secondHolderIdentity: HolderCredential;
/** the second holder is over 21. */
let secondHolderAge: HolderCredential;

async function obtain(
  issuer: TestIssuer,
  fact: CredentialSchemaId,
  established: Record<string, MessageValue>,
  secret: bigint,
  iat = NOW - 86_400,
): Promise<HolderCredential> {
  const pending = await beginIssuance({ s: secret, fact });
  const response = await issuer.issue({ request: pending.request, established, iat });
  const done = await completeIssuance({
    s: secret,
    pending,
    response,
    issuerPublicKey: fromBase64Url(issuer.record.publicKey) as Uint8Array,
    resolver,
  });
  if (!done.ok) throw new Error(done.reason);
  return done.credential;
}

beforeAll(async () => {
  const idp = await createTestClientBindingIssuer();
  client = await idp.client({ clientId: "cli_rp", origins: [ORIGIN, SECOND_ORIGIN] });
  otherClient = await idp.client({ clientId: "cli_other", origins: [ORIGIN] });
  const foreignIdp = await createTestClientBindingIssuer("https://idp2.test");
  foreignIdpClient = await foreignIdp.client({ clientId: "cli_rp", origins: [ORIGIN] });

  const entries = Object.entries(DEFINITIONS) as [FactName, FactDefinition][];
  const addressed = await Promise.all(
    entries.map(async ([name, definition]) => [name, await computeFactId(definition), definition] as const),
  );
  ids = Object.fromEntries(addressed.map(([name, id]) => [name, id])) as Record<FactName, FactId>;
  const built = createTrustedSchemaResolver(addressed.map(([, id, definition]) => [id, definition] as const));
  if (!built.ok) throw new Error(built.reason);
  resolver = built.resolver;

  const issuer = (name: string, kid: string, facts: CredentialSchemaId[], n: number): Promise<TestIssuer> =>
    createTestIssuer({ issuer: name, kid, facts, seed: seed(n), ...window, resolver });
  identityIssuer = await issuer("ultidem-identity", "id-1", [IDENTITY_CREDENTIAL_TYPE], 1);
  emailIssuer = await issuer("ultidem-email", "em-1", [ids.email], 2);
  documentIssuer = await issuer("ultidem-document", "doc-1", [ids.age], 3);
  lowIssuer = await issuer("ultidem-document-low", "low-1", [ids.ageLow], 4);
  bothAgesIssuer = await issuer("both-ages", "both-1", [ids.age, ids.ageLow], 5);
  rogueIssuer = await issuer("rogue", "rogue-1", [IDENTITY_CREDENTIAL_TYPE, ids.age, ids.email], 66);
  trustedKeys = [identityIssuer.record, emailIssuer.record, documentIssuer.record, lowIssuer.record];

  const idClaims = { sidc: "s".repeat(256), assurance: 7 };
  const nineteen = { v1: 1, v2: 1, v3: 1, verified_at: 679 };
  firstHolderIdentity = await obtain(identityIssuer, IDENTITY_CREDENTIAL_TYPE, idClaims, FIRST_SECRET);
  firstHolderEmail = await obtain(emailIssuer, ids.email, { v1: "primary-value", verified_at: 679 }, FIRST_SECRET);
  firstHolderAge = await obtain(documentIssuer, ids.age, nineteen, FIRST_SECRET);
  firstHolderAgeLow = await obtain(lowIssuer, ids.ageLow, { ...nineteen, v4: 1 }, FIRST_SECRET);
  secondHolderIdentity = await obtain(identityIssuer, IDENTITY_CREDENTIAL_TYPE, { sidc: "b".repeat(256), assurance: 7 }, SECOND_SECRET);
  secondHolderAge = await obtain(documentIssuer, ids.age, { ...nineteen, v4: 1 }, SECOND_SECRET);
}, 60_000);

const requestFor = (
  credentials: PresentationRequest["credentials"],
  overrides: Partial<PresentationRequest> = {},
): PresentationRequest => ({ v: PRESENTATION_VERSION, origin: ORIGIN, client, nonce: NONCE, credentials, ...overrides });

interface ForgedProof {
  credential: HolderCredential;
  /** Names to disclose. An honest holder derives these from the request. */
  disclose: string[];
  /** The fact the proof CLAIMS to be over. Defaults to the credential's own. */
  claimFact?: CredentialSchemaId;
  /** The kid the proof CLAIMS to verify under. Defaults to the credential's own. */
  claimKid?: string;
  /** The nym secret used to generate the proof. Defaults to the presentation's. */
  secret?: bigint;
}

/**
 * A presentation built by a holder that follows none of the holder rules. The
 * proofs are real BBS proofs bound to the request, as an attacker with a
 * modified client would produce them.
 */
async function forge(input: {
  request: PresentationRequest;
  proofs: ForgedProof[];
  secret?: bigint;
  ts?: number;
}): Promise<Presentation> {
  const engine = await getDefaultEngine();
  const ts = input.ts ?? NOW;
  const requestHash = await computeRequestHash(input.request);
  const presentationHeader = await computePresentationHeader({
    origin: input.request.origin,
    nonce: input.request.nonce,
    ts,
    requestHash,
  });
  const context = pseudonymContext(clientPseudonymContext(input.request.client.issuer, input.request.client.id));
  const proofs: Presentation["proofs"] = [];
  for (const item of input.proofs) {
    const schema = resolver.resolve(item.credential.fact);
    if (!schema) throw new Error("fixture: unresolvable fact");
    const encoded = encodeCredentialMessages(schema, item.credential.messages);
    if (!encoded.ok) throw new Error(`fixture: ${encoded.reason}`);
    const signature = fromBase64Url(item.credential.signature);
    if (!signature || signature.length !== SIGNATURE_BYTES) throw new Error("fixture: signature");
    const { proof, pseudonym } = await engine.proofGenWithPseudonym({
      publicKey: fromBase64Url(item.credential.issuerPublicKey) as Uint8Array,
      signature,
      header: credentialHeader(item.claimFact ?? item.credential.fact),
      presentationHeader,
      nymSecret: deriveNymSecret(item.secret ?? input.secret ?? FIRST_SECRET),
      context,
      messages: encoded.messages,
      disclosedIndexes: item.disclose.map((name) => schema.messages.findIndex((m) => m.name === name)),
      secretProverBlind: scalarFromHex(item.credential.secretProverBlind) as bigint,
    });
    const disclosed: Record<string, MessageValue> = {};
    for (const name of item.disclose) disclosed[name] = item.credential.messages[name] as MessageValue;
    proofs.push({
      fact: item.claimFact ?? item.credential.fact,
      kid: item.claimKid ?? item.credential.kid,
      disclosed,
      proof: toBase64Url(proof),
      nym: toBase64Url(pseudonym),
    });
  }
  const first = proofs[0];
  if (!first) throw new Error("fixture: no proofs");
  return { v: PRESENTATION_VERSION, sub: `nym_${first.nym}`, ts, proofs };
}

const identityProof = (credential: HolderCredential = firstHolderIdentity): ForgedProof => ({
  credential,
  disclose: ["exp", "assurance"],
});

const verify = (
  presentation: unknown,
  request: PresentationRequest,
  { consumeNonce, ...overrides }: Partial<Omit<VerifySignInPresentationInput, "nonceAlreadyConsumed">> = {},
): Promise<VerifyPresentationResult> =>
  verifySignInPresentation({
    presentation,
    request,
    origin: request.origin,
    issuerKeys: trustedKeys,
    now: NOW,
    resolver,
    ...overrides,
    ...(consumeNonce ? { consumeNonce } : { nonceAlreadyConsumed: true as const }),
  });

const refused = (reason: string): { ok: false; reason: string } => ({ ok: false, reason });

describe("malicious holder: saying less or more than the credential holds", { timeout: 60_000 }, () => {
  it("the forging helper produces presentations the verifier accepts when it is honest", async () => {
    // Guards every refusal below: a refusal only means something if the same
    // machinery can also produce an acceptance.
    const request = requestFor([{ facts: [ids.age], disclose: ["v3"] }]);
    const presentation = await forge({
      request,
      proofs: [identityProof(), { credential: firstHolderAge, disclose: ["v3", "exp"] }],
    });
    const result = await verify(JSON.stringify(presentation), request);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.credentials[1]).toEqual({ fact: ids.age, disclosed: { v3: 1, exp: firstHolderAge.exp }, exp: firstHolderAge.exp });
    expect(result.omitted).toEqual([]);
  });

  it("refuses a sign-in with no identity credential, whatever else it proves", async () => {
    // The identity credential is the one thing our issuer gives only to an
    // identity that is on the chain. A relying party that signs people in with
    // this function therefore never admits one that is not, and has no check
    // of its own to forget.
    const asked = requestFor([{ facts: [ids.age], disclose: ["v3"] }]);
    const ageOnly = await forge({ request: asked, proofs: [{ credential: firstHolderAge, disclose: ["v3", "exp"] }] });
    expect((await verify(JSON.stringify(ageOnly), asked)).ok).toBe(false);
    const nothing = requestFor([]);
    const empty = { ...(await forge({ request: nothing, proofs: [identityProof()] })), proofs: [] };
    expect((await verify(JSON.stringify(empty), nothing)).ok).toBe(false);
  });

  it("refuses a proof that withholds a predicate the request asked for", async () => {
    // the first holder is 19 and the site asks for over-21 (`v4`). An honest holder omits
    // the whole proof. A modified one sends the age proof with `v4` hidden:
    // every disclosed value is true and the proof is valid, but it does not
    // answer the question. If this verified, the fact would be absent from
    // `omitted`, and a relying party that checks `omitted` (as the result's
    // own documentation suggests) would treat the first holder as over 21.
    const request = requestFor([{ facts: [ids.age], disclose: ["v4"] }]);
    const presentation = await forge({ request, proofs: [identityProof(), { credential: firstHolderAge, disclose: ["exp"] }] });
    expect(await verify(JSON.stringify(presentation), request)).toEqual(refused("MALFORMED_PRESENTATION"));
  });

  it("refuses a proof that withholds a requested value", async () => {
    const request = requestFor([{ facts: [ids.email], disclose: ["v1"] }]);
    const presentation = await forge({ request, proofs: [identityProof(), { credential: firstHolderEmail, disclose: ["exp"] }] });
    expect(await verify(JSON.stringify(presentation), request)).toEqual(refused("MALFORMED_PRESENTATION"));
  });

  it("refuses a proof that answers only some of the requested predicates", async () => {
    const request = requestFor([{ facts: [ids.age], disclose: ["v3", "v4"] }]);
    const presentation = await forge({
      request,
      proofs: [identityProof(), { credential: firstHolderAge, disclose: ["v3", "exp"] }],
    });
    expect(await verify(JSON.stringify(presentation), request)).toEqual(refused("MALFORMED_PRESENTATION"));
  });

  it("refuses a predicate held as 0 that is disclosed as 1", async () => {
    const request = requestFor([{ facts: [ids.age], disclose: ["v4"] }]);
    const presentation = await forge({
      request,
      proofs: [identityProof(), { credential: firstHolderAge, disclose: ["v4", "exp"] }],
    });
    // The honest disclosure is 0, which is refused for what it is.
    expect(await verify(JSON.stringify(presentation), request)).toEqual(refused("FACT_VALUE_INVALID"));
    // Lying about it breaks the proof.
    (presentation.proofs[1] as Presentation["proofs"][number]).disclosed.v4 = 1;
    expect(await verify(JSON.stringify(presentation), request)).toEqual(refused("INVALID_PROOF"));
  });

  it("refuses a lone surrogate substituted for a signed replacement character", async () => {
    const request = requestFor([{ facts: [ids.email], disclose: ["v1"] }]);
    const credential = await obtain(emailIssuer, ids.email, { v1: "\ufffd", verified_at: 679 }, FIRST_SECRET);
    const presentation = await forge({ request, proofs: [identityProof(), { credential, disclose: ["v1", "exp"] }] });
    expect((await verify(JSON.stringify(presentation), request)).ok).toBe(true);
    presentation.proofs[1]!.disclosed.v1 = "\ud800";
    expect(await verify(JSON.stringify(presentation), request)).toEqual(refused("MALFORMED_PRESENTATION"));
  });

  it("refuses an expiry moved to a later point on the same grid", async () => {
    const request = requestFor([{ facts: [ids.email], disclose: ["v1"] }]);
    const presentation = await forge({
      request,
      proofs: [identityProof(), { credential: firstHolderEmail, disclose: ["v1", "exp"] }],
    });
    const later = snapExp("month-end-next", NOW + 86_400 * 90, 86_400 * 30);
    expect(later).toBeGreaterThan(firstHolderEmail.exp);
    (presentation.proofs[1] as Presentation["proofs"][number]).disclosed.exp = later;
    expect(await verify(JSON.stringify(presentation), request)).toEqual(refused("INVALID_PROOF"));
  });

  it("refuses a credential at the instant it expires, and one second before accepts it", async () => {
    const request = requestFor([]);
    const exp = firstHolderIdentity.exp;
    const keys = [{ ...identityIssuer.record, notAfter: exp + 86_400 }];
    const at = async (now: number): Promise<VerifyPresentationResult> =>
      verify(JSON.stringify(await forge({ request, proofs: [identityProof()], ts: now })), request, {
        now,
        issuerKeys: keys,
      });
    expect((await at(exp - 1)).ok).toBe(true);
    expect(await at(exp)).toEqual(refused("CREDENTIAL_EXPIRED"));
  });

  it("refuses a freshness month moved forward to meet maxAgeDays", async () => {
    const request = requestFor([{ facts: [ids.email], disclose: ["v1"], maxAgeDays: 30 }]);
    const presentation = await forge({
      request,
      proofs: [identityProof(), { credential: firstHolderEmail, disclose: ["v1", "verified_at", "exp"] }],
    });
    // Month 679 is 2026-08; `NOW` is 2025-08, so the true month already
    // passes. Any other month must break the proof.
    expect((await verify(JSON.stringify(presentation), request)).ok).toBe(true);
    (presentation.proofs[1] as Presentation["proofs"][number]).disclosed.verified_at = 680;
    expect(await verify(JSON.stringify(presentation), request)).toEqual(refused("INVALID_PROOF"));
  });
});

describe("malicious holder: borrowing someone else's credential", { timeout: 60_000 }, () => {
  const request = (): PresentationRequest => requestFor([{ facts: [ids.age], disclose: ["v4"] }]);

  it("refuses the second holder's over-21 proof beside the first holder's identity (two pseudonyms)", async () => {
    const firstHolder = await forge({ request: request(), proofs: [identityProof()] });
    const secondHolder = await forge({
      request: request(),
      secret: SECOND_SECRET,
      proofs: [identityProof(secondHolderIdentity), { credential: secondHolderAge, disclose: ["v4", "exp"] }],
    });
    const mixed = { ...firstHolder, proofs: [firstHolder.proofs[0], secondHolder.proofs[1]] };
    expect(await verify(JSON.stringify(mixed), request())).toEqual(refused("PSEUDONYM_MISMATCH"));
  });

  it("refuses the second holder's proof relabelled with the first holder's pseudonym", async () => {
    const firstHolder = await forge({ request: request(), proofs: [identityProof()] });
    const secondHolder = await forge({
      request: request(),
      secret: SECOND_SECRET,
      proofs: [identityProof(secondHolderIdentity), { credential: secondHolderAge, disclose: ["v4", "exp"] }],
    });
    const firstHolderNym = (firstHolder.proofs[0] as Presentation["proofs"][number]).nym;
    const mixed = { ...firstHolder, proofs: [firstHolder.proofs[0], { ...secondHolder.proofs[1], nym: firstHolderNym }] };
    expect(await verify(JSON.stringify(mixed), request())).toEqual(refused("INVALID_PROOF"));
  });

  it("refuses the second holder's credential proved under the first holder's secret", async () => {
    // the second holder hands the first holder the whole stored credential, blind included.
    const presentation = await forge({
      request: request(),
      proofs: [identityProof(), { credential: secondHolderAge, disclose: ["v4", "exp"] }],
    });
    expect(await verify(JSON.stringify(presentation), request())).toEqual(refused("INVALID_PROOF"));
  });
});

describe("assurance downgrade: a low-tier credential where the strong fact is asked for", { timeout: 60_000 }, () => {
  // the first holder's printed-license credential says over 21; her passport one does not.
  const strongOnly = (): PresentationRequest => requestFor([{ facts: [ids.age], disclose: ["v4"] }]);

  it("refuses age_low presented as itself", async () => {
    const presentation = await forge({
      request: strongOnly(),
      proofs: [identityProof(), { credential: firstHolderAgeLow, disclose: ["v4", "exp"] }],
    });
    expect(await verify(JSON.stringify(presentation), strongOnly())).toEqual(refused("PROOF_FACT_NOT_REQUESTED"));
  });

  it("refuses age_low relabelled as age under the low key", async () => {
    const presentation = await forge({
      request: strongOnly(),
      proofs: [identityProof(), { credential: firstHolderAgeLow, disclose: ["v4", "exp"], claimFact: ids.age }],
    });
    expect(await verify(JSON.stringify(presentation), strongOnly())).toEqual(refused("ISSUER_NOT_ACCEPTED"));
  });

  it("refuses age_low relabelled as age and attributed to the document key", async () => {
    const presentation = await forge({
      request: strongOnly(),
      proofs: [
        identityProof(),
        { credential: firstHolderAgeLow, disclose: ["v4", "exp"], claimFact: ids.age, claimKid: documentIssuer.record.kid },
      ],
    });
    expect(await verify(JSON.stringify(presentation), strongOnly())).toEqual(refused("INVALID_PROOF"));
  });

  it("refuses the relabel even under one key that signs both facts with one layout", async () => {
    // Nothing but the BBS header separates the two facts here: same key, same
    // message count, same disclosed positions. The header is the fact ID.
    const low = await obtain(bothAgesIssuer, ids.ageLow, { v1: 1, v2: 1, v3: 1, v4: 1, verified_at: 679 }, FIRST_SECRET);
    const keys = [identityIssuer.record, bothAgesIssuer.record];
    const relabelled = await forge({
      request: strongOnly(),
      proofs: [identityProof(), { credential: low, disclose: ["v4", "exp"], claimFact: ids.age }],
    });
    expect(await verify(JSON.stringify(relabelled), strongOnly(), { issuerKeys: keys })).toEqual(refused("INVALID_PROOF"));
    // The same credential under its own name is accepted when asked for, so
    // the refusal above is the header and nothing else.
    const lowAsked = requestFor([{ facts: [ids.ageLow], disclose: ["v4"] }]);
    const honest = await forge({
      request: lowAsked,
      proofs: [identityProof(), { credential: low, disclose: ["v4", "exp"] }],
    });
    expect((await verify(JSON.stringify(honest), lowAsked, { issuerKeys: keys })).ok).toBe(true);
  });

  it("names the fact that was proved when a request accepts both tiers", async () => {
    // A relying party that lists both facts in one entry has opted in to the
    // weak one. The result must say which arrived, so it can still tell.
    const either = requestFor([{ facts: [ids.age, ids.ageLow], disclose: ["v4"] }]);
    const presentation = await forge({
      request: either,
      proofs: [identityProof(), { credential: firstHolderAgeLow, disclose: ["v4", "exp"] }],
    });
    const result = await verify(JSON.stringify(presentation), either);
    expect(result.ok && result.credentials[1]?.fact).toBe(ids.ageLow);
  });
});

describe("issuer impersonation", { timeout: 60_000 }, () => {
  let rogueAge: HolderCredential;
  let rogueIdentity: HolderCredential;
  beforeAll(async () => {
    rogueAge = await obtain(rogueIssuer, ids.age, { v1: 1, v2: 1, v3: 1, v4: 1, verified_at: 679 }, FIRST_SECRET);
    rogueIdentity = await obtain(rogueIssuer, IDENTITY_CREDENTIAL_TYPE, { sidc: "r".repeat(256), assurance: 7 }, FIRST_SECRET);
  }, 60_000);
  const request = (): PresentationRequest => requestFor([{ facts: [ids.age], disclose: ["v4"] }]);

  it("refuses a credential signed by a key the verifier was never given", async () => {
    const presentation = await forge({
      request: request(),
      proofs: [identityProof(), { credential: rogueAge, disclose: ["v4", "exp"] }],
    });
    expect(await verify(JSON.stringify(presentation), request())).toEqual(refused("UNKNOWN_ISSUER_KEY"));
  });

  it("refuses a rogue-signed credential that names a trusted key", async () => {
    const presentation = await forge({
      request: request(),
      proofs: [
        identityProof(),
        { credential: rogueAge, disclose: ["v4", "exp"], claimKid: documentIssuer.record.kid },
      ],
    });
    expect(await verify(JSON.stringify(presentation), request())).toEqual(refused("INVALID_PROOF"));
  });

  it("refuses a self-issued identity:core, under its own kid or a trusted one", async () => {
    const empty = requestFor([]);
    const own = await forge({ request: empty, proofs: [identityProof(rogueIdentity)] });
    expect(await verify(JSON.stringify(own), empty)).toEqual(refused("UNKNOWN_ISSUER_KEY"));
    const named = await forge({
      request: empty,
      proofs: [{ ...identityProof(rogueIdentity), claimKid: identityIssuer.record.kid }],
    });
    expect(await verify(JSON.stringify(named), empty)).toEqual(refused("INVALID_PROOF"));
  });

  it("refuses identity:core from a key admitted only for a fact", async () => {
    // A partner admitted to sign one fact must not be able to mint identities.
    const partner = await createTestIssuer({
      issuer: "partner",
      kid: "partner-1",
      facts: [IDENTITY_CREDENTIAL_TYPE, ids.age],
      seed: seed(77),
      ...window,
      resolver,
    });
    const minted = await obtain(partner, IDENTITY_CREDENTIAL_TYPE, { sidc: "p".repeat(256), assurance: 7 }, FIRST_SECRET);
    const empty = requestFor([]);
    const presentation = await forge({ request: empty, proofs: [identityProof(minted)] });
    const admittedForAgeOnly = [...trustedKeys, { ...partner.record, facts: [ids.age] }];
    expect(await verify(JSON.stringify(presentation), empty, { issuerKeys: admittedForAgeOnly })).toEqual(
      refused("ISSUER_NOT_ACCEPTED"),
    );
  });

  it("consults only the first record for a kid, so a later duplicate cannot shadow a trusted key", async () => {
    const presentation = await forge({
      request: request(),
      proofs: [identityProof(), { credential: rogueAge, disclose: ["v4", "exp"], claimKid: documentIssuer.record.kid }],
    });
    const shadowed = [...trustedKeys, { ...rogueIssuer.record, kid: documentIssuer.record.kid }];
    expect(await verify(JSON.stringify(presentation), request(), { issuerKeys: shadowed })).toEqual(
      refused("INVALID_PROOF"),
    );
  });

  it("refuses a key record whose validity window is not a pair of integers", async () => {
    const presentation = await forge({ request: requestFor([]), proofs: [identityProof()] });
    for (const bad of [{ notAfter: "9999999999" }, { notBefore: null }, { notAfter: Number.POSITIVE_INFINITY }, { notBefore: Number.NaN }]) {
      const keys = [{ ...identityIssuer.record, ...bad }] as unknown as IssuerKeyRecord[];
      expect(await verify(JSON.stringify(presentation), requestFor([]), { issuerKeys: keys })).toEqual(
        refused("ISSUER_KEY_NOT_VALID"),
      );
    }
  });

  describe("acceptedIssuers", () => {
    // `partner` is in the discovery document for the age fact, as a second
    // issuer of it. That is the default curation.
    let partner: TestIssuer;
    let partnerAge: HolderCredential;
    beforeAll(async () => {
      partner = await createTestIssuer({ issuer: "partner", kid: "partner-age-1", facts: [ids.age], seed: seed(78), ...window, resolver });
      partnerAge = await obtain(partner, ids.age, { v1: 1, v2: 1, v3: 1, v4: 1, verified_at: 679 }, FIRST_SECRET);
    }, 60_000);
    const present = async (): Promise<string> =>
      JSON.stringify(
        await forge({ request: request(), proofs: [identityProof(), { credential: partnerAge, disclose: ["v4", "exp"] }] }),
      );

    it("accepts any issuer whose key lists the fact when the option is omitted, and does not say which", async () => {
      // Only the provenance variant returns the issuer and key ID.
      const result = await verify(await present(), request(), { issuerKeys: [...trustedKeys, partner.record] });
      expect(result.ok).toBe(true);
      if (!result.ok) return;
      expect(Object.keys(result.credentials[1] as object).sort()).toEqual(["disclosed", "exp", "fact"]);
    });

    it("refuses an issuer outside the relying party's list for that fact", async () => {
      const acceptedIssuers = new Map([[ids.age, ["ultidem-document"]]]);
      expect(
        await verify(await present(), request(), { issuerKeys: [...trustedKeys, partner.record], acceptedIssuers }),
      ).toEqual(refused("ISSUER_NOT_ACCEPTED"));
    });

    it("accepts nobody for a fact listed with no issuers", async () => {
      const acceptedIssuers = new Map([[ids.age, [] as string[]]]);
      expect(
        await verify(await present(), request(), { issuerKeys: [...trustedKeys, partner.record], acceptedIssuers }),
      ).toEqual(refused("ISSUER_NOT_ACCEPTED"));
    });

    it("cannot widen past the key's own fact list", async () => {
      // The low key does not list `age`. Naming its issuer for `age` in the
      // relying party's map must not make it acceptable.
      const acceptedIssuers = new Map([[ids.age, ["ultidem-document", "ultidem-document-low"]]]);
      const presentation = await forge({
        request: request(),
        proofs: [identityProof(), { credential: firstHolderAgeLow, disclose: ["v4", "exp"], claimFact: ids.age }],
      });
      expect(await verify(JSON.stringify(presentation), request(), { acceptedIssuers })).toEqual(
        refused("ISSUER_NOT_ACCEPTED"),
      );
    });
  });
});

describe("replay and re-targeting", { timeout: 60_000 }, () => {
  it("refuses a presentation replayed at another origin of the SAME client", async () => {
    // Client-keyed pseudonyms make the subject identical on both origins, so
    // the pseudonym check cannot catch this. The presentation header does.
    const made = requestFor([]);
    const presentation = JSON.stringify(await forge({ request: made, proofs: [identityProof()] }));
    expect((await verify(presentation, made)).ok).toBe(true);
    const elsewhere = requestFor([], { origin: SECOND_ORIGIN });
    expect(await verify(presentation, elsewhere)).toEqual(refused("INVALID_PROOF"));
  });

  it("refuses a presentation replayed against a request that asks for something else", async () => {
    // Same origin, client and nonce. Only the request hash differs.
    const made = requestFor([{ facts: [ids.email], disclose: [] }]);
    const presentation = JSON.stringify(
      await forge({ request: made, proofs: [identityProof(), { credential: firstHolderEmail, disclose: ["exp"] }] }),
    );
    expect((await verify(presentation, made)).ok).toBe(true);
    const wider = requestFor([{ facts: [ids.email], disclose: [] }, { facts: [ids.age], disclose: [] }]);
    expect(await verify(presentation, wider)).toEqual(refused("INVALID_PROOF"));
    const withAge = requestFor([{ facts: [ids.email], disclose: [], maxAgeDays: 3650 }]);
    expect(await verify(presentation, withAge)).toEqual(refused("VERIFIED_AT_MISSING"));
  });

  it("refuses a presentation made for the same client ID at another IdP", async () => {
    const made = requestFor([], { client: foreignIdpClient });
    const presentation = JSON.stringify(await forge({ request: made, proofs: [identityProof()] }));
    expect((await verify(presentation, made)).ok).toBe(true);
    expect(await verify(presentation, requestFor([]))).toEqual(refused("INVALID_PROOF"));
  });

  it("refuses when the caller's origin argument is not the request's", async () => {
    const made = requestFor([]);
    const presentation = JSON.stringify(await forge({ request: made, proofs: [identityProof()] }));
    expect(await verify(presentation, made, { origin: SECOND_ORIGIN })).toEqual(refused("ORIGIN_NOT_CANONICAL"));
  });

  it("refuses a timestamp edited back into the window", async () => {
    const made = requestFor([]);
    const old = await forge({ request: made, proofs: [identityProof()], ts: NOW - 3600 });
    expect(await verify(JSON.stringify(old), made)).toEqual(refused("TIMESTAMP_OUT_OF_WINDOW"));
    expect(await verify(JSON.stringify({ ...old, ts: NOW }), made)).toEqual(refused("INVALID_PROOF"));
  });

  it("bounds a post-dated presentation: accepted up to 300 s ahead, refused beyond", async () => {
    // By design. A holder that post-dates by the full skew gets a presentation
    // that stays inside the window for 600 s rather than 300 s, which is why
    // the nonce, not the timestamp, is the replay control.
    const made = requestFor([]);
    const ahead = JSON.stringify(await forge({ request: made, proofs: [identityProof()], ts: NOW + 300 }));
    expect((await verify(ahead, made)).ok).toBe(true);
    expect((await verify(ahead, made, { now: NOW + 600 })).ok).toBe(true);
    expect(await verify(ahead, made, { now: NOW + 601 })).toEqual(refused("TIMESTAMP_OUT_OF_WINDOW"));
    const tooFar = JSON.stringify(await forge({ request: made, proofs: [identityProof()], ts: NOW + 301 }));
    expect(await verify(tooFar, made)).toEqual(refused("TIMESTAMP_OUT_OF_WINDOW"));
  });

  it("reports a stripped proof in `omitted` rather than failing", async () => {
    // By design: anyone on the path can drop a proof, because each one
    // stands alone. The relying party sees it only in `omitted`.
    const made = requestFor([{ facts: [ids.email], disclose: ["v1"] }, { facts: [ids.age], disclose: ["v3"] }]);
    const full = await forge({
      request: made,
      proofs: [
        identityProof(),
        { credential: firstHolderEmail, disclose: ["v1", "exp"] },
        { credential: firstHolderAge, disclose: ["v3", "exp"] },
      ],
    });
    const stripped = { ...full, proofs: full.proofs.slice(0, 2) };
    const result = await verify(JSON.stringify(stripped), made);
    expect(result.ok && result.omitted).toEqual([[ids.age]]);
  });
});

describe("nonce single use: who enforces it", { timeout: 60_000 }, () => {
  const made = (): PresentationRequest => requestFor([]);
  const present = async (): Promise<string> => JSON.stringify(await forge({ request: made(), proofs: [identityProof()] }));

  it("refuses when the hook resolves anything falsy, not only `false`", async () => {
    const presentation = await present();
    for (const value of [undefined, null, 0, ""]) {
      const consumeNonce = (async () => value) as unknown as (nonce: string) => Promise<boolean>;
      expect(await verify(presentation, made(), { consumeNonce })).toEqual(refused("NONCE_REPLAYED"));
    }
  });

  it("does not spend the nonce on a presentation refused before the hook", async () => {
    // Otherwise anyone who learns a nonce could burn it with junk that never
    // gets as far as the timestamp check.
    let spent = 0;
    const consumeNonce = async (): Promise<boolean> => {
      spent += 1;
      return true;
    };
    const stale = JSON.stringify(await forge({ request: made(), proofs: [identityProof()], ts: NOW - 301 }));
    expect(await verify(stale, made(), { consumeNonce })).toEqual(refused("TIMESTAMP_OUT_OF_WINDOW"));
    expect(await verify("{not json", made(), { consumeNonce })).toEqual(refused("MALFORMED_PRESENTATION"));
    expect(spent).toBe(0);
  });
});

describe("an unusable clock fails closed", { timeout: 60_000 }, () => {
  it("refuses everything when `now` is not a number, instead of skipping every temporal check", async () => {
    // `NaN` compares false both ways, so `|ts - now| > 300`, `now >= notAfter`
    // and `exp <= now` are all false. A caller whose clock source broke
    // (`Date.parse` of a bad header, a missing config value) would otherwise
    // accept an expired credential under an expired key with any timestamp.
    const request = requestFor([]);
    const ancient = await forge({ request, proofs: [identityProof()], ts: 1 });
    const expiredKey = [{ ...identityIssuer.record, notAfter: NOW - 1 }];
    for (const now of [Number.NaN, "not a time" as unknown as number]) {
      expect(await verify(JSON.stringify(ancient), request, { now, issuerKeys: expiredKey })).toEqual(
        refused("TIMESTAMP_OUT_OF_WINDOW"),
      );
    }
    for (const now of [Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      expect(await verify(JSON.stringify(ancient), request, { now })).toEqual(refused("TIMESTAMP_OUT_OF_WINDOW"));
    }
  });
});

describe("malformed, type-confused and oversized presentations", { timeout: 60_000 }, () => {
  let good: Presentation;
  let request: PresentationRequest;
  beforeAll(async () => {
    request = requestFor([{ facts: [ids.email], disclose: ["v1"] }]);
    good = await forge({ request, proofs: [identityProof(), { credential: firstHolderEmail, disclose: ["v1", "exp"] }] });
  }, 60_000);

  const withProof = (index: number, patch: Record<string, unknown>): unknown => ({
    ...good,
    proofs: good.proofs.map((p, i) => (i === index ? { ...p, ...patch } : p)),
  });

  it("never throws and never accepts, whatever shape arrives", async () => {
    const first = good.proofs[0] as Presentation["proofs"][number];
    const cases: [string, unknown][] = [
      ["null", null],
      ["a number", 7],
      ["an array", [good]],
      ["an empty object", {}],
      ["a string that is not JSON", "{"],
      ["JSON null", "null"],
      ["JSON with trailing data", `${JSON.stringify(good)}{}`],
      ["invalid UTF-8 bytes", new Uint8Array([0x7b, 0xff, 0xfe, 0x7d])],
      ["deeply nested arrays", "[".repeat(20_000) + "]".repeat(20_000)],
      ["an extra top-level key", { ...good, extra: 1 }],
      ["v as a string", { ...good, v: String(PRESENTATION_VERSION) }],
      ["sub as an array", { ...good, sub: [good.sub] }],
      ["sub without the prefix", { ...good, sub: good.sub.slice(4) }],
      ["sub with base64 padding", { ...good, sub: `${good.sub}=` }],
      ["sub in the standard base64 alphabet", { ...good, sub: good.sub.replace(/-/gu, "+").replace(/_/gu, "/") + "+/" }],
      ["sub with trailing whitespace", { ...good, sub: `${good.sub} ` }],
      ["ts as a string", { ...good, ts: String(good.ts) }],
      ["ts as a fraction", { ...good, ts: good.ts + 0.5 }],
      ["ts as null", { ...good, ts: null }],
      ["proofs as an object", { ...good, proofs: { 0: first, length: 1 } }],
      ["no proofs", { ...good, proofs: [] }],
      ["a null proof", { ...good, proofs: [null] }],
      ["a proof that is an array", { ...good, proofs: [[first]] }],
      ["a proof with an extra key", withProof(0, { extra: 1 })],
      ["fact as an array", withProof(0, { fact: [IDENTITY_CREDENTIAL_TYPE] })],
      ["fact named __proto__", withProof(1, { fact: "__proto__" })],
      ["fact named constructor", withProof(1, { fact: "constructor" })],
      ["fact named toString", withProof(1, { fact: "toString" })],
      ["kid as a number", withProof(0, { kid: 1 })],
      ["kid empty", withProof(0, { kid: "" })],
      ["kid as an array", withProof(0, { kid: [first.kid] })],
      ["disclosed as an array", withProof(0, { disclosed: [first.disclosed.exp] })],
      ["disclosed as null", withProof(0, { disclosed: null })],
      ["a disclosed name from Object.prototype", withProof(0, { disclosed: { ...first.disclosed, constructor: 1 } })],
      ["exp as a string", withProof(0, { disclosed: { ...first.disclosed, exp: String(first.disclosed.exp) } })],
      ["exp as a fraction", withProof(0, { disclosed: { ...first.disclosed, exp: (first.disclosed.exp as number) + 0.5 } })],
      ["exp negative", withProof(0, { disclosed: { ...first.disclosed, exp: -1 } })],
      ["exp beyond a safe integer", withProof(0, { disclosed: { ...first.disclosed, exp: 2 ** 53 } })],
      ["exp as an array", withProof(0, { disclosed: { ...first.disclosed, exp: [first.disclosed.exp] } })],
      ["exp as a boolean", withProof(0, { disclosed: { ...first.disclosed, exp: true } })],
      ["a utf8 value as a number", withProof(1, { disclosed: { ...(good.proofs[1] as typeof first).disclosed, v1: 7 } })],
      ["a utf8 value as an array", withProof(1, { disclosed: { ...(good.proofs[1] as typeof first).disclosed, v1: ["primary-value"] } })],
      ["proof as an array", withProof(0, { proof: [first.proof] })],
      ["proof with padding", withProof(0, { proof: `${first.proof}=` })],
      ["proof truncated by one character", withProof(0, { proof: first.proof.slice(0, -1) })],
      ["proof empty", withProof(0, { proof: "" })],
      ["proof doubled", withProof(0, { proof: first.proof + first.proof })],
      ["nym as a number", withProof(0, { nym: 1 })],
      ["nym one byte short", withProof(0, { nym: first.nym.slice(0, -2) })],
      ["nym with padding", withProof(0, { nym: `${first.nym}=` })],
    ];
    for (const [name, presentation] of cases) {
      const outcomes: VerifyPresentationResult[] = [];
      // Each as the parsed value and, where it has one, as the raw body.
      outcomes.push(await verify(presentation, request));
      if (typeof presentation !== "string" && !(presentation instanceof Uint8Array)) {
        outcomes.push(await verify(JSON.stringify(presentation), request));
      }
      for (const outcome of outcomes) {
        expect(outcome.ok, name).toBe(false);
        expect(Object.keys(outcome), name).toEqual(["ok", "reason"]);
        expect(VERIFY_PRESENTATION_REASONS, name).toContain((outcome as { reason: string }).reason);
      }
    }
  });

  it("refuses a `__proto__` key at every level of a raw body", async () => {
    // JSON.parse makes `__proto__` an own property, so the unknown-key checks
    // see it. Spliced into the text because an object literal would set the
    // prototype instead.
    const body = JSON.stringify(good);
    const top = body.replace(/^\{/u, '{"__proto__":{"v":2},');
    expect(await verify(top, request)).toEqual(refused("MALFORMED_PRESENTATION"));
    const inProof = body.replace('"proofs":[{', '"proofs":[{"__proto__":{"kid":"x"},');
    expect(inProof).not.toBe(body);
    expect(await verify(inProof, request)).toEqual(refused("MALFORMED_PRESENTATION"));
    const inDisclosed = body.replace('"disclosed":{', '"disclosed":{"__proto__":{"v1":"forged-value"},');
    expect(inDisclosed).not.toBe(body);
    expect(await verify(inDisclosed, request)).toEqual(refused("DISCLOSURE_NOT_REQUESTED"));
    expect(({} as Record<string, unknown>).v1).toBeUndefined();
  });

  it("verifies the LAST of two duplicate keys, and reports what it verified", async () => {
    // A first-wins parser in front of the verifier (a WAF, a logger) would
    // read the decoy. The verifier's answer is about the value it checked.
    const body = JSON.stringify(good);
    const decoySub = encodeSubject(new Uint8Array(48).fill(0x11));
    const twoSubs = body.replace('"sub":', `"sub":"${decoySub}","sub":`);
    const result = await verify(twoSubs, request);
    expect(result.ok && result.sub).toBe(good.sub);
    // The other order puts the decoy last: now it is the claimed subject.
    const decoyLast = body.replace(/\}$/u, `,"sub":"${decoySub}"}`);
    expect(await verify(decoyLast, request)).toEqual(refused("SUBJECT_MISMATCH"));
    // A disclosed value duplicated with a lie first: the truth is what counts.
    const twoEmails = body.replace('"v1":', '"v1":"forged-value","v1":');
    const twice = await verify(twoEmails, request);
    expect(twice.ok && twice.credentials[1]?.disclosed.v1).toBe("primary-value");
    const lieLast = body.replace('"v1":"primary-value"', '"v1":"primary-value","v1":"forged-value"');
    expect(await verify(lieLast, request)).toEqual(refused("INVALID_PROOF"));
  });

  it("refuses a value that differs from the signed one only by Unicode normalisation or case", async () => {
    const accented = await obtain(emailIssuer, ids.email, { v1: "café", verified_at: 679 }, FIRST_SECRET);
    const presentation = await forge({
      request,
      proofs: [identityProof(), { credential: accented, disclose: ["v1", "exp"] }],
    });
    expect((await verify(JSON.stringify(presentation), request)).ok).toBe(true);
    for (const variant of ["café", "Café", "café ", "café\u0000"]) {
      expect(await verify(JSON.stringify(withValue(presentation, variant)), request), variant).toEqual(refused("INVALID_PROOF"));
    }
  });

  const withValue = (presentation: Presentation, v1: string): unknown => ({
    ...presentation,
    proofs: presentation.proofs.map((p, i) => (i === 1 ? { ...p, disclosed: { ...p.disclosed, v1 } } : p)),
  });

  it("applies the byte ceiling to an already-parsed presentation, before any proof is checked", async () => {
    const padded = withProof(1, { kid: "k".repeat(MAX_PRESENTATION_BYTES) });
    expect(await verify(padded, request)).toEqual(refused("PRESENTATION_TOO_LARGE"));
  });

  it("stops at the first unrequested or repeated proof however many are sent", async () => {
    let pairings = 0;
    const reference = await getDefaultEngine();
    const counting = {
      ...reference,
      proofVerifyWithPseudonym: async (input: Parameters<typeof reference.proofVerifyWithPseudonym>[0]): Promise<boolean> => {
        pairings += 1;
        return reference.proofVerifyWithPseudonym(input);
      },
    };
    const first = good.proofs[0] as Presentation["proofs"][number];
    const flood = { ...good, proofs: Array.from({ length: 60 }, () => first) };
    expect(await verify(JSON.stringify(flood), request, { engine: counting })).toEqual(refused("DUPLICATE_PROOF_FACT"));
    expect(pairings).toBe(0);
  });
});

describe("linkability: what two relying parties can compare", { timeout: 60_000 }, () => {
  it("shares no subject, pseudonym or proof bytes between two clients", async () => {
    const credentials = [firstHolderIdentity, firstHolderAge];
    const ask: PresentationRequest["credentials"] = [{ facts: [ids.age], disclose: ["v3"] }];
    const present = async (who: PresentationRequest["client"]): Promise<{ presentation: Presentation; result: VerifyPresentationResult }> => {
      const request = requestFor(ask, { client: who });
      const built = await buildPresentation({ origin: request.origin, clientBindingVerified: true, request, credentials, s: FIRST_SECRET, now: NOW, resolver });
      if (!built.ok) throw new Error(built.reason);
      return { presentation: built.presentation, result: await verify(JSON.stringify(built.presentation), request) };
    };
    const a = await present(client);
    const b = await present(otherClient);
    const c = await present(foreignIdpClient);
    expect(a.result.ok && b.result.ok && c.result.ok).toBe(true);
    if (!a.result.ok || !b.result.ok || !c.result.ok) return;

    const subjects = new Set([a.result.sub, b.result.sub, c.result.sub]);
    expect(subjects.size).toBe(3);
    // One presentation repeats its pseudonym in every proof, so pseudonyms
    // are compared per presentation and proof bytes one by one.
    const nyms = [a, b, c].map((x) => x.presentation.proofs[0]?.nym);
    expect(new Set(nyms).size).toBe(3);
    const proofBytes = [a, b, c].flatMap((x) => x.presentation.proofs.map((p) => p.proof));
    expect(new Set(proofBytes).size).toBe(proofBytes.length);

    // What IS identical across clients, and so is the whole of what two
    // colluding relying parties can match on: the facts proved, the disclosed
    // values, and expiries snapped to a grid shared by everyone issued in the
    // same period. Pinned so that a new per-holder field in the result shows
    // up here.
    const { sub: subA, ...restA } = a.result;
    const { sub: subB, ...restB } = b.result;
    expect(subA).not.toBe(subB);
    expect(restA).toEqual(restB);
    expect(restA).toEqual({
      ok: true,
      credentials: [
        { fact: IDENTITY_CREDENTIAL_TYPE, disclosed: { exp: firstHolderIdentity.exp, assurance: 7 }, exp: firstHolderIdentity.exp },
        { fact: ids.age, disclosed: { v3: 1, exp: firstHolderAge.exp }, exp: firstHolderAge.exp },
      ],
      omitted: [],
    });
    // The grid: a credential issued a week earlier or later has the same exp.
    expect(firstHolderAge.exp).toBe(snapExp("year-end-plus-5", NOW + 7 * 86_400, 1825 * 86_400));
  });

  it("re-randomises every proof between two sign-ins at one client", async () => {
    const request = requestFor([]);
    const one = await forge({ request, proofs: [identityProof()] });
    const two = await forge({ request, proofs: [identityProof()] });
    expect(two.sub).toBe(one.sub);
    expect(two.proofs[0]?.proof).not.toBe(one.proofs[0]?.proof);
  });
});

it("uses the verified definition's assurance slot and preserves omissions", { timeout: 60_000 }, async () => {
  const fact = ids.ageWithAssurance;
  const issuer = await createTestIssuer({
    issuer: "ultidem-document", kid: "doc-2", facts: [fact], seed: seed(12), ...window, resolver,
  });
  const credential = await obtain(issuer, fact, { v1: 1, v2: 2 ** 13, verified_at: 679 }, FIRST_SECRET);
  const request = requestFor([{ facts: [fact], disclose: ["v1"] }, { facts: [ids.email], disclose: ["v1"] }]);
  const presentation = await forge({ request, proofs: [identityProof(), { credential, disclose: ["v1", "v2", "exp"] }] });
  const result = await verifySignInPresentationWithProvenance({
    nonceAlreadyConsumed: true, presentation: JSON.stringify(presentation), request,
    origin: ORIGIN, issuerKeys: [...trustedKeys, issuer.record], now: NOW, resolver,
  });
  expect(result).toMatchObject({
    ok: true,
    omitted: [[ids.email]],
    credentials: [
      { factName: "identity:core", kid: "id-1", assuranceLevel: "none" },
      { fact, factName: "age", issuer: "ultidem-document", kid: "doc-2", assuranceLevel: "low" },
    ],
  });
});
