import { describe, expect, it, vi } from "vitest";

import {
  beginIssuance,
  buildPresentation,
  completeIssuance,
  disclosureFor,
  generateNymSecret,
  selectPresentationCredential,
  planPresentation,
} from "../src/credentials/holder.js";
import { createTestIssuer } from "../src/credentials/issuer-testkit.js";
import type { TestIssuer } from "../src/credentials/issuer-testkit.js";
import { IDENTITY_CREDENTIAL_TYPE, IDENTITY_DEFAULT_EXP } from "../src/credentials/registry.js";
import {
  issuanceSchemaFor,
} from "../src/credentials/schema.js";
import type { CredentialSchemaId } from "../src/credentials/schema.js";
import type { PresentationRequest } from "../src/credentials/request.js";
import type { HolderCredential } from "../src/credentials/types.js";
import { scalarToHex as nymSecretToHex, scalarFromHex as nymSecretFromHex, fromBase64Url, isOnExpGrid, snapExp } from "../src/credentials/encoding.js";
import { deriveNymSecret, getDefaultEngine, loadReferenceEngine, randomScalar, setDefaultEngine } from "../src/credentials/engine.js";
import { SCALAR_FIELD_ORDER, SIGNER_NYM_ENTROPY } from "../src/credentials/CIPHERSUITE.js";
import { verifySignInPresentation } from "../src/credentials/verifier.js";
import { parseDiscoveryDocument } from "../src/credentials/discovery.js";

import { NOW, NONCE, ORIGIN, s, seed, window, DEFINITIONS, ids, client, otherClient, resolver, identity } from "./helpers/holder.js";

async function issuerFor(issuer: string, kid: string, facts: CredentialSchemaId[], n: number): Promise<TestIssuer> {
  return createTestIssuer({ issuer, kid, facts, seed: seed(n), ...window, resolver });
}

async function obtain(
  issuer: TestIssuer,
  fact: CredentialSchemaId,
  established: Record<string, string | number>,
  iat = NOW - 86_400,
  secret = s,
): Promise<HolderCredential> {
  const pending = await beginIssuance({ s: secret, fact });
  const response = await issuer.issue({ request: pending.request, established, iat });
  const done = await completeIssuance({
    s: secret,
    pending,
    response,
    issuerPublicKey: fromBase64Url(issuer.record.publicKey)!,
    resolver,
  });
  if (!done.ok) throw new Error(done.reason);
  return done.credential;
}

const request = (credentials: PresentationRequest["credentials"]): PresentationRequest => ({
  v: 2,
  origin: ORIGIN,
  client,
  nonce: NONCE,
  credentials,
});

describe("nym secret", { timeout: 60_000 }, () => {
  it("generates scalars in [1, r) and round-trips hex", () => {
    for (let i = 0; i < 20; i += 1) {
      const x = generateNymSecret();
      expect(x > 0n && x < SCALAR_FIELD_ORDER).toBe(true);
      expect(nymSecretFromHex(nymSecretToHex(x))).toBe(x);
    }
    expect(randomScalar()).not.toBe(randomScalar());
  });

  it("nym_secret = s + 1 with fixed signer entropy", async () => {
    expect(SIGNER_NYM_ENTROPY).toBe(1n);
    expect(deriveNymSecret(5n)).toBe(6n);
    expect(deriveNymSecret(SCALAR_FIELD_ORDER - 1n)).toBe(0n);
    expect(() => deriveNymSecret(0n)).toThrow();
    const engine = await loadReferenceEngine();
    const issuer = await issuerFor("ultidem-identity", "id", [IDENTITY_CREDENTIAL_TYPE], 9);
    const pending = await beginIssuance({ s, fact: IDENTITY_CREDENTIAL_TYPE, engine });
    const response = await issuer.issue({
      request: pending.request,
      established: { sidc: "x", assurance: 1 },
      iat: NOW - 100,
    });
    const out = await engine.blindVerifyWithNym({
      publicKey: fromBase64Url(issuer.record.publicKey)!,
      signature: fromBase64Url(response.signature)!,
      header: new TextEncoder().encode("identity:core"),
      messages: [],
      s,
      secretProverBlind: 1n,
    });
    expect(out.nymSecret).toBe(s + 1n);
  });
});

describe("identity:core lifetime negotiation (expGrids)", { timeout: 60_000 }, () => {
  const DAY = 86_400;

  it("asks for the daily grid on identity:core, and only there", async () => {
    const identityPending = await beginIssuance({ s, fact: IDENTITY_CREDENTIAL_TYPE });
    expect(identityPending.request.expGrids).toEqual(["daily"]);
    const emailPending = await beginIssuance({ s, fact: ids.email, claims: { email: "test-value" } });
    expect("expGrids" in emailPending.request).toBe(false);
  });

  it("a holder that lists daily gets a 24-48 h credential on a UTC midnight", async () => {
    const issuer = await issuerFor("ultidem-identity", "id-daily", [IDENTITY_CREDENTIAL_TYPE], 21);
    const iat = NOW - 100;
    const credential = await obtain(issuer, IDENTITY_CREDENTIAL_TYPE, { sidc: "x", assurance: 1 }, iat);
    expect(credential.exp % DAY).toBe(0);
    expect(credential.exp - iat).toBeGreaterThanOrEqual(DAY);
    expect(credential.exp - iat).toBeLessThan(2 * DAY);
    expect(credential.exp).toBe(Math.ceil((iat + DAY) / DAY) * DAY);
  });

  it("a request without expGrids gets the default weekly-sunday / 7 d, which still completes", async () => {
    const issuer = await issuerFor("ultidem-identity", "id-legacy", [IDENTITY_CREDENTIAL_TYPE], 22);
    const iat = NOW - 100;
    const pending = await beginIssuance({ s, fact: IDENTITY_CREDENTIAL_TYPE });
    const { expGrids: _omitted, ...defaultRequest } = pending.request;
    expect(_omitted).toEqual(["daily"]);
    const response = await issuer.issue({ request: defaultRequest, established: { sidc: "x", assurance: 1 }, iat });
    expect(response.exp).toBe(snapExp("weekly-sunday", iat, 7 * DAY));
    expect(isOnExpGrid("weekly-sunday", response.exp)).toBe(true);
    // The new holder (daily registry) accepts a weekly credential too.
    const done = await completeIssuance({
      s,
      pending,
      response,
      issuerPublicKey: fromBase64Url(issuer.record.publicKey)!,
      resolver,
    });
    expect(done.ok).toBe(true);
  });

  it("issuanceSchemaFor: identity falls back unless daily is listed; facts are untouched", () => {
    expect(issuanceSchemaFor(identity, { expGrids: ["daily"] })).toBe(identity);
    expect(issuanceSchemaFor(identity, { expGrids: ["hourly" as never, "daily"] })).toBe(identity);
    for (const request of [{}, { expGrids: [] }, { expGrids: ["weekly-sunday" as const] }, { expGrids: "daily" as never }]) {
      const defaultSchema = issuanceSchemaFor(identity, request);
      expect(defaultSchema.expGrid).toBe(IDENTITY_DEFAULT_EXP.expGrid);
      expect(defaultSchema.validitySeconds).toBe(IDENTITY_DEFAULT_EXP.validitySeconds);
      expect(defaultSchema.messages).toBe(identity.messages);
    }
    const email = resolver.resolve(ids.email)!;
    expect(issuanceSchemaFor(email, {})).toBe(email);
  });
});

describe("issuance, client side", { timeout: 60_000 }, () => {
  it("commits, unblinds and stores; a wrong s or key fails closed", async () => {
    const issuer = await issuerFor("ultidem-email", "em", [ids.email], 2);
    const pending = await beginIssuance({ s, fact: ids.email, claims: { email: "test-value" } });
    expect(pending.request).toMatchObject({ v: 2, fact: ids.email, claims: { email: "test-value" } });
    expect(fromBase64Url(pending.request.commitment)!.length).toBe(144);
    // Established values are slot-addressed on the wire (`v1`), never by the
    // definition's human name.
    const response = await issuer.issue({
      request: pending.request,
      established: { v1: "test-value", verified_at: 679 },
      iat: NOW - 10,
    });
    expect(response).toMatchObject({ v: 2, fact: ids.email, kid: "em", iat: NOW - 10 });
    expect(response.messages).toEqual({ v1: "test-value", verified_at: 679, iat: NOW - 10, exp: response.exp });
    const pk = fromBase64Url(issuer.record.publicKey)!;

    const ok = await completeIssuance({ s, pending, response, issuerPublicKey: pk, resolver });
    expect(ok.ok).toBe(true);
    if (!ok.ok) return;
    expect(ok.credential).toMatchObject({
      fact: ids.email,
      kid: "em",
      iat: NOW - 10,
      exp: response.exp,
      secretProverBlind: pending.secretProverBlind,
    });

    expect(await completeIssuance({ s: s + 1n, pending, response, issuerPublicKey: pk, resolver })).toEqual({
      ok: false,
      reason: "ISSUANCE_SIGNATURE_INVALID",
    });
    const other = await issuerFor("ultidem-email", "em2", [ids.email], 3);
    expect(
      await completeIssuance({
        s,
        pending,
        response,
        issuerPublicKey: fromBase64Url(other.record.publicKey)!,
        resolver,
      }),
    ).toEqual({ ok: false, reason: "ISSUANCE_SIGNATURE_INVALID" });
    expect(
      await completeIssuance({ s, pending, response: { ...response, fact: ids.phone }, issuerPublicKey: pk, resolver }),
    ).toEqual({ ok: false, reason: "ISSUANCE_FACT_MISMATCH" });
    expect(
      await completeIssuance({
        s,
        pending,
        response: { ...response, messages: { ...response.messages, exp: response.exp + 1 } },
        issuerPublicKey: pk,
        resolver,
      }),
    ).toEqual({ ok: false, reason: "ISSUANCE_LAYOUT_INVALID" });
    expect(
      await completeIssuance({ s, pending, response: { ...response, signature: "AAAA" }, issuerPublicKey: pk, resolver }),
    ).toEqual({ ok: false, reason: "ISSUANCE_MALFORMED" });
    expect(await completeIssuance({ s, pending, response: null, issuerPublicKey: pk, resolver })).toEqual({
      ok: false,
      reason: "ISSUANCE_MALFORMED",
    });
  });
});

// a holder has no registry, so the issuer sends the layout and
// the holder verifies it rather than trusting it.
describe("issuance carries the definition", { timeout: 60_000 }, () => {
  it("refuses a definition that does not hash to the fact it answers", async () => {
    const issuer = await issuerFor("ultidem-email", "em-x", [ids.email], 2);
    const pending = await beginIssuance({ s, fact: ids.email });
    const response = await issuer.issue({
      request: pending.request,
      established: { v1: "test-value", verified_at: 679 },
      iat: NOW - 10,
    });
    // A valid document, but for a different fact: substituting a layout is
    // exactly what rehashing prevents.
    const swapped = { ...response, definition: DEFINITIONS.phone };
    expect(
      await completeIssuance({
        s,
        pending,
        response: swapped,
        issuerPublicKey: fromBase64Url(issuer.record.publicKey)!,
        resolver,
      }),
    ).toEqual({ ok: false, reason: "ISSUANCE_DEFINITION_MISMATCH" });
  });
});

describe("disclosure rules and planning", { timeout: 60_000 }, () => {
  const fake = (
    fact: CredentialSchemaId,
    messages: Record<string, string | number>,
    iat = NOW - 10,
    exp = NOW + 10,
  ): HolderCredential => ({
    fact,
    kid: "k",
    issuerPublicKey: "",
    signature: "",
    messages,
    iat,
    exp,
    secretProverBlind: "",
  });

  it.each([512, 4096])("selects from %i credentials in one pass, keeping the first tie", n => {
    let reads = 0;
    const credentials = Array.from({ length: n }, (_, i) => ({
      ...fake(ids.email, {}, NOW - (i % 3)),
      get exp() { reads++; return NOW + 1 + (i * 7919 % 128); },
    }));
    const first = credentials.find((_, i) => i % 3 === 0 && i * 7919 % 128 === 127);
    const chosen = selectPresentationCredential({ now: NOW, resolver, credentials,
      requested: { facts: [ids.email], disclose: [] } });
    expect("credential" in chosen && chosen.credential).toBe(first);
    expect(reads).toBeLessThanOrEqual(4 * n);
  });

  it("matches stable expiry and issue-date sorting after skipping stale and incomplete candidates", () => {
    const first = fake(ids.age, { v1: 1, verified_at: 667 });
    const second = { ...first, kid: "second" };
    const stale = fake(ids.age, { v1: 1, verified_at: 663 }, NOW, NOW + 30);
    const incomplete = fake(ids.age, { v1: 0, verified_at: 667 }, NOW, NOW + 20);
    const older = { ...first, iat: NOW - 20 };
    const shorter = { ...first, iat: NOW, exp: NOW + 5 };
    const rows = [older, first, stale, second, incomplete, shorter];
    for (let i = 0; i < rows.length; i++) {
      const credentials = [...rows.slice(i), ...rows.slice(0, i)];
      const expected = [...credentials].sort((a, b) => b.exp - a.exp || b.iat - a.iat)
        .find(c => c.messages.v1 === 1 && c.messages.verified_at === 667);
      const chosen = selectPresentationCredential({ now: NOW, resolver, credentials,
        requested: { facts: [ids.age], disclose: ["v1"], maxAgeDays: 30 } });
      expect("credential" in chosen && chosen.credential).toBe(expected);
    }
  });

  it.each(["always", "max-age"] as const)("omits unset %s predicates", disclosure => {
    const schema = resolver.resolve(ids.age)!;
    const messages = schema.messages.map(m => m.name === "v1" ? { ...m, disclosure } : m);
    expect(disclosureFor({ ...schema, messages }, fake(ids.age, { v1: 0 }), { disclose: [], maxAgeDays: 30 })).toBeNull();
  });

  it("tries another credential and then another revision before reporting stale verification", () => {
    const id = fake(IDENTITY_CREDENTIAL_TYPE, {});
    const stale = fake(ids.email, { verified_at: 663 });
    const fresh = fake(ids.email, { verified_at: 667 }, NOW - 20);
    const fallback = fake(ids.phone, { verified_at: 667 });
    const choose = (...held: HolderCredential[]) => {
      const result = planPresentation({ now: NOW, resolver, credentials: [id, stale, ...held],
        request: request([{ facts: [ids.email, ids.phone], disclose: [], maxAgeDays: 30 }]) });
      if (!result.ok) throw new Error(result.reason);
      return result.plan;
    };
    const select = (...credentials: HolderCredential[]) => selectPresentationCredential({
      requested: { facts: [ids.email, ids.phone], disclose: [], maxAgeDays: 30 },
      credentials, now: NOW, resolver,
    });
    expect(select()).toEqual({ fact: null, reason: "NOT_HELD" });
    expect(select(stale)).toEqual({ fact: ids.email, reason: "VERIFIED_AT_TOO_OLD" });
    expect(select(stale, fallback)).toEqual(choose(fallback).proofs[1]);
    expect(select(stale, fresh, fallback)).toEqual(choose(fresh, fallback).proofs[1]);
    expect(choose(fresh, fallback).proofs[1]?.credential).toBe(fresh);
    expect(choose(fallback).proofs[1]?.credential).toBe(fallback);
    expect(choose().omitted[0]?.reason).toBe("VERIFIED_AT_TOO_OLD");
  });

  it("identity: exp and assurance always; never sidc or iat", () => {
    const c = fake(IDENTITY_CREDENTIAL_TYPE, { sidc: "x", iat: 1, exp: 2, assurance: 3 });
    expect(disclosureFor(identity, c, undefined)).toEqual(["exp", "assurance"]);
  });

  it("value slot on request, verified_at only with maxAgeDays, exp always", () => {
    const schema = resolver.resolve(ids.email)!;
    const c = fake(ids.email, { v1: "test-value", verified_at: 679, iat: 1, exp: 2 });
    expect(disclosureFor(schema, c, { disclose: [] })).toEqual(["exp"]);
    expect(disclosureFor(schema, c, { disclose: ["v1"] })).toEqual(["v1", "exp"]);
    expect(disclosureFor(schema, c, { disclose: ["v1"], maxAgeDays: 30 })).toEqual(["v1", "verified_at", "exp"]);
    expect(disclosureFor(schema, c, { disclose: [], maxAgeDays: 30 })).toEqual(["verified_at", "exp"]);
  });

  it("predicates only when held as 1; a 0 refuses the whole proof", () => {
    const schema = resolver.resolve(ids.age)!;
    const c = fake(ids.age, { v1: 1, v2: 1, v3: 0, v4: 0, verified_at: 679, iat: 1, exp: 2 });
    expect(disclosureFor(schema, c, { disclose: ["v1"] })).toEqual(["v1", "exp"]);
    expect(disclosureFor(schema, c, { disclose: ["v1", "v2"] })).toEqual(["v1", "v2", "exp"]);
    expect(disclosureFor(schema, c, { disclose: ["v3"] })).toBeNull();
    expect(disclosureFor(schema, c, { disclose: ["v1", "v3"] })).toBeNull();
  });

  it("planPresentation omits unheld, expired, declined and unsatisfiable entries; identity is mandatory", () => {
    const id = fake(IDENTITY_CREDENTIAL_TYPE, { sidc: "x", iat: 1, exp: 2, assurance: 3 });
    const age = fake(ids.age, { v1: 1, v2: 0, v3: 0, v4: 0, verified_at: 679, iat: 1, exp: 2 });
    const expiredEmail = fake(ids.email, { v1: "test-value", verified_at: 1, iat: 1, exp: 2 }, NOW - 100, NOW - 1);
    const phone = fake(ids.phone, { v1: "+1", verified_at: 1, iat: 1, exp: 2 });
    const req = request([
      { facts: [ids.email], disclose: ["v1"] },
      { facts: [ids.age], disclose: ["v3"] },
      { facts: [ids.citizenUs], disclose: [] },
      { facts: [ids.phone], disclose: [] },
    ]);
    const plan = planPresentation({
      request: req,
      credentials: [id, age, expiredEmail, phone],
      now: NOW,
      declined: [ids.phone],
      resolver,
    });
    expect(req.credentials.map(requested => selectPresentationCredential({
      requested, credentials: [age, expiredEmail, phone], now: NOW, declined: [ids.phone], resolver,
    }))).toEqual([
      { fact: ids.email, reason: "EXPIRED" },
      { fact: ids.age, reason: "MEMBER_NOT_HELD" },
      { fact: null, reason: "NOT_HELD" },
      { fact: ids.phone, reason: "DECLINED" },
    ]);
    expect(plan.ok).toBe(true);
    if (!plan.ok) return;
    expect(plan.plan.proofs.map((p) => p.fact)).toEqual([IDENTITY_CREDENTIAL_TYPE]);
    expect(plan.plan.omitted).toEqual([
      { facts: [ids.email], reason: "EXPIRED" },
      { facts: [ids.age], reason: "MEMBER_NOT_HELD" },
      { facts: [ids.citizenUs], reason: "NOT_HELD" },
      { facts: [ids.phone], reason: "DECLINED" },
    ]);
    expect(planPresentation({ request: req, credentials: [age], now: NOW, resolver })).toEqual({
      ok: false,
      reason: "IDENTITY_CREDENTIAL_UNAVAILABLE",
    });
    const staleIdentity = fake(IDENTITY_CREDENTIAL_TYPE, { sidc: "x", iat: 1, exp: 2, assurance: 3 }, NOW - 100, NOW);
    expect(planPresentation({ request: req, credentials: [staleIdentity], now: NOW, resolver })).toEqual({
      ok: false,
      reason: "IDENTITY_CREDENTIAL_UNAVAILABLE",
    });
  });

  it("prefers the freshest credential of a fact that satisfies the request", () => {
    const id = fake(IDENTITY_CREDENTIAL_TYPE, { sidc: "x", iat: 1, exp: 2, assurance: 3 });
    const oldUs = fake(ids.citizenUs, { v1: 1, verified_at: 679, iat: 1, exp: 2 }, NOW - 50, NOW + 50);
    const newUs = fake(ids.citizenUs, { v1: 1, verified_at: 679, iat: 1, exp: 2 }, NOW - 10, NOW + 100);
    const plan = planPresentation({
      request: request([{ facts: [ids.citizenUs], disclose: [] }]),
      credentials: [id, oldUs, newUs],
      now: NOW,
      resolver,
    });
    expect(plan.ok && plan.plan.proofs[1]?.credential).toBe(newUs);
  });

  // one entry, several acceptable definitions, in the RP's order.
  it("satisfies an accept-set with the first fact it can, and declines the whole entry", () => {
    const id = fake(IDENTITY_CREDENTIAL_TYPE, { sidc: "x", iat: 1, exp: 2, assurance: 3 });
    const email = fake(ids.email, { v1: "test-value", verified_at: 679, iat: 1, exp: 2 });
    // The RP prefers phone, but the holder has only email.
    const req = request([{ facts: [ids.phone, ids.email], disclose: ["v1"] }]);
    const plan = planPresentation({ request: req, credentials: [id, email], now: NOW, resolver });
    expect(plan.ok && plan.plan.proofs.map((p) => p.fact)).toEqual([IDENTITY_CREDENTIAL_TYPE, ids.email]);

    // Declining any member declines the row, because consent is one row per
    // entry however many revisions that row accepts.
    const declinedPlan = planPresentation({
      request: req,
      credentials: [id, email],
      now: NOW,
      declined: [ids.phone],
      resolver,
    });
    expect(declinedPlan.ok && declinedPlan.plan.omitted).toEqual([
      { facts: [ids.phone, ids.email], reason: "DECLINED" },
    ]);
  });
});

describe("buildPresentation end to end", { timeout: 60_000 }, () => {
  it("produces a presentation the verifier accepts, with one pseudonym across issuers", async () => {
    const id = await issuerFor("ultidem-identity", "id-1", [IDENTITY_CREDENTIAL_TYPE], 1);
    const em = await issuerFor("ultidem-email", "em-1", [ids.email], 2);
    const ci = await issuerFor("partner-c", "ci-1", [ids.citizenUs], 5);
    const credentials = [
      await obtain(id, IDENTITY_CREDENTIAL_TYPE, { sidc: "s".repeat(256), assurance: 7 }),
      await obtain(em, ids.email, { v1: "test-value", verified_at: 679 }),
      await obtain(ci, ids.citizenUs, { v1: 1, verified_at: 679 }),
    ];
    const req = request([
      { facts: [ids.email], disclose: ["v1"], maxAgeDays: 90 },
      { facts: [ids.citizenUs], disclose: [] },
      { facts: [ids.age], disclose: ["v3"] },
    ]);
    const built = await buildPresentation({ origin: ORIGIN, clientBindingVerified: true, request: req, credentials, s, now: NOW, resolver });
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    expect(built.omitted).toEqual([{ facts: [ids.age], reason: "NOT_HELD" }]);
    expect(built.presentation.proofs.map((p) => p.fact)).toEqual([
      IDENTITY_CREDENTIAL_TYPE,
      ids.email,
      ids.citizenUs,
    ]);
    expect(built.presentation.proofs.map((p) => Object.keys(p.disclosed))).toEqual([
      ["exp", "assurance"],
      ["v1", "verified_at", "exp"],
      ["exp"],
    ]);

    const result = await verifySignInPresentation({
      nonceAlreadyConsumed: true,
      presentation: JSON.stringify(built.presentation),
      request: req,
      origin: ORIGIN,
      issuerKeys: [id.record, em.record, ci.record],
      now: NOW + 3,
      resolver,
    });
    expect(result).toEqual({
      ok: true,
      sub: built.presentation.sub,
      credentials: built.presentation.proofs.map((p) => ({
        fact: p.fact,
        disclosed: p.disclosed,
        exp: p.disclosed.exp,
      })),
      omitted: [[ids.age]],
    });

    // Client-keyed: another origin of the SAME client is the same subject;
    // another client is a different one, even on this origin.
    const otherOrigin = await buildPresentation({
      origin: "https://other.example", clientBindingVerified: true,
      request: { ...req, origin: "https://other.example" },
      credentials,
      s,
      now: NOW,
      resolver,
    });
    expect(otherOrigin.ok && otherOrigin.presentation.sub).toBe(built.presentation.sub);
    const elsewhere = await buildPresentation({
      origin: ORIGIN, clientBindingVerified: true,
      request: { ...req, client: otherClient },
      credentials,
      s,
      now: NOW,
      resolver,
    });
    expect(elsewhere.ok && elsewhere.presentation.sub).not.toBe(built.presentation.sub);
    const again = await buildPresentation({ origin: ORIGIN, clientBindingVerified: true, request: req, credentials, s, now: NOW + 1, resolver });
    expect(again.ok && again.presentation.sub).toBe(built.presentation.sub);
    expect(again.ok && again.presentation.proofs[0]!.proof).not.toBe(built.presentation.proofs[0]!.proof);
  });

  it("refuses to mix credentials issued to different nym secrets (pseudonym equality)", async () => {
    const id = await issuerFor("ultidem-identity", "id-1", [IDENTITY_CREDENTIAL_TYPE], 1);
    const em = await issuerFor("ultidem-email", "em-1", [ids.email], 2);
    const s2 = s + 2n;
    const credentials = [
      await obtain(id, IDENTITY_CREDENTIAL_TYPE, { sidc: "s".repeat(256), assurance: 7 }),
      await obtain(em, ids.email, { v1: "test-value", verified_at: 679 }, NOW - 86_400, s2),
    ];
    const req = request([{ facts: [ids.email], disclose: ["v1"] }]);
    // The holder cannot even build it: the stolen credential's proof is
    // generated under this holder's s and fails to verify, which the verifier
    // reports as INVALID_PROOF.
    const built = await buildPresentation({ origin: ORIGIN, clientBindingVerified: true, request: req, credentials, s, now: NOW, resolver });
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    const result = await verifySignInPresentation({
      nonceAlreadyConsumed: true,
      presentation: built.presentation,
      request: req,
      origin: ORIGIN,
      issuerKeys: [id.record, em.record],
      now: NOW,
      resolver,
    });
    expect(result).toEqual({ ok: false, reason: "INVALID_PROOF" });
  });

  it("refuses to present from a stored credential that is damaged, and never throws", async () => {
    // What a holder has on disk is whatever its store gave back: a truncated
    // sync, a migration that dropped a field. Each of these must stop the
    // presentation with a reason the app can act on, not crash the approval.
    const id = await issuerFor("ultidem-identity", "id-1", [IDENTITY_CREDENTIAL_TYPE], 1);
    const em = await issuerFor("ultidem-email", "em-1", [ids.email], 2);
    const identity = await obtain(id, IDENTITY_CREDENTIAL_TYPE, { sidc: "s".repeat(256), assurance: 7 });
    const email = await obtain(em, ids.email, { v1: "test-value", verified_at: 679 });
    const req = request([{ facts: [ids.email], disclose: ["v1"] }]);
    const present = (damaged: typeof email) => buildPresentation({ origin: ORIGIN, clientBindingVerified: true, request: req, credentials: [identity, damaged], s, now: NOW, resolver });

    expect((await present(email)).ok).toBe(true); // the control
    for (const [name, damaged] of [
      ["a signature that is not base64url", { ...email, signature: "not base64url!" }],
      ["a truncated signature", { ...email, signature: email.signature.slice(0, -8) }],
      ["an empty signature", { ...email, signature: "" }],
      ["a blind that is not hex", { ...email, secretProverBlind: "zz" }],
      ["an issuer key of the wrong size", { ...email, issuerPublicKey: email.issuerPublicKey.slice(0, -8) }],
      ["an issuer key that is not base64url", { ...email, issuerPublicKey: "***" }],
    ] as const) {
      const built = await present(damaged as typeof email);
      expect(built, name).toEqual({ ok: false, reason: "CREDENTIAL_CORRUPT" });
    }
    // A signature of the right size that is not this credential's, or another
    // issuer's key: the holder does not check its own proof, so it builds
    // one, and the verifier is what refuses it. Pinned so that it stays a
    // refusal somewhere; the holder cannot say WHICH credential is bad.
    const flipped = Buffer.from(email.signature, "base64url");
    flipped[flipped.length - 1] = flipped[flipped.length - 1]! ^ 1;
    for (const damaged of [
      { ...email, signature: flipped.toString("base64url") },
      { ...email, issuerPublicKey: identity.issuerPublicKey },
    ]) {
      const built = await present(damaged);
      const result = built.ok
        ? await verifySignInPresentation({
            nonceAlreadyConsumed: true,
            presentation: built.presentation,
            request: req,
            origin: ORIGIN,
            issuerKeys: [id.record, em.record],
            now: NOW,
            resolver,
          })
        : built;
      expect(result.ok).toBe(false);
      expect(result).toMatchObject({ reason: built.ok ? "INVALID_PROOF" : "CREDENTIAL_CORRUPT" });
    }
  });

  it("rejects an invalid request before any work", async () => {
    const built = await buildPresentation({
      origin: ORIGIN, clientBindingVerified: true,
      request: request([{ facts: [ids.age], disclose: ["v99"] }]),
      credentials: [],
      s,
      now: NOW,
      resolver,
    });
    expect(built).toEqual({ ok: false, reason: "UNKNOWN_MESSAGE", detail: "v99" });
  });
});

describe("discovery document", { timeout: 60_000 }, () => {
  it("parses a valid document and rejects wire-format mismatches", async () => {
    const id = await issuerFor("ultidem-identity", "id-1", [IDENTITY_CREDENTIAL_TYPE], 1);
    const doc = {
      v: 2,
      ciphersuite: "BLS12-381-SHA-256",
      signerNymEntropy: "1",
      pseudonymDst: "ULTIDEM-NYM-V1",
      keys: [id.record],
    };
    expect(parseDiscoveryDocument(doc)).toEqual({ ok: true, document: doc });
    expect(parseDiscoveryDocument({ ...doc, signerNymEntropy: "2" })).toEqual({
      ok: false,
      reason: "DISCOVERY_SIGNER_ENTROPY_MISMATCH",
    });
    expect(parseDiscoveryDocument({ ...doc, pseudonymDst: "X" })).toEqual({
      ok: false,
      reason: "DISCOVERY_PSEUDONYM_DST_MISMATCH",
    });
    expect(parseDiscoveryDocument({ ...doc, ciphersuite: "BLS12-381-SHAKE-256" })).toEqual({
      ok: false,
      reason: "DISCOVERY_CIPHERSUITE_MISMATCH",
    });
    expect(parseDiscoveryDocument({ ...doc, keys: [id.record, id.record] })).toEqual({
      ok: false,
      reason: "DISCOVERY_DUPLICATE_KID",
    });
    expect(parseDiscoveryDocument({ ...doc, keys: [{ ...id.record, publicKey: "AAAA" }] })).toEqual({
      ok: false,
      reason: "DISCOVERY_KEY_INVALID",
    });
    // A `facts` entry that is neither a fact_id nor the reserved literal.
    expect(parseDiscoveryDocument({ ...doc, keys: [{ ...id.record, facts: ["attr:fax"] }] })).toEqual({
      ok: false,
      reason: "DISCOVERY_KEY_INVALID",
    });
    // A real fact_id is accepted beside the literal.
    expect(parseDiscoveryDocument({ ...doc, keys: [{ ...id.record, facts: [ids.email] }] }).ok).toBe(true);
  });
});

it("requires independent origin and binding checks before planning", { timeout: 60_000 }, async () => {
  const input = { request: request([]), credentials: [], now: NOW, s, resolver };
  expect(await buildPresentation({ ...input, origin: "https://wrong.test", clientBindingVerified: true }))
    .toMatchObject({ reason: "ORIGIN_MISMATCH" });
  expect(await buildPresentation({ ...input, origin: ORIGIN + "/", clientBindingVerified: true }))
    .toMatchObject({ reason: "ORIGIN_NOT_CANONICAL" });
  // @ts-expect-error The page origin is mandatory even if the binding was checked.
  expect(await buildPresentation({ ...input, clientBindingVerified: true })).toMatchObject({ reason: "ORIGIN_NOT_CANONICAL" });
  // @ts-expect-error A truthy value is insufficient.
  expect(await buildPresentation({ ...input, origin: ORIGIN, clientBindingVerified: "true" })).toMatchObject({ reason: "CLIENT_BINDING_MISMATCH" });
  // @ts-expect-error JS callers must also confirm verification.
  expect(await buildPresentation({ ...input, origin: ORIGIN })).toMatchObject({ reason: "CLIENT_BINDING_MISMATCH" });
});

it("keeps engine load failures inside the issuance and presentation result types", { timeout: 60_000 }, async () => {
  const issuer = await issuerFor("ultidem-identity", "id", [IDENTITY_CREDENTIAL_TYPE], 9);
  const pending = await beginIssuance({ s, fact: IDENTITY_CREDENTIAL_TYPE });
  const response = await issuer.issue({
    request: pending.request, established: { sidc: "x", assurance: 1 }, iat: NOW - 10,
  });
  const complete = () => completeIssuance({
    s, pending, response, issuerPublicKey: fromBase64Url(issuer.record.publicKey)!, resolver,
  });
  const engine = await import("../src/credentials/engine.js");
  const load = vi.spyOn(engine, "getDefaultEngine");
  try {
    load.mockRejectedValueOnce(Error("offline"));
    await expect(beginIssuance({ s, fact: IDENTITY_CREDENTIAL_TYPE })).rejects.toMatchObject({ code: "ENGINE_UNAVAILABLE" });
    load.mockRejectedValueOnce(Error("offline"));
    expect(await complete()).toEqual({ ok: false, reason: "ENGINE_UNAVAILABLE" });
    const issued = await complete();
    if (!issued.ok) throw Error(issued.reason);
    const build = () => buildPresentation({
      origin: ORIGIN, clientBindingVerified: true, request: request([]), credentials: [issued.credential],
      s, now: NOW, resolver,
    });
    load.mockRejectedValueOnce(Error("offline"));
    expect(await build()).toEqual({ ok: false, reason: "ENGINE_UNAVAILABLE" });
    expect((await build()).ok).toBe(true);
  } finally {
    load.mockRestore();
  }
});

it("falls back to the reference engine after a configured engine rejects", { timeout: 60_000 }, async () => {
  setDefaultEngine(Promise.reject(new Error("failed to load")));
  await expect(getDefaultEngine()).rejects.toMatchObject({ code: "ENGINE_UNAVAILABLE" });
  expect(await getDefaultEngine()).toBe(await loadReferenceEngine());
});
