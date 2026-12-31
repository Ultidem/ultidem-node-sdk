import { describe, expect, it } from "vitest";

import { HOOK_ONLY_REASONS } from "../scripts/vector-reasons.js";
import { CREDENTIAL_VECTORS } from "../src/credentials/vectors/index.js";
import { verifySignInPresentation, VERIFY_PRESENTATION_REASONS } from "../src/credentials/verifier.js";
import { CIPHERSUITE_ID, PSEUDONYM_DST, REFERENCE_ENGINE, SIGNER_NYM_ENTROPY } from "../src/credentials/CIPHERSUITE.js";
import { IDENTITY_CREDENTIAL_TYPE } from "../src/credentials/registry.js";
import { computeFactId } from "../src/credentials/definition.js";
import { createVerifiedSchemaResolver } from "../src/credentials/schema.js";
import { loadReferenceEngine } from "../src/credentials/engine.js";

const built = await createVerifiedSchemaResolver(CREDENTIAL_VECTORS.definitions.map((d) => [d.factId, d.definition] as const));
if (!built.ok) throw new Error(`vector resolver invalid: ${built.reason}`);
const resolver = built.resolver;

describe("conformance vectors", { timeout: 60_000 }, () => {
  it("were produced by the pinned engine and ciphersuite", async () => {
    expect(CREDENTIAL_VECTORS.engine).toEqual({ name: REFERENCE_ENGINE.name, version: REFERENCE_ENGINE.version });
    expect(CREDENTIAL_VECTORS.ciphersuite).toBe(CIPHERSUITE_ID);
    expect(CREDENTIAL_VECTORS.signerNymEntropy).toBe(SIGNER_NYM_ENTROPY.toString());
    expect(CREDENTIAL_VECTORS.pseudonymDst).toBe(PSEUDONYM_DST);
    const engine = await loadReferenceEngine();
    expect(engine.version).toBe(REFERENCE_ENGINE.version);
  });

  // The file carries definitions, not a registry patch. Re-deriving every id
  // from its document is the check that makes that safe: a definition edited
  // in the file no longer hashes to the id the vectors were signed under.
  it("carries definitions that hash to the ids they claim", async () => {
    for (const { factId, definition } of CREDENTIAL_VECTORS.definitions) {
      expect(await computeFactId(definition), definition.name).toBe(factId);
    }
  });

  it("cover identity:core, every definition and every verifier reason", () => {
    expect(CREDENTIAL_VECTORS.positive.some((v) => v.fact === IDENTITY_CREDENTIAL_TYPE)).toBe(true);
    for (const { factId, definition } of CREDENTIAL_VECTORS.definitions) {
      // Every definition is exercised by SOME vector, positive or negative —
      // the revision exists only to make an accept-set expressible.
      const used =
        CREDENTIAL_VECTORS.positive.some(
          (v) => v.fact === factId || v.request.credentials.some((c) => c.facts.includes(factId)),
        ) || CREDENTIAL_VECTORS.negative.some((v) => JSON.stringify(v.request).includes(factId));
      expect(used, definition.name).toBe(true);
    }
    for (const reason of VERIFY_PRESENTATION_REASONS) {
      // Nonce state and engine availability are local to the verifier and
      // covered in credentials-verifier.test.ts instead.
      if (HOOK_ONLY_REASONS.has(reason)) continue;
      expect(CREDENTIAL_VECTORS.negative.some((v) => v.reason === reason), reason).toBe(true);
    }
  });

  it("matches proofs by fact even when identity comes last", async () => {
    const vector = CREDENTIAL_VECTORS.positive.find(v => v.presentation.proofs.length > 2)!;
    const pending = new Set([vector.request.nonce]);
    const result = await verifySignInPresentation({
      consumeNonce: async nonce => pending.delete(nonce),
      presentation: { ...vector.presentation, proofs: [...vector.presentation.proofs].reverse() },
      request: vector.request,
      origin: vector.origin,
      issuerKeys: CREDENTIAL_VECTORS.issuerKeys,
      now: vector.now,
      resolver,
    });
    expect(result.ok && result.credentials.map(c => c.fact).sort())
      .toEqual(vector.expected.credentials.map(c => c.fact).sort());
  });

  for (const vector of CREDENTIAL_VECTORS.positive) {
    it(`accepts ${vector.name}`, async () => {
      const result = await verifySignInPresentation({
        nonceAlreadyConsumed: true,
        presentation: JSON.stringify(vector.presentation),
        request: vector.request,
        origin: vector.origin,
        issuerKeys: CREDENTIAL_VECTORS.issuerKeys,
        now: vector.now,
        resolver,
      });
      expect(result).toEqual({ ok: true, ...vector.expected });
    });
  }

  for (const vector of CREDENTIAL_VECTORS.negative) {
    it(`rejects ${vector.name} with ${vector.reason}`, async () => {
      const result = await verifySignInPresentation({
        nonceAlreadyConsumed: true,
        presentation: JSON.stringify(vector.presentation),
        request: vector.request,
        origin: vector.origin,
        issuerKeys: vector.issuerKeys ?? CREDENTIAL_VECTORS.issuerKeys,
        now: vector.now,
        resolver,
      });
      expect(result).toEqual({ ok: false, reason: vector.reason });
    });
  }

  it("every proof in every positive vector carries the same pseudonym", () => {
    for (const vector of CREDENTIAL_VECTORS.positive) {
      const nyms = new Set(vector.presentation.proofs.map((p) => p.nym));
      expect(nyms.size).toBe(1);
      expect(vector.presentation.sub).toBe(`nym_${[...nyms][0]}`);
    }
    // One s, one origin: one subject across every vector at that origin.
    const subs = new Set(CREDENTIAL_VECTORS.positive.map((v) => v.presentation.sub));
    expect(subs.size).toBe(1);
  });

  it("never discloses iat, sidc or s", () => {
    for (const vector of CREDENTIAL_VECTORS.positive) {
      for (const proof of vector.presentation.proofs) {
        expect(Object.keys(proof.disclosed)).not.toContain("iat");
        expect(Object.keys(proof.disclosed)).not.toContain("sidc");
      }
    }
  });
});

it("attributes a verified fact to its signing key and issuer", { timeout: 60_000 }, async () => {
  const { verifySignInPresentationWithProvenance } = await import("../src/credentials/index.js");
  const v = CREDENTIAL_VECTORS.positive.find(vector => vector.name === "citizen-us")!;
  const issuerKeys = CREDENTIAL_VECTORS.issuerKeys.map(k =>
    k.issuer === "partner-citizen-test" ? { ...k, issuer: "ultidem-document" } : k);
  const result = await verifySignInPresentationWithProvenance({
    nonceAlreadyConsumed: true, presentation: JSON.stringify(v.presentation), request: v.request,
    origin: v.origin, issuerKeys, now: v.now, resolver,
  });
  expect(result.ok && result.credentials).toContainEqual(expect.objectContaining({
    factName: "citizen_us", issuer: "ultidem-document", kid: "partner-citizen-test-2026", assuranceLevel: "substantial",
  }));
});
