import { performance } from "node:perf_hooks";
import { identitySchema, verifySignInPresentation } from "@ultidem/sdk/credentials";
import { loadReferenceEngine } from "@ultidem/sdk/credentials/engine";
import { fromBase64Url } from "@ultidem/sdk/credentials/wire";
import { CREDENTIAL_VECTORS, buildVectorResolver } from "@ultidem/sdk/credentials/vectors";
import { createTestIssuer } from "@ultidem/sdk/credentials/issuer-testkit";
import { beginIssuance, buildPresentation, completeIssuance, generateNymSecret } from "@ultidem/sdk/credentials/protocol";

const iterations = Number(process.argv[2] ?? 20);
if (!Number.isSafeInteger(iterations) || iterations < 1) throw new Error("Expected a positive iteration count");
const engine = await loadReferenceEngine();
const resolver = await buildVectorResolver();
const identity = identitySchema();
const samples = {};
const timed = Object.create(engine);
for (const name of ["nymCommit", "blindSignWithNym", "blindVerifyWithNym", "proofGenWithPseudonym", "proofVerifyWithPseudonym"]) {
  timed[name] = async (...args) => {
    const start = performance.now();
    const result = await engine[name](...args);
    (samples[name] ??= []).push(performance.now() - start);
    return result;
  };
}

for (const fixture of CREDENTIAL_VECTORS.positive.slice(0, 6)) {
  const { request, now, origin, name } = fixture;
  const facts = [identity.id, ...request.credentials.map(c => c.facts[0])];
  const issuer = await createTestIssuer({
    issuer: "bench", kid: "bench", facts, resolver, engine: timed, seed: new Uint8Array(32).fill(1),
    notBefore: now - 86400, notAfter: now + 86400,
    definitions: Object.fromEntries(CREDENTIAL_VECTORS.definitions.map(d => [d.factId, d.definition])),
  });
  const s = generateNymSecret();
  let proofBytes;
  for (let i = 0; i <= iterations; i++) {
    // Discard the warm-up after generators have been cached for this layout.
    if (i === 1) for (const values of Object.values(samples)) values.length = 0;
    const credentials = [];
    for (const fact of facts) {
      const pending = await beginIssuance({ s, fact, engine: timed });
      const established = fact === identity.id ? { sidc: "0".repeat(256), assurance: 3 } : { verified_at: 679 };
      if (fact !== identity.id) {
        CREDENTIAL_VECTORS.definitions.find(d => d.factId === fact).definition.values.forEach((value, index) => {
          established["v" + (index + 1)] = value.kind === "predicate" ? 1 :
            value.name === "email" ? "sample-value" : "+15555550100";
        });
      }
      const response = await issuer.issue({ request: pending.request, established, iat: now - 10 });
      const done = await completeIssuance({
        s, pending, response, resolver, engine: timed, issuerPublicKey: fromBase64Url(issuer.record.publicKey),
      });
      if (!done.ok) throw new Error(done.reason);
      credentials.push(done.credential);
    }
    const built = await buildPresentation({ origin: request.origin, clientBindingVerified: true, request, credentials, s, now, resolver, engine: timed });
    if (!built.ok || built.omitted.length) throw new Error(built.reason ?? "Missing fixture fact");
    const pendingNonces = new Set([request.nonce]);
    const verified = await verifySignInPresentation({
      request, presentation: built.presentation, origin, now, resolver, issuerKeys: [issuer.record],
      engine: timed, consumeNonce: async nonce => pendingNonces.delete(nonce),
    });
    if (!verified.ok) throw new Error(verified.reason);
    proofBytes = built.presentation.proofs.map(p => fromBase64Url(p.proof).length);
  }
  const medianMs = Object.fromEntries(Object.entries(samples).map(([key, values]) =>
    [key, values.sort((a, b) => a - b)[Math.floor(values.length / 2)].toFixed(2)]));
  console.log({ name, iterations, proofBytes, medianMs });
}
