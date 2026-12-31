import { expect, it } from "vitest";
import { CREDENTIAL_VECTORS as vectors } from "../src/credentials/vectors/index.js";
import { loadReferenceEngine } from "../src/credentials/engine.js";
import { countryName } from "../src/credentials/wire.js";
import { isValidMessageValue } from "../src/credentials/encoding.js";
import { createVerifiedSchemaResolver, validatePresentationRequest, verifySignInPresentation } from "../src/credentials/index.js";
import { assuranceLevel, assuranceBitNames } from "../src/mrtd/assurance.js";

const built = await createVerifiedSchemaResolver(vectors.definitions.map(d => [d.factId, d.definition] as const));
if (!built.ok) throw new Error(built.reason);
const resolver = built.resolver;
const vector = vectors.positive.find(v => v.name === "email-disclosed-with-max-age")!;
function fixture() {
  const { presentation, request, now, origin } = structuredClone(vector);
  return { presentation, request, origin, now, resolver, issuerKeys: structuredClone(vectors.issuerKeys) };
}

it("returns the authenticated subject and values while the engine is suspended", { timeout: 60_000 }, async () => {
  const input = fixture();
  const reference = await loadReferenceEngine();
  let enter!: () => void;
  let release!: () => void;
  const started = new Promise<void>(resolve => { enter = resolve; });
  const paused = new Promise<void>(resolve => { release = resolve; });
  const engine = Object.create(reference) as typeof reference;
  engine.proofVerifyWithPseudonym = async args => {
    enter();
    await paused;
    return reference.proofVerifyWithPseudonym(args);
  };
  const result = verifySignInPresentation({ ...input, engine, nonceAlreadyConsumed: true });
  await started;
  input.presentation.sub = "changed";
  input.presentation.proofs.length = 0;
  release();
  expect(await result).toEqual({ ok: true, ...vector.expected });
});

it("captures policy, disclosure lists and presentation before spending the nonce", { timeout: 60_000 }, async () => {
  const input = fixture();
  const allowed = input.issuerKeys.map(k => k.issuer);
  const acceptedIssuers = new Map([[vector.fact, allowed]]);
  const result = verifySignInPresentation({ ...input, acceptedIssuers, consumeNonce: async () => true });
  allowed.length = 0;
  input.issuerKeys.forEach(k => { k.facts.length = 0; });
  input.request.credentials[0]!.disclose.length = 0;
  input.presentation.proofs.length = 0;
  expect(await result).toEqual({ ok: true, ...vector.expected });
});

it("requires exactly one replay choice and literal true from the store", async () => {
  const input = fixture();
  // @ts-expect-error A caller must select replay protection.
  expect(await verifySignInPresentation(input)).toMatchObject({ reason: "NONCE_REPLAYED" });
  // @ts-expect-error A nonce must be spent by exactly one party.
  expect(await verifySignInPresentation({ ...input, nonceAlreadyConsumed: true, consumeNonce: async () => true }))
    .toMatchObject({ reason: "NONCE_REPLAYED" });
  for (const protection of [{ nonceAlreadyConsumed: 1 },
    ...[false, 1, "true", { ok: false }, null].map(value => ({ consumeNonce: async () => value }))]) {
    expect(await verifySignInPresentation({ ...input, ...protection } as never)).toEqual({ ok: false, reason: "NONCE_REPLAYED" });
  }
});

it("allows exactly one concurrent atomic spend", { timeout: 60_000 }, async () => {
  const input = fixture();
  const store = new Set([input.request.nonce]);
  let release!: () => void;
  const ready = new Promise<void>(resolve => { release = resolve; });
  const consumeNonce = async (nonce: string) => { await ready; return store.delete(nonce); };
  const attempts = [1, 2].map(() => verifySignInPresentation({ ...input, consumeNonce }));
  release();
  expect(await Promise.all(attempts)).toEqual([{ ok: true, ...vector.expected }, { ok: false, reason: "NONCE_REPLAYED" }]);
});

it("refuses malformed fact IDs and explicit null disclosure", () => {
  const { request } = fixture();
  const check = (entry: unknown) => validatePresentationRequest({ ...request, credentials: [entry] }, resolver);
  expect(check({ facts: [{ toString: 1 }] })).toMatchObject({ reason: "FACT_ID_MALFORMED" });
  expect(check({ ...request.credentials[0], disclose: null })).toMatchObject({ reason: "MALFORMED_REQUEST" });
});

it("rejects invalid UTF-8 before parsing and unrepresentable months", async () => {
  const input = fixture();
  const presentation = Buffer.from('{"v":"!"}');
  presentation[presentation.indexOf("!")] = 255;
  expect(await verifySignInPresentation({ ...input, presentation, nonceAlreadyConsumed: true })).toMatchObject({ reason: "MALFORMED_PRESENTATION" });
  expect(isValidMessageValue("month-number", Number.MAX_SAFE_INTEGER)).toBe(false);
});

it("ignores inherited country names and refuses fractional assurance", () => {
  expect(countryName("constructor")).toBe("constructor");
  expect(assuranceLevel(943.5)).toBe("none");
  expect(assuranceBitNames(943.5)).toEqual([]);
  expect(assuranceLevel(2 ** 45 + 943)).toBe("high");
});

it("keeps the validated schema even if the caller swaps its resolver during consumption", { timeout: 60_000 }, async () => {
  const input = fixture();
  const mutable = { ...resolver };
  const result = verifySignInPresentation({ ...input, resolver: mutable, consumeNonce: async () => true });
  mutable.resolve = () => null;
  expect(await result).toEqual({ ok: true, ...vector.expected });
});

it("refuses an out-of-range disclosure before applying the age policy", async () => {
  const input = fixture();
  const proof = input.presentation.proofs.find(p => p.fact === vector.fact)!;
  proof.disclosed.verified_at = Number.MAX_SAFE_INTEGER;
  expect(await verifySignInPresentation({ ...input, nonceAlreadyConsumed: true }))
    .toEqual({ ok: false, reason: "MALFORMED_PRESENTATION" });
});

it("isolates discovery key bytes from engines and respects subsequent key changes", { timeout: 60_000 }, async () => {
  const input = fixture();
  const { parseIssuerKeyRecord } = await import("../src/credentials/discovery.js");
  const issuerKeys = input.issuerKeys.map(k => parseIssuerKeyRecord(k)!);
  const reference = await loadReferenceEngine();
  const engine = Object.create(reference) as typeof reference;
  engine.proofVerifyWithPseudonym = async args => {
    const valid = await reference.proofVerifyWithPseudonym(args);
    args.publicKey.fill(0);
    return valid;
  };
  const verify = () => verifySignInPresentation({ ...input, issuerKeys, engine, nonceAlreadyConsumed: true });
  expect((await verify()).ok).toBe(true);
  expect((await verify()).ok).toBe(true);
  issuerKeys.find(k => k.kid === input.presentation.proofs[0]!.kid)!.publicKey = "";
  expect(await verify()).toEqual({ ok: false, reason: "ISSUER_KEY_NOT_VALID" });
});
