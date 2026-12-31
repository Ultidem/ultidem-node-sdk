import { expect, it, vi } from "vitest";
import { generateJwsKeyPair, jwsPublicJwk, signJws } from "../src/suite/index.js";
import { createIdTokenVerifier, verifyIdToken } from "../src/oidc/index.js";

const issuer = "https://oauth.ultidem.com";
function withUser(address: string) {
  const url = new URL(address);
  url.username = "user";
  return url.href;
}
const pair = generateJwsKeyPair(new Uint8Array(32));
const key = jwsPublicJwk(pair.publicKey);
const options = { clientId: "app", nonce: "expected", clockToleranceSeconds: 0 };
const claims = { iss: issuer, aud: "app", nonce: "expected", iat: 900, exp: 1100, sub: "person" };
const encode = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
function token(payload = {}, header = {}) {
  const input = encode({ alg: key.alg, typ: "JWT", kid: key.kid, ...header }) + "." + encode({ ...claims, ...payload });
  return input + "." + signJws(pair.secretKey, input);
}
const discovery = { issuer, jwks_uri: issuer + "/keys" };
function setup(keys: unknown[] = [key], metadata = discovery) {
  const fetch = vi.fn(async (url: unknown) => Response.json(url === discovery.jwks_uri ? { keys } : metadata));
  const verifier = createIdTokenVerifier({ issuer, fetch, now: () => 1000 });
  return { fetch, verifier };
}

it("verifies the default issuer and requires a nonce even at runtime", async () => {
  vi.stubGlobal("fetch", setup().fetch);
  vi.useFakeTimers({ now: 1000000 });
  try {
    expect(await verifyIdToken(token(), options)).toEqual({ ok: true, claims });
    expect(await verifyIdToken(token(), { ...options, nonce: "" })).toMatchObject({ reason: "TOKEN_NONCE_MISMATCH" });
  } finally {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  }
});

it("rejects invalid compact encodings and headers before discovery", async () => {
  const { verifier, fetch } = setup();
  for (const bad of ["x".repeat(32769), "a.b.c", token() + "=", token() + ".", token({}, { crit: ["x"] })]) {
    expect(await verifier.verify(bad, options)).toEqual({ ok: false, reason: "TOKEN_MALFORMED" });
  }
  expect(await verifier.verify(token({}, { alg: "none" }), options)).toMatchObject({ reason: "TOKEN_ALG_UNSUPPORTED" });
  expect(await verifier.verify(token({}, { typ: "at+jwt" }), options)).toMatchObject({ reason: "TOKEN_TYPE_MISMATCH" });
  expect(fetch).not.toHaveBeenCalled();
});

it("checks signed claims and explicit token modes", async () => {
  const { verifier } = setup();
  for (const [change, reason] of [
    [{ iss: issuer + "/" }, "TOKEN_ISSUER_MISMATCH"], [{ aud: ["app", "other"] }, "TOKEN_AUDIENCE_MISMATCH"],
    [{ azp: "other" }, "TOKEN_AUDIENCE_MISMATCH"], [{ aud: ["app", 1] }, "TOKEN_AUDIENCE_MISMATCH"],
    [{ exp: 1000 }, "TOKEN_EXPIRED"], [{ iat: 1001 }, "TOKEN_NOT_YET_VALID"], [{ nbf: 1001 }, "TOKEN_NOT_YET_VALID"],
    [{ sub: "" }, "TOKEN_MALFORMED"], [{ iat: null }, "TOKEN_MALFORMED"], [{ nbf: "1" }, "TOKEN_MALFORMED"],
    [{ nonce: "wrong" }, "TOKEN_NONCE_MISMATCH"],
  ] as const) expect(await verifier.verify(token(change), options)).toEqual({ ok: false, reason });
  expect((await verifier.verify(token({ aud: ["app", "other"], azp: "app" }), options)).ok).toBe(true);
  const noNonce = { nonce: undefined };
  expect((await verifier.verify(token(noNonce), { clientId: "app", allowMissingNonce: true })).ok).toBe(true);
  expect((await verifier.verify(token(noNonce, { typ: "at+jwt" }), { clientId: "app", tokenType: "at+jwt" })).ok).toBe(true);
  const bad = token().replace(encode(claims), encode({ ...claims, sub: "other" }));
  expect(await verifier.verify(bad, options)).toMatchObject({ reason: "TOKEN_SIGNATURE_INVALID" });
});

it("rejects unsafe discovery and ambiguous or invalid keys", async () => {
  for (const { verifier } of [
    setup([key, key]), setup([{ ...key, use: "enc" }]), setup([{ ...key, priv: "x" }]),
    setup([], { ...discovery, issuer: issuer + "/" }), setup([], { issuer, jwks_uri: "https://other.test/keys" }),
  ]) expect(await verifier.verify(token(), options)).toMatchObject({ reason: "JWKS_UNAVAILABLE" });
});

it("shares refresh across waiters, isolates aborts and limits misses across kids", async () => {
  const keys = [key];
  const { fetch, verifier } = setup(keys);
  const controller = new AbortController();
  const cancelled = verifier.verify(token(), { ...options, signal: controller.signal });
  const other = verifier.verify(token(), options);
  controller.abort();
  expect((await cancelled).ok).toBe(false);
  expect((await other).ok).toBe(true);
  expect(fetch).toHaveBeenCalledTimes(2);
  keys.push({ ...key, kid: "next" });
  expect((await verifier.verify(token({}, { kid: "next" }), options)).ok).toBe(true);
  for (const kid of ["a", "b", "c"]) {
    expect(await verifier.verify(token({}, { kid }), options)).toMatchObject({ reason: "TOKEN_KEY_UNKNOWN" });
  }
  expect(fetch.mock.calls.length).toBeLessThanOrEqual(4);
});

it("shares a deadline between discovery and the key response", async () => {
  vi.useFakeTimers();
  try {
    const fetch = vi.fn(async (url: unknown) => {
      await new Promise(resolve => setTimeout(resolve, 6));
      return Response.json(url === discovery.jwks_uri ? { keys: [key] } : discovery);
    });
    const verifier = createIdTokenVerifier({ issuer, fetch, now: () => 1000, timeoutMs: 10 });
    const result = verifier.verify(token(), options);
    await vi.advanceTimersByTimeAsync(10);
    expect(await result).toEqual({ ok: false, reason: "JWKS_UNAVAILABLE" });
    expect(fetch).toHaveBeenCalledTimes(2);
  } finally {
    vi.useRealTimers();
  }
});

it("throttles outages, expires keys and retries after the cooldown", async () => {
  let now = 1000;
  const { fetch } = setup();
  fetch.mockRejectedValueOnce(new Error("offline"));
  const verifier = createIdTokenVerifier({ issuer, fetch, now: () => now, ttlMs: 1000, refreshIntervalMs: 5000 });
  const signed = token();
  for (let i = 0; i < 5; i++) {
    expect(await verifier.verify(signed, options)).toMatchObject({ reason: "JWKS_UNAVAILABLE" });
  }
  expect(fetch).toHaveBeenCalledTimes(1);
  now += 5;
  expect((await verifier.verify(signed, options)).ok).toBe(true);
  now++;
  fetch.mockRejectedValueOnce(new Error("offline"));
  expect(await verifier.verify(signed, options)).toMatchObject({ reason: "JWKS_UNAVAILABLE" });
});

it("never follows an untrusted discovery target", async () => {
  for (const jwks_uri of ["http://oauth.ultidem.com/keys", "https://attacker.test", issuer + "/keys#x",
    withUser(issuer + "/keys")]) {
    const { verifier, fetch } = setup([key], { issuer, jwks_uri });
    expect(await verifier.verify(token(), options)).toMatchObject({ reason: "JWKS_UNAVAILABLE" });
    expect(fetch).toHaveBeenCalledTimes(1);
  }
});

it("rejects a truncated signature without a key lookup", async () => {
  const { verifier, fetch } = setup();
  const bad = token().replace(/\.[^.]+$/u, ".AA");
  expect(await verifier.verify(bad, options)).toMatchObject({ reason: "TOKEN_SIGNATURE_INVALID" });
  expect(fetch).not.toHaveBeenCalled();
});

it("allows skew only within the configured window", async () => {
  const { verifier } = setup();
  const signed = token({ exp: 995 });
  expect((await verifier.verify(signed, { ...options, clockToleranceSeconds: 6 })).ok).toBe(true);
  expect(await verifier.verify(signed, { ...options, clockToleranceSeconds: 5 })).toMatchObject({ reason: "TOKEN_EXPIRED" });
  expect((await verifier.verify(signed, { ...options, clockToleranceSeconds: Infinity })).ok).toBe(false);
});

it("uses only the configured JWKS address and isolates the convenience cache", async () => {
  const fetch = vi.fn(async () => Response.json({ keys: [key] }));
  vi.stubGlobal("fetch", fetch);
  vi.useFakeTimers({ now: 1000000 });
  try {
    for (const jwksUri of ["https://keys.example/path?v=2", "http://127.0.0.1:1234/jwks"]) {
      expect(await verifyIdToken(token(), { ...options, jwksUri })).toEqual({ ok: true, claims });
      expect(fetch).toHaveBeenLastCalledWith(jwksUri, expect.anything());
    }
    expect(fetch).toHaveBeenCalledTimes(2);
  } finally {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  }
});

it("refuses unsafe explicit JWKS addresses before fetching", async () => {
  const fetch = setup().fetch;
  for (const jwksUri of ["http://other.test/keys", withUser("https://other.test/"), issuer + "/keys#x", ""]) {
    const verifier = createIdTokenVerifier({ issuer, jwksUri, fetch, now: () => 1000 });
    expect(await verifier.verify(token(), options)).toMatchObject({ reason: "JWKS_UNAVAILABLE" });
  }
  expect(fetch).not.toHaveBeenCalled();
});

it("ignores classical keys even with the same kid", async () => {
  const { verifier } = setup([{ kty: "RSA", kid: key.kid }, key, { kty: "EC" }]);
  expect(await verifier.verify(token(), options)).toEqual({ ok: true, claims });
});

it("classifies unsigned compact tokens before looking up keys", async () => {
  const { verifier, fetch } = setup();
  expect(await verifier.verify(encode({ alg: "none" }) + "." + encode(claims) + ".", options))
    .toMatchObject({ reason: "TOKEN_ALG_UNSUPPORTED" });
  expect(fetch).not.toHaveBeenCalled();
});

it("skips other AKP algorithms but requires an explicit algorithm and unique valid signing key", async () => {
  const other = { kty: "AKP", alg: "ML-DSA-65", kid: key.kid };
  expect((await setup([other, key]).verifier.verify(token(), options)).ok).toBe(true);
  for (const bad of [{ ...other, alg: undefined }, { ...other, alg: key.alg }, key]) {
    expect(await setup([bad, key]).verifier.verify(token(), options)).toMatchObject({ reason: "JWKS_UNAVAILABLE" });
  }
});

it("coalesces cold retries and recovers within one second", async () => {
  let now = 1000;
  const fetch = vi.fn(async () => Response.json({ keys: [key] })).mockRejectedValueOnce(Error("offline"));
  const verifier = createIdTokenVerifier({ issuer, jwksUri: discovery.jwks_uri, fetch, now: () => now });
  const verify = () => verifier.verify(token(), options);
  await verify();
  await verify();
  expect(fetch).toHaveBeenCalledTimes(1);
  now++;
  expect((await Promise.all([verify(), verify()])).every(r => r.ok)).toBe(true);
  expect(fetch).toHaveBeenCalledTimes(2);
});
