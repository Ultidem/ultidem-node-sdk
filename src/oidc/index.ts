import { deadline, readJson, waitFor } from "../internal/http.js";
import { issuerOrigin } from "../internal/origin.js";
import { fromBase64Url } from "../suite/base64url.js";
import { JWS_1_ALG, JWS_1_LENGTHS, jwsPublicKeyFromJwk, verifyJws } from "../suite/jws.js";

const DEFAULT_ISSUER = "https://oauth.ultidem.com";

/** Server expectations for one ID token and its saved nonce. */
export interface VerifyIdTokenOptions {
  clientId: string;
  nonce: string;
  issuer?: string;
  /** Trusted HTTPS or loopback HTTP key set. Skips discovery when supplied. */
  jwksUri?: string | undefined;
  signal?: AbortSignal | undefined;
  /** Seconds of leeway for exp, iat and nbf. Defaults to 60. */
  clockToleranceSeconds?: number | undefined;
}

/** Verified standard claims with additional provider fields of unknown type. */
export interface VerifiedIdTokenClaims extends Record<string, unknown> {
  iss: string;
  sub: string;
  aud: string | string[];
  azp?: string;
  nonce?: string;
  exp: number;
  iat: number;
  nbf?: number;
}

/** Stable reason for refusing a token or its signing keys. */
export type IdTokenVerificationReason =
  | "TOKEN_MALFORMED"
  | "TOKEN_ALG_UNSUPPORTED"
  | "TOKEN_TYPE_MISMATCH"
  | "TOKEN_KEY_UNKNOWN"
  | "JWKS_UNAVAILABLE"
  | "TOKEN_SIGNATURE_INVALID"
  | "TOKEN_ISSUER_MISMATCH"
  | "TOKEN_AUDIENCE_MISMATCH"
  | "TOKEN_NONCE_MISMATCH"
  | "TOKEN_EXPIRED"
  | "TOKEN_NOT_YET_VALID";

/** Verified claims on success or a refusal reason. */
export type VerifyIdTokenResult =
  | { ok: true; claims: VerifiedIdTokenClaims }
  | { ok: false; reason: IdTokenVerificationReason };

/** Trusted provider configuration, cache lifetimes and injectable clock and transport. */
export interface IdTokenVerifierOptions {
  issuer: string;
  /** Trusted HTTPS or loopback HTTP key set. Skips discovery when supplied. */
  jwksUri?: string | undefined;
  fetch?: typeof fetch;
  /** Unix seconds. */
  now?: () => number;
  /** Discovery and JWKS together. Defaults to five seconds. */
  timeoutMs?: number | undefined;
  /** Maximum key age in milliseconds. Defaults to ten minutes. */
  ttlMs?: number;
  /** Minimum interval between forced refreshes. Defaults to thirty seconds. */
  refreshIntervalMs?: number;
}

/** Per-token checks for a verifier with a configured issuer and key cache. */
export type IdTokenVerifyOptions = Omit<VerifyIdTokenOptions, "issuer" | "jwksUri" | "nonce"> & (
  | { nonce: string; tokenType?: "JWT"; allowMissingNonce?: never }
  | { nonce?: never; tokenType?: "JWT"; allowMissingNonce: true }
  | { nonce?: never; tokenType: "at+jwt"; allowMissingNonce?: never }
);

/** Verifier sharing one issuer’s key cache across requests. */
export interface IdTokenVerifier {
  verify(token: string, options: IdTokenVerifyOptions): Promise<VerifyIdTokenResult>;
}

const failure = (reason: IdTokenVerificationReason): VerifyIdTokenResult => ({ ok: false, reason });
const record = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const nonempty = (v: unknown): v is string => typeof v === "string" && v.trim().length > 0;
const validKid = (v: unknown): v is string => nonempty(v) && v.length <= 256;
const numericDate = (v: unknown): v is number => Number.isSafeInteger(v);

function decode(segment: string): unknown {
  const bytes = fromBase64Url(segment);
  if (!bytes) return null;
  return JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
}

function parse(token: string) {
  if (typeof token !== "string" || token.length > 32 * 1024) return null;
  const [h, p, signature, extra] = token.split(".");
  if (!h || !p || signature === undefined || extra !== undefined) return null;
  const bytes = signature === "" ? new Uint8Array() : fromBase64Url(signature);
  if (!bytes) return null;
  const header = decode(h);
  const claims = decode(p);
  if (!record(header) || !record(claims) || "crit" in header || "b64" in header) return null;
  if (!signature && (!nonempty(header.alg) || header.alg === JWS_1_ALG)) return null;
  return { header, claims, signingInput: h + "." + p, signature, signatureSize: bytes.length };
}

function checkClaims(
  claims: Record<string, unknown>, issuer: string, options: IdTokenVerifyOptions, now: number,
): VerifyIdTokenResult {
  const { clientId, nonce, clockToleranceSeconds: skew = 60 } = options;
  const { aud, azp, sub, exp, iat, nbf } = claims;
  if (claims.iss !== issuer) return failure("TOKEN_ISSUER_MISMATCH");
  const audience = Array.isArray(aud) ? aud : [aud];
  if (!nonempty(clientId) || !audience.every(nonempty) || !audience.includes(clientId)
    || ((audience.length > 1 || azp !== undefined) && azp !== clientId)) {
    return failure("TOKEN_AUDIENCE_MISMATCH");
  }
  if (!nonempty(sub) || !numericDate(iat) || (nbf !== undefined && !numericDate(nbf))
    || !Number.isFinite(now) || !Number.isSafeInteger(skew) || skew < 0) return failure("TOKEN_MALFORMED");
  if (!numericDate(exp) || now >= exp + skew) return failure("TOKEN_EXPIRED");
  if (iat > now + skew || (nbf !== undefined && nbf > now + skew)) return failure("TOKEN_NOT_YET_VALID");
  if (iat >= exp || (nbf !== undefined && nbf >= exp)) return failure("TOKEN_MALFORMED");
  if (options.tokenType !== "at+jwt" && options.allowMissingNonce !== true &&
    (!nonempty(nonce) || claims.nonce !== nonce)) return failure("TOKEN_NONCE_MISMATCH");
  if (claims.nonce !== undefined && !nonempty(claims.nonce)) return failure("TOKEN_MALFORMED");
  return { ok: true, claims: claims as VerifiedIdTokenClaims };
}

async function loadKeys(issuer: string, fetch: typeof globalThis.fetch, timeoutMs: number, jwksUri?: string | undefined) {
  const remaining = deadline(timeoutMs);
  let address = jwksUri;
  if (address === undefined) {
    const { payload: metadata } = await readJson(issuer + "/.well-known/openid-configuration", {
      fetch, timeoutMs: remaining(), maxBytes: 64 * 1024,
    });
    if (!record(metadata) || metadata.issuer !== issuer || !nonempty(metadata.jwks_uri)) throw Error("Invalid discovery");
    address = metadata.jwks_uri;
  }
  const url = new URL(address);
  if (jwksUri === undefined) {
    if (url.origin !== issuer || url.protocol !== new URL(issuer).protocol) throw Error("Invalid discovery");
  } else if (url.protocol !== "https:" &&
    !(url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))) {
    throw Error("Invalid JWKS URI");
  }
  if (url.username || url.password || address.includes("#")) throw Error("Invalid JWKS URI");
  const { payload } = await readJson(address, { fetch, timeoutMs: remaining(), maxBytes: 1024 * 1024 });
  if (!record(payload) || !Array.isArray(payload.keys) || !payload.keys.length || payload.keys.length > 128) {
    throw Error("Invalid JWKS");
  }
  const keys = new Map<string, string>();
  for (const jwk of payload.keys) {
    if (record(jwk) && nonempty(jwk.kty) && jwk.kty !== "AKP") continue;
    if (record(jwk) && jwk.kty === "AKP" && typeof jwk.alg === "string" && jwk.alg !== JWS_1_ALG) continue;
    const key = jwsPublicKeyFromJwk(jwk);
    if (!record(jwk) || !key || !validKid(jwk.kid) || keys.has(jwk.kid) || "d" in jwk
      || (jwk.use !== undefined && jwk.use !== "sig")
      || (jwk.key_ops !== undefined && (!Array.isArray(jwk.key_ops) || jwk.key_ops.length !== 1 || jwk.key_ops[0] !== "verify"))) {
      throw Error("Invalid signing key");
    }
    keys.set(jwk.kid, key);
  }
  return keys;
}

/**
 * Construct one verifier per trusted issuer. Only the explicit modes below
 * allow a request without an expected nonce.
 * @example
 * const verifier = createIdTokenVerifier({ issuer: "https://login.example" });
 * await verifier.verify(idToken, { clientId, nonce });
 * await verifier.verify(accessToken, { clientId, tokenType: "at+jwt" });
 * await verifier.verify(idToken, { clientId, allowMissingNonce: true });
 */
export function createIdTokenVerifier(options: IdTokenVerifierOptions): IdTokenVerifier {
  return scopedVerifier(options).verifier;
}

function scopedVerifier({
  issuer, jwksUri, fetch = globalThis.fetch, now = () => Date.now() / 1000,
  ttlMs = 600_000, refreshIntervalMs = 30_000, timeoutMs = 5000,
}: IdTokenVerifierOptions) {
  let keys = new Map<string, string>();
  let expires = -Infinity;
  let nextMiss = -Infinity;
  let retry = -Infinity;
  let pending: Promise<void> | undefined;

  async function lookup(kid: string, signal?: AbortSignal | undefined) {
    signal?.throwIfAborted();
    const time = now() * 1000;
    if (!Number.isFinite(time) || issuerOrigin(issuer) !== issuer ||
      (jwksUri !== undefined && (!nonempty(jwksUri) || jwksUri.length > 2048)) ||
      !Number.isSafeInteger(ttlMs) || ttlMs <= 0 || !Number.isSafeInteger(refreshIntervalMs) || refreshIntervalMs <= 0) {
      throw Error("Invalid verifier configuration");
    }
    const fresh = time < expires;
    if (fresh && keys.has(kid)) return keys.get(kid);
    if (!pending) {
      if (time < retry) throw Error("Refresh unavailable");
      if (fresh && time < nextMiss) return undefined;
      // A single cooldown covers every attacker-chosen kid, including failed refreshes.
      if (fresh) nextMiss = time + refreshIntervalMs;
      pending = loadKeys(issuer, fetch, timeoutMs, jwksUri).then(loaded => {
        keys = loaded;
        expires = now() * 1000 + ttlMs;
        if (!keys.has(kid)) nextMiss = now() * 1000 + refreshIntervalMs;
      }).catch(error => {
        // A cold outage has no usable key set. Share one short retry window across all kids.
        retry = now() * 1000 + (keys.size ? refreshIntervalMs : Math.min(1000, refreshIntervalMs));
        throw error;
      }).finally(() => { pending = undefined; });
    }
    // The caller owns its wait. The cache owns the network deadline.
    await waitFor(pending, signal);
    return keys.get(kid);
  }

  const verifier: IdTokenVerifier = {
    async verify(token, options) {
      try {
        const parsed = parse(token);
        if (!parsed) return failure("TOKEN_MALFORMED");
        const { header, claims, signingInput, signature } = parsed;
        if (header.alg !== JWS_1_ALG) return failure("TOKEN_ALG_UNSUPPORTED");
        if (header.typ !== (options.tokenType === "at+jwt" ? "at+jwt" : "JWT")) return failure("TOKEN_TYPE_MISMATCH");
        if (!validKid(header.kid)) return failure("TOKEN_KEY_UNKNOWN");
        if (parsed.signatureSize !== JWS_1_LENGTHS.signature) return failure("TOKEN_SIGNATURE_INVALID");
        const expected = { ...options };
        let key;
        try {
          key = await lookup(header.kid, expected.signal);
          expected.signal?.throwIfAborted();
        } catch {
          return failure("JWKS_UNAVAILABLE");
        }
        if (!key) return failure("TOKEN_KEY_UNKNOWN");
        if (!verifyJws(key, signingInput, signature).ok) return failure("TOKEN_SIGNATURE_INVALID");
        return checkClaims(claims, issuer, expected, now());
      } catch {
        return failure("TOKEN_MALFORMED");
      }
    },
  };
  return { verifier, refreshing: () => pending !== undefined };
}

const verifiers = new Map<string, ReturnType<typeof scopedVerifier>>();

/**
 * Verify an ID token on the server against the issuer configured by your app.
 * @example
 * const result = await verifyIdToken(token, { clientId, nonce });
 * if (result.ok) console.log(result.claims.sub);
 */
export async function verifyIdToken(token: string, options: VerifyIdTokenOptions): Promise<VerifyIdTokenResult> {
  const { issuer = DEFAULT_ISSUER, jwksUri, clientId, nonce, signal, clockToleranceSeconds } = options;
  if (!nonempty(nonce)) return failure("TOKEN_NONCE_MISMATCH");
  if (!nonempty(issuer) || issuer.length > 2048) return failure("JWKS_UNAVAILABLE");
  if (jwksUri !== undefined && (!nonempty(jwksUri) || jwksUri.length > 2048)) return failure("JWKS_UNAVAILABLE");
  const cacheKey = JSON.stringify([issuer, jwksUri]);
  let scope = verifiers.get(cacheKey);
  if (!scope) {
    // Evicting a live refresh could start a second one for the same issuer.
    if (verifiers.size >= 32) {
      const idle = [...verifiers].find(([, entry]) => !entry.refreshing());
      if (!idle) return failure("JWKS_UNAVAILABLE");
      verifiers.delete(idle[0]);
    }
    scope = scopedVerifier({ issuer, jwksUri });
  }
  verifiers.delete(cacheKey);
  verifiers.set(cacheKey, scope);
  return scope.verifier.verify(token, { clientId, nonce, signal, clockToleranceSeconds });
}
