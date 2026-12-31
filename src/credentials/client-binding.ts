import { utf8 } from "../internal/utf8.js";
import { readJson } from "../internal/http.js";
import { issuerOrigin } from "../internal/origin.js";
/**
 * Client-keyed pseudonyms.
 *
 * A relying party's subject is the pseudonym for its OAuth CLIENT, not for one
 * web origin: `Nym = H2C(context)^s` with
 * `context = clientPseudonymContext(issuer, client_id)`. One client may serve
 * several origins (`app.` and `www.`, a second brand, a domain move) and every
 * one of them sees the same `sub`.
 *
 * WHY A SIGNED BINDING. A holder on the direct path trusts exactly one fact
 * about who is asking: the page origin its browser verified. A client_id is
 * only a claim the page makes. Were the holder to key the pseudonym on a bare
 * client_id, `evil.example` could name another site's client and receive that
 * site's `sub` for the user — a cross-site correlator. So every
 * presentation request carries a CLIENT BINDING: a compact JWS the IdP signs
 * with its id_token key, stating which origins the client owns. A holder
 * verifies it against the IdP's JWKS and accepts the client only on an origin
 * the binding lists.
 *
 * The IdP's tokens are `jws-1`: `alg`
 * `"ML-DSA-87"`, keys published as `kty: "AKP"` JWKs. Nothing else is read:
 * an ES256 binding and an EC key in the JWKS are refused.
 *
 * The origins are the client's registered redirect-URI origins. That is what
 * makes the list safe to publish without domain verification: authorization
 * codes are only ever delivered there, and a client listing someone else's
 * origin gains nothing — pages on that origin belong to its real owner, and a
 * page anywhere else is refused.
 *
 * A VERIFIER needs none of this: it mints its own request with its own client,
 * and the pseudonym context comes from that copy.
 */

import { JWS_1_ALG, JWS_1_LENGTHS, jwsPublicKeyFromJwk, verifyJws } from "../suite/jws.js";
import { canonicalOrigin, fromBase64Url, toBase64Url } from "./encoding.js";

/** JOSE `typ` of a client binding. */
export const CLIENT_BINDING_TYPE = "ultidem-client-binding+jwt";

/** Where an RP fetches its binding: `GET {issuer}/api/oauth/client-binding`. */
export const CLIENT_BINDING_PATH = "/api/oauth/client-binding";

/**
 * Largest binding a request may carry, in characters. An ML-DSA-87 signature
 * is 6,170 of them, which leaves the header and the payload the room they had
 * under the 8,192 cap of ES256 bindings.
 */
export const MAX_CLIENT_BINDING_CHARS = 16_384;

/** Clock skew tolerated on `iat`/`exp`, in seconds. */
export const CLIENT_BINDING_SKEW_SECONDS = 60;

/** The relying-party client a presentation request is made for. */
export interface PresentationRequestClient {
  /** The IdP issuer that registered the client, e.g. `https://oauth.ultidem.com`. */
  issuer: string;
  /** The OAuth client_id. */
  id: string;
  /** Compact JWS from the IdP (see {@link ClientBindingPayload}). */
  binding: string;
}

/** Signed association between a client and its permitted origins. */
export interface ClientBindingPayload {
  iss: string;
  /** The client_id. */
  sub: string;
  /** Canonical origins the client may present from. Non-empty. */
  origins: string[];
  iat: number;
  exp: number;
}

/** Reason a client binding was refused. */
export type ClientBindingError =
  | "CLIENT_BINDING_MALFORMED"
  | "CLIENT_BINDING_ISSUER_MISMATCH"
  | "CLIENT_BINDING_CLIENT_MISMATCH"
  | "CLIENT_BINDING_EXPIRED"
  | "CLIENT_BINDING_UNKNOWN_KEY"
  | "CLIENT_BINDING_SIGNATURE_INVALID"
  | "CLIENT_BINDING_ORIGIN_NOT_ALLOWED";

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const JWS_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u;
const CLIENT_ID_RE = /^[!-~]{1,128}$/u;

/**
 * The pseudonym context for a client: `"client" 0x00 issuer 0x00 client_id`.
 * Namespaced by issuer, because a client_id is only unique within the IdP that
 * issued it.
 */
export function clientPseudonymContext(issuer: string, clientId: string): string {
  return `client\u0000${issuer}\u0000${clientId}`;
}

/** Shape check for a client ID. */
export const isClientId = (value: unknown): value is string => typeof value === "string" && CLIENT_ID_RE.test(value);

/**
 * Decode a binding WITHOUT verifying its signature. For consistency checks and
 * display only; trust comes from {@link verifyClientBinding}.
 */
export function decodeClientBinding(
  binding: unknown,
): { header: Record<string, unknown>; payload: ClientBindingPayload; signingInput: string; signature: Uint8Array } | null {
  if (typeof binding !== "string" || binding.length > MAX_CLIENT_BINDING_CHARS || !JWS_RE.test(binding)) return null;
  const [h, p, s] = binding.split(".") as [string, string, string];
  const text = (part: string): unknown => {
    const bytes = fromBase64Url(part);
    if (!bytes) return null;
    try {
      return JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      return null;
    }
  };
  const header = text(h);
  const payload = text(p);
  const signature = fromBase64Url(s);
  if (!isRecord(header) || !isRecord(payload) || !signature) return null;
  if (header.alg !== JWS_1_ALG || header.typ !== CLIENT_BINDING_TYPE) return null;
  // An ML-DSA-87 signature has one length. Anything else (the 64 bytes of an
  // ES256 signature, a truncation) is not a binding.
  if (signature.length !== JWS_1_LENGTHS.signature) return null;
  if (typeof payload.iss !== "string" || !isClientId(payload.sub)) return null;
  if (!Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp)) return null;
  if ((payload.iat as number) >= (payload.exp as number)) return null;
  if (!Array.isArray(payload.origins) || payload.origins.length === 0 || payload.origins.length > 64) return null;
  for (const origin of payload.origins) {
    if (typeof origin !== "string" || canonicalOrigin(origin) !== origin) return null;
  }
  return {
    header,
    payload: {
      iss: payload.iss,
      sub: payload.sub,
      origins: [...payload.origins] as string[],
      iat: payload.iat as number,
      exp: payload.exp as number,
    },
    signingInput: `${h}.${p}`,
    signature,
  };
}

/**
 * One JSON Web Key as published in the IdP's JWKS. Only a `jws-1` key is
 * used: `kty: "AKP"`, `alg: "ML-DSA-87"`, `pub` the base64url of the 2,592
 * public-key bytes (`Jws1Jwk` in `@ultidem/sdk/suite`). Any other entry is
 * passed over.
 */
export interface ClientBindingJwk {
  kid?: string;
  kty: string;
  alg?: string;
  pub?: string;
}

/** Binding, expected client and issuer verification material. */
export interface VerifyClientBindingInput {
  binding: string;
  /** The issuer the request names; the binding must be from it. */
  issuer: string;
  /** The client the request names; the binding must be for it. */
  clientId: string;
  /** The IdP's JWKS (`{ keys: [...] }` from its `jwks_uri`). */
  jwks: { keys: readonly ClientBindingJwk[] };
  /**
   * Origins that must be listed — the page origin a holder verified, and the
   * request's `origin`. Omit to check the signature only.
   */
  requireOrigins?: readonly string[];
  /** Unix seconds; defaults to the system clock. */
  now?: number;
}

/** Verified client binding or the reason for refusal. */
export type VerifyClientBindingResult =
  | { ok: true; payload: ClientBindingPayload }
  | { ok: false; reason: ClientBindingError };

/**
 * Verify a client binding: well-formed, from `issuer`, for `clientId`, signed
 * ML-DSA-87 (`jws-1`) by a key in the IdP's JWKS, within its validity window,
 * and listing every required origin.
 */
export async function verifyClientBinding(input: VerifyClientBindingInput): Promise<VerifyClientBindingResult> {
  const decoded = decodeClientBinding(input.binding);
  if (!decoded) return { ok: false, reason: "CLIENT_BINDING_MALFORMED" };
  const { header, payload } = decoded;
  if (payload.iss !== input.issuer) return { ok: false, reason: "CLIENT_BINDING_ISSUER_MISMATCH" };
  if (payload.sub !== input.clientId) return { ok: false, reason: "CLIENT_BINDING_CLIENT_MISMATCH" };
  const now = input.now ?? Math.floor(Date.now() / 1000);
  // Written as "not inside the window", so a clock that is not a number
  // refuses: `NaN` compares false both ways and would pass an "is it outside"
  // test at both ends.
  if (!(now < payload.exp + CLIENT_BINDING_SKEW_SECONDS && now >= payload.iat - CLIENT_BINDING_SKEW_SECONDS)) {
    return { ok: false, reason: "CLIENT_BINDING_EXPIRED" };
  }

  // The jws-1 keys of the set, as suite text; an entry of any other `kty` or
  // `alg`, or with a `pub` that is not a key, is not a candidate.
  const candidates: string[] = [];
  for (const jwk of input.jwks.keys) {
    if (typeof header.kid === "string" && (jwk as { kid?: unknown } | null)?.kid !== header.kid) continue;
    const key = jwsPublicKeyFromJwk(jwk);
    if (key !== null) candidates.push(key);
  }
  if (candidates.length === 0) return { ok: false, reason: "CLIENT_BINDING_UNKNOWN_KEY" };
  const signature = toBase64Url(decoded.signature);
  const verified = candidates.some((key) => verifyJws(key, decoded.signingInput, signature).ok);
  if (!verified) return { ok: false, reason: "CLIENT_BINDING_SIGNATURE_INVALID" };

  for (const origin of input.requireOrigins ?? []) {
    if (!payload.origins.includes(origin)) return { ok: false, reason: "CLIENT_BINDING_ORIGIN_NOT_ALLOWED" };
  }
  return { ok: true, payload };
}

/** Issuer and client credentials used to fetch a binding. */
export interface FetchClientBindingInput {
  issuer: string;
  clientId: string;
  clientSecret: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  signal?: AbortSignal;
}

/**
 * An RP's own binding, fetched with its client credentials (HTTP Basic, same as
 * the token endpoint). Cache it until shortly before `expiresAt`.
 */
export async function fetchClientBinding(
  input: FetchClientBindingInput,
): Promise<{ binding: string; expiresAt: number; origins: string[] }> {
  const issuer = issuerOrigin(input.issuer);
  const credentials = `${input.clientId}:${input.clientSecret}`;
  const basic = toBase64Url(utf8(credentials))
    .replace(/-/gu, "+")
    .replace(/_/gu, "/");
  const padded = basic + "=".repeat((4 - (basic.length % 4)) % 4);
  const { payload } = await readJson(issuer + CLIENT_BINDING_PATH, {
    fetch: input.fetchImpl ?? fetch, signal: input.signal, authorization: `Basic ${padded}`,
    timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 64 * 1024,
  });
  const binding = isRecord(payload) ? payload.binding : null;
  const decoded = decodeClientBinding(binding);
  if (!decoded || decoded.payload.sub !== input.clientId || decoded.payload.iss !== issuer) {
    throw new Error("client binding invalid");
  }
  return { binding: binding as string, expiresAt: decoded.payload.exp, origins: decoded.payload.origins };
}
