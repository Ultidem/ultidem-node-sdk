import { randomBytes } from "@noble/hashes/utils.js";
import { utf8, isUnicodeText } from "../internal/utf8.js";
import { fromBase64Url, toBase64Url } from "./base64url.js";
import { mlDsaPublic, mlDsaSign, mlDsaVerify } from "./primitives.js";
import { digestBytes } from "./hash.js";
import {
  encode,
  parse,
  mustParse,
  SuiteError,
  JWS_1,
  type VerifyResult,
} from "./core.js";

/** The JOSE `alg` of `jws-1`. */
export const JWS_1_ALG = "ML-DSA-87";

/** Byte lengths of `jws-1`. */
export const JWS_1_LENGTHS: {
  readonly secretKey: 32;
  readonly publicKey: 2592;
  readonly signature: 4627;
} = { secretKey: 32, publicKey: 2592, signature: 4627 };

/** A published `jws-1` key. */
export interface Jws1Jwk {
  kty: "AKP";
  alg: typeof JWS_1_ALG;
  /** base64url of the 2,592-byte ML-DSA-87 public key. */
  pub: string;
  kid: string;
  use: "sig";
}

/** A `jws-1` key pair. */
export interface JwsKeyPair {
  suite: typeof JWS_1;
  /** `jws-1.pub.<base64url>`: the ML-DSA-87 public key. */
  publicKey: string;
  /** `jws-1.sec.<base64url>`: the 32-byte ML-DSA-87 seed. Secret. */
  secretKey: string;
  /** The key's JWK thumbprint (RFC 7638's members `alg`, `kty`, `pub`, under the One digest), base64url: 171 characters. */
  kid: string;
}

const jws1Kid = (publicBytes: Uint8Array): string =>
  toBase64Url(
    digestBytes(
      utf8(
        `{"alg":"${JWS_1_ALG}","kty":"AKP","pub":"${toBase64Url(publicBytes)}"}`,
      ),
    ),
  );

/** A new `jws-1` key pair; `seed` (32 bytes) reproduces one. */
export function generateJwsKeyPair(seed?: Uint8Array): JwsKeyPair {
  const secret = seed ?? randomBytes(JWS_1_LENGTHS.secretKey);
  if (secret.length !== JWS_1_LENGTHS.secretKey) {
    throw new SuiteError(
      "SUITE_MALFORMED",
      `a jws-1 secret key is ${JWS_1_LENGTHS.secretKey} bytes`,
    );
  }
  const publicBytes = mlDsaPublic(secret);
  return {
    suite: JWS_1,
    publicKey: encode(JWS_1, "pub", publicBytes),
    secretKey: encode(JWS_1, "sec", secret),
    kid: jws1Kid(publicBytes),
  };
}

/** The public key of a `jws-1` secret key. */
export function jwsPublicKey(secretKey: string): string {
  const seed = mustParse(secretKey, JWS_1, "sec", JWS_1_LENGTHS.secretKey);
  try {
    return encode(JWS_1, "pub", mlDsaPublic(seed));
  } finally {
    seed.fill(0);
  }
}

/** The JWK a `jws-1` public key is published as (a JWKS entry). */
export function jwsPublicJwk(publicKey: string): Jws1Jwk {
  const bytes = mustParse(publicKey, JWS_1, "pub", JWS_1_LENGTHS.publicKey);
  return {
    kty: "AKP",
    alg: JWS_1_ALG,
    pub: toBase64Url(bytes),
    kid: jws1Kid(bytes),
    use: "sig",
  };
}

/**
 * The `jws-1` public key a JWK holds, or null when the JWK is not one: any
 * other `kty` or `alg`, a `pub` of the wrong length, or private members
 * (`priv`) present, which a published key never carries.
 */
export function jwsPublicKeyFromJwk(jwk: unknown): string | null {
  if (typeof jwk !== "object" || jwk === null) return null;
  const { kty, alg, pub, priv } = jwk as Record<string, unknown>;
  if (
    kty !== "AKP" ||
    alg !== JWS_1_ALG ||
    typeof pub !== "string" ||
    pub.length !== Math.ceil((JWS_1_LENGTHS.publicKey * 4) / 3) ||
    priv !== undefined
  )
    return null;
  const bytes = fromBase64Url(pub);
  return bytes && bytes.length === JWS_1_LENGTHS.publicKey
    ? encode(JWS_1, "pub", bytes)
    : null;
}

/** The signature part of a compact JWS with `alg: "ML-DSA-87"`, over `<header>.<payload>`. */
export function signJws(secretKey: string, signingInput: string): string {
  const seed = mustParse(secretKey, JWS_1, "sec", JWS_1_LENGTHS.secretKey);
  try {
    return toBase64Url(mlDsaSign(seed, utf8(signingInput)));
  } finally {
    seed.fill(0);
  }
}

/** Verify the signature part of an `alg: "ML-DSA-87"` compact JWS. Never throws on hostile input. */
export function verifyJws(
  publicKey: string,
  signingInput: string,
  signaturePart: string,
): VerifyResult {
  const key = parse(publicKey, JWS_1, "pub", JWS_1_LENGTHS.publicKey);
  if (!key.ok) return key;
  if (
    !isUnicodeText(signingInput) ||
    typeof signaturePart !== "string" ||
    signaturePart.length !== Math.ceil((JWS_1_LENGTHS.signature * 4) / 3)
  ) {
    return { ok: false, reason: "SUITE_MALFORMED" };
  }
  const signature = fromBase64Url(signaturePart);
  if (!signature || signature.length !== JWS_1_LENGTHS.signature)
    return { ok: false, reason: "SUITE_MALFORMED" };
  try {
    return mlDsaVerify(signature, utf8(signingInput), key.bytes)
      ? { ok: true }
      : { ok: false, reason: "SUITE_SIGNATURE_INVALID" };
  } catch {
    return { ok: false, reason: "SUITE_SIGNATURE_INVALID" };
  }
}
