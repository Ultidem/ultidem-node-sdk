/**
 * The hashes of One's own protocols.
 *
 * UNKEYED: the One digest.
 *
 *     D(m) = SHA-512(m) || SHA3-512(m)
 *
 * 128 bytes: the 64 bytes of SHA-512 (FIPS 180-4), then the 64 bytes of
 * SHA3-512 (FIPS 202), over the same input. As text, 256 lowercase hex
 * characters (171 base64url characters where a site uses base64url). Wherever
 * One chooses the hash and what is relied on is that nobody can find another
 * input with the same output (an identifier derived from a key, a commitment,
 * a Merkle leaf, node or root, a record ID, the digest of a payload, the
 * content address of a document, the hash a signature is made over), the
 * function is `D`. Two inputs collide under it only if they collide under
 * both functions at once, and the two share no design.
 *
 * KEYED: HMAC-SHA-512 and HKDF-SHA-512, not combined. A whole HMAC is 64
 * bytes, 128 lowercase hex characters; a derived key keeps the length its
 * site needs.
 *
 * A truncated value keeps its length and takes the same leading bytes of `D`
 * or of the HMAC. Nothing shorter is read: there is no SHA-256 or SHA-384 of
 * our own, no plain SHA-512 where `D` is due, and a 64- or 128-character
 * value where a digest is due is malformed.
 *
 * What an outside party fixes keeps the hash that party chose (PKCE,
 * WebAuthn, TOTP, passports and licences, the BBS ciphersuite, an SD-JWT's
 * registered `_sd_alg`, the node framework's own hashes, a CID as Kubo makes
 * it): none of that goes through this module.
 *
 * These helpers implement `D` and hash text as UTF-8.
 * A host may install its own primitives (`setSuiteAccelerator`).
 */
import { utf8 } from "../internal/utf8.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { sha3_512 } from "@noble/hashes/sha3.js";
import { acceleratedBytes } from "./accelerator.js";
import { plainBytes, sha512 as fastSha512 } from "./sha512.js";

/** The length of a One digest, in bytes: 64 of SHA-512, then 64 of SHA3-512. */
export const DIGEST_BYTES = 128;

/** The length of a One digest in lowercase hex. */
export const DIGEST_HEX_LENGTH = 256;

/** The length of a whole HMAC-SHA-512, in bytes. */
export const HMAC_SHA512_BYTES = 64;

/** The length of a whole HMAC-SHA-512 in lowercase hex. */
export const HMAC_SHA512_HEX_LENGTH = 128;


const bytesOf = (input: string | Uint8Array): Uint8Array =>
  typeof input === "string" ? utf8(input) : plainBytes(input);

const HEX: readonly string[] = Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, "0"));

const hexOf = (bytes: Uint8Array): string => {
  let out = "";
  for (const byte of bytes) out += HEX[byte];
  return out;
};

const DIGEST_HEX = new RegExp(`^[a-f0-9]{${DIGEST_HEX_LENGTH}}$`, "u");
const HMAC_HEX = new RegExp(`^[a-f0-9]{${HMAC_SHA512_HEX_LENGTH}}$`, "u");

/**
 * The One digest of bytes, or of a text's UTF-8 bytes:
 * `SHA-512(m) || SHA3-512(m)`, 128 bytes. A truncated value (a key ID, a
 * check code) takes its leading bytes.
 */
export function digestBytes(input: string | Uint8Array): Uint8Array {
  return digest(input, true);
}

/** Compute the One digest over the supplied input. */
export function digest(input: string | Uint8Array, useBackend: boolean): Uint8Array {
  const message = bytesOf(input);
  const out = new Uint8Array(DIGEST_BYTES);
  out.set(useBackend ? fastSha512(message) : sha512(message), 0);
  const second = useBackend ? acceleratedBytes(64, a => a.sha3_512?.(message)) : undefined;
  out.set(second ?? sha3_512(message), DIGEST_BYTES / 2);
  return out;
}

/** The One digest as 256 lowercase hex characters. */
export function digestHex(input: string | Uint8Array): string {
  return hexOf(digestBytes(input));
}

/** Is `value` a One digest in its text form: exactly 256 lowercase hex characters? */
export function isDigestHex(value: unknown): value is string {
  return typeof value === "string" && DIGEST_HEX.test(value);
}

/** HMAC-SHA-512 of `message` under `key`: 64 bytes. */
export function hmacSha512(key: string | Uint8Array, message: string | Uint8Array): Uint8Array {
  const k = bytesOf(key), m = bytesOf(message);
  return acceleratedBytes(64, a => a.hmacSha512?.(k, m)) ?? hmac(sha512, k, m);
}

/** HMAC-SHA-512 as 128 lowercase hex characters. */
export function hmacSha512Hex(key: string | Uint8Array, message: string | Uint8Array): string {
  return hexOf(hmacSha512(key, message));
}

/** Is `value` a whole HMAC-SHA-512 in its text form: exactly 128 lowercase hex characters? */
export function isHmacSha512Hex(value: unknown): value is string {
  return typeof value === "string" && HMAC_HEX.test(value);
}

/**
 * HKDF-SHA-512 (RFC 5869): `length` bytes from `ikm`. An absent salt is the
 * RFC's default (64 zero bytes); `length` is what the site needs (32 for an
 * AES-256-GCM key), at most 255 x 64.
 */
export function hkdfSha512(
  ikm: Uint8Array,
  salt: string | Uint8Array | undefined,
  info: string | Uint8Array,
  length: number,
): Uint8Array {
  const key = plainBytes(ikm), s = salt === undefined ? undefined : bytesOf(salt), context = bytesOf(info);
  if (Number.isSafeInteger(length) && length >= 0 && length <= 255 * 64) {
    const result = acceleratedBytes(length, a => a.hkdfSha512?.(key, s ?? new Uint8Array(64), context, length));
    if (result) return result;
  }
  return hkdf(sha512, key, s, context, length);
}
