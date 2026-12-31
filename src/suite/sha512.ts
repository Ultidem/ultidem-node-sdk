/**
 * Plain SHA-512, for the two places where it is the right function and the
 * One digest (`./hash.js`) is not.
 *
 *   - `kem-1`'s transcript hash. It is the salt of an HKDF-SHA-512, an input
 *     to a key derivation and not a collision-proof anchor.
 *   - An SD-JWT's disclosure digests. `_sd_alg` must be a hash name from the
 *     IANA registry, so it is `sha-512` and cannot be the One digest.
 *
 * Everything else that hashes without a key calls `digestBytes` / `digestHex`.
 */
import { utf8 } from "../internal/utf8.js";
import { sha512 as sha512Digest } from "@noble/hashes/sha2.js";

import { acceleratedBytes } from "./accelerator.js";


/**
 * The bytes to hash. A view that is not a plain `Uint8Array` of this realm (a
 * Node `Buffer`, or bytes made in another realm: a DOM test environment, an
 * iframe, a worker) is the same bytes, and the hash functions refuse it by
 * its class, so it is handed over as a plain view (no copy).
 */
export const plainBytes = (input: Uint8Array): Uint8Array =>
  input.constructor === Uint8Array ? input : new Uint8Array(input.buffer, input.byteOffset, input.byteLength);

/** SHA-512 of bytes, or of a text's UTF-8 bytes: 64 bytes. */
export function sha512(input: string | Uint8Array): Uint8Array {
  const bytes = typeof input === "string" ? utf8(input) : plainBytes(input);
  return acceleratedBytes(64, a => a.sha512?.(bytes)) ?? sha512Digest(bytes);
}
