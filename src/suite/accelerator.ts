import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";

type Bytes = Uint8Array;

/**
 * Synchronous primitives a host runs in place of the portable ones. Inputs are
 * borrowed, read-only views. Return fresh bytes. An installed primitive is the
 * only one used for its operation: what it returns is final, and what it throws
 * reaches the caller as a failure (a verification or an opening that throws is
 * refused). ML-DSA uses pure mode with empty context.
 */
export interface SuiteAccelerator {
  sha256?(message: Bytes): Bytes;
  sha512?(message: Bytes): Bytes;
  sha3_512?(message: Bytes): Bytes;
  hmacSha512?(key: Bytes, message: Bytes): Bytes;
  hkdfSha512?(ikm: Bytes, salt: Bytes, info: Bytes, length: number): Bytes;
  mlDsaPublic?(seed32: Bytes): Bytes;
  /** Hedged ML-DSA-87 only. */
  mlDsaSign?(seed32: Bytes, message: Bytes): Bytes;
  mlDsaVerify?(publicKey: Bytes, message: Bytes, signature: Bytes): boolean;
  /** Uncompressed SEC1, 97 bytes. */
  p384Public?(scalar: Bytes): Bytes;
  /** SHA-384 over message, raw r || s, either S spelling. */
  p384Verify?(publicKey: Bytes, message: Bytes, signature: Bytes): boolean;
  /** The 48-byte x coordinate. */
  p384Ecdh?(scalar: Bytes, peer: Bytes): Bytes;
  mlKemPublic?(seed64: Bytes): Bytes;
  /** ML-KEM-1024 ciphertext || shared secret (1568 + 32 bytes). */
  mlKemEncapsulate?(publicKey: Bytes): Bytes;
  /** Includes implicit rejection. */
  mlKemDecapsulate?(seed64: Bytes, ciphertext: Bytes): Bytes;
  /** AES-256-GCM, ciphertext || 16-byte tag. */
  aesSeal?(key: Bytes, nonce12: Bytes, aad: Bytes, plaintext: Bytes): Bytes;
  aesOpen?(key: Bytes, nonce12: Bytes, aad: Bytes, sealed: Bytes): Bytes;
}

let backend: SuiteAccelerator | null = null;

/** Install trusted primitives for this SDK instance; ones left out stay portable. Pass null to reset. */
export function setSuiteAccelerator(value: SuiteAccelerator | null): void {
  backend = value;
}

/** Undefined only when no such primitive is installed. */
export function accelerated<T>(call: (a: SuiteAccelerator) => T | undefined): T | undefined {
  return backend ? call(backend) : undefined;
}

/** Validate the byte count of a backend result. */
export function acceleratedBytes(length: number, call: (a: SuiteAccelerator) => Bytes | undefined): Bytes | undefined {
  const result = accelerated(call);
  if (result === undefined) return undefined;
  if (!(result instanceof Uint8Array) || result.length !== length) throw new Error("suite accelerator returned a malformed result");
  return result;
}

/** SHA-256 for protocols requiring a 32-byte digest. */
export function sha256(message: Bytes): Bytes {
  return acceleratedBytes(32, a => a.sha256?.(message)) ?? nobleSha256(message);
}
