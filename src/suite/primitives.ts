import { p384 } from "@noble/curves/nist.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { accelerated, acceleratedBytes } from "./accelerator.js";

type Bytes = Uint8Array;

/** Compute the verification key for a signing seed. */
export function mlDsaPublic(seed: Bytes): Bytes {
  const result = acceleratedBytes(2592, a => a.mlDsaPublic?.(seed));
  if (result) return result;
  const pair = ml_dsa87.keygen(seed);
  pair.secretKey.fill(0);
  return pair.publicKey;
}

/** Sign a message with ML-DSA-87. */
export function mlDsaSign(seed: Bytes, message: Bytes, deterministic = false): Bytes {
  if (!deterministic) {
    const result = acceleratedBytes(4627, a => a.mlDsaSign?.(seed, message));
    if (result) return result;
  }
  const { secretKey } = ml_dsa87.keygen(seed);
  try {
    return ml_dsa87.sign(message, secretKey, deterministic ? { extraEntropy: false } : {});
  } finally {
    secretKey.fill(0);
  }
}

/** Verify an ML-DSA-87 signature. */
export function mlDsaVerify(signature: Bytes, message: Bytes, key: Bytes): boolean {
  const valid = accelerated(a => a.mlDsaVerify?.(key, message, signature));
  return valid !== undefined ? valid === true : ml_dsa87.verify(signature, message, key);
}

/** Encode the P-384 public point for a scalar. */
export function p384Public(scalar: Bytes): Bytes {
  return acceleratedBytes(97, a => a.p384Public?.(scalar)) ?? p384.getPublicKey(scalar, false);
}

/** Verify the P-384 part of a signature. */
export function p384Verify(signature: Bytes, message: Bytes, key: Bytes): boolean {
  const valid = accelerated(a => a.p384Verify?.(key, message, signature));
  return valid !== undefined ? valid === true
    : p384.verify(signature, message, key, { prehash: true, lowS: false, format: "compact" });
}

/** Return the shared P-384 point’s x-coordinate. */
export function ecdhX(scalar: Bytes, peer: Bytes, useBackend = true): Bytes {
  const result = useBackend ? acceleratedBytes(48, a => a.p384Ecdh?.(scalar, peer)) : undefined;
  return result ?? p384.getSharedSecret(scalar, peer, true).subarray(1);
}

/** Derive the ML-KEM public key for a seed. */
export function mlKemPublic(seed: Bytes): Bytes {
  const result = acceleratedBytes(1568, a => a.mlKemPublic?.(seed));
  if (result) return result;
  const pair = ml_kem1024.keygen(seed);
  pair.secretKey.fill(0);
  return pair.publicKey;
}

/** Check the modulus bound on encoded public coefficients. */
export function validMlKemModulus(key: Bytes): boolean {
  // FIPS 203 modulus check on the packed 12-bit coefficients (exclude rho).
  for (let i = 0; i < 1536; i += 3) {
    const lo = key[i]! | ((key[i + 1]! & 15) << 8);
    const hi = (key[i + 1]! >>> 4) | (key[i + 2]! << 4);
    if (lo >= 3329 || hi >= 3329) return false;
  }
  return true;
}

/** Generate a shared secret and its ML-KEM ciphertext. */
export function mlKemEncapsulate(key: Bytes): { cipherText: Bytes; sharedSecret: Bytes } {
  // Let noble produce the original exception for a malformed key.
  if (!validMlKemModulus(key)) return ml_kem1024.encapsulate(key);
  const pair = acceleratedBytes(1600, a => a.mlKemEncapsulate?.(key));
  return pair ? { cipherText: pair.subarray(0, 1568), sharedSecret: pair.subarray(1568) }
    : ml_kem1024.encapsulate(key);
}

/** Recover the shared secret for an ML-KEM ciphertext. */
export function mlKemDecapsulate(seed: Bytes, cipherText: Bytes): Bytes {
  const result = acceleratedBytes(32, a => a.mlKemDecapsulate?.(seed, cipherText));
  if (result) return result;
  const { secretKey } = ml_kem1024.keygen(seed);
  try {
    return ml_kem1024.decapsulate(cipherText, secretKey);
  } finally {
    secretKey.fill(0);
  }
}
