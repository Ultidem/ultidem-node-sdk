import { PROOF_FLOOR_BYTES, SCALAR_BYTES } from "./CIPHERSUITE.js";

/**
 * Exact proof length for a credential with `L` known messages and `R`
 * disclosed, given one committed message (`s`) plus its blind:
 * `PROOF_FLOOR + 32 × (L − R + 2)`.
 */
export function expectedProofLength(L: number, R: number, actual: number): boolean {
  return actual === PROOF_FLOOR_BYTES + SCALAR_BYTES * (L - R + 2);
}

