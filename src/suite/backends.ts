import { p384 } from "@noble/curves/nist.js";
import { randomBytes as random, bytesToHex as hex } from "@noble/hashes/utils.js";
import { SIG_1P_DOMAIN as domain } from "./signatures.js";

/** Native backend registration and byte primitives for suite implementers. */
export { setSuiteAccelerator, type SuiteAccelerator } from "./accelerator.js";
export { setHqc256Backend, type Hqc256Backend, HQC_256_LENGTHS } from "./hqc256.js";
export { mlDsaPublic } from "./primitives.js";
export { sha512 } from "./sha512.js";

// Keep Noble's TypeScript 5.7-specific declarations out of the published API.
/** Generate cryptographically secure random bytes (32 by default). */
export const randomBytes: (bytesLength?: number) => ReturnType<Uint8Array["slice"]> = random;

/** Encode bytes as lowercase hexadecimal. */
export const bytesToHex: (bytes: Uint8Array) => string = hex;

export {
  utf8, concat, encode, parse, mustParse, purposeBytes,
} from "./core.js";
export { signingInput, startsWithSuite } from "./signatures.js";

/** A copy keeps backend consumers from mutating the verifier's domain separator. */
export const SIG_1P_DOMAIN: Uint8Array = domain.slice();

/** A P-384 scalar from 72 uniform bytes (reduced mod n; the bias is below 2^-190). */
export const p384ScalarFromBytes = (wide: Uint8Array): Uint8Array =>
  p384.utils.randomSecretKey(wide);

