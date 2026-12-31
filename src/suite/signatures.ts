import { isUnicodeText, utf8 } from "../internal/utf8.js";
import { p384 } from "@noble/curves/nist.js";
import { randomBytes } from "@noble/hashes/utils.js";
import {
  mlDsaPublic,
  mlDsaSign,
  mlDsaVerify,
  p384Public,
  p384Verify,
} from "./primitives.js";
import { digest, digestBytes } from "./hash.js";
import {
  concat,
  encode,
  parse,
  mustParse,
  purposeBytes,
  isP384Point,
  SIG_1,
  SIG_1P,
  SuiteError,
  type VerifyResult,
} from "./core.js";

/** Byte lengths of `sig-1`. A value of any other length is malformed. */
export const SIG_1_LENGTHS: {
  readonly mlDsaSeed: 32;
  readonly ecSecret: 48;
  readonly secretKey: 80;
  readonly mlDsaPublic: 2592;
  readonly ecPublic: 97;
  readonly publicKey: 2689;
  readonly mlDsaSignature: 4627;
  readonly ecSignature: 96;
  readonly signature: 4723;
} = {
  mlDsaSeed: 32,
  ecSecret: 48,
  secretKey: 80,
  mlDsaPublic: 2592,
  ecPublic: 97,
  publicKey: 2689,
  mlDsaSignature: 4627,
  ecSignature: 96,
  signature: 4723,
};

const SIG_1_DOMAIN = utf8("ultidem/sig-1");

/**
 * What both halves sign:
 *   "ultidem/sig-1" || 0x00 || len(purpose) || purpose || D(message)
 * (`D` the One digest, 128 bytes: a signature is only as good as the hash
 * under it) so neither half is a signature over the bare message, and a signature made
 * for one purpose is not one for another.
 *
 * The separation lives in this preimage and NOT in ML-DSA's own context
 * string (FIPS 204), which stays empty. A signer that cannot set a
 * context can therefore still produce the ML-DSA half: Android's keystore,
 * a KMS in raw-message mode, a default `openssl pkeyutl -sign`.
 */
const signingInput = (
  domain: Uint8Array,
  p: Uint8Array,
  message: Uint8Array,
  deterministic = false,
): Uint8Array => {
  return concat(
    domain,
    Uint8Array.of(0, p.length),
    p,
    digest(message, !deterministic),
  );
};

// --- sig-1p ------------------------------------------------------------------

/** Domain separator for hardware signature verification. */
const SIG_1P_DOMAIN: Uint8Array = utf8("ultidem/sig-1p");

/** Byte lengths of `sig-1p`. A value of any other length is malformed. */
export const SIG_1P_LENGTHS: {
  readonly secretKey: 32;
  readonly publicKey: 2592;
  readonly signature: 4627;
} = { secretKey: 32, publicKey: 2592, signature: 4627 };

/** Check a tagged value's suite prefix before parsing it. */
const startsWithSuite = (text: unknown, suite: string): boolean =>
  typeof text === "string" && text.startsWith(`${suite}.`);

/**
 * Which signature suite a public key belongs to, or null when it is not a
 * well-formed signing key. A site that must have a software hybrid key (a
 * server's own key) requires `sig-1` with this.
 */
export function sigSuiteOf(
  publicKey: unknown,
): typeof SIG_1 | typeof SIG_1P | null {
  if (startsWithSuite(publicKey, SIG_1P)) {
    return parse(publicKey, SIG_1P, "pub", SIG_1P_LENGTHS.publicKey).ok
      ? SIG_1P
      : null;
  }
  return isSigPublicKeyOf1(publicKey) ? SIG_1 : null;
}

/** A `sig-1` key pair, in the text forms that cross boundaries. */
export interface SigKeyPair {
  suite: typeof SIG_1;
  /** `sig-1.pub.<base64url>`: ML-DSA-87 public key, then P-384 SEC1 uncompressed. */
  publicKey: string;
  /** `sig-1.sec.<base64url>`: ML-DSA-87 seed, then the P-384 scalar. Secret. */
  secretKey: string;
  /** 32 lowercase hex characters naming the public key. */
  keyId: string;
}

const sig1PublicFromSecretBytes = (secret: Uint8Array): Uint8Array => {
  const seed = secret.subarray(0, SIG_1_LENGTHS.mlDsaSeed);
  const scalar = secret.subarray(SIG_1_LENGTHS.mlDsaSeed);
  if (!p384.utils.isValidSecretKey(scalar)) {
    throw new SuiteError(
      "SUITE_MALFORMED",
      "the P-384 half of a sig-1 secret key is not a valid scalar",
    );
  }
  return concat(mlDsaPublic(seed), p384Public(scalar));
};

/** The key ID of a `sig-1` public key: the first 16 bytes of a domain-separated One digest, in hex. */
export function sigKeyId(publicKey: string): string {
  const bytes = mustParse(publicKey, SIG_1, "pub", SIG_1_LENGTHS.publicKey);
  const digest = digestBytes(
    concat(utf8("ultidem/sig-1/key-id"), Uint8Array.of(0), bytes),
  );
  return Array.from(digest.subarray(0, 16), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

/**
 * A new `sig-1` key pair. `secretBytes` (80 bytes: the ML-DSA seed, then a
 * valid P-384 scalar) reproduces a pair, for vectors and for importing a key
 * made elsewhere; leave it out for a fresh one.
 */
export function generateSigKeyPair(secretBytes?: Uint8Array): SigKeyPair {
  const secret =
    secretBytes ??
    concat(randomBytes(SIG_1_LENGTHS.mlDsaSeed), p384.utils.randomSecretKey());
  if (secret.length !== SIG_1_LENGTHS.secretKey) {
    throw new SuiteError(
      "SUITE_MALFORMED",
      `a sig-1 secret key is ${SIG_1_LENGTHS.secretKey} bytes`,
    );
  }
  const publicKey = encode(SIG_1, "pub", sig1PublicFromSecretBytes(secret));
  return {
    suite: SIG_1,
    publicKey,
    secretKey: encode(SIG_1, "sec", secret),
    keyId: sigKeyId(publicKey),
  };
}

/** The public key of a `sig-1` secret key. */
export function sigPublicKey(secretKey: string): string {
  const secret = mustParse(secretKey, SIG_1, "sec", SIG_1_LENGTHS.secretKey);
  try {
    return encode(SIG_1, "pub", sig1PublicFromSecretBytes(secret));
  } finally {
    secret.fill(0);
  }
}

/** Options for {@link signWithSuite}. */
export interface SignOptions {
  /**
   * No fresh randomness in the ML-DSA half, so the same input gives the same
   * signature. For vectors only: hedged signing (the default) is the safer
   * mode against a faulty or observed signer.
   */
  deterministic?: boolean;
}

/**
 * Sign `message` for `purpose`. Returns `sig-1.sig.<base64url>` (4,723 bytes
 * inside); with a software `sig-1p` secret key (tests), `sig-1p.sig.…`.
 */
export function signWithSuite(
  secretKey: string,
  purpose: string,
  message: Uint8Array,
  options: SignOptions = {},
): string {
  const phone = startsWithSuite(secretKey, SIG_1P);
  const secret = phone
    ? mustParse(secretKey, SIG_1P, "sec", SIG_1P_LENGTHS.secretKey)
    : mustParse(secretKey, SIG_1, "sec", SIG_1_LENGTHS.secretKey);
  try {
    const p = purposeBytes(purpose);
    const scalar = secret.subarray(SIG_1_LENGTHS.mlDsaSeed);
    if (!phone && !p384.Point.Fn.isValidNot0(p384.Point.Fn.fromBytes(scalar))) {
      throw new Error("invalid private key");
    }
    const preimage = signingInput(
      phone ? SIG_1P_DOMAIN : SIG_1_DOMAIN,
      p,
      message,
      options.deterministic,
    );
    const mlDsa = mlDsaSign(
      secret.subarray(0, SIG_1_LENGTHS.mlDsaSeed),
      preimage,
      options.deterministic,
    );
    if (phone) return encode(SIG_1P, "sig", mlDsa);
    // ECDSA P-384 over SHA-384(preimage), raw r||s, low-S (one spelling from
    // this signer; a verifier accepts either, see verifyWithSuite).
    const ec = p384.sign(preimage, scalar, {
      prehash: true,
      lowS: true,
      format: "compact",
    });
    return encode(SIG_1, "sig", concat(mlDsa, ec));
  } finally {
    secret.fill(0);
  }
}

/** A `sig-1p` key verifies only a `sig-1p` signature: one ML-DSA-87 check. */
const verifySig1p = (
  publicKey: string,
  purpose: string,
  message: Uint8Array,
  signature: string,
): VerifyResult => {
  const key = parse(publicKey, SIG_1P, "pub", SIG_1P_LENGTHS.publicKey);
  if (!key.ok) return key;
  const sig = parse(signature, SIG_1P, "sig", SIG_1P_LENGTHS.signature);
  if (!sig.ok) return sig;
  try {
    return mlDsaVerify(
      sig.bytes,
      signingInput(SIG_1P_DOMAIN, purposeBytes(purpose), message),
      key.bytes,
    )
      ? { ok: true }
      : { ok: false, reason: "SUITE_SIGNATURE_INVALID" };
  } catch (error) {
    return {
      ok: false,
      reason:
        error instanceof SuiteError ? error.reason : "SUITE_SIGNATURE_INVALID",
    };
  }
};

/**
 * Verify a signature by the key's own suite. For a `sig-1` key both halves
 * are checked, always, and both must pass; a `sig-1p` key (a phone's
 * hardware key) verifies a `sig-1p` signature, and neither suite's signature
 * verifies under the other's key. The signature text is not unique to what it signs (its ECDSA half can
 * be re-spelled): do not use it as a replay or dedupe key. Never throws on hostile input: a value that is not a `sig-1`
 * signature or key is a failure with its reason.
 */
export function verifyWithSuite(
  publicKey: string,
  purpose: string,
  message: Uint8Array,
  signature: string,
): VerifyResult {
  if (startsWithSuite(publicKey, SIG_1P)) {
    return verifySig1p(publicKey, purpose, message, signature);
  }
  const key = parse(publicKey, SIG_1, "pub", SIG_1_LENGTHS.publicKey);
  if (!key.ok) return key;
  const sig = parse(signature, SIG_1, "sig", SIG_1_LENGTHS.signature);
  if (!sig.ok) return sig;
  let preimage: Uint8Array;
  try {
    const p = purposeBytes(purpose);
    if (
      !isP384Point(key.bytes.subarray(SIG_1_LENGTHS.mlDsaPublic)) ||
      !isP384Signature(sig.bytes.subarray(SIG_1_LENGTHS.mlDsaSignature))
    ) {
      return { ok: false, reason: "SUITE_SIGNATURE_INVALID" };
    }
    preimage = signingInput(SIG_1_DOMAIN, p, message);
  } catch {
    return { ok: false, reason: "SUITE_MALFORMED" };
  }
  let mlDsaOk = false;
  let ecOk = false;
  try {
    mlDsaOk = mlDsaVerify(
      sig.bytes.subarray(0, SIG_1_LENGTHS.mlDsaSignature),
      preimage,
      key.bytes.subarray(0, SIG_1_LENGTHS.mlDsaPublic),
    );
  } catch {
    mlDsaOk = false;
  }
  try {
    // lowS: false — any mathematically valid (r, s). Signers in other
    // runtimes (Go, a hardware module) do not all normalize. The price: one
    // signature has a second valid spelling (r, n-s), so a caller must never
    // treat signature text as an identifier (a replay key, a dedupe key).
    // Key those on what was signed.
    ecOk = p384Verify(
      sig.bytes.subarray(SIG_1_LENGTHS.mlDsaSignature),
      preimage,
      key.bytes.subarray(SIG_1_LENGTHS.mlDsaPublic),
    );
  } catch {
    ecOk = false;
  }
  return mlDsaOk && ecOk
    ? { ok: true }
    : { ok: false, reason: "SUITE_SIGNATURE_INVALID" };
}

/** Both scalar ranges, accepting either S spelling. */
function isP384Signature(bytes: Uint8Array): boolean {
  try {
    p384.Signature.fromBytes(bytes, "compact");
    return true;
  } catch {
    return false;
  }
}

/** A well-formed `sig-1` public key. */
function isSigPublicKeyOf1(text: unknown): boolean {
  const parsed = parse(text, SIG_1, "pub", SIG_1_LENGTHS.publicKey);
  return (
    parsed.ok && isP384Point(parsed.bytes.subarray(SIG_1_LENGTHS.mlDsaPublic))
  );
}

/**
 * True when `text` is a well-formed signing public key, of `sig-1` or
 * `sig-1p`: the suite, the kind, the canonical encoding, the length and, for
 * `sig-1`, a P-384 half that is a point on the curve. For schemas and guards:
 * a key that fails this can verify nothing. {@link sigSuiteOf} says which.
 */
export function isSigPublicKey(text: unknown): text is string {
  return sigSuiteOf(text) !== null;
}

/** True when `text` is a well-formed `sig-1` or `sig-1p` signature (not that it verifies). */
export function isSigSignature(text: unknown): text is string {
  if (startsWithSuite(text, SIG_1P))
    return parse(text, SIG_1P, "sig", SIG_1P_LENGTHS.signature).ok;
  const parsed = parse(text, SIG_1, "sig", SIG_1_LENGTHS.signature);
  return (
    parsed.ok &&
    isP384Signature(parsed.bytes.subarray(SIG_1_LENGTHS.mlDsaSignature))
  );
}

/** Internal ledger grammar defers P-384 validation to signature verification. */
export function isLedgerSignature(text: unknown): text is string {
  return startsWithSuite(text, SIG_1P)
    ? parse(text, SIG_1P, "sig", SIG_1P_LENGTHS.signature).ok
    : parse(text, SIG_1, "sig", SIG_1_LENGTHS.signature).ok;
}

/**
 * The purpose of a signature over a text message that names its own use in
 * its first field (`sign-in|…`, `create-id-origin-binding|v1|…`, a canonical
 * JSON with a `type`). The message keeps the job of saying what it is; this
 * purpose keeps such a signature apart from every other use of the key (a
 * gateway write, a token).
 */
export const MESSAGE_PURPOSE = "message";

/** Sign a text message (see {@link MESSAGE_PURPOSE}). Returns `sig-1.sig.<base64url>`. */
export function signMessage(secretKey: string, message: string): string {
  return signWithSuite(secretKey, MESSAGE_PURPOSE, utf8(message));
}

/** Verify what {@link signMessage} made. Never throws on hostile input. */
export function verifyMessage(
  publicKey: string,
  message: string,
  signature: string,
): VerifyResult {
  if (!isUnicodeText(message)) return { ok: false, reason: "SUITE_MALFORMED" };
  return verifyWithSuite(publicKey, MESSAGE_PURPOSE, utf8(message), signature);
}

export { signingInput, SIG_1P_DOMAIN, startsWithSuite };
