import { gcm } from "@noble/ciphers/aes.js";
import { p384 } from "@noble/curves/nist.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha512 as nobleSha512 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";

import { acceleratedBytes } from "./accelerator.js";
import {
  p384Public,
  ecdhX,
  mlKemPublic,
  mlKemEncapsulate,
  mlKemDecapsulate,
  validMlKemModulus,
} from "./primitives.js";
import { hkdfSha512 } from "./hash.js";
import {
  utf8,
  concat,
  encode,
  parse,
  mustParse,
  purposeBytes,
  isP384Point,
  KEM_1,
  SuiteError,
  type SuiteFailure,
} from "./core.js";
import { HQC_256_LENGTHS, hqc256, type Hqc256Backend } from "./hqc256.js";
import { sha512 } from "./sha512.js";

/**
 * Byte lengths of `kem-1`. A secret key is the ML-KEM seed, the 112 bytes the
 * HQC key pair is made from, then the P-384 scalar; a public key the three
 * public keys in that order; a wrap the ML-KEM and HQC ciphertexts, the
 * ephemeral P-384 key, the nonce, then the AES-256-GCM ciphertext and tag.
 */
export const KEM_1_LENGTHS: {
  readonly mlKemSeed: 64;
  readonly hqcSeed: 112;
  readonly ecSecret: 48;
  readonly secretKey: 224;
  readonly mlKemPublic: 1568;
  readonly hqcPublic: 7245;
  readonly ecPublic: 97;
  readonly publicKey: 8910;
  readonly mlKemCiphertext: 1568;
  readonly hqcCiphertext: 14421;
  readonly hqcEntropy: 48;
  readonly nonce: 12;
  readonly tag: 16;
  /** Everything in a wrap but the sealed payload: 16,114 bytes. */
  readonly wrapOverhead: 16114;
  readonly contentKey: 32;
} = {
  mlKemSeed: 64,
  hqcSeed: 112,
  ecSecret: 48,
  secretKey: 224,
  mlKemPublic: 1568,
  hqcPublic: 7245,
  ecPublic: 97,
  publicKey: 8910,
  mlKemCiphertext: 1568,
  hqcCiphertext: 14421,
  hqcEntropy: 48,
  nonce: 12,
  tag: 16,
  wrapOverhead: 16114,
  contentKey: 32,
};

const KEM_1_DOMAIN = utf8("ultidem/kem-1");

/** Offsets in the three byte strings of kem-1. */
const K = {
  secretHqc: KEM_1_LENGTHS.mlKemSeed,
  secretEc: KEM_1_LENGTHS.mlKemSeed + KEM_1_LENGTHS.hqcSeed,
  publicHqc: KEM_1_LENGTHS.mlKemPublic,
  publicEc: KEM_1_LENGTHS.mlKemPublic + KEM_1_LENGTHS.hqcPublic,
  wrapHqc: KEM_1_LENGTHS.mlKemCiphertext,
  wrapEc: KEM_1_LENGTHS.mlKemCiphertext + KEM_1_LENGTHS.hqcCiphertext,
  wrapNonce:
    KEM_1_LENGTHS.mlKemCiphertext +
    KEM_1_LENGTHS.hqcCiphertext +
    KEM_1_LENGTHS.ecPublic,
  wrapSealed:
    KEM_1_LENGTHS.mlKemCiphertext +
    KEM_1_LENGTHS.hqcCiphertext +
    KEM_1_LENGTHS.ecPublic +
    KEM_1_LENGTHS.nonce,
} as const;

/** A `kem-1` key pair: who a secret can be wrapped to. */
export interface KemKeyPair {
  suite: typeof KEM_1;
  /** `kem-1.pub.<base64url>`: ML-KEM-1024 encapsulation key, HQC-256 public key, then P-384 SEC1 uncompressed. */
  publicKey: string;
  /** `kem-1.sec.<base64url>`: ML-KEM-1024 seed (d || z), the HQC-256 key-pair randomness, then the P-384 scalar. Secret. */
  secretKey: string;
}

function hqcBytes(value: Uint8Array, length: number): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== length)
    throw new TypeError();
  return value;
}

const orRefuse = <T>(run: () => T): T => {
  try {
    return run();
  } catch {
    throw new SuiteError("SUITE_UNSUPPORTED", "kem-1 needs HQC-256");
  }
};

/**
 * The HQC-256 implementation, or a refusal: kem-1 never runs without its HQC
 * part, and an implementation that fails is refused as unsupported.
 */
const hqc = (): Hqc256Backend => {
  const backend = orRefuse(hqc256);
  return {
    keypair: (random) =>
      orRefuse(() => {
        const pair = backend.keypair(random);
        return {
          publicKey: hqcBytes(pair.publicKey, HQC_256_LENGTHS.publicKey),
          secretKey: hqcBytes(pair.secretKey, HQC_256_LENGTHS.secretKey),
        };
      }),
    encapsulate: (publicKey, random) =>
      orRefuse(() => {
        const sealed = backend.encapsulate(publicKey, random);
        return {
          cipherText: hqcBytes(sealed.cipherText, HQC_256_LENGTHS.cipherText),
          sharedSecret: hqcBytes(
            sealed.sharedSecret,
            HQC_256_LENGTHS.sharedSecret,
          ),
        };
      }),
    decapsulate: (cipherText, secretKey) =>
      orRefuse(() =>
        hqcBytes(
          backend.decapsulate(cipherText, secretKey),
          HQC_256_LENGTHS.sharedSecret,
        ),
      ),
  };
};

/**
 * The HQC-256 public key is its 40-byte seed then the syndrome s, a vector of
 * n = 57,637 bits in 7,205 bytes: the three high bits of the last byte are
 * always clear in a key HQC made. Anything else is not a key.
 */
const isHqcPublic = (bytes: Uint8Array): boolean =>
  bytes.length === KEM_1_LENGTHS.hqcPublic &&
  ((bytes[KEM_1_LENGTHS.hqcPublic - 1] ?? 0xff) & 0xe0) === 0;

const kem1KeysFromSecretBytes = (
  secret: Uint8Array,
): { publicKey: Uint8Array; hqcSecret: Uint8Array } => {
  const scalar = secret.subarray(K.secretEc);
  if (!p384.utils.isValidSecretKey(scalar)) {
    throw new SuiteError(
      "SUITE_MALFORMED",
      "the P-384 part of a kem-1 secret key is not a valid scalar",
    );
  }
  const hqcPair = hqc().keypair(secret.subarray(K.secretHqc, K.secretEc));
  return {
    publicKey: concat(
      mlKemPublic(secret.subarray(0, K.secretHqc)),
      hqcPair.publicKey,
      p384Public(scalar),
    ),
    hqcSecret: hqcPair.secretKey,
  };
};

function kemPublicText(secret: Uint8Array): string {
  const pair = kem1KeysFromSecretBytes(secret);
  pair.hqcSecret.fill(0);
  return encode(KEM_1, "pub", pair.publicKey);
}

/**
 * A new `kem-1` key pair. `secretBytes` (224 bytes: the ML-KEM seed, the 112
 * bytes the HQC key pair is made from, then a valid P-384 scalar) reproduces
 * a pair; leave it out for a fresh one.
 */
export function generateKemKeyPair(secretBytes?: Uint8Array): KemKeyPair {
  const secret =
    secretBytes ??
    concat(
      randomBytes(KEM_1_LENGTHS.mlKemSeed),
      randomBytes(KEM_1_LENGTHS.hqcSeed),
      p384.utils.randomSecretKey(),
    );
  if (secret.length !== KEM_1_LENGTHS.secretKey) {
    throw new SuiteError(
      "SUITE_MALFORMED",
      `a kem-1 secret key is ${KEM_1_LENGTHS.secretKey} bytes`,
    );
  }
  return {
    suite: KEM_1,
    publicKey: kemPublicText(secret),
    secretKey: encode(KEM_1, "sec", secret),
  };
}

/** The public key of a `kem-1` secret key. */
export function kemPublicKey(secretKey: string): string {
  const secret = mustParse(secretKey, KEM_1, "sec", KEM_1_LENGTHS.secretKey);
  try {
    return kemPublicText(secret);
  } finally {
    secret.fill(0);
  }
}

/**
 * The content key both sides derive. The input key material is the three
 * shared secrets (ML-KEM 32 bytes, HQC 64, the ECDH x coordinate 48); the
 * salt binds all three ciphertexts (the ephemeral P-384 key is that one's)
 * and the recipient's whole public key, which holds all three public keys,
 * so no shared secret can be reused against a different exchange; the info
 * binds the suite and the purpose. The key is as strong as the strongest of
 * the three.
 */
const kem1ContentKey = (
  mlKemShared: Uint8Array,
  hqcShared: Uint8Array,
  ecShared: Uint8Array,
  mlKemCiphertext: Uint8Array,
  hqcCiphertext: Uint8Array,
  ephemeralPublic: Uint8Array,
  recipientPublic: Uint8Array,
  info: Uint8Array,
  useBackend = true,
): Uint8Array => {
  const ikm = concat(mlKemShared, hqcShared, ecShared);
  try {
    const transcript = concat(
      mlKemCiphertext,
      hqcCiphertext,
      ephemeralPublic,
      recipientPublic,
    );
    return useBackend
      ? hkdfSha512(ikm, sha512(transcript), info, KEM_1_LENGTHS.contentKey)
      : hkdf(
          nobleSha512,
          ikm,
          nobleSha512(transcript),
          info,
          KEM_1_LENGTHS.contentKey,
        );
  } finally {
    ikm.fill(0);
    mlKemShared.fill(0);
    hqcShared.fill(0);
    ecShared.fill(0);
  }
};

const kem1Info = (purpose: string): Uint8Array => {
  const p = purposeBytes(purpose);
  return concat(KEM_1_DOMAIN, Uint8Array.of(0, p.length), p);
};

/** Fixed randomness for {@link wrapForRecipient}. For test vectors only. */
export interface WrapTestEntropy {
  /** 32 bytes: ML-KEM's encapsulation randomness. */
  mlKem: Uint8Array;
  /** 48 bytes: HQC's encapsulation randomness (m, then the salt). */
  hqc: Uint8Array;
  /** 48 bytes: the ephemeral P-384 scalar. */
  ephemeral: Uint8Array;
  /** 12 bytes: the AES-GCM nonce. */
  nonce: Uint8Array;
}

/**
 * Seal `plaintext` so only the holder of `publicKey`'s secret key can open it.
 * Returns `kem-1.wrap.<base64url>`: the ML-KEM ciphertext (1,568 bytes), the
 * HQC ciphertext (14,421), the ephemeral P-384 public key (97), the nonce
 * (12), then the AES-256-GCM ciphertext and tag: 16,114 bytes plus the
 * plaintext.
 * @param testEntropy Fixed randomness for test vectors only. Omit in production.
 */
export function wrapForRecipient(
  publicKey: string,
  purpose: string,
  plaintext: Uint8Array,
  testEntropy?: WrapTestEntropy,
): string {
  const recipient = mustParse(publicKey, KEM_1, "pub", KEM_1_LENGTHS.publicKey);
  if (!isKemPublicBytes(recipient))
    throw new SuiteError("SUITE_MALFORMED", "not a kem-1 public key");
  const info = kem1Info(purpose);
  const mlKey = recipient.subarray(0, K.publicHqc);
  const { cipherText, sharedSecret } = testEntropy
    ? ml_kem1024.encapsulate(mlKey, testEntropy.mlKem)
    : mlKemEncapsulate(mlKey);
  const hqcSealed = hqc().encapsulate(
    recipient.subarray(K.publicHqc, K.publicEc),
    testEntropy?.hqc ?? randomBytes(KEM_1_LENGTHS.hqcEntropy),
  );
  const ephemeral = testEntropy?.ephemeral ?? p384.utils.randomSecretKey();
  const ephemeralPublic = testEntropy
    ? p384.getPublicKey(ephemeral, false)
    : p384Public(ephemeral);
  const key = kem1ContentKey(
    sharedSecret,
    hqcSealed.sharedSecret,
    ecdhX(ephemeral, recipient.subarray(K.publicEc), !testEntropy),
    cipherText,
    hqcSealed.cipherText,
    ephemeralPublic,
    recipient,
    info,
    !testEntropy,
  );
  const nonce = testEntropy?.nonce ?? randomBytes(KEM_1_LENGTHS.nonce);
  let sealed: Uint8Array;
  try {
    const result = testEntropy
      ? undefined
      : acceleratedBytes(plaintext.length + 16, (a) =>
          a.aesSeal?.(key, nonce, info, plaintext),
        );
    sealed = result ?? gcm(key, nonce, info).encrypt(plaintext);
  } finally {
    key.fill(0);
    if (!testEntropy) ephemeral.fill(0);
  }
  return encode(
    KEM_1,
    "wrap",
    concat(cipherText, hqcSealed.cipherText, ephemeralPublic, nonce, sealed),
  );
}

/** The result of {@link unwrapAsRecipient}. */
export type UnwrapResult =
  { ok: true; plaintext: Uint8Array } | { ok: false; reason: SuiteFailure };

/**
 * Open what {@link wrapForRecipient} sealed. Never throws on a hostile wrap:
 * anything that does not open is a failure with its reason. A wrong secret
 * key and a tampered wrap are the same failure, on purpose. A runtime with no
 * HQC-256 implementation is `SUITE_UNSUPPORTED`.
 */
export function unwrapAsRecipient(
  secretKey: string,
  purpose: string,
  wrapped: string,
): UnwrapResult {
  const secret = mustParse(secretKey, KEM_1, "sec", KEM_1_LENGTHS.secretKey);
  try {
    return openWrap(secret, purpose, wrapped);
  } finally {
    secret.fill(0);
  }
}

function openWrap(
  secret: Uint8Array,
  purpose: string,
  wrapped: string,
): UnwrapResult {
  const parsed = parse(wrapped, KEM_1, "wrap");
  if (!parsed.ok) return parsed;
  if (parsed.bytes.length < KEM_1_LENGTHS.wrapOverhead)
    return { ok: false, reason: "SUITE_MALFORMED" };
  let backend: Hqc256Backend;
  try {
    backend = hqc();
  } catch {
    return { ok: false, reason: "SUITE_UNSUPPORTED" };
  }
  const bytes = parsed.bytes;
  const cipherText = bytes.subarray(0, K.wrapHqc);
  const hqcCipherText = bytes.subarray(K.wrapHqc, K.wrapEc);
  const ephemeralPublic = bytes.subarray(K.wrapEc, K.wrapNonce);
  const nonce = bytes.subarray(K.wrapNonce, K.wrapSealed);
  let hqcSecret: Uint8Array | undefined;
  let key: Uint8Array | undefined;
  try {
    const info = kem1Info(purpose);
    if (!isP384Point(ephemeralPublic))
      return { ok: false, reason: "SUITE_UNWRAP_FAILED" };
    const own = kem1KeysFromSecretBytes(secret);
    hqcSecret = own.hqcSecret;
    key = kem1ContentKey(
      mlKemDecapsulate(secret.subarray(0, K.secretHqc), cipherText),
      backend.decapsulate(hqcCipherText, own.hqcSecret),
      ecdhX(secret.subarray(K.secretEc), ephemeralPublic),
      cipherText,
      hqcCipherText,
      ephemeralPublic,
      own.publicKey,
      info,
    );
    const sealed = bytes.subarray(K.wrapSealed);
    const contentKey = key;
    const plaintext =
      acceleratedBytes(sealed.length - 16, (a) =>
        a.aesOpen?.(contentKey, nonce, info, sealed),
      ) ?? gcm(contentKey, nonce, info).decrypt(sealed);
    return { ok: true, plaintext };
  } catch {
    return { ok: false, reason: "SUITE_UNWRAP_FAILED" };
  } finally {
    key?.fill(0);
    hqcSecret?.fill(0);
  }
}

/**
 * True when `text` is a well-formed `kem-1` public key:
 * all three parts, an HQC part whose unused high bits are clear and a P-384
 * part on the curve. A two-part key (no HQC) is not one.
 */
export function isKemPublicKey(text: unknown): text is string {
  const parsed = parse(text, KEM_1, "pub", KEM_1_LENGTHS.publicKey);
  return (
    parsed.ok &&
    isKemPublicBytes(parsed.bytes) &&
    validMlKemModulus(parsed.bytes)
  );
}

function isKemPublicBytes(bytes: Uint8Array): boolean {
  return (
    isHqcPublic(bytes.subarray(K.publicHqc, K.publicEc)) &&
    isP384Point(bytes.subarray(K.publicEc))
  );
}

/**
 * True when `text` is a well-formed `kem-1` wrap (not that it opens): all
 * three ciphertexts, a P-384 point, a nonce, and at least a tag. With
 * `plaintextLength`, the wrap must be exactly the size a wrap of that many
 * bytes is (16,114 more): what a device that cannot open a wrap (it is for
 * another device) can still check before it publishes it.
 */
export function isKemWrap(
  text: unknown,
  plaintextLength?: number,
): text is string {
  if (
    plaintextLength !== undefined &&
    (!Number.isSafeInteger(plaintextLength) || plaintextLength < 0)
  )
    return false;
  const parsed = parse(text, KEM_1, "wrap");
  if (!parsed.ok) return false;
  const length = parsed.bytes.length;
  if (
    plaintextLength === undefined
      ? length < KEM_1_LENGTHS.wrapOverhead
      : length !== KEM_1_LENGTHS.wrapOverhead + plaintextLength
  )
    return false;
  return isP384Point(parsed.bytes.subarray(K.wrapEc, K.wrapNonce));
}
