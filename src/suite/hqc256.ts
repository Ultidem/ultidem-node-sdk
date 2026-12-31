/**
 * HQC-256, the code-based third of `kem-1`.
 *
 * The implementation is PQClean's constant-time C (the round-4 submission of
 * 2023-04-30, PQClean commit 0586a824fc0d49df0b6b6e9179d8d15d06d0974f; see
 * native/hqc-256/ultidem_hqc256.h) compiled to WebAssembly and carried in this
 * bundle as bytes (`./hqc256-wasm.js`): nothing is fetched at run time.
 *
 * The C draws no randomness of its own: the caller supplies the 112 bytes a
 * key pair is made from and the 48 an encapsulation uses, in the order
 * PQClean reads them. That is what lets kem-1 keep a short secret and what
 * lets the tests replay the submission's known-answer vectors.
 *
 * A runtime without WebAssembly (Hermes, on the phone) installs another
 * implementation of the same C with {@link setHqc256Backend}; until one is
 * there every kem-1 operation refuses (`SUITE_UNSUPPORTED`) rather than run
 * without HQC.
 */
import { HQC256_WASM_BASE64 } from "./hqc256-wasm.js";

/** Byte lengths of HQC-256 (PQClean api.h). */
export const HQC_256_LENGTHS: {
  readonly publicKey: 7245;
  readonly secretKey: 7317;
  readonly cipherText: 14421;
  readonly sharedSecret: 64;
  readonly keygenRandom: 112;
  readonly encapsRandom: 48;
} = {
  publicKey: 7245,
  secretKey: 7317,
  cipherText: 14421,
  sharedSecret: 64,
  keygenRandom: 112,
  encapsRandom: 48,
};

/**
 * An implementation of HQC-256 over the interface of
 * native/hqc-256/ultidem_hqc256.h. Each call throws on any failure.
 */
export interface Hqc256Backend {
  /** The key pair the 112 bytes stand for (PQClean's expanded secret key, 7,317 bytes). */
  keypair(random112: Uint8Array): {
    publicKey: Uint8Array;
    secretKey: Uint8Array;
  };
  /** Encapsulate to `publicKey` with the 48 bytes given. */
  encapsulate(
    publicKey: Uint8Array,
    random48: Uint8Array,
  ): { cipherText: Uint8Array; sharedSecret: Uint8Array };
  /** The shared secret, or the implicit-rejection value for a bad ciphertext. */
  decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const fromBase64 = (text: string): Uint8Array<ArrayBuffer> => {
  const out = new Uint8Array((text.length / 4) * 3);
  let at = 0;
  for (let i = 0; i < text.length; i += 4) {
    const a = B64.indexOf(text.charAt(i));
    const b = B64.indexOf(text.charAt(i + 1));
    const c = text.charAt(i + 2) === "=" ? 0 : B64.indexOf(text.charAt(i + 2));
    const d = text.charAt(i + 3) === "=" ? 0 : B64.indexOf(text.charAt(i + 3));
    out[at++] = (a << 2) | (b >> 4);
    out[at++] = ((b & 15) << 4) | (c >> 2);
    out[at++] = ((c & 3) << 6) | d;
  }
  const pad = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0;
  return out.subarray(0, out.length - pad);
};

/** The bytes of the embedded .wasm (for its sha256 pin, and for bundlers that want them). */
export function hqc256WasmBytes(): Uint8Array {
  return fromBase64(HQC256_WASM_BASE64);
}

interface WasmExports {
  memory: { buffer: ArrayBuffer };
  io: () => number;
  keypair: () => number;
  enc: () => number;
  dec: () => number;
}

const PK = 0;
const SK = PK + HQC_256_LENGTHS.publicKey;
const CT = SK + HQC_256_LENGTHS.secretKey;
const SS = CT + HQC_256_LENGTHS.cipherText;
const RND = SS + HQC_256_LENGTHS.sharedSecret;
const IO = RND + HQC_256_LENGTHS.keygenRandom;

const exact = (bytes: Uint8Array, length: number, what: string): Uint8Array => {
  if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
    throw new Error(`HQC-256: ${what} is ${length} bytes`);
  }
  return bytes;
};

/**
 * The WebAssembly build. Compiled synchronously on first use: the module is
 * small enough for every engine's synchronous limit, and kem-1 stays a
 * synchronous API.
 */
function wasmBackend(): Hqc256Backend {
  const wasm = (globalThis as { WebAssembly?: typeof WebAssembly }).WebAssembly;
  if (wasm === undefined) {
    throw new Error("HQC-256: this runtime has no WebAssembly and no HQC backend was set");
  }
  const instance = new wasm.Instance(
    new wasm.Module(fromBase64(HQC256_WASM_BASE64)),
    {},
  );
  const x = instance.exports as unknown as WasmExports;
  const base = x.io();
  // The memory never grows (initial = maximum), so the view stays valid.
  const io = new Uint8Array(x.memory.buffer, base, IO);
  const take = (at: number, length: number): Uint8Array =>
    io.slice(at, at + length);
  return {
    keypair(random112) {
      io.set(exact(random112, HQC_256_LENGTHS.keygenRandom, "keygen randomness"), RND);
      const rc = x.keypair();
      io.fill(0, RND, IO);
      if (rc !== 0) throw new Error("HQC-256 keypair failed");
      const pair = {
        publicKey: take(PK, HQC_256_LENGTHS.publicKey),
        secretKey: take(SK, HQC_256_LENGTHS.secretKey),
      };
      io.fill(0, SK, CT);
      return pair;
    },
    encapsulate(publicKey, random48) {
      io.set(exact(publicKey, HQC_256_LENGTHS.publicKey, "a public key"), PK);
      io.set(exact(random48, HQC_256_LENGTHS.encapsRandom, "encapsulation randomness"), RND);
      const rc = x.enc();
      io.fill(0, RND, IO);
      if (rc !== 0) throw new Error("HQC-256 encapsulation failed");
      const out = {
        cipherText: take(CT, HQC_256_LENGTHS.cipherText),
        sharedSecret: take(SS, HQC_256_LENGTHS.sharedSecret),
      };
      io.fill(0, SS, RND);
      return out;
    },
    decapsulate(cipherText, secretKey) {
      io.set(exact(cipherText, HQC_256_LENGTHS.cipherText, "a ciphertext"), CT);
      io.set(exact(secretKey, HQC_256_LENGTHS.secretKey, "a secret key"), SK);
      // PQClean's 0 / -1 (re-encryption check) is not looked at: a rejected
      // ciphertext yields the implicit-rejection secret, and the AEAD tag
      // refuses it like any other wrong key. -2 is a build that read
      // randomness during decapsulation, which is a broken build.
      const rc = x.dec();
      io.fill(0, SK, CT);
      if (rc === -2) throw new Error("HQC-256 decapsulation read randomness");
      const ss = take(SS, HQC_256_LENGTHS.sharedSecret);
      io.fill(0, SS, RND);
      return ss;
    },
  };
}

let backend: Hqc256Backend | null = null;

/**
 * Install the HQC-256 implementation every kem-1 operation uses, in place of
 * the WebAssembly one. The phone sets its native module here, after checking
 * it against a known-answer vector. Pass `null` to return to the default.
 */
export function setHqc256Backend(next: Hqc256Backend | null): void {
  backend = next;
}

/** The implementation in use; the WebAssembly one unless another was set. Throws if there is none. */
export function hqc256(): Hqc256Backend {
  if (backend === null) backend = wasmBackend();
  return backend;
}

/**
 * The WebAssembly implementation itself, whatever {@link setHqc256Backend}
 * installed: for tests that hold another implementation to it.
 */
export function hqc256Wasm(): Hqc256Backend {
  return wasmBackend();
}
