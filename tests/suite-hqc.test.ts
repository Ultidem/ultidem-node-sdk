/**
 * HQC-256, the third part of kem-1: the WebAssembly build
 * against the submission's known-answer tests, and the pins that hold the
 * build to its source.
 *
 * tests/vectors/hqc-256-kat10.rsp is the first ten entries (counts 0-9),
 * byte for byte, of KATs/Reference_Implementation/hqc-256/hqc-256_kat.rsp in
 * hqc-submission_2023-04-30.zip (inside pqc-hqc.org/doc/archive_submissions.zip).
 * That whole file has sha256
 *   d769f9f707b861c425fb5dbb5d6ffd6a8f5029e3919aba01ce3ba6864495ee7d
 * and all 100 of its entries were replayed through this .wasm when it was
 * built (2026-12-05); the first ten are kept here. The submission's KAT
 * generator draws its randomness from a SHAKE-256 PRNG (PQClean
 * test/common/hqckatrng.c): seeded with 48 bytes then a domain byte 1.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { shake256 } from "@noble/hashes/sha3.js";
import { afterEach, describe, expect, it } from "vitest";

import { HQC256_WASM_BASE64, HQC256_WASM_SHA256 } from "../src/suite/hqc256-wasm.js";
import { HQC_256_LENGTHS, hqc256Wasm, hqc256WasmBytes, setHqc256Backend } from "../src/suite/hqc256.js";
import {
  SuiteError, SIG_1_LENGTHS, isKemPublicKey, isSigSignature, isKemWrap,
  generateKemKeyPair, unwrapAsRecipient, wrapForRecipient,
} from "../src/suite/index.js";

const here = (path: string): URL => new URL(path, import.meta.url);
const sha256 = (bytes: Uint8Array | string): string =>
  createHash("sha256").update(bytes).digest("hex");
const hex = (bytes: Uint8Array): string =>
  Buffer.from(bytes).toString("hex").toUpperCase();

interface Kat {
  count: number;
  seed: Uint8Array;
  pk: string;
  sk: string;
  ct: string;
  ss: string;
}

const KAT_FILE = readFileSync(here("./vectors/hqc-256-kat10.rsp"));

const kats = (): Kat[] =>
  KAT_FILE.toString("utf8")
    .split(/\n(?=count = )/u)
    .filter((block) => block.startsWith("count = "))
    .map((block) => {
      const field = (name: string): string => {
        const match = new RegExp(`^${name} = ([0-9A-F]+)$`, "mu").exec(block);
        if (!match?.[1]) throw new Error(`no ${name}`);
        return match[1];
      };
      return {
        count: Number(field("count")),
        seed: new Uint8Array(Buffer.from(field("seed"), "hex")),
        pk: field("pk"),
        sk: field("sk"),
        ct: field("ct"),
        ss: field("ss"),
      };
    });

/** The KAT generator's PRNG: SHAKE-256(seed || 0x01), squeezed in order. */
const katRng = (seed: Uint8Array): ((n: number) => Uint8Array) => {
  const xof = shake256.create({});
  xof.update(seed);
  xof.update(Uint8Array.of(1));
  return (n) => xof.xof(n);
};

describe("HQC-256 WebAssembly build", { timeout: 60_000 }, () => {
  it("is the .wasm the build script wrote, pinned by sha256", () => {
    const file = readFileSync(here("../native/hqc-256/hqc256.wasm"));
    expect(sha256(file)).toBe(HQC256_WASM_SHA256);
    expect(sha256(hqc256WasmBytes())).toBe(HQC256_WASM_SHA256);
    expect(Buffer.from(file).toString("base64")).toBe(HQC256_WASM_BASE64);
    expect(HQC256_WASM_SHA256).toBe(
      "ddbaff4febb8b1a33301cfbea26f0c20972d9cd067e89b452cce9973a8a197af",
    );
  });

  it("is built from the vendored PQClean files SHA256SUMS pins (upstream plus the barrier patch)", () => {
    // pqclean-ultidem.patch, applied to the files SHA256SUMS.upstream pins
    // (PQClean 0586a824 as downloaded), gives these; it only adds
    // ULTIDEM_CT_HIDE barriers (native/hqc-256/ultidem_ct.h).
    const patch = readFileSync(here("../native/hqc-256/pqclean-ultidem.patch"), "utf8");
    const added = patch
      .split("\n")
      .filter((line) => line.startsWith("+") && !line.startsWith("+++"));
    expect(added.length).toBeGreaterThan(20);
    expect(added.filter((line) => /ULTIDEM_CT_HIDE|ultidem/u.test(line)).length).toBeGreaterThan(
      added.length * 0.6,
    );
    expect(
      readFileSync(here("../native/hqc-256/SHA256SUMS.upstream"), "utf8").trim().split("\n"),
    ).toHaveLength(readFileSync(here("../native/hqc-256/SHA256SUMS"), "utf8").trim().split("\n").length);
    const sums = readFileSync(here("../native/hqc-256/SHA256SUMS"), "utf8")
      .trim()
      .split("\n");
    expect(sums.length).toBeGreaterThanOrEqual(30);
    for (const line of sums) {
      const [sum, path] = line.split(/\s+/u) as [string, string];
      expect(sha256(readFileSync(here(`../native/hqc-256/${path}`))), path).toBe(sum);
    }
    // The upstream api.h's sizes are the ones kem-1 is built on.
    const api = readFileSync(
      here("../native/hqc-256/pqclean/crypto_kem/hqc-256/clean/api.h"),
      "utf8",
    );
    expect(api).toContain(`SECRETKEYBYTES               ${HQC_256_LENGTHS.secretKey}`);
    expect(api).toContain(`PUBLICKEYBYTES               ${HQC_256_LENGTHS.publicKey}`);
    expect(api).toContain(`CRYPTO_BYTES                        ${HQC_256_LENGTHS.sharedSecret}`);
    expect(api).toContain(`CIPHERTEXTBYTES              ${HQC_256_LENGTHS.cipherText}`);
  });

  it("the KAT file is the first ten entries of the submission's, as committed", () => {
    expect(sha256(KAT_FILE)).toBe(
      "e054eaf7d3b4972504f5e1f7610dab4c6ac690a56ebaf40f617c850c4efb1832",
    );
    expect(kats().map((k) => k.count)).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
  });

  it("reproduces the submission's known-answer tests, counts 0-9", () => {
    const hqc = hqc256Wasm();
    // The seeds themselves come from the generator's master PRNG over 0..47.
    const master = katRng(Uint8Array.from({ length: 48 }, (_, i) => i));
    for (const kat of kats()) {
      expect(hex(master(48)), `seed ${kat.count}`).toBe(hex(kat.seed));
      const rng = katRng(kat.seed);
      const pair = hqc.keypair(rng(HQC_256_LENGTHS.keygenRandom));
      expect(hex(pair.publicKey), `pk ${kat.count}`).toBe(kat.pk);
      expect(hex(pair.secretKey), `sk ${kat.count}`).toBe(kat.sk);
      const sealed = hqc.encapsulate(pair.publicKey, rng(HQC_256_LENGTHS.encapsRandom));
      expect(hex(sealed.cipherText), `ct ${kat.count}`).toBe(kat.ct);
      expect(hex(sealed.sharedSecret), `ss ${kat.count}`).toBe(kat.ss);
      expect(
        hex(hqc.decapsulate(sealed.cipherText, pair.secretKey)),
        `decaps ${kat.count}`,
      ).toBe(kat.ss);
    }
  });

  it("rejects implicitly: a changed ciphertext decapsulates to another secret, without throwing", () => {
    const [kat] = kats();
    if (!kat) throw new Error("no KAT");
    const hqc = hqc256Wasm();
    const ct = new Uint8Array(Buffer.from(kat.ct, "hex"));
    const sk = new Uint8Array(Buffer.from(kat.sk, "hex"));
    ct[100] = (ct[100] ?? 0) ^ 1;
    const ss = hqc.decapsulate(ct, sk);
    expect(ss).toHaveLength(64);
    expect(hex(ss)).not.toBe(kat.ss);
    expect(hex(hqc.decapsulate(ct, sk))).toBe(hex(ss));
  });

  it("refuses inputs of the wrong length", () => {
    const hqc = hqc256Wasm();
    expect(() => hqc.keypair(new Uint8Array(111))).toThrow();
    expect(() => hqc.encapsulate(new Uint8Array(7244), new Uint8Array(48))).toThrow();
    expect(() => hqc.decapsulate(new Uint8Array(14420), new Uint8Array(7317))).toThrow();
  });
});

describe("kem-1 never runs without HQC", { timeout: 60_000 }, () => {
  afterEach(() => setHqc256Backend(null));

  it("rejects malformed public encodings", () => {
    const pair = generateKemKeyPair();
    const key = Buffer.from(pair.publicKey.split(".")[2]!, "base64url");
    key.fill(255, 0, 3);
    expect.soft(isKemPublicKey("kem-1.pub." + key.toString("base64url"))).toBe(false);
    expect.soft(isSigSignature("sig-1.sig." + Buffer.alloc(SIG_1_LENGTHS.signature).toString("base64url"))).toBe(false);
    const wrap = wrapForRecipient(pair.publicKey, "p", new Uint8Array(1));
    const bytes = Buffer.from(wrap.split(".")[2]!, "base64url");
    expect.soft(isKemWrap("kem-1.wrap." + bytes.subarray(0, -2).toString("base64url"), -1)).toBe(false);
  });

  it("refuses malformed HQC outputs and hides backend diagnostics", () => {
    const real = hqc256Wasm();
    const pair = generateKemKeyPair();
    const wrap = wrapForRecipient(pair.publicKey, "p", new Uint8Array(1));
    for (const bad of [new Uint8Array(1), [] as unknown as Uint8Array]) {
      setHqc256Backend({ ...real, decapsulate: () => bad });
      expect(unwrapAsRecipient(pair.secretKey, "p", wrap).ok).toBe(false);
      for (const field of ["publicKey", "secretKey"]) {
        setHqc256Backend({ ...real, keypair: r => ({ ...real.keypair(r), [field]: bad }) });
        expect(() => generateKemKeyPair()).toThrow("kem-1 needs HQC-256");
      }
      for (const field of ["cipherText", "sharedSecret"]) {
        setHqc256Backend({ ...real, encapsulate: (pk, r) => ({ ...real.encapsulate(pk, r), [field]: bad }) });
        expect(() => wrapForRecipient(pair.publicKey, "p", new Uint8Array(1))).toThrow("kem-1 needs HQC-256");
      }
    }
    setHqc256Backend({ ...real, keypair: () => { throw new Error("diagnostic"); } });
    expect(() => generateKemKeyPair()).toThrow(/^kem-1 needs HQC-256$/);
  });

  it("a runtime with no HQC-256 implementation refuses every kem-1 operation as unsupported", () => {
    const pair = generateKemKeyPair();
    const wrap = wrapForRecipient(pair.publicKey, "p", new Uint8Array(32));
    const none = (): never => {
      throw new Error("no HQC here");
    };
    setHqc256Backend({ keypair: none, encapsulate: none, decapsulate: none });
    expect(() => generateKemKeyPair()).toThrow(SuiteError);
    try {
      generateKemKeyPair();
    } catch (error) {
      expect((error as SuiteError).reason).toBe("SUITE_UNSUPPORTED");
    }
    expect(() => wrapForRecipient(pair.publicKey, "p", new Uint8Array(32))).toThrow(
      SuiteError,
    );
    // The backend is reached, fails, and the wrap does not open.
    expect(unwrapAsRecipient(pair.secretKey, "p", wrap).ok).toBe(false);
  });

  it("an installed backend is the one used", () => {
    const real = hqc256Wasm();
    let calls = 0;
    setHqc256Backend({
      keypair: (r) => (calls++, real.keypair(r)),
      encapsulate: (pk, r) => (calls++, real.encapsulate(pk, r)),
      decapsulate: (ct, sk) => (calls++, real.decapsulate(ct, sk)),
    });
    const pair = generateKemKeyPair();
    const wrap = wrapForRecipient(pair.publicKey, "p", new Uint8Array(32));
    expect(unwrapAsRecipient(pair.secretKey, "p", wrap).ok).toBe(true);
    expect(calls).toBeGreaterThanOrEqual(4);
  });
});
