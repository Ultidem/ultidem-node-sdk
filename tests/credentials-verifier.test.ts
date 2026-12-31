import { REFERENCE_ENGINE } from "../src/credentials/CIPHERSUITE.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { G1_COMPRESSED_IDENTITY, MAX_PRESENTATION_BYTES } from "../src/credentials/CIPHERSUITE.js";
import { encodeSubject, toBase64Url } from "../src/credentials/encoding.js";
import { CREDENTIAL_VECTORS } from "../src/credentials/vectors/index.js";
import { createTrustedSchemaResolver } from "../src/credentials/schema.js";
import { VERIFY_PRESENTATION_REASONS, verifySignInPresentation } from "../src/credentials/verifier.js";

const built = createTrustedSchemaResolver(CREDENTIAL_VECTORS.definitions.map((d) => [d.factId, d.definition] as const));
if (!built.ok) throw new Error(`vector resolver invalid: ${built.reason}`);
const resolver = built.resolver;

describe("verifySignInPresentation step 0 (byte ceiling)", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("rejects a string longer than MAX_PRESENTATION_BYTES before TextEncoder runs", async () => {
    // UTF-8 length is never below UTF-16 length, so an over-long string can
    // be rejected without encoding it. The stub proves the early exit: any
    // TextEncoder use for the oversized input would throw.
    class ThrowingTextEncoder {
      public encode(): Uint8Array {
        throw new Error("TextEncoder must not run for an oversized string");
      }
    }
    vi.stubGlobal("TextEncoder", ThrowingTextEncoder);
    const result = await verifySignInPresentation({
      nonceAlreadyConsumed: true,
      presentation: "x".repeat(MAX_PRESENTATION_BYTES + 1),
      request: {},
      origin: "https://rp.example",
      issuerKeys: [],
      resolver,
    });
    expect(result).toEqual({ ok: false, reason: "PRESENTATION_TOO_LARGE" });
  });

  it("still applies the ceiling to the UTF-8 byte length, not the UTF-16 length", async () => {
    // 2 UTF-8 bytes per char: under the ceiling in UTF-16 units, over it in bytes.
    const twoBytesPerChar = "é".repeat(Math.floor(MAX_PRESENTATION_BYTES / 2) + 1);
    expect(twoBytesPerChar.length).toBeLessThanOrEqual(MAX_PRESENTATION_BYTES);
    const result = await verifySignInPresentation({
      nonceAlreadyConsumed: true,
      presentation: twoBytesPerChar,
      request: {},
      origin: "https://rp.example",
      issuerKeys: [],
      resolver,
    });
    expect(result).toEqual({ ok: false, reason: "PRESENTATION_TOO_LARGE" });
  });
});

describe("VERIFY_PRESENTATION_REASONS order", () => {
  it("places ASSURANCE_MISSING directly after EXP_MISSING (step 2)", () => {
    const exp = VERIFY_PRESENTATION_REASONS.indexOf("EXP_MISSING");
    expect(exp).toBeGreaterThan(-1);
    expect(VERIFY_PRESENTATION_REASONS.indexOf("ASSURANCE_MISSING")).toBe(exp + 1);
  });
});

describe("degenerate pseudonym gate (infinity bit)", () => {
  // `nym_secret = 0` (a holder that committed `s = r − 1` outside this SDK)
  // yields the G1 point at infinity: the SAME pseudonym at every origin, so
  // every such holder shares one `sub`. The gate must be the zcash infinity
  // BIT, not equality with the one canonical encoding — a lenient decoder
  // accepts non-canonical spellings of the same point.
  const base = CREDENTIAL_VECTORS.positive.find((v) => v.name === "identity-only") as (typeof CREDENTIAL_VECTORS.positive)[number];

  const encodings: { name: string; bytes: () => Uint8Array }[] = [
    { name: "canonical (0xc0, zeros)", bytes: () => new Uint8Array(G1_COMPRESSED_IDENTITY) },
    {
      name: "compression bit cleared (0x40)",
      bytes: () => {
        const b = new Uint8Array(G1_COMPRESSED_IDENTITY);
        b[0] = 0x40;
        return b;
      },
    },
    {
      name: "infinity flag with non-zero trailing bytes",
      bytes: () => {
        const b = new Uint8Array(G1_COMPRESSED_IDENTITY);
        b[b.length - 1] = 0x01;
        return b;
      },
    },
    {
      name: "infinity flag with the sign bit set (0xe0)",
      bytes: () => {
        const b = new Uint8Array(G1_COMPRESSED_IDENTITY);
        b[0] = 0xe0;
        return b;
      },
    },
  ];

  for (const encoding of encodings) {
    it(`rejects a pseudonym encoded as infinity: ${encoding.name}`, async () => {
      const nym = encoding.bytes();
      const presentation = {
        ...base.presentation,
        sub: encodeSubject(nym),
        proofs: base.presentation.proofs.map((p) => ({ ...p, nym: toBase64Url(nym) })),
      };
      const result = await verifySignInPresentation({
        nonceAlreadyConsumed: true,
        presentation: JSON.stringify(presentation),
        request: base.request,
        origin: base.origin,
        issuerKeys: CREDENTIAL_VECTORS.issuerKeys,
        now: base.now,
        resolver,
      });
      expect(result).toEqual({ ok: false, reason: "MALFORMED_PROOF" });
    });
  }

  it("accepts the untouched pseudonym (the gate is not just rejecting everything)", { timeout: 60_000 }, async () => {
    const result = await verifySignInPresentation({
      nonceAlreadyConsumed: true,
      presentation: JSON.stringify(base.presentation),
      request: base.request,
      origin: base.origin,
      issuerKeys: CREDENTIAL_VECTORS.issuerKeys,
      now: base.now,
      resolver,
    });
    expect(result.ok).toBe(true);
  });
});

describe("single-use nonce (consumeNonce)", { timeout: 60_000 }, () => {
  const base = CREDENTIAL_VECTORS.positive.find((v) => v.name === "identity-only") as (typeof CREDENTIAL_VECTORS.positive)[number];
  const verify = (consumeNonce?: (nonce: string) => Promise<boolean>) =>
    verifySignInPresentation({
      presentation: JSON.stringify(base.presentation),
      request: base.request,
      origin: base.origin,
      issuerKeys: CREDENTIAL_VECTORS.issuerKeys,
      now: base.now,
      resolver,
      ...(consumeNonce ? { consumeNonce } : { nonceAlreadyConsumed: true as const }),
    });

  it("maps an engine import failure to ENGINE_UNAVAILABLE and retries", async () => {
    vi.resetModules();
    const fresh = await import("../src/credentials/verifier.js");
    const { REFERENCE_ENGINE: target } = await import("../src/credentials/CIPHERSUITE.js");
    const run = () => fresh.verifySignInPresentation({
      presentation: base.presentation, request: base.request, origin: base.origin,
      issuerKeys: CREDENTIAL_VECTORS.issuerKeys, now: base.now, resolver, nonceAlreadyConsumed: true,
    });
    try {
      Object.assign(target, { name: "missing-engine" });
      const { loadReferenceEngine } = await import("../src/credentials/engine.js");
      await expect(loadReferenceEngine()).rejects.toMatchObject({ code: "ENGINE_UNAVAILABLE" });
      expect(await run()).toEqual({ ok: false, reason: "ENGINE_UNAVAILABLE" });
    } finally {
      Object.assign(target, { name: REFERENCE_ENGINE.name });
    }
    expect((await run()).ok).toBe(true);
  });

  it("accepts once and rejects the replay with NONCE_REPLAYED", async () => {
    // A real RP store: the nonce is spendable exactly once.
    const unspent = new Set([base.request.nonce]);
    const consumeNonce = async (nonce: string): Promise<boolean> => unspent.delete(nonce);

    expect((await verify(consumeNonce)).ok).toBe(true);
    // Byte-identical resubmission, same clock — valid proofs, spent nonce.
    expect(await verify(consumeNonce)).toEqual({ ok: false, reason: "NONCE_REPLAYED" });
  });

  it("hands the hook the REQUEST's nonce, exactly once", async () => {
    const seen: string[] = [];
    await verify(async (nonce) => {
      seen.push(nonce);
      return true;
    });
    expect(seen).toEqual([base.request.nonce]);
  });

  it("fails closed when the nonce store throws", async () => {
    // A store outage must not become an open replay window.
    const result = await verify(async () => {
      throw new Error("redis is down");
    });
    expect(result).toEqual({ ok: false, reason: "NONCE_REPLAYED" });
  });

  it("spends the nonce before any cryptography, and before it can succeed", async () => {
    // Single-use means one presentation per nonce, not one SUCCESS per nonce:
    // a garbage proof under a live nonce still burns it.
    const unspent = new Set([base.request.nonce]);
    const consumeNonce = async (nonce: string): Promise<boolean> => unspent.delete(nonce);
    const tampered = {
      ...base.presentation,
      proofs: base.presentation.proofs.map((p) => ({ ...p, disclosed: { ...p.disclosed, assurance: 7 } })),
    };
    const first = await verifySignInPresentation({
      presentation: JSON.stringify(tampered),
      request: base.request,
      origin: base.origin,
      issuerKeys: CREDENTIAL_VECTORS.issuerKeys,
      now: base.now,
      resolver,
      consumeNonce,
    });
    expect(first).toEqual({ ok: false, reason: "INVALID_PROOF" });
    expect(await verify(consumeNonce)).toEqual({ ok: false, reason: "NONCE_REPLAYED" });
  });

  it("still verifies when the RP spends the nonce itself (hook omitted)", async () => {
    expect((await verify()).ok).toBe(true);
  });

  it("places NONCE_REPLAYED directly after TIMESTAMP_OUT_OF_WINDOW (step 1)", () => {
    const ts = VERIFY_PRESENTATION_REASONS.indexOf("TIMESTAMP_OUT_OF_WINDOW");
    expect(ts).toBeGreaterThan(-1);
    expect(VERIFY_PRESENTATION_REASONS.indexOf("NONCE_REPLAYED")).toBe(ts + 1);
  });
});

it("rejects an unknown first key before initializing the reference engine", async () => {
  const engines = await import("../src/credentials/engine.js");
  const load = vi.spyOn(engines, "getDefaultEngine");
  try {
    const { presentation, request, origin, now } = CREDENTIAL_VECTORS.positive[0]!;
    expect(await verifySignInPresentation({
      presentation, request, origin, now, issuerKeys: [], resolver, nonceAlreadyConsumed: true,
    })).toEqual({ ok: false, reason: "UNKNOWN_ISSUER_KEY" });
    expect(load).not.toHaveBeenCalled();
  } finally {
    load.mockRestore();
  }
});
