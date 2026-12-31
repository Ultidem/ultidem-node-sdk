import { CIPHERSUITE_ID, G2_POINT_BYTES, PSEUDONYM_DST, SIGNER_NYM_ENTROPY } from "../src/credentials/wire.js";
/**
 * The issuer-key document a relying party fetches from an issuer.
 *
 * These keys decide which credentials a verifier will believe, so the parser
 * is all-or-nothing: one bad key refuses the document. Each refusal is pinned
 * along with the transport behavior.
 */
import { describe, expect, it, vi } from "vitest";

import {
  CREDENTIAL_ISSUER_DISCOVERY_PATH,
  IDENTITY_CREDENTIAL_TYPE,
  PRESENTATION_VERSION,
  fetchCredentialIssuerKeys,
  parseDiscoveryDocument,
  parseIssuerKeyRecord,
} from "../src/credentials/index.js";

const FACT = "a".repeat(256);
const publicKey = Buffer.alloc(G2_POINT_BYTES, 7).toString("base64url");
const key = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  kid: "k1",
  issuer: "https://issuer.example",
  facts: [IDENTITY_CREDENTIAL_TYPE, FACT],
  publicKey,
  notBefore: 1_700_000_000,
  notAfter: 1_800_000_000,
  ...over,
});
const doc = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  v: PRESENTATION_VERSION,
  ciphersuite: CIPHERSUITE_ID,
  signerNymEntropy: SIGNER_NYM_ENTROPY.toString(),
  pseudonymDst: PSEUDONYM_DST,
  keys: [key()],
  ...over,
});

describe("parseDiscoveryDocument", () => {
  it("reads a well-formed document, keeping only the fields it knows", () => {
    const parsed = parseDiscoveryDocument(doc({ extra: "ignored", keys: [key({ extra: 1 }), key({ kid: "k2" })] }));
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.document.keys.map((k) => k.kid)).toEqual(["k1", "k2"]);
    expect(Object.keys(parsed.document).sort()).toEqual(["ciphersuite", "keys", "pseudonymDst", "signerNymEntropy", "v"]);
    expect(parsed.document.keys[0]).toEqual(key());
  });

  it("accepts a document with no keys: an issuer that issues nothing is not malformed", () => {
    expect(parseDiscoveryDocument(doc({ keys: [] }))).toMatchObject({ ok: true, document: { keys: [] } });
  });

  it.each([
    ["null", null, "DISCOVERY_MALFORMED"],
    ["an array", [doc()], "DISCOVERY_MALFORMED"],
    ["a string", JSON.stringify(doc()), "DISCOVERY_MALFORMED"],
    ["another version", doc({ v: PRESENTATION_VERSION + 1 }), "DISCOVERY_UNSUPPORTED_VERSION"],
    ["the version as a string", doc({ v: String(PRESENTATION_VERSION) }), "DISCOVERY_UNSUPPORTED_VERSION"],
    ["another ciphersuite", doc({ ciphersuite: "BLS12-381-SHAKE-256" }), "DISCOVERY_CIPHERSUITE_MISMATCH"],
    ["another signer entropy", doc({ signerNymEntropy: "2" }), "DISCOVERY_SIGNER_ENTROPY_MISMATCH"],
    ["the entropy as a number", doc({ signerNymEntropy: 1 }), "DISCOVERY_SIGNER_ENTROPY_MISMATCH"],
    ["another pseudonym domain", doc({ pseudonymDst: "OTHER-NYM-V1" }), "DISCOVERY_PSEUDONYM_DST_MISMATCH"],
    ["keys missing", doc({ keys: undefined }), "DISCOVERY_MALFORMED"],
    ["keys as an object", doc({ keys: { k1: key() } }), "DISCOVERY_MALFORMED"],
    ["one bad key among good ones", doc({ keys: [key(), key({ kid: "k2", publicKey: "AAAA" })] }), "DISCOVERY_KEY_INVALID"],
    ["the same kid twice", doc({ keys: [key(), key()] }), "DISCOVERY_DUPLICATE_KID"],
  ] as const)("refuses %s", (_name, input, reason) => {
    expect(parseDiscoveryDocument(input)).toEqual({ ok: false, reason });
  });
});

describe("parseIssuerKeyRecord", () => {
  it.each([
    ["not an object", "k1"],
    ["an array", [key()]],
    ["no kid", key({ kid: undefined })],
    ["an empty kid", key({ kid: "" })],
    ["a kid past 128 characters", key({ kid: "k".repeat(129) })],
    ["a numeric kid", key({ kid: 1 })],
    ["no issuer", key({ issuer: "" })],
    ["an issuer past 128 characters", key({ issuer: `https://${"a".repeat(130)}` })],
    ["no facts", key({ facts: [] })],
    ["facts as a string", key({ facts: FACT })],
    ["a fact that is not an id", key({ facts: ["age_over_18"] })],
    ["a fact that is not a string", key({ facts: [1] })],
    ["the same fact twice", key({ facts: [FACT, FACT] })],
    ["a key that is not base64url", key({ publicKey: "not base64url!" })],
    ["a key of the wrong size", key({ publicKey: Buffer.alloc(G2_POINT_BYTES - 1).toString("base64url") })],
    ["a key that is not a string", key({ publicKey: 7 })],
    ["a fractional start", key({ notBefore: 1.5 })],
    ["dates as strings", key({ notBefore: "1700000000", notAfter: "1800000000" })],
    ["a window that ends when it begins", key({ notBefore: 5, notAfter: 5 })],
    ["a window that ends before it begins", key({ notBefore: 6, notAfter: 5 })],
    ["an end past safe integers", key({ notAfter: Number.MAX_SAFE_INTEGER + 2 })],
  ] as const)("refuses %s", (_name, input) => {
    expect(parseIssuerKeyRecord(input)).toBeNull();
  });

  it("accepts a kid and an issuer of exactly 128 characters", () => {
    expect(parseIssuerKeyRecord(key({ kid: "k".repeat(128), issuer: "i".repeat(128) }))).not.toBeNull();
  });
});

describe("fetchCredentialIssuerKeys", () => {
  const respond = (body: unknown, status = 200): typeof fetch =>
    (async () => new Response(typeof body === "string" ? body : JSON.stringify(body), { status })) as typeof fetch;

  it("asks the issuer's well-known path, whatever slashes the issuer ends in", async () => {
    const asked: string[] = [];
    const fetchImpl = (async (url: string) => {
      asked.push(url);
      return new Response(JSON.stringify(doc()));
    }) as unknown as typeof fetch;
    for (const issuer of ["https://issuer.example", "https://issuer.example/", "https://issuer.example///"]) {
      const document = await fetchCredentialIssuerKeys({ issuer, fetchImpl });
      expect(document.keys).toHaveLength(1);
    }
    expect(new Set(asked)).toEqual(new Set([`https://issuer.example${CREDENTIAL_ISSUER_DISCOVERY_PATH}`]));
  });

  it("throws rather than return keys from an error page, an invalid document, or something that is not JSON", async () => {
    await expect(fetchCredentialIssuerKeys({ issuer: "https://i.example", fetchImpl: respond(doc(), 503) })).rejects.toThrow(/HTTP 503/u);
    await expect(fetchCredentialIssuerKeys({ issuer: "https://i.example", fetchImpl: respond(doc(), 404) })).rejects.toThrow(/HTTP 404/u);
    await expect(
      fetchCredentialIssuerKeys({ issuer: "https://i.example", fetchImpl: respond(doc({ keys: [key(), key()] })) }),
    ).rejects.toThrow(/DISCOVERY_DUPLICATE_KID/u);
    await expect(fetchCredentialIssuerKeys({ issuer: "https://i.example", fetchImpl: respond("<html>") })).rejects.toThrow();
  });

  it("gives up on an issuer that does not answer", async () => {
    const never = ((_url: string, init?: RequestInit) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      })) as unknown as typeof fetch;
    vi.useFakeTimers();
    try {
      const failed = expect(fetchCredentialIssuerKeys({ issuer: "https://i.example", fetchImpl: never, timeoutMs: 20 })).rejects.toThrow(/aborted/u);
      await vi.advanceTimersByTimeAsync(20);
      await failed;
    } finally {
      vi.useRealTimers();
    }
  });
});
