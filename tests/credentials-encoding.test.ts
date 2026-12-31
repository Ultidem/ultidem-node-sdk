import { describe, expect, it } from "vitest";
import {
  canonicalJson,
  canonicalOrigin,
  computePresentationHeader,
  computeRequestHash,
  credentialHeader,
  dayNumber,
  decodeSubject,
  encodeMessage,
  encodeSubject,
  fromBase64Url,
  isOnExpGrid,
  monthNumber,
  monthNumberEnd,
  pseudonymContext,
  scalarFromHex,
  scalarToHex,
  snapExp,
  toBase64Url,
} from "../src/credentials/encoding.js";
import { encodeCredentialMessages, completeIssuedMessages } from "../src/credentials/layout.js";
import { CREDENTIAL_REGISTRY, IDENTITY_CREDENTIAL_TYPE } from "../src/credentials/registry.js";
import { definitionLayout, parseFactDefinition } from "../src/credentials/definition.js";
import type { FactDefinition } from "../src/credentials/definition.js";
import { schemaFromDefinition, schemaFromEntry } from "../src/credentials/schema.js";
import { createHash } from "node:crypto";

const utc = (iso: string): number => Date.parse(iso) / 1000;

const define = (input: Record<string, unknown>): FactDefinition => {
  const parsed = parseFactDefinition(input);
  if (!parsed.ok) throw new Error(`bad fixture: ${parsed.reason}`);
  return parsed.definition;
};

/** An `f1` value fact and an `f4` predicate family, standing in for the
 *  `attr:email` and `age` types turned into definitions. */
const emailDefinition = define({
  v: 1,
  name: "email",
  shape: "f1",
  values: [{ name: "email", encoding: "utf8", disclosure: "request", kind: "value" }],
  expGrid: "month-end-next",
  validityDays: 30,
  consent: { label: "Verified email address", description: "An email address you have proven you control." },
});

const ageDefinition = define({
  v: 1,
  name: "age",
  shape: "f4",
  values: (["over_13", "over_16", "over_18", "over_21"] as const).map((name) => ({
    name,
    encoding: "u64",
    disclosure: "request",
    kind: "predicate",
  })),
  expGrid: "year-end-plus-5",
  validityDays: 1825,
  consent: { label: "Age", description: "Confirms you are older than a threshold." },
});

const emailSchema = schemaFromDefinition("bafkreiemail", emailDefinition);
const ageSchema = schemaFromDefinition("bafkreiage", ageDefinition);

/** The One digest from node:crypto: SHA-512, then SHA3-512, over the same bytes. */
const oneDigest = (input: string | Uint8Array): Buffer =>
  Buffer.concat([createHash("sha512").update(input).digest(), createHash("sha3-512").update(input).digest()]);

describe("encodings", () => {
  it("utf8 messages are the raw bytes; integers are 8-byte big-endian", () => {
    const layout = definitionLayout(emailDefinition);
    const email = layout[0]!;
    expect(Array.from(encodeMessage(email, "a@b"))).toEqual([0x61, 0x40, 0x62]);
    const exp = layout[3]!;
    expect(Array.from(encodeMessage(exp, 0x0102030405))).toEqual([0, 0, 0, 1, 2, 3, 4, 5]);
    expect(() => encodeMessage(exp, -1)).toThrow();
    expect(() => encodeMessage(exp, "1")).toThrow();
  });

  it("day and month numbers", () => {
    expect(dayNumber(0)).toBe(0);
    expect(dayNumber(utc("2026-08-22T22:40:00Z"))).toBe(20687);
    expect(monthNumber(utc("2026-08-22T22:40:00Z"))).toBe(679);
    expect(monthNumber(0)).toBe(0);
    expect(monthNumberEnd(679)).toBe(utc("2026-09-01T00:00:00Z"));
    expect(monthNumberEnd(11)).toBe(utc("1971-01-01T00:00:00Z"));
  });

  it("base64url round-trips and is strict", () => {
    const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
    const text = toBase64Url(bytes);
    expect(text).toBe(Buffer.from(bytes).toString("base64url"));
    expect(fromBase64Url(text)).toEqual(bytes);
    expect(fromBase64Url(`${text}=`)).toBeNull();
    expect(fromBase64Url("AB+/")).toBeNull();
    expect(fromBase64Url("A")).toBeNull();
    // Non-canonical trailing bits are rejected.
    expect(fromBase64Url("AA")).toEqual(new Uint8Array([0]));
    expect(fromBase64Url("AB")).toBeNull();
    for (let n = 0; n < 70; n += 1) {
      const b = new Uint8Array(n).map((_, i) => (i * 37) & 0xff);
      expect(fromBase64Url(toBase64Url(b))).toEqual(b);
    }
  });

  it("scalars as 64-char hex", () => {
    expect(scalarToHex(1n)).toBe(`${"0".repeat(63)}1`);
    expect(scalarFromHex(scalarToHex(123456789n))).toBe(123456789n);
    expect(scalarFromHex("0x01")).toBeNull();
    expect(scalarFromHex("1".repeat(63))).toBeNull();
  });

  it("sub is nym_ + base64url of 48 bytes", () => {
    const nym = new Uint8Array(48).map((_, i) => i);
    const sub = encodeSubject(nym);
    expect(sub.startsWith("nym_")).toBe(true);
    expect(decodeSubject(sub)).toEqual(nym);
    expect(decodeSubject("sub_abc")).toBeNull();
    expect(decodeSubject(`nym_${toBase64Url(new Uint8Array(47))}`)).toBeNull();
    expect(() => encodeSubject(new Uint8Array(47))).toThrow();
  });

  it("pseudonym context is DST || 0x00 || origin", () => {
    const ctx = pseudonymContext("https://rp.example");
    expect(Buffer.from(ctx).toString("latin1")).toBe("ULTIDEM-NYM-V1\u0000https://rp.example");
  });
});

describe("canonical origin", () => {
  it("matches the IdP's redirect-URI origin rule", () => {
    expect(canonicalOrigin("https://RP.Example/path?q=1#f")).toBe("https://rp.example");
    expect(canonicalOrigin("https://rp.example:443")).toBe("https://rp.example");
    expect(canonicalOrigin("https://rp.example:8443")).toBe("https://rp.example:8443");
    expect(canonicalOrigin("http://localhost:3000/x")).toBe("http://localhost:3000");
    expect(canonicalOrigin("http://127.0.0.1")).toBe("http://127.0.0.1");
    expect(canonicalOrigin("http://[::1]:8080")).toBe("http://[::1]:8080");
    expect(canonicalOrigin("http://example.onion")).toBe("http://example.onion");
    expect(canonicalOrigin("http://rp.example")).toBeNull();
    expect(canonicalOrigin("ftp://rp.example")).toBeNull();
    expect(canonicalOrigin("myapp://callback")).toBeNull();
    const url = new URL("https://rp.example");
    url.username = "user";
    url.password = "pw";
    expect(canonicalOrigin(url.href)).toBeNull();
    expect(canonicalOrigin("not a url")).toBeNull();
    expect(canonicalOrigin("")).toBeNull();
  });
});

describe("request hash and presentation header", () => {
  it("canonical JSON sorts keys recursively and drops undefined", () => {
    expect(canonicalJson({ b: 1, a: [{ z: 1, y: undefined, x: "s" }], c: null })).toBe('{"a":[{"x":"s","z":1}],"b":1,"c":null}');
  });

  it("request_hash = D(canonical JSON), the One digest: SHA-512 then SHA3-512, 128 bytes", async () => {
    const request = { v: 1, origin: "https://rp.example", nonce: "n".repeat(22), credentials: [] };
    const expected = oneDigest(canonicalJson(request));
    expect(Buffer.from(await computeRequestHash(request))).toEqual(expected);
    expect(await computeRequestHash(request)).toHaveLength(128);
    // 171 base64url characters on the wire. Not the plain SHA-512 it was for a few hours.
    expect(Buffer.from(await computeRequestHash(request)).toString("base64url")).toHaveLength(171);
    expect(Buffer.from(await computeRequestHash(request))).not.toEqual(createHash("sha512").update(canonicalJson(request)).digest());
    // Key order in the RP's copy does not matter.
    const reordered = { credentials: [], nonce: "n".repeat(22), v: 1, origin: "https://rp.example" };
    expect(await computeRequestHash(reordered)).toEqual(await computeRequestHash(request));
  });

  it("presentation_header = D(origin||0||nonce||0||ts||0||request_hash)", async () => {
    const requestHash = new Uint8Array(128).fill(7);
    const header = await computePresentationHeader({ origin: "https://rp.example", nonce: "abc", ts: 1755900000, requestHash });
    const expected = oneDigest(
      Buffer.concat([
        Buffer.from("https://rp.example"), Buffer.from([0]),
        Buffer.from("abc"), Buffer.from([0]),
        Buffer.from("1755900000"), Buffer.from([0]),
        Buffer.from(requestHash),
      ]),
    );
    expect(Buffer.from(header)).toEqual(expected);
    expect(header).toHaveLength(128);
  });

  it("refuses a request hash that is not 128 bytes: a SHA-256 or a plain SHA-512 digest is not one", async () => {
    for (const length of [0, 32, 64, 127, 129]) {
      await expect(
        computePresentationHeader({ origin: "https://rp.example", nonce: "abc", ts: 1755900000, requestHash: new Uint8Array(length).fill(7) }),
        String(length),
      ).rejects.toThrow(/128 bytes/u);
    }
  });
});

describe("exp grid", () => {
  const d = 86_400;

  it("identity: next UTC midnight on or after iat + 1d (daily)", () => {
    const iat = utc("2026-08-22T22:40:00Z");
    // +1d = 2026-08-23T22:40 -> midnight 2026-08-24: 25 h 20 m of life.
    expect(snapExp("daily", iat, d)).toBe(utc("2026-08-24T00:00:00Z"));
    // Exactly on a midnight stays there: the shortest life is 24 h.
    expect(snapExp("daily", utc("2026-08-23T00:00:00Z"), d)).toBe(utc("2026-08-24T00:00:00Z"));
    // One second past midnight is the longest: just under 48 h.
    expect(snapExp("daily", utc("2026-08-23T00:00:01Z"), d)).toBe(utc("2026-08-25T00:00:00Z"));
    expect(isOnExpGrid("daily", utc("2026-08-24T00:00:00Z"))).toBe(true);
    expect(isOnExpGrid("daily", utc("2026-08-24T00:00:01Z"))).toBe(false);
    expect(isOnExpGrid("daily", utc("2026-08-23T23:59:59Z"))).toBe(false);
    expect(isOnExpGrid("daily", 0)).toBe(false);
    expect(isOnExpGrid("daily", -86_400)).toBe(false);
    expect(isOnExpGrid("daily", 86_400.5)).toBe(false);
  });

  it("a daily check accepts every weekly-sunday exp (credentials from before the change)", () => {
    for (let iat = utc("2026-08-01T00:00:00Z"); iat < utc("2026-09-01T00:00:00Z"); iat += 3_607) {
      const weekly = snapExp("weekly-sunday", iat, 7 * d);
      expect(isOnExpGrid("daily", weekly)).toBe(true);
    }
  });

  it("legacy identity: next Sunday 00:00 UTC on or after iat + 7d", () => {
    // 2026-08-22 is a Saturday; +7d = Saturday 2026-08-29 → Sunday 2026-08-30.
    const iat = utc("2026-08-22T22:40:00Z");
    expect(snapExp("weekly-sunday", iat, 7 * d)).toBe(utc("2026-08-30T00:00:00Z"));
    // Exactly on a Sunday midnight stays there.
    expect(snapExp("weekly-sunday", utc("2026-08-23T00:00:00Z"), 7 * d)).toBe(utc("2026-08-30T00:00:00Z"));
    expect(isOnExpGrid("weekly-sunday", utc("2026-08-30T00:00:00Z"))).toBe(true);
    expect(isOnExpGrid("weekly-sunday", utc("2026-08-30T00:00:01Z"))).toBe(false);
    expect(isOnExpGrid("weekly-sunday", utc("2026-08-31T00:00:00Z"))).toBe(false);
  });

  it("attr: last instant of the month after the month of iat + 30d", () => {
    const iat = utc("2026-08-22T22:40:00Z"); // +30d = 2026-09-21 → end of October
    expect(snapExp("month-end-next", iat, 30 * d)).toBe(utc("2026-10-31T23:59:59Z"));
    const dec = utc("2026-11-15T00:00:00Z"); // +30d = 2026-12-15 → end of January 2027
    expect(snapExp("month-end-next", dec, 30 * d)).toBe(utc("2027-01-31T23:59:59Z"));
    expect(isOnExpGrid("month-end-next", utc("2026-10-31T23:59:59Z"))).toBe(true);
    expect(isOnExpGrid("month-end-next", utc("2026-10-31T23:59:58Z"))).toBe(false);
  });

  it("age: 31 Dec 23:59:59 of year(iat) + 5; citizen/resident: + 1", () => {
    const iat = utc("2026-08-22T22:40:00Z");
    expect(snapExp("year-end-plus-5", iat, 5 * 365 * d)).toBe(utc("2031-12-31T23:59:59Z"));
    expect(snapExp("year-end-plus-1", iat, 365 * d)).toBe(utc("2027-12-31T23:59:59Z"));
    expect(isOnExpGrid("year-end-plus-5", utc("2031-12-31T23:59:59Z"))).toBe(true);
    expect(isOnExpGrid("year-end-plus-1", utc("2027-06-30T23:59:59Z"))).toBe(false);
    expect(isOnExpGrid("year-end-plus-1", 0)).toBe(false);
  });
});

describe("layout helpers", () => {
  it("completeIssuedMessages stamps iat/exp and zeroes unestablished predicates", () => {
    const iat = utc("2026-08-22T22:40:00Z");
    // v1/v3 established; v2/v4 are predicates the issuer did not establish,
    // so they are signed as the constant 0 — which is what makes "not
    // established" indistinguishable from "declined" downstream.
    const m = completeIssuedMessages(ageSchema, { v1: 1, v3: 1, verified_at: 679 }, iat);
    expect(m).toEqual({
      v1: 1,
      v2: 0,
      v3: 1,
      v4: 0,
      verified_at: 679,
      iat,
      exp: utc("2031-12-31T23:59:59Z"),
    });
    // A non-predicate the issuer forgot is an error, never a silent zero.
    expect(() => completeIssuedMessages(emailSchema, { verified_at: 679 }, iat)).toThrow(/v1/);
    // verified_at, absent, defaults to the issuance month rather than forcing
    // every issuance site to think about a message it has no view on.
    expect(completeIssuedMessages(emailSchema, { v1: "a@b" }, iat)).toMatchObject({ verified_at: monthNumber(iat) });
  });

  it("treats an unused shape slot as a predicate, so padding costs nothing", () => {
    const iat = utc("2026-08-22T22:40:00Z");
    const narrow = schemaFromDefinition(
      "bafkreipadded",
      define({
        ...JSON.parse(JSON.stringify({ v: 1, name: "age", shape: "f4", expGrid: "year-end-plus-5", validityDays: 1825 })),
        values: [{ name: "over_18", encoding: "u64", disclosure: "request", kind: "predicate" }],
        consent: { label: "Over 18", description: "Confirms you are at least 18 years old." },
      }),
    );
    const m = completeIssuedMessages(narrow, { v1: 1, verified_at: 679 }, iat);
    expect(m).toMatchObject({ v1: 1, v2: 0, v3: 0, v4: 0 });
  });

  it("encodeCredentialMessages enforces the full layout and the grid", () => {
    const good = { v1: "a@b", verified_at: 679, iat: 1, exp: utc("2026-10-31T23:59:59Z") };
    expect(encodeCredentialMessages(emailSchema, good).ok).toBe(true);
    expect(encodeCredentialMessages(emailSchema, { ...good, extra: 1 })).toMatchObject({ ok: false, reason: "MESSAGE_UNKNOWN" });
    expect(encodeCredentialMessages(emailSchema, { v1: "a@b", exp: good.exp })).toMatchObject({ ok: false, reason: "MESSAGE_MISSING" });
    expect(encodeCredentialMessages(emailSchema, { ...good, verified_at: "679" })).toMatchObject({ ok: false, reason: "MESSAGE_TYPE_INVALID" });
    expect(encodeCredentialMessages(emailSchema, { ...good, exp: good.exp + 1 })).toMatchObject({ ok: false, reason: "EXP_OFF_GRID" });
  });

  it("drives identity:core through the same layout path", () => {
    const schema = schemaFromEntry(CREDENTIAL_REGISTRY[IDENTITY_CREDENTIAL_TYPE]);
    const good = { sidc: "0".repeat(256), iat: 1, exp: utc("2026-08-23T00:00:00Z"), assurance: 3 };
    expect(encodeCredentialMessages(schema, good).ok).toBe(true);
    expect(encodeCredentialMessages(schema, { ...good, exp: good.exp + 1 })).toMatchObject({ ok: false, reason: "EXP_OFF_GRID" });
  });
});

it.each(["\ud800", "a\udfff"])("rejects lone surrogates in credential text", value => {
  expect(() => credentialHeader(value)).toThrow();
  expect(() => canonicalJson({ value })).toThrow();
  expect(() => pseudonymContext(value)).toThrow();
  expect(() => encodeMessage(definitionLayout(emailDefinition)[0]!, value)).toThrow();
  expect(encodeCredentialMessages(emailSchema, { v1: value })).toMatchObject({ reason: "MESSAGE_TYPE_INVALID" });
  expect(() => encodeMessage(definitionLayout(emailDefinition)[0]!, "😀")).not.toThrow();
});
