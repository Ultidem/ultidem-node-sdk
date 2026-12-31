import { utf8 } from "../internal/utf8.js";
import { p384 } from "@noble/curves/nist.js";
import { fromBase64Url, toBase64Url } from "./base64url.js";

/** The signature suite's name. */
export const SIG_1 = "sig-1" as const;
/** The phone-hardware signature suite's name. */
export const SIG_1P = "sig-1p" as const;
/** The key-wrap suite's name. */
export const KEM_1 = "kem-1" as const;

/** Why a suite operation refused. Stable strings. */
export type SuiteFailure =
  | "SUITE_UNSUPPORTED"
  | "SUITE_MALFORMED"
  | "SUITE_SIGNATURE_INVALID"
  | "SUITE_UNWRAP_FAILED";

/** Thrown by the operations that have no result to return a failure in. */
export class SuiteError extends Error {
  public readonly reason: SuiteFailure;

  public constructor(reason: SuiteFailure, message: string) {
    super(message);
    this.name = "SuiteError";
    this.reason = reason;
  }
}

/** Join byte arrays in order. */
const concat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
};

type Kind = "pub" | "sec" | "sig" | "wrap";
type Parsed =
  { ok: true; bytes: Uint8Array } | { ok: false; reason: SuiteFailure };

/** The token-signing suite's name: ML-DSA-87 as a JOSE algorithm. */
export const JWS_1 = "jws-1" as const;

const KNOWN_SUITES: readonly string[] = [SIG_1, SIG_1P, KEM_1, JWS_1];

/** Serialize suite bytes with their suite and kind tags. */
const encode = (suite: string, kind: Kind, bytes: Uint8Array): string =>
  `${suite}.${kind}.${toBase64Url(bytes)}`;

/** `<suite>.<kind>.<base64url>` of an expected suite and kind, to bytes. */
const parse = (
  text: unknown,
  suite: string,
  kind: Kind,
  length?: number,
): Parsed => {
  if (typeof text !== "string") return { ok: false, reason: "SUITE_MALFORMED" };
  const parts = text.split(".");
  if (parts.length !== 3) return { ok: false, reason: "SUITE_MALFORMED" };
  const [gotSuite, gotKind, body] = parts as [string, string, string];
  if (gotSuite !== suite) {
    // A suite this build has never heard of, or one that does a different
    // job: either way it is not accepted here.
    return {
      ok: false,
      reason: KNOWN_SUITES.includes(gotSuite)
        ? "SUITE_MALFORMED"
        : "SUITE_UNSUPPORTED",
    };
  }
  if (gotKind !== kind) return { ok: false, reason: "SUITE_MALFORMED" };
  if (length !== undefined && body.length !== Math.ceil((length * 4) / 3))
    return { ok: false, reason: "SUITE_MALFORMED" };
  const bytes = fromBase64Url(body);
  if (!bytes || (length !== undefined && bytes.length !== length))
    return { ok: false, reason: "SUITE_MALFORMED" };
  return { ok: true, bytes };
};

/** Decode a suite value or throw a suite error. */
const mustParse = (
  text: unknown,
  suite: string,
  kind: Kind,
  length?: number,
): Uint8Array => {
  const parsed = parse(text, suite, kind, length);
  if (!parsed.ok)
    throw new SuiteError(parsed.reason, `not a ${suite} ${kind} value`);
  return parsed.bytes;
};

/**
 * What a signature is FOR, bound into what is signed, so a signature made for
 * one purpose never verifies for another. Lowercase words joined by `-` or
 * `/`, 1 to 64 characters.
 */
const purposeBytes = (purpose: string): Uint8Array => {
  if (!/^[a-z0-9][a-z0-9/-]{0,63}$/u.test(purpose)) {
    throw new SuiteError(
      "SUITE_MALFORMED",
      "a suite purpose is 1-64 characters of a-z, 0-9, '-' and '/'",
    );
  }
  return utf8(purpose);
};

/** Verification success or a stable suite failure. */
export type VerifyResult = { ok: true } | { ok: false; reason: SuiteFailure };

/** Is this 97-byte value an uncompressed point on P-384? */
const isP384Point = (bytes: Uint8Array): boolean => {
  if (bytes.length !== 97 || bytes[0] !== 4) return false;
  try {
    p384.Point.fromBytes(bytes).assertValidity();
    return true;
  } catch {
    return false;
  }
};

export { utf8, concat, encode, parse, mustParse, purposeBytes, isP384Point };
