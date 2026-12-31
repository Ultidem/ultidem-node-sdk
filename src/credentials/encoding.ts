/** Credential message encoding, request binding and expiry grids. */

import { bytesToHex as hex, hexToBytes as unhex } from "@noble/hashes/utils.js";
import { fromBase64Url, toBase64Url } from "../suite/base64url.js";
import { DIGEST_BYTES, digestBytes } from "../suite/hash.js";
import {
  G1_POINT_BYTES,
  PSEUDONYM_DST,
  SCALAR_BYTES,
  SUBJECT_PREFIX,
} from "./CIPHERSUITE.js";
import type { ExpGrid, MessageEncoding, MessageSpec } from "./registry.js";

import { checkedText, isUnicodeText, utf8 } from "../internal/utf8.js";

// ---------------------------------------------------------------------------
// Bytes
// ---------------------------------------------------------------------------

/** Join byte sequences in wire order. */
export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export { bytesEqual } from "../internal/bytes.js";

export { fromBase64Url, toBase64Url };

/** Encode a byte view in lowercase hex. */
export function bytesToHex(bytes: Uint8Array): string {
  return hex(new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength));
}

/** Decode even-length lowercase hex or return null. */
export function hexToBytes(hex: string): Uint8Array | null {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-f]*$/u.test(hex)) return null;
  return unhex(hex);
}

/** Scalar ↔ 32-byte big-endian hex, the storage form of `s` and blinds. */
export function scalarToHex(scalar: bigint): string {
  if (scalar < 0n) throw new Error("scalar must be non-negative");
  return scalar.toString(16).padStart(SCALAR_BYTES * 2, "0");
}

/** Decode a fixed-width lowercase scalar or return null. */
export function scalarFromHex(hex: string): bigint | null {
  if (typeof hex !== "string" || hex.length !== SCALAR_BYTES * 2 || !/^[0-9a-f]+$/u.test(hex)) return null;
  return BigInt(`0x${hex}`);
}

/** Interpret bytes as an unsigned big-endian integer. */
export function bytesToBigInt(bytes: Uint8Array): bigint {
  return bytes.length ? BigInt("0x" + hex(bytes)) : 0n;
}

// ---------------------------------------------------------------------------
// Message encodings
// ---------------------------------------------------------------------------

/** A disclosed string or numeric value before wire encoding. */
export type MessageValue = string | number;

const U64_MAX = 2n ** 64n - 1n;

function u64be(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0 || BigInt(value) > U64_MAX) {
    throw new Error("u64 message must be a non-negative safe integer");
  }
  const out = new Uint8Array(8);
  let n = BigInt(value);
  for (let i = 7; i >= 0; i -= 1) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

/** Whether a JSON value is well-typed for an encoding. */
export function isValidMessageValue(encoding: MessageEncoding, value: unknown): value is MessageValue {
  if (encoding === "utf8") return isUnicodeText(value);
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 &&
    (encoding !== "month-number" || Number.isFinite(monthNumberEnd(value)));
}

/**
 * Message bytes handed to the draft's `messages_to_scalars`. `utf8` is the
 * UTF-8 bytes as given (issuers normalize — lowercase, NFC — before signing);
 * integer encodings are 8-byte big-endian.
 */
export function encodeMessage(spec: MessageSpec, value: MessageValue): Uint8Array {
  if (spec.encoding === "utf8") {
    if (typeof value !== "string") throw new Error(`${spec.name}: expected valid Unicode text`);
    return utf8(value);
  }
  if (typeof value !== "number") throw new Error(`${spec.name}: expected an integer`);
  return u64be(value);
}

/** Days since 1970-01-01 UTC. */
export function dayNumber(unixSeconds: number): number {
  return Math.floor(unixSeconds / 86_400);
}

/** Months since 1970-01 (2026-08 = 679). The month-granular `verified_at`. */
export function monthNumber(unixSeconds: number): number {
  const d = new Date(unixSeconds * 1000);
  return (d.getUTCFullYear() - 1970) * 12 + d.getUTCMonth();
}

/** Exclusive end in Unix seconds, the first second of the next UTC month. */
export function monthNumberEnd(month: number): number {
  return Date.UTC(1970 + Math.floor(month / 12), month % 12 + 1, 1) / 1000;
}

// ---------------------------------------------------------------------------
// exp grid
// ---------------------------------------------------------------------------

/** 1970-01-04 00:00 UTC was a Sunday. */
const FIRST_SUNDAY = 259_200;
const WEEK = 604_800;
const DAY_SECONDS = 86_400;

const endOfYear = (year: number): number => Date.UTC(year + 1, 0, 1) / 1000 - 1;

/** Snap an `exp` onto the type's grid from `iat` and the default validity. */
export function snapExp(grid: ExpGrid, iat: number, validitySeconds: number): number {
  const raw = iat + validitySeconds;
  switch (grid) {
    case "daily":
      return Math.ceil(raw / DAY_SECONDS) * DAY_SECONDS;
    case "weekly-sunday": {
      const k = Math.ceil((raw - FIRST_SUNDAY) / WEEK);
      return FIRST_SUNDAY + k * WEEK;
    }
    case "month-end-next": {
      const m = monthNumber(raw) + 1;
      return monthNumberEnd(m) - 1;
    }
    case "year-end-plus-5":
      return endOfYear(new Date(iat * 1000).getUTCFullYear() + 5);
    case "year-end-plus-1":
      return endOfYear(new Date(iat * 1000).getUTCFullYear() + 1);
  }
}

/** Whether a disclosed `exp` lies exactly on the grid. */
export function isOnExpGrid(grid: ExpGrid, exp: number): boolean {
  if (!Number.isSafeInteger(exp) || exp <= 0) return false;
  switch (grid) {
    // A Sunday at midnight also lies on the daily grid.
    case "daily":
      return exp % DAY_SECONDS === 0;
    case "weekly-sunday":
      return (exp - FIRST_SUNDAY) % WEEK === 0;
    case "month-end-next": {
      const d = new Date((exp + 1) * 1000);
      return d.getUTCDate() === 1 && d.getUTCHours() === 0 && d.getUTCMinutes() === 0 && d.getUTCSeconds() === 0;
    }
    case "year-end-plus-5":
    case "year-end-plus-1": {
      const d = new Date((exp + 1) * 1000);
      return d.getUTCMonth() === 0 && d.getUTCDate() === 1 && d.getUTCHours() === 0 && d.getUTCMinutes() === 0 && d.getUTCSeconds() === 0;
    }
  }
}

// ---------------------------------------------------------------------------
// Origin, pseudonym context, subject
// ---------------------------------------------------------------------------

export { canonicalOrigin } from "../internal/origin.js";

/**
 * Bytes hashed to the pseudonym base point for a context `O`:
 * `utf8(PSEUDONYM_DST) || 0x00 || utf8(O)`. `O` is
 * `clientPseudonymContext(issuer, client_id)` for relying parties (client-keyed
 * pseudonyms, client-binding.ts).
 */
export function pseudonymContext(context: string): Uint8Array {
  return concatBytes(utf8(PSEUDONYM_DST), new Uint8Array([0]), utf8(context));
}

/** Encode the client pseudonym as a subject identifier. */
export function encodeSubject(pseudonym: Uint8Array): string {
  if (pseudonym.length !== G1_POINT_BYTES) throw new Error("pseudonym must be a 48-byte compressed G1 point");
  return SUBJECT_PREFIX + toBase64Url(pseudonym);
}

/** Decode a canonical subject identifier. */
export function decodeSubject(sub: string): Uint8Array | null {
  if (typeof sub !== "string" || !sub.startsWith(SUBJECT_PREFIX)) return null;
  const bytes = fromBase64Url(sub.slice(SUBJECT_PREFIX.length));
  return bytes && bytes.length === G1_POINT_BYTES ? bytes : null;
}

// ---------------------------------------------------------------------------
// Request hash and presentation header
// ---------------------------------------------------------------------------

/** Deterministic JSON: recursively sorted object keys, `undefined` dropped, no whitespace. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) throw new Error("non-finite number");
    return JSON.stringify(typeof value === "string" ? checkedText(value) : value);
  }
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const entries = Object.keys(obj).sort()
    .filter((key) => obj[key] !== undefined)
    .map((key) => `${JSON.stringify(checkedText(key))}:${canonicalJson(obj[key])}`);
  return `{${entries.join(",")}}`;
}

/** `request_hash = D(canonical JSON of the request)`, `D` the One digest: 128 bytes. */
export async function computeRequestHash(request: unknown): Promise<Uint8Array> {
  return digestBytes(utf8(canonicalJson(request)));
}

/** Origin, nonce, timestamp and request digest bound into a proof. */
export interface PresentationHeaderInput {
  /** Canonical origin of the request. */
  origin: string;
  nonce: string;
  /** Presentation timestamp, unix seconds. */
  ts: number;
  requestHash: Uint8Array;
}

/**
 * `presentation_header = D(origin || 0x00 || nonce || 0x00 || ts || 0x00 || request_hash)`
 * with `D` the One digest, `ts` as its decimal ASCII digits and `request_hash`
 * as 128 raw bytes. The header is 128 bytes; a request hash of any other
 * length is refused.
 */
export async function computePresentationHeader(input: PresentationHeaderInput): Promise<Uint8Array> {
  if (!Number.isSafeInteger(input.ts) || input.ts < 0) throw new Error("ts must be a non-negative integer");
  if (input.requestHash.length !== DIGEST_BYTES) throw new Error("requestHash must be 128 bytes");
  const zero = new Uint8Array([0]);
  return digestBytes(
    concatBytes(
      utf8(input.origin),
      zero,
      utf8(input.nonce),
      zero,
      utf8(String(input.ts)),
      zero,
      input.requestHash,
    ),
  );
}

/**
 * BBS `header` for every credential: `utf8(schema_id)` — `identity:core`, or a
 * `fact_id` (the definition's content address).
 *
 * The header is public input to signing and verification, and the verifier
 * supplies it because the verifier is the party that chose which fact to ask
 * for. That is what makes it the binding: a credential over one fact does not
 * verify against a request for another, and because a definition commits its
 * values' encodings, a value cannot be reinterpreted under a different one.
 * Neither is a policy check a call site can forget — both are the signature
 * failing. It also costs nothing: the header is not a message, so no proof
 * bytes and no disclosed value, and two relying parties asking for the same
 * fact see an identical header carrying no per-user entropy.
 */
export function credentialHeader(schemaId: string): Uint8Array {
  return utf8(schemaId);
}
