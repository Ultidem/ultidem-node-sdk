import { sha256 } from "../../suite/accelerator.js";
import type { CanonicalParse } from "./index.js";

function quote(text: string): string {
  if (/[\ud800-\udfff]/u.test(text)) throw new TypeError("Unpaired surrogate");
  return JSON.stringify(text);
}

function write(value: unknown, depth: number): string {
  if (value === null || typeof value === "boolean") return String(value);
  if (typeof value === "string") return quote(value);
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0)) {
    return String(value);
  }
  if (depth > 8 || typeof value !== "object") throw new TypeError("Invalid canonical JSON value");
  if (Array.isArray(value)) {
    return "[" + Array.from(value, v => write(v, depth + 1)).join(",") + "]";
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) throw new TypeError("Expected JSON object");
  const fields = Object.keys(value).sort().map(key =>
    quote(key) + ":" + write((value as Record<string, unknown>)[key], depth + 1));
  return "{" + fields.join(",") + "}";
}

/** Serialize a value using the ledger's canonical JSON grammar. */
export function ledgerCanonicalJson(value: unknown): string {
  return write(value, 1);
}

/** Require the supplied representation to match canonical JSON. */
export function parseCanonicalJson(bytes: Uint8Array): CanonicalParse {
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    // Validate first so the scan never retries an unterminated string at each escaped quote.
    const value: unknown = JSON.parse(text);
    // Check the original digits in case JSON.parse rounded an integer.
    for (const [token] of text.matchAll(/"(?:[^"\\]|\\.)*"|[0-9]{16,}/gu)) {
      if (token[0] !== '"' && !isLedgerIntegerText(token)) throw new RangeError();
    }
    if (ledgerCanonicalJson(value) === text) return { ok: true, value };
  } catch {
    // Invalid UTF-8, JSON, or a value outside the canonical subset.
  }
  return { ok: false, code: "PAYLOAD_NOT_CANONICAL" };
}

/** Check the canonical unsigned decimal representation of a safe integer. */
export function isLedgerIntegerText(text: string): boolean {
  return typeof text === "string" && /^(0|[1-9][0-9]{0,15})$/u.test(text)
    && (text.length < 16 || text <= "9007199254740991");
}

const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
const header = [1, 0x55, 0x12, 32];

function encodeCid(hash: Uint8Array): string {
  let out = "b";
  let bits = 0;
  let buffer = 0;
  for (const byte of [...header, ...hash]) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += alphabet[(buffer >>> bits) & 31];
    }
  }
  return out + alphabet[(buffer << (5 - bits)) & 31];
}

/** Check the ledger's canonical content identifier syntax. */
export function isStrictCid(text: string): boolean {
  if (typeof text !== "string" || !/^b[a-z2-7]{58}$/u.test(text)) return false;
  const bytes = [];
  let bits = 0;
  let buffer = 0;
  for (const ch of text.slice(1)) {
    buffer = (buffer << 5) | alphabet.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 255);
    }
  }
  return encodeCid(new Uint8Array(bytes.slice(header.length))) === text;
}

/** Compute the ledger content identifier for the supplied bytes. */
export function strictCidOf(bytes: Uint8Array): string {
  if (bytes.length > 1048576) throw new RangeError("Block exceeds 1 MiB");
  return encodeCid(sha256(bytes));
}
