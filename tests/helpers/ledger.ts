/** Read the pinned ledger examples without deriving expected results. */
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

/** Load one pinned ledger fixture. */
export const vector = (name: string): Vec => JSON.parse(readFileSync(path.join(ROOT, "tests", "vectors", "ledger", name), "utf8"));

/** Encode fixture text. */
export const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
/** Decode fixture bytes. */
export const text = (b: Uint8Array): string => new TextDecoder().decode(b);


/** Rows for `it.each`, typed as [label, row] pairs (vector JSON is untyped). */
export function rows<T = Vec>(list: readonly T[], label: (row: T) => string): [string, T][] {
  return list.map((row): [string, T] => [label(row), row]);
}

/**
 * Untyped JSON read from the shared vectors. The vectors are the contract;
 * each test asserts the fields it reads, so a type here would only restate them.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Vec = any;
