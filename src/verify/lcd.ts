import { readJson, type JsonFetch, type JsonResponse } from "../internal/http.js";
/**
 * One GET against a Cosmos LCD, for the x/anchor state reads of the key-list
 * checks. Only the two types are exported from the package; the helpers are
 * internal.
 */

/** The part of a fetch `Headers` the freshness check reads. */
export type LcdResponseHeaders = NonNullable<JsonResponse["headers"]>;

/**
 * Injectable fetch (same shape as the rest of the verify module). `headers`
 * is optional in the type, but the freshness check needs it: without
 * `x-cosmos-block-height` a pass is `chain-view-stale`.
 */
export type LcdQueryFetch = JsonFetch;
/** Streamed response from a chain query. */
export type LcdQueryResponse = JsonResponse;

/** Header carrying the height of a chain read. */
export const STATE_HEIGHT_HEADER = "x-cosmos-block-height";

/** gRPC status for an absent record. */
export const GRPC_CODE_NOT_FOUND = 5;

/** Strip the trailing slash before joining LCD paths. */
export const lcdBaseUrl = (url: string): string => url.replace(/\/$/u, "");

/**
 * Proto-JSON renders 64-bit integers as strings. Accepts a digit string or a
 * safe non-negative integer; anything else is null.
 */
export function parseLcdUint(value: unknown): number | null {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? value : null;
  }
  if (typeof value === "string" && /^\d+$/u.test(value)) {
    const parsed = Number(value);
    return Number.isSafeInteger(parsed) ? parsed : null;
  }
  return null;
}

/**
 * A 404 is an answer; any other non-200 throws, so "could not check" never
 * reads as "checked". `stateHeight` is the height the LCD answered at, when
 * it said.
 */
export async function lcdGetJson(
  url: string,
  timeoutMs: number,
  fetchFn: LcdQueryFetch,
  signal?: AbortSignal
): Promise<{ status: 200 | 404; payload: unknown; stateHeight: number | null }> {
  const { status, payload, headers } = await readJson(url, {
    fetch: fetchFn, timeoutMs, signal, lcd: true, maxBytes: 16 * 1024 * 1024,
  });
  const rawHeight = headers?.get(STATE_HEIGHT_HEADER) ?? null;
  const stateHeight = rawHeight === null ? null : parseLcdUint(rawHeight.trim());
  return { status, payload, stateHeight: stateHeight !== null && stateHeight > 0 ? stateHeight : null };
}
