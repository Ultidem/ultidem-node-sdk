import type { ExtensionRequest, ExtensionResponse } from "./protocol.js";
import { exchange } from "./transport.js";

/** Generate a fresh correlation ID for a single request. */
export const createRequestId = (): string => `ultidem-${crypto.randomUUID()}`;

const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && Object.prototype.toString.call(value) === "[object Object]";

const strings = (values: unknown): boolean =>
  Array.isArray(values) && Array.from(values).every(value => typeof value === "string");

function validRequest(request: ExtensionRequest): boolean {
  if (!record(request) || typeof request.requestId !== "string" || !record(request.payload)) return false;
  if (request.type === "ULTIDEM_EXTENSION_GET_INFO") return Object.keys(request.payload).length === 0;
  if (request.type !== "ULTIDEM_CREDENTIAL_PRESENT") return false;
  const p = request.payload.request;
  return record(p) && p.v === 2 && typeof p.origin === "string" && typeof p.nonce === "string" &&
    record(p.client) && typeof p.client.issuer === "string" && typeof p.client.id === "string" &&
    typeof p.client.binding === "string" && Array.isArray(p.credentials) &&
    Array.from(p.credentials).every(c => record(c) && strings(c.facts) && strings(c.disclose) &&
      (c.maxAgeDays === undefined || Number.isFinite(c.maxAgeDays)));
}

const validProof = (proof: unknown): boolean =>
  record(proof) && typeof proof.fact === "string" && typeof proof.kid === "string" &&
  typeof proof.proof === "string" && typeof proof.nym === "string" &&
  record(proof.disclosed) && Object.values(proof.disclosed).every(value =>
    typeof value === "string" || Number.isFinite(value));

/** Check the public response shape. Presentation verification belongs on the server. */
export const isExtensionResponse = (value: unknown): value is ExtensionResponse => {
  if (!record(value) || typeof value.requestId !== "string" || !record(value.payload)) return false;
  const payload = value.payload;
  switch (value.type) {
    case "ULTIDEM_ERROR":
      return typeof payload.code === "string" && typeof payload.message === "string";
    case "ULTIDEM_EXTENSION_INFO":
      return typeof payload.name === "string" && typeof payload.version === "string" &&
        Number.isSafeInteger(payload.manifestVersion);
    case "ULTIDEM_CREDENTIAL_PRESENTED": {
      const p = payload.presentation;
      if (!record(p) || p.v !== 2 || typeof p.sub !== "string" ||
          !Number.isSafeInteger(p.ts) || !Array.isArray(p.proofs)) return false;
      for (const proof of p.proofs) if (!validProof(proof)) return false;
      return true;
    }
    default:
      return false;
  }
};

type Input<R = ExtensionRequest> = {
  request: R;
  /** Integer milliseconds. Zero waits indefinitely. */
  timeoutMs?: number | undefined;
  /** Cancel the local wait. */
  signal?: AbortSignal | undefined;
};

type Reply<T extends ExtensionResponse["type"]> = Extract<ExtensionResponse, { type: T | "ULTIDEM_ERROR" }>;
type Info = Extract<ExtensionRequest, { type: "ULTIDEM_EXTENSION_GET_INFO" }>;
type Present = Extract<ExtensionRequest, { type: "ULTIDEM_CREDENTIAL_PRESENT" }>;

/** Ask for manifest metadata, waiting 1800 ms by default. */
export function requestExtension(input: Input<Info>): Promise<Reply<"ULTIDEM_EXTENSION_INFO">>;
/** Ask for a presentation, waiting indefinitely for approval by default. */
export function requestExtension(input: Input<Present>): Promise<Reply<"ULTIDEM_CREDENTIAL_PRESENTED">>;
/** Send a public request and receive its corresponding reply or an extension error. */
export function requestExtension(input: Input): Promise<ExtensionResponse>;
/** Send a typed page request and ignore uncorrelated responses. */
export async function requestExtension({ request, timeoutMs, signal }: Input): Promise<ExtensionResponse> {
  if (!validRequest(request)) throw new TypeError("Unsupported extension request.");
  const info = request.type === "ULTIDEM_EXTENSION_GET_INFO";
  const expected = info ? "ULTIDEM_EXTENSION_INFO" : "ULTIDEM_CREDENTIAL_PRESENTED";
  const accepts = (data: unknown): data is ExtensionResponse =>
    isExtensionResponse(data) && (data.type === expected || data.type === "ULTIDEM_ERROR");
  const limit = timeoutMs === undefined ? (info ? 1800 : 0) : timeoutMs;
  return exchange(request, accepts, limit, signal);
}
