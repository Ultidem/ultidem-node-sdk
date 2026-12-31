import { readJson } from "../internal/http.js";
import { issuerOrigin } from "../internal/origin.js";

import { CIPHERSUITE_ID, G2_POINT_BYTES, PRESENTATION_VERSION, PSEUDONYM_DST, SIGNER_NYM_ENTROPY } from "./CIPHERSUITE.js";
import { fromBase64Url } from "./encoding.js";
import { isFactId } from "./definition.js";
import { IDENTITY_CREDENTIAL_TYPE } from "./registry.js";
import type { CredentialSchemaId } from "./schema.js";
import type { CredentialIssuerDiscoveryDocument, IssuerKeyRecord } from "./types.js";

// Keep decoded points private without extending a discovery record's lifetime.
const points = new WeakMap<IssuerKeyRecord, { text: string; bytes: Uint8Array }>();

/** Capture the key before verification can suspend. Each engine gets its own bytes. */
export function snapshotPoint(record: IssuerKeyRecord): () => Uint8Array | undefined {
  const text = record.publicKey;
  const cached = points.get(record);
  let bytes = cached?.text === text ? cached.bytes : undefined;
  return () => {
    if (!bytes && typeof text === "string" && text.length === G2_POINT_BYTES * 4 / 3) {
      bytes = fromBase64Url(text) ?? undefined;
      if (bytes) points.set(record, { text, bytes });
    }
    return bytes?.slice();
  };
}

/** Path under the IdP origin (`https://oauth.ultidem.com`). */
export const CREDENTIAL_ISSUER_DISCOVERY_PATH = "/.well-known/ultidem-credential-issuers";

/** Reason an issuer discovery document was rejected. */
export type DiscoveryDocumentError =
  | "DISCOVERY_MALFORMED"
  | "DISCOVERY_UNSUPPORTED_VERSION"
  | "DISCOVERY_CIPHERSUITE_MISMATCH"
  | "DISCOVERY_SIGNER_ENTROPY_MISMATCH"
  | "DISCOVERY_PSEUDONYM_DST_MISMATCH"
  | "DISCOVERY_KEY_INVALID"
  | "DISCOVERY_DUPLICATE_KID";

/** Parsed issuer keys or the reason the document was refused. */
export type ParseDiscoveryResult =
  | { ok: true; document: CredentialIssuerDiscoveryDocument }
  | { ok: false; reason: DiscoveryDocumentError };

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * Validate a discovery document. A document pinning a different ciphersuite,
 * signer entropy or pseudonym DST describes a different wire format and is
 * rejected whole: its keys would verify nothing this SDK produces.
 */
export function parseDiscoveryDocument(input: unknown): ParseDiscoveryResult {
  if (!isRecord(input)) return { ok: false, reason: "DISCOVERY_MALFORMED" };
  if (input.v !== PRESENTATION_VERSION) return { ok: false, reason: "DISCOVERY_UNSUPPORTED_VERSION" };
  if (input.ciphersuite !== CIPHERSUITE_ID) return { ok: false, reason: "DISCOVERY_CIPHERSUITE_MISMATCH" };
  if (input.signerNymEntropy !== SIGNER_NYM_ENTROPY.toString()) {
    return { ok: false, reason: "DISCOVERY_SIGNER_ENTROPY_MISMATCH" };
  }
  if (input.pseudonymDst !== PSEUDONYM_DST) return { ok: false, reason: "DISCOVERY_PSEUDONYM_DST_MISMATCH" };
  if (!Array.isArray(input.keys)) return { ok: false, reason: "DISCOVERY_MALFORMED" };

  const keys: IssuerKeyRecord[] = [];
  const kids = new Set<string>();
  for (const raw of input.keys as unknown[]) {
    const key = parseIssuerKeyRecord(raw);
    if (!key) return { ok: false, reason: "DISCOVERY_KEY_INVALID" };
    if (kids.has(key.kid)) return { ok: false, reason: "DISCOVERY_DUPLICATE_KID" };
    kids.add(key.kid);
    keys.push(key);
  }
  return {
    ok: true,
    document: {
      v: PRESENTATION_VERSION,
      ciphersuite: CIPHERSUITE_ID,
      signerNymEntropy: SIGNER_NYM_ENTROPY.toString(),
      pseudonymDst: PSEUDONYM_DST,
      keys,
    },
  };
}

/**
 * A key record. `facts` accepts a `fact_id` or the reserved literal
 * `identity:core` — the core credential.
 */
export function parseIssuerKeyRecord(raw: unknown): IssuerKeyRecord | null {
  if (!isRecord(raw)) return null;
  if (typeof raw.kid !== "string" || raw.kid.length === 0 || raw.kid.length > 128) return null;
  if (typeof raw.issuer !== "string" || raw.issuer.length === 0 || raw.issuer.length > 128) return null;
  if (!Array.isArray(raw.facts) || raw.facts.length === 0) return null;
  const facts = new Set<CredentialSchemaId>();
  for (const f of raw.facts as unknown[]) {
    if (typeof f !== "string") return null;
    if (f !== IDENTITY_CREDENTIAL_TYPE && !isFactId(f)) return null;
    if (facts.has(f)) return null;
    facts.add(f);
  }
  const publicKey = raw.publicKey;
  if (typeof publicKey !== "string" || publicKey.length !== G2_POINT_BYTES * 4 / 3) return null;
  const pk = fromBase64Url(publicKey);
  if (!pk || pk.length !== G2_POINT_BYTES) return null;
  if (!Number.isSafeInteger(raw.notBefore) || !Number.isSafeInteger(raw.notAfter)) return null;
  if ((raw.notBefore as number) >= (raw.notAfter as number)) return null;
  const record = {
    kid: raw.kid,
    issuer: raw.issuer,
    facts: [...facts],
    publicKey,
    notBefore: raw.notBefore as number,
    notAfter: raw.notAfter as number,
  };
  points.set(record, { text: publicKey, bytes: pk });
  return record;
}

/** Issuer and transport options for discovery. */
export interface FetchCredentialIssuerKeysInput {
  /** Issuer origin, e.g. `https://oauth.ultidem.com`. */
  issuer: string;
  /** Injected for tests; defaults to global `fetch`. */
  fetchImpl?: typeof fetch;
  /** Per-request timeout in ms. Default 10 s. */
  timeoutMs?: number;
  signal?: AbortSignal;
  /** Maximum catalog size in bytes. Defaults to 1 MiB. */
  maxBytes?: number;
}

/**
 * Fetch and validate the discovery document. Throws on transport failure or
 * an invalid document; callers cache the result and refresh on a cadence
 * compatible with issuer key rotation with overlapping validity windows.
 */
export async function fetchCredentialIssuerKeys(
  input: FetchCredentialIssuerKeysInput,
): Promise<CredentialIssuerDiscoveryDocument> {
  const url = issuerOrigin(input.issuer) + CREDENTIAL_ISSUER_DISCOVERY_PATH;
  const { payload } = await readJson(url, {
    fetch: input.fetchImpl ?? fetch, signal: input.signal,
    timeoutMs: input.timeoutMs ?? 10_000, maxBytes: input.maxBytes ?? 1024 * 1024,
  });
  const parsed = parseDiscoveryDocument(payload);
  if (!parsed.ok) throw new Error(`credential issuer discovery invalid: ${parsed.reason}`);
  return parsed.document;
}
