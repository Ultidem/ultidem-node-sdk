import vectors from "./credential-vectors.json" with { type: "json" };
import type { FactDefinition, FactId } from "../definition.js";
import type { PresentationRequest } from "../request.js";
import { createVerifiedSchemaResolver, type CredentialSchemaId, type SchemaResolver } from "../schema.js";
import type { IssuerKeyRecord, Presentation } from "../types.js";
import type { VerifiedCredential, VerifyPresentationReason } from "../verifier.js";

/** A definition as it travels in the vector file, beside the ID it must hash to. */
export interface VectorDefinition {
  factId: FactId;
  definition: FactDefinition;
}

/** A presentation and its exact verified result. */
export interface PositiveVector {
  name: string;
  /** The fact this vector exercises, beyond the mandatory identity proof. */
  fact: CredentialSchemaId;
  origin: string;
  request: PresentationRequest;
  now: number;
  presentation: Presentation;
  expected: { sub: string; credentials: VerifiedCredential[]; omitted: CredentialSchemaId[][] };
}

/** A rejected presentation and the required refusal. */
export interface NegativeVector {
  name: string;
  reason: VerifyPresentationReason;
  origin: string;
  request: unknown;
  now: number;
  presentation: unknown;
  /** When set, replaces the file-level issuer keys for this vector. */
  issuerKeys?: IssuerKeyRecord[];
}

/** Versioned engine inputs, definitions, keys and outcomes. */
export interface CredentialVectorFile {
  engine: { name: string; version: string };
  ciphersuite: string;
  signerNymEntropy: string;
  pseudonymDst: string;
  /** `s` as 64-char hex — the one secret behind every vector. */
  nymSecret: string;
  /** The fact definitions a verifier must resolve to check these vectors. */
  definitions: VectorDefinition[];
  issuerKeys: IssuerKeyRecord[];
  positive: PositiveVector[];
  negative: NegativeVector[];
}

/** Conformance fixtures with pinned proof bytes and verifier outcomes. */
export const CREDENTIAL_VECTORS: CredentialVectorFile = vectors as unknown as CredentialVectorFile;

/** Authenticate the definitions supplied by a fixture before verifying its proofs. */
export async function buildVectorResolver(
  definitions: readonly VectorDefinition[] = CREDENTIAL_VECTORS.definitions,
): Promise<SchemaResolver> {
  const built = await createVerifiedSchemaResolver(definitions.map(d => [d.factId, d.definition] as const));
  if (!built.ok) throw new Error(`vector resolver invalid: ${built.reason}`);
  return built.resolver;
}
