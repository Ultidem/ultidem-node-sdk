/** Resolve the core identity and content-addressed facts to signed message layouts. */

import { CREDENTIAL_SHAPES, definitionLayout, isFactId, parseAndAddressFactDefinition } from "./definition.js";
import type { FactDefinition, FactDefinitionError, FactId } from "./definition.js";
import { CREDENTIAL_REGISTRY, IDENTITY_CREDENTIAL_TYPE, IDENTITY_DEFAULT_EXP } from "./registry.js";
import type { CredentialRegistry, CredentialTypeEntry, ExpGrid, MessageSpec } from "./registry.js";
import type { IssuanceRequest } from "./types.js";

const SECONDS_PER_DAY = 86_400;

/** `identity:core` or a `fact_id`. The one string that names a credential. */
export type CredentialSchemaId = string;

/** Resolved signed layout for one credential. */
export interface CredentialSchema {
  readonly id: CredentialSchemaId;
  /**
   * The definition's name for the fact (`email`, `age`), or the type ID for
   * `identity:core`. IDs change with every definition revision; this does
   * not, so it is what routing and UI behavior key off. It never reaches the
   * wire — the header binds the ID.
   */
  readonly name: string;
  /** Known-message layout after index 0 (`s`). Positions are frozen per ID. */
  readonly messages: readonly MessageSpec[];
  readonly expGrid: ExpGrid;
  /** Issuer-applied validity, before `exp` is snapped to the grid. */
  readonly validitySeconds: number;
  /** Rendered verbatim in the consent prompt. */
  readonly consent: { readonly label: string; readonly description: string };
  /** Whether disclosing this credential's values is a cross-origin correlator. */
  readonly linkableWhenDisclosed: boolean;
}

/**
 * Convert a registry entry to its signed layout.
 */
export function schemaFromEntry(entry: CredentialTypeEntry): CredentialSchema {
  return Object.freeze({
    id: entry.id,
    name: entry.id,
    messages: entry.messages,
    expGrid: entry.expGrid,
    validitySeconds: entry.defaultValiditySeconds,
    consent: entry.consent,
    linkableWhenDisclosed: entry.linkableWhenDisclosed === true,
  });
}

/** The `identity:core` schema, lifted from the enumerated registry. */
export function identitySchema(registry: CredentialRegistry = CREDENTIAL_REGISTRY): CredentialSchema {
  const entry = registry[IDENTITY_CREDENTIAL_TYPE];
  if (!entry) throw new Error("registry is missing identity:core");
  return schemaFromEntry(entry);
}

/**
 * The schema an issuer signs a request under. For `identity:core`, the
 * default is seven days on the `weekly-sunday` grid. The issuer uses one
 * day on the `daily` grid only if the holder lists it in `expGrids`.
 * Every other schema keeps the grid in its content-addressed definition.
 */
export function issuanceSchemaFor(
  schema: CredentialSchema,
  request: Pick<IssuanceRequest, "expGrids">,
): CredentialSchema {
  if (schema.id !== IDENTITY_CREDENTIAL_TYPE) return schema;
  const accepted: unknown = request.expGrids;
  if (Array.isArray(accepted) && accepted.includes(schema.expGrid)) return schema;
  if (schema.expGrid === IDENTITY_DEFAULT_EXP.expGrid) return schema;
  return Object.freeze({
    ...schema,
    expGrid: IDENTITY_DEFAULT_EXP.expGrid,
    validitySeconds: IDENTITY_DEFAULT_EXP.validitySeconds,
  });
}

/**
 * The schema a fact definition produces. `factId` is passed rather than
 * recomputed: it is the caller's job to have addressed the document, and a
 * schema built from a definition whose ID was never checked would let a
 * mismatched pair through to the header binding, which is the one place the
 * ID must be right.
 */
export function schemaFromDefinition(factId: FactId, definition: FactDefinition): CredentialSchema {
  return Object.freeze({
    id: factId,
    name: definition.name,
    messages: definitionLayout(definition),
    expGrid: definition.expGrid,
    validitySeconds: definition.validityDays * SECONDS_PER_DAY,
    consent: definition.consent,
    linkableWhenDisclosed: definition.linkableWhenDisclosed === true,
  });
}

/**
 * Resolves a credential ID to its layout. A resolver knows about the facts its
 * holder has been given definitions for and nothing else — an unknown ID is
 * `null`, never a guess.
 */
export interface SchemaResolver {
  resolve(id: CredentialSchemaId): CredentialSchema | null;
  /** Every fact ID this resolver knows, `identity:core` excluded. */
  factIds(): readonly FactId[];
}

/** Address errors that prevent building a resolver. */
export type SchemaResolverError = "SCHEMA_ID_NOT_A_FACT" | "SCHEMA_DUPLICATE_ID";

/** Resolver or the first rejected fact address. */
export type CreateSchemaResolverResult =
  | { ok: true; resolver: SchemaResolver }
  | { ok: false; reason: SchemaResolverError; detail?: string };

/** Configuration failures include grammar errors and a valid document under the wrong ID. */
export type CreateVerifiedSchemaResolverResult =
  | CreateSchemaResolverResult
  | { ok: false; reason: FactDefinitionError | "SCHEMA_ID_MISMATCH"; detail?: string };

/** Parse and authenticate every definition against its advertised content ID. */
export async function createVerifiedSchemaResolver(
  definitions: Iterable<readonly [string, unknown]>,
): Promise<CreateVerifiedSchemaResolverResult> {
  const checked = new Map<FactId, FactDefinition>();
  for (const [id, raw] of definitions) {
    if (!isFactId(id)) return { ok: false, reason: "SCHEMA_ID_NOT_A_FACT" };
    if (checked.has(id)) return { ok: false, reason: "SCHEMA_DUPLICATE_ID", detail: id };
    const parsed = await parseAndAddressFactDefinition(raw);
    if (!parsed.ok) return parsed;
    if (parsed.factId !== id) return { ok: false, reason: "SCHEMA_ID_MISMATCH", detail: id };
    checked.set(id, parsed.definition);
  }
  return createTrustedSchemaResolver(checked);
}

/**
 * The caller has already checked the definitions against their IDs.
 * Build a resolver over a set of addressed definitions. `identity:core` is
 * always resolvable and is never one of them.
 *
 * IDs are checked for well-formedness, not for trust: a resolver answering for
 * a fact says only "this is the layout that ID names", and whether a proof
 * under it is acceptable is the verifier's separate decision.
 */
export function createTrustedSchemaResolver(
  definitions: Iterable<readonly [FactId, FactDefinition]>,
  registry: CredentialRegistry = CREDENTIAL_REGISTRY,
): CreateSchemaResolverResult {
  const identity = identitySchema(registry);
  const facts = new Map<FactId, CredentialSchema>();
  for (const [factId, definition] of definitions) {
    if (!isFactId(factId)) return { ok: false, reason: "SCHEMA_ID_NOT_A_FACT", detail: String(factId) };
    if (facts.has(factId)) return { ok: false, reason: "SCHEMA_DUPLICATE_ID", detail: factId };
    facts.set(factId, schemaFromDefinition(factId, definition));
  }
  const ids = Object.freeze([...facts.keys()]);
  return {
    ok: true,
    resolver: Object.freeze({
      resolve: (id: CredentialSchemaId): CredentialSchema | null =>
        id === identity.id ? identity : (facts.get(id) ?? null),
      factIds: (): readonly FactId[] => ids,
    }),
  };
}

/**
 * Message count including the committed secret. Proof length also depends on disclosure count.
 */
export function schemaMessageCount(schema: CredentialSchema): number {
  return schema.messages.length + 1;
}

/**
 * Which width bucket a schema falls in, or null if it matches no shape. Used
 * to report the bucket, never to drive verification — the layout itself is
 * the authority.
 *
 * Note that `identity:core` is five messages wide and therefore shares the
 * `f1` bucket. That is a happy accident worth preserving: `identity:core` is
 * in EVERY presentation, so it is the largest crowd in the system, and a
 * one-value fact produces a proof indistinguishable in length from the one
 * proof everybody sends.
 */
export function schemaShapeId(schema: CredentialSchema): string | null {
  const total = schemaMessageCount(schema);
  for (const shape of Object.values(CREDENTIAL_SHAPES)) {
    if (shape.totalMessages === total) return shape.id;
  }
  return null;
}
