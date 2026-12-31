import { contentIdForBytes, isContentId } from "../../credentials/definition.js";
import { canonicalJson } from "../../credentials/encoding.js";

/**
 * The rule document: the grammar of one record type's rules.
 *
 * A rule document names one record type and version and parameterizes the
 * rule a reader implements for it. It is canonical JSON, content-addressed
 * (its rule ID is the One digest of its canonical bytes, 256 lowercase hex)
 * and immutable by construction: editing it produces a different ID. The
 * document is DATA, never code.
 *
 * Format `"v": 2`. The ledger's three documents are `ledgerRuleDocuments()`;
 * for example:
 *
 * ```json
 * {
 *   "v": 2,
 *   "kind": "ultidem.rule",
 *   "record": { "schemaId": "ultidem.doc", "version": "3.0" },
 *   "holderSignature": "statement/v1",
 *   "params": {},
 *   "description": "…"
 * }
 * ```
 *
 * Fixed semantics of the rule family, not document fields: statement evidence
 * is required, holder statement signatures are mandatory, conflicts resolve
 * first-valid-in-chain-order, and a rule is identified uniquely by
 * (schemaId, version) and pinned by its canonical bytes and rule ID.
 */

/** A rule ID: the One digest of a rule document's canonical bytes, 256 lowercase hex. */
export type RuleId = string;

/** How the holder signs a record: `statement/v1`, a listed device's signature over the statement. The only value. */
export type RuleHolderSignature = "statement/v1";

/** A parameter value. Integers only: the canonical form has no float spelling. */
export type RuleParamValue = string | number | boolean;

/** Record category to which a verification rule applies. */
export interface RuleRecordType {
  readonly schemaId: string;
  readonly version: string;
}

/** A parsed verification rule and its parameters. */
export interface RuleDocument {
  readonly v: 2;
  readonly kind: "ultidem.rule";
  readonly record: RuleRecordType;
  readonly holderSignature: RuleHolderSignature;
  readonly params: Readonly<Record<string, RuleParamValue>>;
  /** Plain text for auditors. Part of the ID, so it is written to last. */
  readonly description: string;
}

/** Reason a rule document could not be parsed. */
export type RuleDocumentError =
  | "RULE_DOCUMENT_MALFORMED"
  | "RULE_DOCUMENT_UNSUPPORTED_VERSION"
  | "RULE_DOCUMENT_UNKNOWN_KEY";

/** Parsed rule document or its rejection reason. */
export type ParseRuleDocumentResult =
  | { ok: true; document: RuleDocument }
  | { ok: false; reason: RuleDocumentError; detail?: string };

const DOCUMENT_KEYS = new Set(["v", "kind", "record", "holderSignature", "params", "description"]);
const RECORD_KEYS = new Set(["schemaId", "version"]);

/** Longest `description`, in characters. */
export const MAX_RULE_DESCRIPTION_CHARS = 1000;
/** Most `params` entries a document may carry. */
export const MAX_RULE_PARAMS = 32;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const unknownKey = (obj: Record<string, unknown>, allowed: Set<string>): string | undefined =>
  Object.keys(obj).find((key) => !allowed.has(key));

/** Dotted lower-case identifier: `ultidem.doc`, `ultidem.doc/v2`. */
const NAME_PATTERN = /^[a-z0-9][a-z0-9._/-]{0,127}$/;
const VERSION_PATTERN = /^[0-9]+(?:\.[0-9]+){0,2}$/;
const PARAM_KEY_PATTERN = /^[a-zA-Z][a-zA-Z0-9]{0,63}$/;
// Control characters are exactly what this rejects.
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u0008\u000b-\u001f\u007f]/;

const malformed = (detail: string): ParseRuleDocumentResult => ({
  ok: false,
  reason: "RULE_DOCUMENT_MALFORMED",
  detail,
});

/**
 * Validate a rule document. Unknown keys are rejected, not ignored: an unknown
 * key changes the ID, so tolerating one would let a document carry data no
 * reader checks under an ID that looks curated.
 */
export function parseRuleDocument(input: unknown): ParseRuleDocumentResult {
  if (!isRecord(input)) return malformed("document");
  const extra = unknownKey(input, DOCUMENT_KEYS);
  if (extra !== undefined) return { ok: false, reason: "RULE_DOCUMENT_UNKNOWN_KEY", detail: extra };
  if (input.v !== 2) return { ok: false, reason: "RULE_DOCUMENT_UNSUPPORTED_VERSION" };
  if (input.kind !== "ultidem.rule") return malformed("kind");

  const record = input.record;
  if (!isRecord(record)) return malformed("record");
  const recordExtra = unknownKey(record, RECORD_KEYS);
  if (recordExtra !== undefined) return { ok: false, reason: "RULE_DOCUMENT_UNKNOWN_KEY", detail: `record.${recordExtra}` };
  if (typeof record.schemaId !== "string" || !NAME_PATTERN.test(record.schemaId)) return malformed("record.schemaId");
  if (typeof record.version !== "string" || !VERSION_PATTERN.test(record.version)) return malformed("record.version");

  // Every rule of this family is holder-signed: `none` is refused.
  if (input.holderSignature !== "statement/v1") return malformed("holderSignature");

  const params = input.params;
  if (!isRecord(params)) return malformed("params");
  const paramKeys = Object.keys(params);
  if (paramKeys.length > MAX_RULE_PARAMS) return malformed("params: too many");
  const frozenParams: Record<string, RuleParamValue> = {};
  for (const key of paramKeys) {
    const value = params[key];
    if (!PARAM_KEY_PATTERN.test(key)) return malformed(`params.${key}`);
    const valid =
      typeof value === "boolean" ||
      (typeof value === "number" && Number.isSafeInteger(value)) ||
      (typeof value === "string" && value.length <= 256 && !CONTROL_CHARS.test(value));
    if (!valid) return malformed(`params.${key}`);
    frozenParams[key] = value;
  }

  if (
    typeof input.description !== "string" ||
    input.description.length === 0 ||
    input.description.length > MAX_RULE_DESCRIPTION_CHARS ||
    CONTROL_CHARS.test(input.description)
  ) {
    return malformed("description");
  }

  return {
    ok: true,
    document: Object.freeze({
      v: 2,
      kind: "ultidem.rule",
      record: Object.freeze({
        schemaId: record.schemaId,
        version: record.version,
      }),
      holderSignature: "statement/v1",
      params: Object.freeze(frozenParams),
      description: input.description,
    }),
  };
}

/** The canonical bytes of a rule document — what its ID hashes and what gets pinned. */
export function canonicalRuleBytes(document: RuleDocument): Uint8Array {
  return new TextEncoder().encode(canonicalJson(document));
}

/** Content address of canonical bytes: their One digest, 256 lowercase hex characters. */
export function ruleIdForBytes(bytes: Uint8Array): RuleId {
  return contentIdForBytes(bytes);
}

/** A rule document's ID: the content address (One digest) of its canonical bytes. */
export function computeRuleId(document: RuleDocument): RuleId {
  return ruleIdForBytes(canonicalRuleBytes(document));
}

/** Well-formedness of a rule ID. Not a trust test: trust comes from the catalog. */
export function isRuleId(value: unknown): value is RuleId {
  return isContentId(value);
}
