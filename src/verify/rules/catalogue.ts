import { isRuleId, type RuleId } from "./document.js";

/**
 * A rule catalog: a `(schemaId, version) → rule ID` map, and its grammar.
 *
 * A record's `schemaId` is a curated NAME. The catalog resolves it to the
 * content address of a rule document, which authenticates itself by hashing
 * to that address (its One digest, 256 lowercase hex characters). A bare
 * content address or CID in `schemaId` is refused: admitting one would let a
 * writer point readers at rules it wrote itself.
 *
 * The ledger's own three rules and their IDs are `ledgerRuleDocuments()`
 * (`@ultidem/sdk/verify`); this parser checks a catalog document's shape.
 */

export interface RuleCatalogueEntry {
  readonly schemaId: string;
  readonly version: string;
  readonly rule: RuleId;
}

/** Parsed collection of verification rules. */
export interface RuleCatalogue {
  readonly v: 1;
  readonly entries: readonly RuleCatalogueEntry[];
}

/** Reason a rule catalog could not be parsed. */
export type RuleCatalogueError = "CATALOGUE_MALFORMED" | "CATALOGUE_DUPLICATE_ENTRY" | "CATALOGUE_BARE_CID";

/** Parsed rule catalog or its rejection reason. */
export type ParseRuleCatalogueResult =
  | { ok: true; catalogue: RuleCatalogue }
  | { ok: false; reason: RuleCatalogueError; detail?: string };

/** Anything that looks like a CID (any multibase). Never a valid catalog NAME. */
const CID_LIKE = /^(?:b[a-z2-7]{50,}|Qm[1-9A-HJ-NP-Za-km-z]{44}|z[1-9A-HJ-NP-Za-km-z]{40,})$/;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** Validate a catalog document (as fetched, or as a reader's override). */
export function parseRuleCatalogue(input: unknown): ParseRuleCatalogueResult {
  if (!isRecord(input) || input.v !== 1 || !Array.isArray(input.entries)) {
    return { ok: false, reason: "CATALOGUE_MALFORMED" };
  }
  const seen = new Set<string>();
  const entries: RuleCatalogueEntry[] = [];
  for (const raw of input.entries) {
    if (
      !isRecord(raw) ||
      typeof raw.schemaId !== "string" ||
      raw.schemaId.length === 0 ||
      typeof raw.version !== "string" ||
      raw.version.length === 0 ||
      !isRuleId(raw.rule)
    ) {
      return { ok: false, reason: "CATALOGUE_MALFORMED" };
    }
    // A content address of ours is refused as a name exactly as a CID is.
    if (CID_LIKE.test(raw.schemaId) || isRuleId(raw.schemaId)) {
      return { ok: false, reason: "CATALOGUE_BARE_CID", detail: raw.schemaId };
    }
    const key = catalogueKey(raw.schemaId, raw.version);
    if (seen.has(key)) return { ok: false, reason: "CATALOGUE_DUPLICATE_ENTRY", detail: key };
    seen.add(key);
    entries.push(Object.freeze({ schemaId: raw.schemaId, version: raw.version, rule: raw.rule }));
  }
  return { ok: true, catalogue: Object.freeze({ v: 1, entries: Object.freeze(entries) }) };
}

const catalogueKey = (schemaId: string, version: string): string => `${schemaId}@${version}`;
