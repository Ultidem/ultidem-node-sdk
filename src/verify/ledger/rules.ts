import type { RuleDocument } from "../rules/document.js";
import { ledgerCanonicalJson } from "./encoding.js";
import { digestHex } from "../../suite/hash.js";
import type { LedgerRuleDocument } from "./index.js";

/**
 * The rule IDs of one generation, named by its subject-root version: the
 * subject-root rule and the saved-data and profile rules it governs.
 */
export interface LedgerRuleGeneration {
  readonly root: string;
  readonly doc: string;
  readonly profile: string;
}

// Fixed semantics of this rule family, not document fields: statement
// evidence is required, holder statement signatures are mandatory, conflicts
// resolve first-valid-in-chain-order, and a rule is identified by
// (schemaId, version) and pinned by its canonical bytes and rule ID.
const DOCUMENTS = [
  {
    "v": 2,
    "kind": "ultidem.rule",
    "record": { "schemaId": "ultidem.subject-root", "version": "4.0" },
    "holderSignature": "statement/v1",
    "params": { "doc": "3.0", "maxDevices": 10, "maxStatementBytes": 49152, "profile": "2.0", "slots": 16 },
    "description": "The device list of a self-signed identity. Each record carries its statement in the chain and is signed by a listed device; removals also by the removal key. It governs the saved data and the profile of its identity.",
  },
  {
    "v": 2,
    "kind": "ultidem.rule",
    "record": { "schemaId": "ultidem.doc", "version": "3.0" },
    "holderSignature": "statement/v1",
    "params": {},
    "description": "Saved data of a self-signed identity in one of its sixteen declared slots, signed by a listed device under the device list in force.",
  },
  {
    "v": 2,
    "kind": "ultidem.rule",
    "record": { "schemaId": "ultidem.profile", "version": "2.0" },
    "holderSignature": "statement/v1",
    "params": {},
    "description": "The sealed profile of a self-signed identity, signed by a listed device under the device list in force.",
  },
] as const satisfies readonly RuleDocument[];

function buildRules() {
  const documents = Object.freeze(DOCUMENTS.map(document => {
    Object.freeze(document.record);
    Object.freeze(document.params);
    Object.freeze(document);
    const canonical = ledgerCanonicalJson(document);
    return Object.freeze({ schemaId: document.record.schemaId, version: document.record.version,
      document, canonical, ruleId: digestHex(canonical) });
  }));
  const ids = Object.freeze(documents.map(rule => rule.ruleId));
  const generations = Object.freeze({ "4.0": Object.freeze({ root: ids[0]!, doc: ids[1]!, profile: ids[2]! }) });
  return { documents, ids, generations };
}

let cached: ReturnType<typeof buildRules> | undefined;

/** Immutable rule documents with their canonical bytes and content IDs. */
export function ledgerRuleDocuments(): readonly LedgerRuleDocument[] {
  return (cached ??= buildRules()).documents;
}

/** The rule IDs of generation "4.0" in subject root, saved data and profile order. */
export function ledgerV4RuleIds(): readonly string[] {
  return (cached ??= buildRules()).ids;
}

/** Immutable generation mapping indexed by subject-root version. */
export function ledgerRuleGenerations(): Readonly<Record<"4.0", LedgerRuleGeneration>> {
  return (cached ??= buildRules()).generations;
}
