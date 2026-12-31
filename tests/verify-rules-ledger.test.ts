/**
 * the three v4 rule documents and the catalog.
 */
import { describe, expect, it } from "vitest";
import { parseRuleCatalogue, parseRuleDocument, computeRuleId } from "../src/verify/rules/index.js";
import { ledgerRuleDocuments, ledgerRuleGenerations, ledgerV4RuleIds, checkLedgerEnvelope } from "../src/verify/ledger/index.js";
import { vector , type Vec } from "./helpers/ledger.js";

const rules = vector("rules.json");
const commitments = vector("commitments.json");

describe("the three rule documents", () => {
  it("are pinned in the SDK, byte for byte", () => {
    const pinned = ledgerRuleDocuments();
    expect(pinned.map((r) => [r.schemaId, r.version, r.canonical, r.ruleId])).toEqual(
      rules.rules.map((r: Vec) => [r.schemaId, r.version, r.canonical, r.ruleId]),
    );
  });

  it("each parses with the closed rule-document parser and hashes to its rule ID", () => {
    for (const r of rules.rules) {
      const parsed = parseRuleDocument(JSON.parse(r.canonical));
      expect(parsed.ok).toBe(true);
      if (parsed.ok) expect(computeRuleId(parsed.document)).toBe(r.ruleId);
      expect(r.ruleId).toMatch(/^[0-9a-f]{256}$/);
    }
  });

  it("each is v 2 with exactly v, kind, record, holderSignature, params and description", () => {
    for (const r of rules.rules) {
      const d = JSON.parse(r.canonical);
      expect(Object.keys(d).sort()).toEqual(["description", "holderSignature", "kind", "params", "record", "v"]);
      expect(d.v).toBe(2);
      expect(d.kind).toBe("ultidem.rule");
      expect(d.holderSignature).toBe("statement/v1");
      expect(Object.keys(d.record).sort()).toEqual(["schemaId", "version"]);
    }
  });

  it("params: the subject-root rule names its generation's doc and profile versions", () => {
    const [sr, doc, profile] = rules.rules.map((r: Vec) => JSON.parse(r.canonical));
    expect(sr.params).toEqual({ doc: "3.0", maxDevices: 10, maxStatementBytes: 49152, profile: "2.0", slots: 16 });
    expect(doc.params).toEqual({});
    expect(profile.params).toEqual({});
  });

  it("the descriptions are the pinned text and hold no sidc, salt, recovery term, internal reference or wire-format sentence", () => {
    const [sr, doc, profile] = rules.rules.map((r: Vec) => JSON.parse(r.canonical).description);
    expect(sr).toBe("The device list of a self-signed identity. Each record carries its statement in the chain and is signed by a listed device; removals also by the removal key. It governs the saved data and the profile of its identity.");
    expect(doc).toMatch(/^.+\.$/);
    expect(profile).toMatch(/^.+\.$/);
    for (const r of rules.rules) expect(r.canonical).not.toMatch(/sidc|salt|recovery|foundingKey|ADR|Wire format|commitment|ruleSet|payload|conflict/i);
  });

  it("ledgerRuleGenerations maps generation 4.0 to its three rule IDs", () => {
    const gens = ledgerRuleGenerations();
    expect(Object.keys(gens)).toEqual(["4.0"]);
    expect(gens["4.0"]).toEqual({ root: rules.rules[0].ruleId, doc: rules.rules[1].ruleId, profile: rules.rules[2].ruleId });
    expect(rules.generations).toEqual(gens);
    expect(Object.isFrozen(gens)).toBe(true);
  });
});

describe("the closed rule-document parser", () => {
  const base = (): Vec => JSON.parse(rules.rules[1].canonical);

  it.each([
    ["holderSignature none", (d: Vec) => { d.holderSignature = "none"; }, "RULE_DOCUMENT_MALFORMED"],
    ["holderSignature missing", (d: Vec) => { delete d.holderSignature; }, "RULE_DOCUMENT_MALFORMED"],
    ["holderSignature of another scheme", (d: Vec) => { d.holderSignature = "statement/v2"; }, "RULE_DOCUMENT_MALFORMED"],
    ["v 1", (d: Vec) => { d.v = 1; }, "RULE_DOCUMENT_UNSUPPORTED_VERSION"],
    ["v 3", (d: Vec) => { d.v = 3; }, "RULE_DOCUMENT_UNSUPPORTED_VERSION"],
    ["v as text", (d: Vec) => { d.v = "2"; }, "RULE_DOCUMENT_UNSUPPORTED_VERSION"],
    ["the removed ruleSet", (d: Vec) => { d.ruleSet = "ultidem.ledger"; }, "RULE_DOCUMENT_UNKNOWN_KEY"],
    ["the removed commitment", (d: Vec) => { d.commitment = { extra: "none" }; }, "RULE_DOCUMENT_UNKNOWN_KEY"],
    ["the removed payload", (d: Vec) => { d.payload = { encoding: "json" }; }, "RULE_DOCUMENT_UNKNOWN_KEY"],
    ["the removed conflict", (d: Vec) => { d.conflict = "first"; }, "RULE_DOCUMENT_UNKNOWN_KEY"],
    ["an unknown record key", (d: Vec) => { d.record.cid = "x"; }, "RULE_DOCUMENT_UNKNOWN_KEY"],
    ["kind other than ultidem.rule", (d: Vec) => { d.kind = "ultidem.catalogue"; }, "RULE_DOCUMENT_MALFORMED"],
    ["description missing", (d: Vec) => { delete d.description; }, "RULE_DOCUMENT_MALFORMED"],
    ["params missing", (d: Vec) => { delete d.params; }, "RULE_DOCUMENT_MALFORMED"],
  ])("%s: refused", (_n, mutate, reason) => {
    const d = base();
    mutate(d);
    const parsed = parseRuleDocument(d);
    expect(parsed.ok).toBe(false);
    if (!parsed.ok) expect(parsed.reason).toBe(reason);
  });

  it("an old-format (v 1) rule document is refused", () => {
    const old = {
      v: 1, kind: "ultidem.rule", ruleSet: "ultidem.ledger", record: { schemaId: "ultidem.doc", version: "2.0" },
      commitment: { extra: "none" }, payload: { encoding: "json" }, conflict: "first", holderSignature: "none", params: {}, description: "x",
    };
    expect(parseRuleDocument(old).ok).toBe(false);
  });
});

describe("the catalogue", () => {
  it("the catalogue for self-signed authorities is exactly the three", () => {
    const parsed = parseRuleCatalogue(rules.catalogue);
    expect(parsed.ok).toBe(true);
    expect(rules.catalogue.entries.map((e: Vec) => `${e.schemaId} ${e.version}`)).toEqual(["ultidem.subject-root 4.0", "ultidem.doc 3.0", "ultidem.profile 2.0"]);
  });

  it("the closed set a migrate may not target is exactly the three v4 rule IDs", () => {
    expect([...ledgerV4RuleIds()]).toEqual(rules.closedSetForMigrate);
  });

  it("the subject-root rule has no cooldown parameter", () => {
    expect(JSON.stringify(JSON.parse(rules.rules[0].canonical).params)).not.toMatch(/cooldown/i);
  });
});

describe("envelopes under self-signed authorities", () => {
  const doc = commitments.doc.envelope;

  it.each([
    ["a subject root under version 3.0 (not this generation's)", (e: Vec) => { Object.assign(e, structuredClone(commitments.subjectRoot.envelope)); e.version = "3.0"; e.sequence = 2; }, "RULE_NOT_CATALOGUED"],
    ["a stream that is neither subject-root, profile nor a slot label", (e: Vec) => { e.record_stream = "keyring"; }, "RULE_NOT_CATALOGUED"],
    ["a stream named identity", (e: Vec) => { e.record_stream = "identity"; }, "RULE_NOT_CATALOGUED"],
    ["a slot record carrying a version", (e: Vec) => { e.version = "2.0"; }, "ENVELOPE_INVALID"],
    ["a slot record carrying a statement", (e: Vec) => { e.statement = "{}"; }, "ENVELOPE_INVALID"],
  ])("%s: %s", (_n, mutate, code) => {
    const e = structuredClone(doc);
    mutate(e);
    expect(checkLedgerEnvelope(e)).toEqual({ ok: false, code });
  });

  it("a profile envelope under an authority that is not self-signed is PROFILE_NOT_HOLDER_SIGNED", () => {
    const e = structuredClone(commitments.profile.envelope);
    e.authority_id = "ultidem";
    expect(checkLedgerEnvelope(e)).toEqual({ ok: false, code: "PROFILE_NOT_HOLDER_SIGNED" });
  });

  it("a subject root under version 5.0 is RULE_UNKNOWN for a verifier that does not know it (a possible genesis)", () => {
    const e = structuredClone(commitments.subjectRoot.envelope);
    e.version = "5.0";
    expect(checkLedgerEnvelope(e)).toEqual({ ok: false, code: "RULE_UNKNOWN" });
  });

  it("the three valid envelopes pass", () => {
    for (const k of ["subjectRoot", "doc", "profile"]) expect(checkLedgerEnvelope(commitments[k].envelope)).toEqual({ ok: true });
  });
});

it("retains immutable documents, ids and generations", () => {
  const docs = ledgerRuleDocuments();
  const ids = ledgerV4RuleIds();
  const document = docs[0]!.document as { record: object; params: object };
  for (const part of [docs, docs[0], document, document.record, document.params, ids]) expect(Object.isFrozen(part)).toBe(true);
  expect(Reflect.set(document.params, "slots", 1)).toBe(false);
  expect(ledgerRuleDocuments()).toBe(docs);
  expect(ledgerV4RuleIds()).toBe(ids);
  expect(ledgerRuleGenerations()).toBe(ledgerRuleGenerations());
});
