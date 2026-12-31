import { beforeAll, describe, expect, it } from "vitest";
import { computeFactId, parseFactDefinition } from "../src/credentials/definition.js";
import type { FactDefinition, FactId } from "../src/credentials/definition.js";
import { createTrustedSchemaResolver } from "../src/credentials/schema.js";
import type { SchemaResolver } from "../src/credentials/schema.js";
import { createTestClientBindingIssuer } from "../src/credentials/issuer-testkit.js";
import { validateWalletRequest } from "../src/credentials/request.js";
import { MAX_PROOFS_PER_REQUEST } from "../src/credentials/CIPHERSUITE.js";
import { IDENTITY_CREDENTIAL_TYPE } from "../src/credentials/registry.js";

const define = (overrides: Record<string, unknown> = {}): FactDefinition => {
  const result = parseFactDefinition({
    v: 1,
    name: "over_18",
    shape: "f1",
    values: [{ name: "over_18", encoding: "u64", disclosure: "request", kind: "predicate" }],
    expGrid: "year-end-plus-5",
    validityDays: 1825,
    consent: { label: "Over 18", description: "Confirms you are at least 18 years old." },
    ...overrides,
  });
  if (!result.ok) throw new Error(`bad fixture: ${result.reason}`);
  return result.definition;
};

const NONCE = "n".repeat(32);
const ORIGIN = "https://rp.example";

let resolver: SchemaResolver;
let over18: FactId;
let over18v2: FactId;
let email: FactId;
let hidden: FactId;
let unknownFact: FactId;
let client: { issuer: string; id: string; binding: string };
let mintBinding: (input: { clientId: string; origins: string[] }) => Promise<string>;

beforeAll(async () => {
  const idp = await createTestClientBindingIssuer("https://idp.test");
  client = await idp.client({ clientId: "cli_rp", origins: [ORIGIN] });
  mintBinding = idp.mint;
  const a = define();
  // A revision: same slot layout, different consent prose, so a different id.
  const b = define({ consent: { label: "Over 18", description: "Confirms you are 18 or older." } });
  const c = define({
    name: "email",
    values: [{ name: "email", encoding: "utf8", disclosure: "request", kind: "value" }],
    expGrid: "month-end-next",
    validityDays: 30,
    consent: { label: "Email address", description: "Shares your verified email address." },
    linkableWhenDisclosed: true,
  });
  // Same slot, but never disclosable — an accept-set pairing this with `a`
  // would give the RP a different answer depending on which one is held.
  const d = define({
    name: "over_18_sealed",
    values: [{ name: "over_18", encoding: "u64", disclosure: "never", kind: "predicate" }],
  });
  const e = define({ name: "unheld" });
  const ids: FactId[] = await Promise.all([a, b, c, d, e].map((definition) => computeFactId(definition)));
  [over18, over18v2, email, hidden, unknownFact] = ids as [FactId, FactId, FactId, FactId, FactId];
  const built = createTrustedSchemaResolver([
    [over18, a],
    [over18v2, b],
    [email, c],
    [hidden, d],
  ]);
  if (!built.ok) throw new Error(built.reason);
  resolver = built.resolver;
}, 60_000);

const request = (credentials: unknown[], overrides: Record<string, unknown> = {}): unknown => ({
  v: 2,
  origin: ORIGIN,
  client,
  nonce: NONCE,
  credentials,
  ...overrides,
});

const reasonOf = (input: unknown): string => {
  const result = validateWalletRequest(input, resolver);
  return result.ok ? "ok" : result.reason;
};

describe("validateWalletRequest", () => {
  it("accepts a well-formed request", () => {
    const result = validateWalletRequest(
      request([{ facts: [over18], disclose: ["v1"] }]),
      resolver,
    );
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.request.credentials[0]?.facts).toEqual([over18]);
    expect(result.request.origin).toBe(ORIGIN);
  });

  it("rejects the request envelope's usual failures", () => {
    expect(reasonOf(null)).toBe("MALFORMED_REQUEST");
    expect(reasonOf(request([], { extra: 1 }))).toBe("MALFORMED_REQUEST");
    expect(reasonOf(request([], { v: 1 }))).toBe("UNSUPPORTED_VERSION");
    expect(reasonOf(request([], { origin: "https://rp.example/" }))).toBe("ORIGIN_NOT_CANONICAL");
    expect(reasonOf(request([], { nonce: "short" }))).toBe("NONCE_INVALID");
  });

  it("requires a client whose binding names this issuer, client and origin", async () => {
    expect(reasonOf(request([], { client: undefined }))).toBe("CLIENT_INVALID");
    expect(reasonOf(request([], { client: { ...client, extra: 1 } }))).toBe("CLIENT_INVALID");
    expect(reasonOf(request([], { client: { ...client, issuer: "https://idp.test/" } }))).toBe("CLIENT_INVALID");
    expect(reasonOf(request([], { client: { ...client, binding: "not-a-jws" } }))).toBe("CLIENT_INVALID");
    expect(reasonOf(request([], { client: { ...client, id: "cli_other" } }))).toBe("CLIENT_BINDING_MISMATCH");
    const elsewhere = await mintBinding({ clientId: "cli_rp", origins: ["https://elsewhere.example"] });
    expect(reasonOf(request([], { client: { ...client, binding: elsewhere } }))).toBe("CLIENT_BINDING_MISMATCH");
  });

  // the cap counts entries, not definitions.
  it("counts entries against the cap, never accept-set members", () => {
    const many = Array.from({ length: MAX_PROOFS_PER_REQUEST + 1 }, () => ({
      facts: [over18],
      disclose: [],
    }));
    expect(reasonOf(request(many))).toBe("TOO_MANY_PROOFS");

    // One entry, three acceptable revisions: one proof, one consent row.
    expect(reasonOf(request([{ facts: [over18, over18v2], disclose: ["v1"] }]))).toBe("ok");
  });

  it("requires a non-empty, well-formed, resolvable accept-set", () => {
    expect(reasonOf(request([{ facts: [], disclose: [] }]))).toBe("FACTS_EMPTY");
    expect(reasonOf(request([{ facts: ["age"], disclose: [] }]))).toBe("FACT_ID_MALFORMED");
    expect(reasonOf(request([{ facts: [unknownFact], disclose: [] }]))).toBe("UNKNOWN_FACT");
    expect(reasonOf(request([{ facts: [IDENTITY_CREDENTIAL_TYPE], disclose: [] }]))).toBe(
      "IDENTITY_CORE_NOT_REQUESTABLE",
    );
  });

  it("rejects a fact repeated within an entry or across entries", () => {
    expect(reasonOf(request([{ facts: [over18, over18], disclose: [] }]))).toBe("DUPLICATE_FACT");
    expect(
      reasonOf(
        request([
          { facts: [over18], disclose: [] },
          { facts: [over18v2, over18], disclose: [] },
        ]),
      ),
    ).toBe("DUPLICATE_FACT");
  });

  it("checks disclosed names against the layout", () => {
    expect(reasonOf(request([{ facts: [over18], disclose: ["over_18"] }]))).toBe("UNKNOWN_MESSAGE");
    expect(reasonOf(request([{ facts: [over18], disclose: ["v2"] }]))).toBe("UNKNOWN_MESSAGE");
    expect(reasonOf(request([{ facts: [over18], disclose: ["iat"] }]))).toBe("MESSAGE_NOT_DISCLOSABLE");
    expect(reasonOf(request([{ facts: [over18], disclose: ["exp"] }]))).toBe("MESSAGE_NOT_DISCLOSABLE");
    expect(reasonOf(request([{ facts: [over18], disclose: ["v1", "v1"] }]))).toBe("MALFORMED_REQUEST");
  });

  // Whichever revision the holder presents, the RP must get the same shape.
  it("requires every member of an accept-set to agree about a disclosed name", () => {
    expect(reasonOf(request([{ facts: [over18, hidden], disclose: ["v1"] }]))).toBe("ACCEPT_SET_DISAGREES");
    // Same slot, different encoding and kind — a value where the other is a predicate.
    expect(reasonOf(request([{ facts: [over18, email], disclose: ["v1"] }]))).toBe("ACCEPT_SET_DISAGREES");
    // Disagreement only matters for names actually requested.
    expect(reasonOf(request([{ facts: [over18, hidden], disclose: [] }]))).toBe("ok");
  });

  // Every shape carries verified_at, so freshness is askable of any fact.
  it("allows maxAgeDays on any fact and validates it", () => {
    expect(reasonOf(request([{ facts: [over18], disclose: ["v1"], maxAgeDays: 365 }]))).toBe("ok");
    expect(reasonOf(request([{ facts: [email], disclose: ["v1"], maxAgeDays: 365 }]))).toBe("ok");
    expect(reasonOf(request([{ facts: [over18], disclose: [], maxAgeDays: 0 }]))).toBe("MAX_AGE_INVALID");
    expect(reasonOf(request([{ facts: [over18], disclose: [], maxAgeDays: 1.5 }]))).toBe("MAX_AGE_INVALID");
  });

  it("rejects unknown keys on an entry", () => {
    expect(reasonOf(request([{ facts: [over18], disclose: [], type: "age" }]))).toBe("MALFORMED_REQUEST");
  });

  // A holder resolves only the facts it holds and treats an unheld
  // fact an omitted proof, so refusing the whole request would announce it.
  it("allows an unresolvable fact for a holder, and still checks the resolvable ones", () => {
    const holderView = (input: unknown): string => {
      const result = validateWalletRequest(input, resolver, { allowUnresolved: true });
      return result.ok ? "ok" : result.reason;
    };
    expect(holderView(request([{ facts: [unknownFact], disclose: ["v1"] }]))).toBe("ok");
    expect(reasonOf(request([{ facts: [unknownFact], disclose: ["v1"] }]))).toBe("UNKNOWN_FACT");
    // A resolvable member still governs: the layout is checkable, so check it.
    expect(holderView(request([{ facts: [over18, unknownFact], disclose: ["iat"] }]))).toBe(
      "MESSAGE_NOT_DISCLOSABLE",
    );
    // And structure is enforced regardless of resolvability.
    expect(holderView(request([{ facts: ["age"], disclose: [] }]))).toBe("FACT_ID_MALFORMED");
  });

  it("carries a detail naming what failed", () => {
    const result = validateWalletRequest(request([{ facts: [unknownFact], disclose: [] }]), resolver);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.detail).toBe(unknownFact);
  });
});

it("bounds each accept-set before resolving its facts", () => {
  const facts = Array.from({ length: 65 }, (_, i) => i.toString(16).padStart(256, "0"));
  const check = () => validateWalletRequest(request([{ facts, disclose: [] }]), resolver, { allowUnresolved: true });
  expect(check()).toMatchObject({ reason: "MALFORMED_REQUEST" });
  facts.pop();
  expect(check().ok).toBe(true);
});

it("refuses malformed disclosure text even for an unresolved holder entry", () => {
  const input = request([{ facts: [unknownFact], disclose: ["\ud800"] }]);
  expect(validateWalletRequest(input, resolver, { allowUnresolved: true }))
    .toMatchObject({ reason: "MALFORMED_REQUEST" });
});
