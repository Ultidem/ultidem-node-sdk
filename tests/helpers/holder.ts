import { beforeAll } from "vitest";
import { computeFactId, parseFactDefinition, createTrustedSchemaResolver, identitySchema,
  type CredentialSchema, type SchemaResolver, type PresentationRequest, type FactId, type FactDefinition,
} from "../../src/credentials/index.js";
import { createTestClientBindingIssuer } from "../../src/credentials/issuer-testkit.js";

const NOW = 1_755_900_000;
const NONCE = "holder-test-nonce-0123456789abcdef";
const ORIGIN = "https://rp.example";
const s = 0x1111111111111111111111111111111111111111111111111111111111111111n;
const seed = (n: number): Uint8Array => new Uint8Array(32).fill(n);
const window: { notBefore: number; notAfter: number } = { notBefore: NOW - 86_400, notAfter: NOW + 86_400 * 400 };

const define = (input: Record<string, unknown>): FactDefinition => {
  const parsed = parseFactDefinition(input);
  if (!parsed.ok) throw new Error(`bad fixture: ${parsed.reason} ${parsed.detail ?? ""}`);
  return parsed.definition;
};

const DEFINITIONS: Record<"email" | "phone" | "age" | "citizenUs", FactDefinition> = {
  email: define({
    v: 1,
    name: "email",
    shape: "f1",
    values: [{ name: "email", encoding: "utf8", disclosure: "request", kind: "value" }],
    expGrid: "month-end-next",
    validityDays: 30,
    consent: { label: "Verified email address", description: "An email address you have proven you control." },
  }),
  phone: define({
    v: 1,
    name: "phone",
    shape: "f1",
    values: [{ name: "phone_e164", encoding: "utf8", disclosure: "request", kind: "value" }],
    expGrid: "month-end-next",
    validityDays: 30,
    consent: { label: "Verified phone number", description: "A phone number you have proven you control." },
  }),
  age: define({
    v: 1,
    name: "age",
    shape: "f4",
    values: (["over_13", "over_16", "over_18", "over_21"] as const).map((name) => ({
      name,
      encoding: "u64",
      disclosure: "request",
      kind: "predicate",
    })),
    expGrid: "year-end-plus-5",
    validityDays: 1825,
    consent: { label: "Age", description: "Confirms you are older than a threshold." },
  }),
  citizenUs: define({
    v: 1,
    name: "citizen_us",
    shape: "f1",
    values: [{ name: "citizen", encoding: "u64", disclosure: "request", kind: "predicate" }],
    expGrid: "year-end-plus-1",
    validityDays: 365,
    consent: { label: "Citizen of the United States", description: "Confirms United States citizenship." },
  }),
} as const;

type FactName = keyof typeof DEFINITIONS;

let ids: Record<FactName, FactId>;
let client: PresentationRequest["client"];
let otherClient: PresentationRequest["client"];
let resolver: SchemaResolver;
let identity: CredentialSchema;

beforeAll(async () => {
  const idp = await createTestClientBindingIssuer();
  client = await idp.client({ clientId: "cli_rp", origins: [ORIGIN, "https://other.example"] });
  otherClient = await idp.client({ clientId: "cli_other", origins: [ORIGIN] });
  const entries = Object.entries(DEFINITIONS) as [FactName, FactDefinition][];
  const addressed = await Promise.all(
    entries.map(async ([name, definition]) => [name, await computeFactId(definition), definition] as const),
  );
  ids = Object.fromEntries(addressed.map(([name, id]) => [name, id])) as Record<FactName, FactId>;
  const built = createTrustedSchemaResolver(addressed.map(([, id, definition]) => [id, definition] as const));
  if (!built.ok) throw new Error(built.reason);
  resolver = built.resolver;
  identity = identitySchema();
}, 60_000);

export { NOW, NONCE, ORIGIN, s, seed, window, define, DEFINITIONS, ids, client, otherClient, resolver, identity };
