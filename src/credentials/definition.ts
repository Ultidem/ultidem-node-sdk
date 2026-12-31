/** Fact definitions bind a fixed layout and its content address into each proof. */

import { isUnicodeText } from "../internal/utf8.js";
import { digestHex, isDigestHex } from "../suite/hash.js";
import { canonicalJson } from "./encoding.js";
import type { MessageValue } from "./encoding.js";
import type { DisclosureRule, ExpGrid, MessageEncoding, MessageSpec, ValueKind } from "./registry.js";

export type { ValueKind } from "./registry.js";

/** Encode text as UTF-8 bytes. */
const utf8 = new TextEncoder();

// ---------------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------------

/**
 * Shape IDs fix the number of slots. Adding a shape requires a new
 * presentation version. Prefer padding to the next supported width because
 * proof size reveals the width and a rare width can identify a holder.
 */
export type ShapeId = "f1" | "f4" | "f16";

/** Slot capacity and message layout for a fact shape. */
export interface ShapeSpec {
  readonly id: ShapeId;
  /** How many `v<n>` value slots the layout carries. */
  readonly valueSlots: number;
  /** Total messages INCLUDING index 0 (`s`), which no layout table lists. */
  readonly totalMessages: number;
}

/** Supported layouts keyed by shape ID. */
export const CREDENTIAL_SHAPES: Readonly<Record<ShapeId, ShapeSpec>> = Object.freeze({
  f1: Object.freeze({ id: "f1", valueSlots: 1, totalMessages: 5 }),
  f4: Object.freeze({ id: "f4", valueSlots: 4, totalMessages: 8 }),
  f16: Object.freeze({ id: "f16", valueSlots: 16, totalMessages: 20 }),
} as const);

/** All supported fact shape IDs. */
export const SHAPE_IDS: readonly ShapeId[] = Object.freeze(Object.keys(CREDENTIAL_SHAPES) as ShapeId[]);

/** Check whether a value names a supported shape. */
export const isShapeId = (value: unknown): value is ShapeId =>
  typeof value === "string" && Object.prototype.hasOwnProperty.call(CREDENTIAL_SHAPES, value);

/** Slot name for value index `i` (0-based): `v1`, `v2`, … */
export const valueSlotName = (index: number): string => `v${index + 1}`;

// ---------------------------------------------------------------------------
// The definition document
// ---------------------------------------------------------------------------

/** A `fact_id`: the content address of a definition, the One digest of its canonical bytes as 256 lowercase hex. */
export type FactId = string;

/**
 * A slot is either a PREDICATE — `u64`, established as exactly `1`, absent as
 * the constant `0` — or a VALUE the issuer always establishes.
 *
 * `0` means "not established", and
 * disclosing it would prove a negative. A predicate is disclosable only when
 * it is `1`; otherwise the holder omits the proof, which is deliberately
 * indistinguishable from declining or not holding.
 */
export interface FactValueSpec {
  /** Rendered in the consent prompt; the wire always uses the slot name. */
  readonly name: string;
  readonly encoding: MessageEncoding;
  readonly disclosure: DisclosureRule;
  readonly kind: ValueKind;
}

/** Public description of a fact, its signed values and consent text. */
export interface FactDefinition {
  readonly v: 1;
  /** Short machine-ish name, for logs and developer tooling. Not the ID. */
  readonly name: string;
  readonly shape: ShapeId;
  readonly values: readonly FactValueSpec[];
  readonly expGrid: ExpGrid;
  /**
   * Validity the issuer applies before snapping to `expGrid`. It belongs to
   * the definition, not the issuer, so every holder of a fact lands in the
   * same `exp` cohort however many authorities issue it.
   */
  readonly validityDays: number;
  /** Rendered verbatim in the consent prompt so the holder must reject misleading text. */
  readonly consent: { readonly label: string; readonly description: string };
  /** Whether disclosing this fact's values is a cross-origin correlator. */
  readonly linkableWhenDisclosed?: boolean;
}

/** Reason a fact definition failed validation. */
export type FactDefinitionError =
  | "DEFINITION_MALFORMED"
  | "DEFINITION_UNSUPPORTED_VERSION"
  | "DEFINITION_UNKNOWN_KEY"
  | "DEFINITION_UNKNOWN_SHAPE"
  | "DEFINITION_TOO_MANY_VALUES"
  | "DEFINITION_VALUE_INVALID"
  | "DEFINITION_DUPLICATE_VALUE"
  | "DEFINITION_UNKNOWN_GRID"
  | "DEFINITION_VALIDITY_INVALID"
  | "DEFINITION_CONSENT_INVALID";

/** Validated fact definition or a grammar error. */
export type ParseFactDefinitionResult =
  | { ok: true; definition: FactDefinition }
  | { ok: false; reason: FactDefinitionError; detail?: string };

const DEFINITION_KEYS = new Set([
  "v",
  "name",
  "shape",
  "values",
  "expGrid",
  "validityDays",
  "consent",
  "linkableWhenDisclosed",
]);
const VALUE_KEYS = new Set(["name", "encoding", "disclosure", "kind"]);
const CONSENT_KEYS = new Set(["label", "description"]);

const ENCODINGS = new Set<MessageEncoding>(["utf8", "u64", "day-number", "month-number"]);
const DISCLOSURES = new Set<DisclosureRule>(["never", "always", "request", "max-age"]);
const EXP_GRIDS = new Set<ExpGrid>(["daily", "weekly-sunday", "month-end-next", "year-end-plus-5", "year-end-plus-1"]);
const VALUE_KINDS = new Set<ValueKind>(["predicate", "value"]);

/** Bounds on `validityDays`: a day at the short end, ten years at the long. */
export const MIN_VALIDITY_DAYS = 1;
/** Maximum nominal lifetime before rounding to the expiry grid. */
export const MAX_VALIDITY_DAYS = 3650;

/** Maximum length of a fact label. */
export const MAX_CONSENT_LABEL_CHARS = 64;
/** Maximum length of consent copy. */
export const MAX_CONSENT_DESCRIPTION_CHARS = 280;
/** Maximum length of a defined slot name. */
export const MAX_VALUE_NAME_CHARS = 40;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const hasOnlyKeys = (obj: Record<string, unknown>, allowed: Set<string>): boolean =>
  Object.keys(obj).every((key) => allowed.has(key));

/** `[a-z0-9_]` and nothing else: a name that renders identically everywhere. */
const isSafeName = (value: unknown, max: number): value is string =>
  typeof value === "string" && value.length > 0 && value.length <= max && /^[a-z0-9_]+$/.test(value);

// Control characters are exactly what this rejects, so the rule is inverted here.
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const ANGLE_BRACKETS = /[<>]/;
const URL_LIKE = /:\/\/|\b(?:javascript|data|vbscript):/i;

/**
 * The definition author supplies text for a security-sensitive prompt.
 * Reject control characters, angle brackets and URL schemes so consent
 * labels can be displayed as plain text.
 */
const isSafeConsentText = (value: unknown, max: number): value is string => {
  if (!isUnicodeText(value) || value.length === 0 || value.length > max) return false;
  if (CONTROL_CHARS.test(value)) return false;
  if (ANGLE_BRACKETS.test(value)) return false;
  if (URL_LIKE.test(value)) return false;
  return value.trim() === value;
};

/**
 * Validate a definition document. Unknown keys are rejected rather than
 * ignored: an unknown key changes the address, so tolerating one would let a
 * minter carry arbitrary data under a fact ID that looks like a fact everyone
 * has already agreed to.
 */
export function parseFactDefinition(input: unknown): ParseFactDefinitionResult {
  if (!isRecord(input)) return { ok: false, reason: "DEFINITION_MALFORMED" };
  if (!hasOnlyKeys(input, DEFINITION_KEYS)) {
    const extra = Object.keys(input).find((key) => !DEFINITION_KEYS.has(key));
    return { ok: false, reason: "DEFINITION_UNKNOWN_KEY", ...(extra ? { detail: extra } : {}) };
  }
  if (input.v !== 1) return { ok: false, reason: "DEFINITION_UNSUPPORTED_VERSION" };
  if (!isSafeName(input.name, MAX_VALUE_NAME_CHARS)) {
    return { ok: false, reason: "DEFINITION_MALFORMED", detail: "name" };
  }
  if (!isShapeId(input.shape)) return { ok: false, reason: "DEFINITION_UNKNOWN_SHAPE" };
  if (!EXP_GRIDS.has(input.expGrid as ExpGrid)) return { ok: false, reason: "DEFINITION_UNKNOWN_GRID" };
  if (
    !Number.isSafeInteger(input.validityDays) ||
    (input.validityDays as number) < MIN_VALIDITY_DAYS ||
    (input.validityDays as number) > MAX_VALIDITY_DAYS
  ) {
    return { ok: false, reason: "DEFINITION_VALIDITY_INVALID" };
  }

  if (!Array.isArray(input.values) || input.values.length === 0) {
    return { ok: false, reason: "DEFINITION_VALUE_INVALID", detail: "values" };
  }
  const shape = CREDENTIAL_SHAPES[input.shape];
  if (input.values.length > shape.valueSlots) {
    return {
      ok: false,
      reason: "DEFINITION_TOO_MANY_VALUES",
      detail: `${input.values.length} > ${shape.valueSlots}`,
    };
  }
  const seen = new Set<string>();
  const values: FactValueSpec[] = [];
  for (const raw of input.values) {
    if (!isRecord(raw) || !hasOnlyKeys(raw, VALUE_KEYS)) {
      return { ok: false, reason: "DEFINITION_VALUE_INVALID" };
    }
    if (!isSafeName(raw.name, MAX_VALUE_NAME_CHARS)) {
      return { ok: false, reason: "DEFINITION_VALUE_INVALID", detail: "name" };
    }
    if (!ENCODINGS.has(raw.encoding as MessageEncoding)) {
      return { ok: false, reason: "DEFINITION_VALUE_INVALID", detail: "encoding" };
    }
    if (!DISCLOSURES.has(raw.disclosure as DisclosureRule)) {
      return { ok: false, reason: "DEFINITION_VALUE_INVALID", detail: "disclosure" };
    }
    if (!VALUE_KINDS.has(raw.kind as ValueKind)) {
      return { ok: false, reason: "DEFINITION_VALUE_INVALID", detail: "kind" };
    }
    // A predicate's absent state is the constant 0, which only `u64` encodes.
    if (raw.kind === "predicate" && raw.encoding !== "u64") {
      return { ok: false, reason: "DEFINITION_VALUE_INVALID", detail: "predicate encoding" };
    }
    if (seen.has(raw.name)) return { ok: false, reason: "DEFINITION_DUPLICATE_VALUE", detail: raw.name };
    seen.add(raw.name);
    values.push(
      Object.freeze({
        name: raw.name,
        encoding: raw.encoding as MessageEncoding,
        disclosure: raw.disclosure as DisclosureRule,
        kind: raw.kind as ValueKind,
      }),
    );
  }

  if (!isRecord(input.consent) || !hasOnlyKeys(input.consent, CONSENT_KEYS)) {
    return { ok: false, reason: "DEFINITION_CONSENT_INVALID" };
  }
  if (!isSafeConsentText(input.consent.label, MAX_CONSENT_LABEL_CHARS)) {
    return { ok: false, reason: "DEFINITION_CONSENT_INVALID", detail: "label" };
  }
  if (!isSafeConsentText(input.consent.description, MAX_CONSENT_DESCRIPTION_CHARS)) {
    return { ok: false, reason: "DEFINITION_CONSENT_INVALID", detail: "description" };
  }
  if (input.linkableWhenDisclosed !== undefined && typeof input.linkableWhenDisclosed !== "boolean") {
    return { ok: false, reason: "DEFINITION_MALFORMED", detail: "linkableWhenDisclosed" };
  }

  return {
    ok: true,
    definition: Object.freeze({
      v: 1,
      name: input.name,
      shape: input.shape,
      values: Object.freeze(values),
      expGrid: input.expGrid as ExpGrid,
      validityDays: input.validityDays as number,
      consent: Object.freeze({ label: input.consent.label, description: input.consent.description }),
      ...(input.linkableWhenDisclosed === undefined ? {} : { linkableWhenDisclosed: input.linkableWhenDisclosed }),
    }),
  };
}

// ---------------------------------------------------------------------------
// Layout composition
// ---------------------------------------------------------------------------

const IAT: MessageSpec = Object.freeze({ name: "iat", encoding: "u64", disclosable: false, disclosure: "never" });
const EXP: MessageSpec = Object.freeze({ name: "exp", encoding: "u64", disclosable: true, disclosure: "always" });
const VERIFIED_AT: MessageSpec = Object.freeze({
  name: "verified_at",
  encoding: "month-number",
  disclosable: true,
  disclosure: "max-age",
});

/** An unused value slot: signed as a hidden constant `0`, never disclosable. */
const unusedSlot = (index: number): MessageSpec =>
  Object.freeze({
    name: valueSlotName(index),
    encoding: "u64",
    disclosable: false,
    disclosure: "never",
    kind: "predicate",
  });

/**
 * The known-message layout a definition produces, in wire order after index 0
 * (`s`), exactly as `CredentialTypeEntry.messages` does for an enumerated
 * type. Wire names are slot names (`v1`…); the definition's human names are
 * for the consent prompt only, so a definition cannot move a value's index by
 * renaming it.
 */
export function definitionLayout(definition: FactDefinition): readonly MessageSpec[] {
  const shape = CREDENTIAL_SHAPES[definition.shape];
  const slots: MessageSpec[] = [];
  for (let i = 0; i < shape.valueSlots; i += 1) {
    const spec = definition.values[i];
    slots.push(
      spec === undefined
        ? unusedSlot(i)
        : Object.freeze({
            name: valueSlotName(i),
            encoding: spec.encoding,
            disclosable: spec.disclosure !== "never",
            disclosure: spec.disclosure,
            kind: spec.kind,
            label: spec.name,
          }),
    );
  }
  return Object.freeze([...slots, VERIFIED_AT, IAT, EXP]);
}

/**
 * Translate values keyed by their DEFINITION names into the slot names the
 * layout signs (`v1`…). Issuers think in `{ over_18: 1 }`; the wire is
 * `{ v1: 1 }`, and the mapping is positional, so hand-writing it is an
 * off-by-one waiting to happen.
 *
 * An unknown name is an error rather than a silent drop: a value the issuer
 * believed it established but that never reached the signature would produce
 * a credential asserting less than the issuer intended.
 */
export function establishedBySlot(
  definition: FactDefinition,
  byName: Record<string, MessageValue>,
): { ok: true; established: Record<string, MessageValue> } | { ok: false; unknown: string } {
  const index = new Map(definition.values.map((spec, i) => [spec.name, valueSlotName(i)]));
  const established: Record<string, MessageValue> = {};
  for (const [name, value] of Object.entries(byName)) {
    const slot = index.get(name);
    if (slot === undefined) return { ok: false, unknown: name };
    established[slot] = value;
  }
  return { ok: true, established };
}

/** The human name a slot renders as in the consent prompt, if it is in use. */
export function slotDisplayName(definition: FactDefinition, slot: string): string | null {
  const slots = CREDENTIAL_SHAPES[definition.shape].valueSlots;
  for (let i = 0; i < slots; i += 1) {
    if (valueSlotName(i) === slot) return definition.values[i]?.name ?? null;
  }
  return null;
}

/**
 * All-`1` establishment for a set of predicate names — the
 * fact-family helper, slot-addressed. `completeIssuedMessages` fills the
 * unestablished predicates with hidden `0`, so the caller passes only what it
 * vouches for. An unknown name, or one that is not a predicate, throws: an
 * issuer vouching for something the definition does not describe is a bug,
 * never a silent omission.
 */
export function establishPredicates(
  definition: FactDefinition,
  names: readonly string[],
): Record<string, MessageValue> {
  const out: Record<string, MessageValue> = {};
  for (const name of names) {
    const index = definition.values.findIndex((v) => v.name === name);
    if (index < 0) throw new Error(`${definition.name}: "${name}" is not a value of this fact`);
    if (definition.values[index]?.kind !== "predicate") {
      throw new Error(`${definition.name}: "${name}" is not a predicate`);
    }
    out[valueSlotName(index)] = 1;
  }
  return out;
}

// ---------------------------------------------------------------------------
// fact_id — the content address of the definition's canonical bytes
// ---------------------------------------------------------------------------

/**
 * `fact_id` for a definition. The canonical serialization is the SDK's own
 * `canonicalJson` — recursively sorted keys, no whitespace, `undefined`
 * dropped — which for this document's value space (no floats, no absent
 * fields beyond the optional boolean) is byte-identical to RFC 8785 JCS.
 *
 * Match all 256 lowercase hexadecimal characters exactly. Do not normalize
 * an incoming ID before comparison.
 */
export async function computeFactId(definition: FactDefinition): Promise<FactId> {
  return contentIdForBytes(utf8.encode(canonicalJson(definition)));
}

/**
 * The content address of a document's canonical bytes: their One digest,
 * `D(bytes) = SHA-512(bytes) || SHA3-512(bytes)`, as 256 lowercase hex
 * characters.
 *
 * Fact definitions and ledger rules share this address format.
 *
 * Storage locators are separate from the digest used to authenticate the bytes.
 */
export function contentIdForBytes(bytes: Uint8Array): string {
  return digestHex(bytes);
}

/** Validated definition with its content address, or a grammar error. */
export type AddressFactDefinitionResult =
  | { ok: true; factId: FactId; definition: FactDefinition }
  | { ok: false; reason: FactDefinitionError; detail?: string };

/** Parse and address a document in one step, so an ID always names a valid definition. */
export async function parseAndAddressFactDefinition(input: unknown): Promise<AddressFactDefinitionResult> {
  const parsed = parseFactDefinition(input);
  if (!parsed.ok) return parsed;
  return { ok: true, factId: await computeFactId(parsed.definition), definition: parsed.definition };
}

/**
 * Shape check for a `fact_id` on the wire. This is a well-formedness test, not
 * a trust test: a verifier accepts a fact because it asked for that ID, never
 * because the string parses.
 */
export function isFactId(value: unknown): value is FactId {
  return isContentId(value);
}

/**
 * Shape check for a content address made by {@link contentIdForBytes}: exactly
 * 256 lowercase hex characters. An address of any other form (the `bafk…` of
 * a CID included) is not one.
 */
export function isContentId(value: unknown): value is string {
  return isDigestHex(value);
}
