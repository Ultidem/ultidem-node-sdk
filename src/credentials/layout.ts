/**
 * Layout ↔ message bytes. Shared by issuer, holder and verifier so all three
 * encode a credential's known messages identically.
 *
 * Driven by `CredentialSchema`, so the same code serves the
 * enumerated `identity:core` and any content-addressed fact.
 */

import { encodeMessage, isValidMessageValue, isOnExpGrid, monthNumber, snapExp } from "./encoding.js";
import type { MessageValue } from "./encoding.js";
import type { CredentialSchema } from "./schema.js";

/** Reason the supplied values failed layout checks. */
export type LayoutError =
  | "MESSAGE_MISSING"
  | "MESSAGE_UNKNOWN"
  | "MESSAGE_TYPE_INVALID"
  | "EXP_OFF_GRID";

/** Ordered message bytes or the failed layout check. */
export type EncodeLayoutResult =
  | { ok: true; messages: Uint8Array[] }
  | { ok: false; reason: LayoutError; name?: string };

/**
 * Encode a complete known-message set in layout order. Every message must be
 * present and well-typed, nothing extra may be present, and `exp` must lie on
 * the schema's grid.
 */
export function encodeCredentialMessages(
  schema: CredentialSchema,
  values: Record<string, unknown>,
): EncodeLayoutResult {
  const names = new Set(schema.messages.map((m) => m.name));
  for (const key of Object.keys(values)) {
    if (!names.has(key)) return { ok: false, reason: "MESSAGE_UNKNOWN", name: key };
  }
  const out: Uint8Array[] = [];
  for (const spec of schema.messages) {
    if (!(spec.name in values)) return { ok: false, reason: "MESSAGE_MISSING", name: spec.name };
    const value = values[spec.name];
    if (!isValidMessageValue(spec.encoding, value)) {
      return { ok: false, reason: "MESSAGE_TYPE_INVALID", name: spec.name };
    }
    if (spec.name === "exp" && !isOnExpGrid(schema.expGrid, value as number)) {
      return { ok: false, reason: "EXP_OFF_GRID", name: "exp" };
    }
    out.push(encodeMessage(spec, value));
  }
  return { ok: true, messages: out };
}

/**
 * Issuer-side: complete a known-message set from the values the issuer
 * established, stamping `iat` and the grid-snapped `exp`.
 *
 * `verified_at`, absent, defaults to the issuance month.
 *
 * A PREDICATE the issuer did not establish is encoded as the constant `0`,
 * which is what makes "not established" and "declined" indistinguishable
 * downstream. An unused shape slot is a predicate by construction, so
 * padding a definition into a wider shape costs nothing here. Anything else
 * missing is a programming error, not a default: a value the issuer forgot to
 * supply must never be silently signed as zero.
 */
export function completeIssuedMessages(
  schema: CredentialSchema,
  established: Record<string, MessageValue>,
  iat: number,
): Record<string, MessageValue> {
  const out: Record<string, MessageValue> = {};
  for (const spec of schema.messages) {
    if (spec.name === "iat") {
      out.iat = iat;
    } else if (spec.name === "exp") {
      out.exp = snapExp(schema.expGrid, iat, schema.validitySeconds);
    } else if (spec.name in established) {
      out[spec.name] = established[spec.name] as MessageValue;
    } else if (spec.kind === "predicate") {
      out[spec.name] = 0;
    } else if (spec.disclosure === "max-age") {
      // `verified_at` is in every shape. An issuer that does not say
      // otherwise verified the fact now, at month granularity — a
      // sensible default, and one that stops every issuance site from having
      // to remember a message it has no reason to think about.
      out[spec.name] = monthNumber(iat);
    } else {
      throw new Error(`${schema.id}: message "${spec.name}" was not established`);
    }
  }
  return out;
}
