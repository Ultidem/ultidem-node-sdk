import { isLedgerIntegerText, isStrictCid, strictCidOf } from "./encoding.js";
import { exact, MAX_STATEMENT_BYTES } from "./statements.js";
import {
  isBareHex, ledgerDigest, ledgerRecordKind, selfSignedAuthority,
  type EnvelopeCheck, type LedgerEnvelope, type StatementKind,
} from "./index.js";

const SUBJECT_ROOT_VERSION = "4.0";
const AUTHORITY = /^self-signed:[a-f0-9]{128}$/u;
const VERSION = /^[0-9A-Za-z.+-]{1,16}$/u;

/** Construct the canonical envelope for a ledger record. */
export function buildLedgerEnvelope(input: {
  kind: StatementKind;
  handle: string;
  number: number;
  label?: string;
  statementBytes: Uint8Array;
}): LedgerEnvelope {
  const { kind, handle, number, label, statementBytes: bytes } = input;
  const root = kind === "subject-root";
  const sequence = root ? number + 1 : number;
  if (!isBareHex(handle, 128) || !Number.isSafeInteger(sequence) || sequence < 1 ||
      (root && (!bytes.length || bytes.length > MAX_STATEMENT_BYTES))) {
    throw new TypeError("Invalid record position or subject root");
  }
  let stream: string = kind;
  if (kind === "doc") {
    if (!label || !isBareHex(label, 64)) throw new TypeError("Invalid slot label");
    stream = label;
  } else if (kind !== "subject-root" && kind !== "profile") throw new TypeError("Invalid record kind");
  return {
    authority_id: selfSignedAuthority(handle), record_stream: stream, sequence,
    version: root ? SUBJECT_ROOT_VERSION : "",
    payload_ref: { cid: strictCidOf(bytes), digest: ledgerDigest(bytes) },
    statement: root ? new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes) : "",
  };
}

/** Check whether an envelope can start a subject stream. */
export function possibleGenesis(e: LedgerEnvelope): boolean {
  return e.record_stream === "subject-root" && typeof e.authority_id === "string" && AUTHORITY.test(e.authority_id) &&
    Number(e.sequence) === 1 && typeof e.version === "string" && !!e.version && !!e.statement && !!e.payload_ref;
}

function integer(value: unknown): boolean {
  return typeof value === "number" ? Number.isSafeInteger(value) && !Object.is(value, -0)
    : typeof value === "string" && isLedgerIntegerText(value);
}

// The closed key set: an envelope carrying anything else (a removed field
// included) is outside the grammar.
function closed(e: LedgerEnvelope): boolean {
  return (exact(e, "authority_id record_stream sequence version payload_ref statement") ||
    exact(e, "authority_id record_stream sequence version statement")) &&
    (e.payload_ref === undefined || exact(e.payload_ref, "cid digest"));
}

/** Check the ledger envelope grammar and commitments. */
export function inspectEnvelope(e: LedgerEnvelope, known: readonly string[] = [SUBJECT_ROOT_VERSION]): EnvelopeCheck {
  const invalid = { ok: false, code: "ENVELOPE_INVALID" } as const;
  const kind = typeof e?.record_stream === "string" ? ledgerRecordKind(e.record_stream) : null;
  if (kind === "profile" && !(typeof e.authority_id === "string" && e.authority_id.startsWith("self-signed:"))) {
    return { ok: false, code: "PROFILE_NOT_HOLDER_SIGNED" };
  }
  if (kind === "subject-root" && possibleGenesis(e) && !known.includes(e.version)) return { ok: false, code: "RULE_UNKNOWN" };
  if (!kind || (kind === "subject-root" && e.version !== SUBJECT_ROOT_VERSION)) return { ok: false, code: "RULE_NOT_CATALOGUED" };
  const p = e.payload_ref;
  if (!closed(e) || typeof e.authority_id !== "string" || !AUTHORITY.test(e.authority_id) ||
      !integer(e.sequence) || Number(e.sequence) < 1 ||
      !p || typeof p.cid !== "string" || !isStrictCid(p.cid) || typeof p.digest !== "string" || !isBareHex(p.digest, 256) ||
      typeof e.version !== "string" || typeof e.statement !== "string") return invalid;
  if (kind === "subject-root") {
    if (!VERSION.test(e.version) || !e.statement || e.statement.includes("\0") ||
        /[\ud800-\udfff]/u.test(e.statement)) return invalid;
    if (new TextEncoder().encode(e.statement).length > MAX_STATEMENT_BYTES) return invalid;
  } else if (e.version !== "" || e.statement !== "") return invalid;
  return { ok: true };
}
