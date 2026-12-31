import { isLedgerSignature } from "../../suite/signatures.js";
import { isSigPublicKey, sigSuiteOf } from "../../suite/index.js";
import { isStrictCid, parseCanonicalJson } from "./encoding.js";
import { isBareHex, isLedgerIssuedAt } from "./index.js";
import type { StatementKind, StatementOf, StatementParse } from "./index.js";

/** Byte ceiling for an inline ledger statement. */
export const MAX_STATEMENT_BYTES = 49_152;

type Fields = Record<string, unknown>;

/** Require exactly the specified space-separated JSON fields. */
export function exact(value: unknown, keys: string): value is Fields {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const names = keys.split(" ");
  return Object.keys(value).length === names.length && names.every(k => Object.hasOwn(value, k));
}

function hex(value: unknown, width = 256): value is string {
  return typeof value === "string" && isBareHex(value, width);
}

// Prefix errors take precedence even when another field is malformed.
function prefixed(value: unknown): boolean {
  return typeof value === "string" && (/^0x/iu.test(value) ||
    (/^[a-fA-F0-9]+$/u.test(value) && /[A-F]/u.test(value)));
}

function hasPrefix(s: Fields, kind: StatementKind): boolean {
  if ([s.handle, s.signer].some(prefixed)) return true;
  if (kind !== "subject-root") return [s.prev, s.headHash, s.kid, s.digest, kind === "doc" && s.label].some(prefixed);
  const slots = (s.genesis as Fields | null)?.slots;
  return [s.nonce, s.prevSrrHash, s.targetRuleId, (s.added as Fields | null)?.encDigest,
    (s.keyring as Fields | null)?.digest].some(prefixed) ||
    [s.devices, s.targets, slots].some(a => Array.isArray(a) && a.some(prefixed)) ||
    (Array.isArray(s.heads) && s.heads.some(h => [h?.stream, h?.body].some(prefixed)));
}

function sortedHex(list: unknown, width: number, strict = false): boolean {
  return Array.isArray(list) && list.every((v, i) => hex(v, width) &&
    (!i || (strict ? list[i - 1] < v : list[i - 1] <= v)));
}

function reference(s: Fields): boolean {
  return typeof s.cid === "string" && isStrictCid(s.cid) && hex(s.digest);
}

const TYPES = { root: "subject-root", doc: "doc", profile: "profile" } as const;

function coordinates(s: unknown): boolean {
  return exact(s, "height tx msg rec") && typeof s.height === "number" && s.height > 0 &&
    [s.tx, s.msg, s.rec].every(n => typeof n === "number");
}

function heads(list: unknown): boolean {
  if (!Array.isArray(list) || !list.length || list.length > 17) return false;
  let previous = "";
  for (const h of list) {
    if (!exact(h, "stream body ref after") || (h.stream !== "profile" && !hex(h.stream, 64)) ||
        h.stream <= previous || !hex(h.body) || (h.ref === null) !== (h.body === "0".repeat(256))) return false;
    if (h.ref !== null && !coordinates(h.ref)) return false;
    if (h.after !== null && !coordinates(h.after)) return false;
    previous = h.stream;
  }
  return true;
}

function root(s: Fields): boolean {
  const { op, added, genesis, removal, keyring } = s;
  if (!exact(s, "t v op handle keyEpoch revEpoch devices added addedSig genesis keyring prevSrrHash targets targetRuleId heads nonce issuedAt signer sig removal") ||
      s.t !== "root" || s.v !== 4 || typeof op !== "string" ||
      !["genesis", "enroll", "leave", "revoke", "rekey", "checkpoint", "migrate"].includes(op) ||
      typeof s.keyEpoch !== "number" || s.keyEpoch >= Number.MAX_SAFE_INTEGER || typeof s.revEpoch !== "number" ||
      !sortedHex(s.devices, 256) || !exact(keyring, "cid digest") || !reference(keyring) ||
      !hex(s.nonce, 32) || typeof s.issuedAt !== "string" || !isLedgerIssuedAt(s.issuedAt)) return false;

  const first = op === "genesis";
  if (first !== (s.keyEpoch === 0) || !(first ? s.prevSrrHash === null : hex(s.prevSrrHash))) return false;
  if (first ? !(exact(genesis, "removalKey slots") && sigSuiteOf(genesis.removalKey) === "sig-1" &&
      sortedHex(genesis.slots, 64)) : genesis !== null) return false;
  if (first || op === "enroll") {
    if (!exact(added, "ctrl encDigest") || !isSigPublicKey(added.ctrl) || !hex(added.encDigest)) return false;
  } else if (added !== null) return false;
  if (op === "enroll" ? !isLedgerSignature(s.addedSig) : s.addedSig !== null) return false;
  if (op === "leave" || op === "revoke") {
    if (!Array.isArray(s.targets) || !s.targets.length || !sortedHex(s.targets, 256, true)) return false;
  } else if (s.targets !== null) return false;
  if (op === "migrate" ? !hex(s.targetRuleId) : s.targetRuleId !== null) return false;
  if (removal !== null && !(["revoke", "leave", "migrate"].includes(op) &&
      exact(removal, "sig") && isLedgerSignature(removal.sig))) return false;
  return s.heads === null ? op !== "checkpoint" : ["checkpoint", "revoke", "rekey"].includes(op) && heads(s.heads);
}

function saved(s: Fields, kind: StatementKind): boolean {
  const common = "t v handle seq prev kid digest headHash signer sig";
  return (kind === "doc" ? exact(s, common + " label") && s.t === "doc" && s.v === 3 && hex(s.label, 64)
    : kind === "profile" && exact(s, common + " kind cid") && s.t === "profile" && s.v === 2 &&
      (s.kind === "person" || s.kind === "agent") && reference(s)) &&
    typeof s.seq === "number" && s.seq > 0 && hex(s.prev) && hex(s.kid, 16) && hex(s.digest) && hex(s.headHash);
}

/** Parse up to 49,152 signed bytes using the specified statement grammar. */
export function parseLedgerStatement<K extends StatementKind>(kind: K, bytes: Uint8Array): StatementParse<K> {
  if (bytes.length > MAX_STATEMENT_BYTES) return { ok: false, code: "PAYLOAD_MALFORMED" };
  return parseStoredStatement(kind, bytes);
}

// Replay checks inline roots at the envelope boundary. Saved docs and profiles
// use the block limit and must retain their original refusal codes.
/** Parse a stored statement under its ledger grammar. */
export function parseStoredStatement<K extends StatementKind>(kind: K, bytes: Uint8Array): StatementParse<K> {
  const parsed = parseCanonicalJson(bytes);
  if (!parsed.ok) return parsed;
  const s = parsed.value as Fields;
  if (s && hasPrefix(s, kind)) return { ok: false, code: "HEX_PREFIXED" };
  if (!s || !hex(s.handle, 128) || !hex(s.signer) || !isLedgerSignature(s.sig) ||
      !(kind === "subject-root" ? root(s) : saved(s, kind))) return { ok: false, code: "PAYLOAD_MALFORMED" };
  return { ok: true, statement: parsed.value as StatementOf<K> };
}

/**
 * The type a statement declares in `t`, for an entry point that holds the
 * bytes alone. Accept up to 49,152 bytes of canonical JSON whose `t` is one of "root",
 * "doc" or "profile". Null otherwise. Where an envelope is at hand, its stream
 * decides the type and `t` must agree (`parseLedgerStatement`).
 */
export function ledgerStatementKind(bytes: Uint8Array): StatementKind | null {
  if (bytes.length > MAX_STATEMENT_BYTES) return null;
  const parsed = parseCanonicalJson(bytes);
  if (!parsed.ok || !parsed.value || typeof parsed.value !== "object" || Array.isArray(parsed.value)) return null;
  const t = (parsed.value as Fields).t;
  return typeof t === "string" && Object.hasOwn(TYPES, t) ? TYPES[t as keyof typeof TYPES] : null;
}
