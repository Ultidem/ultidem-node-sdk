import type { RuleDocument } from "../rules/document.js";
import { isLedgerSignature } from "../../suite/signatures.js";
import { inspectEnvelope } from "./envelope.js";
import { inspectRing, matches } from "./rings.js";
import { p384 } from "@noble/curves/nist.js";
import { isKemPublicKey, isSigPublicKey, verifyMessage, SIG_1_LENGTHS } from "../../suite/index.js";
import { ledgerCanonicalJson } from "./encoding.js";
import { digestHex } from "../../suite/hash.js";
import { fromBase64Url } from "../../credentials/encoding.js";
import { computeRecordCommitment, recordEntry } from "../record.js";
import { isLedgerIntegerText } from "./encoding.js";
/**
 * The One ledger format, version 4: public verification of holder-signed
 * statements (identity subject roots, saved data and the profile).
 *
 * Everything here is math over public data: blocks, envelopes and the
 * statements and key rings they name. Nothing needs a secret key, and nothing
 * talks to an Ultidem service.
 *
 */

// --- Reason codes ----------------------------------------------------------------

/** Every code a ledger verifier can give a record, a ring or its own setup. */
export type LedgerCode =
  | "PAYLOAD_NOT_CANONICAL"
  | "PAYLOAD_MALFORMED"
  | "HEX_PREFIXED"
  | "PROFILE_NOT_HOLDER_SIGNED"
  | "RULE_UNKNOWN"
  | "RULE_NOT_CATALOGUED"
  | "ENVELOPE_INVALID"
  | "COMMITMENT_MISMATCH"
  | "POSITION_TAKEN"
  | "SEQ_INVALID"
  | "PREV_MISMATCH"
  | "REKEY_DUE"
  | "SIGNER_NOT_ON_LIST"
  | "SIGNATURE_INVALID"
  | "ENROL_PROOF_INVALID"
  | "REMOVAL_KEY_IS_DEVICE"
  | "REMOVAL_PROOF_MISSING"
  | "SLOTS_INVALID"
  | "SLOT_NOT_DECLARED"
  | "DEVICE_DUPLICATE"
  | "LAST_DEVICE"
  | "DEVICE_LIMIT_REACHED"
  | "REVOKE_TARGET_IS_SIGNER"
  | "LEAVE_TARGET_NOT_SELF"
  | "LEAVE_RING_CHANGED"
  | "DEVICE_CHANGE_INVALID"
  | "CHECKPOINT_HEAD_INVALID"
  | "CHECKPOINT_OUTDATED"
  | "CONTROL_CONTEXT_STALE"
  | "EVIDENCE_UNAVAILABLE"
  | "KEYRING_MALFORMED"
  | "RECIPIENTS_MISMATCH"
  | "NETWORK_MISMATCH";

/** Stable list of record verdict codes. */
export const LEDGER_CODES: readonly LedgerCode[] = [
  "PROFILE_NOT_HOLDER_SIGNED",
  "POSITION_TAKEN",
  "RULE_UNKNOWN",
  "RULE_NOT_CATALOGUED",
  "ENVELOPE_INVALID",
  "CHECKPOINT_HEAD_INVALID",
  "SEQ_INVALID",
  "EVIDENCE_UNAVAILABLE",
  "PAYLOAD_NOT_CANONICAL",
  "HEX_PREFIXED",
  "PAYLOAD_MALFORMED",
  "COMMITMENT_MISMATCH",
  "PREV_MISMATCH",
  "REKEY_DUE",
  "SIGNER_NOT_ON_LIST",
  "SIGNATURE_INVALID",
  "DEVICE_DUPLICATE",
  "LAST_DEVICE",
  "DEVICE_LIMIT_REACHED",
  "REVOKE_TARGET_IS_SIGNER",
  "LEAVE_TARGET_NOT_SELF",
  "LEAVE_RING_CHANGED",
  "DEVICE_CHANGE_INVALID",
  "ENROL_PROOF_INVALID",
  "REMOVAL_KEY_IS_DEVICE",
  "REMOVAL_PROOF_MISSING",
  "SLOTS_INVALID",
  "SLOT_NOT_DECLARED",
  "CHECKPOINT_OUTDATED",
  "CONTROL_CONTEXT_STALE",
  "KEYRING_MALFORMED",
  "RECIPIENTS_MISMATCH",
  "NETWORK_MISMATCH",
];

/** A record's verdict class: only RULE_UNKNOWN and EVIDENCE_UNAVAILABLE leave it unresolved. */
export type LedgerVerdictClass = "accepted" | "refused" | "unresolved";

/** Classify a ledger decision by its effect on evaluation. */
export function verdictClassOf(code: LedgerCode | "VALID"): LedgerVerdictClass {
  if (code === "VALID") return "accepted";
  return code === "RULE_UNKNOWN" || code === "EVIDENCE_UNAVAILABLE" ? "unresolved" : "refused";
}

// --- Networks ---------------------------------------------------------------

/** The network literal `C`: `<chain-id>|ultidem`. */
export type LedgerNetwork = string;

/** Network identifiers used for ledger domain separation. */
export const LEDGER_NETWORKS: { readonly prod: LedgerNetwork; readonly dev: LedgerNetwork } = {
  prod: "ultidem-1|ultidem",
  dev: "ultidem-dev-1|ultidem",
};

/** Result of checking the requested ledger network. */
export type NetworkCheck = { ok: true } | { ok: false; code: "NETWORK_MISMATCH" };

/**
 * Setup check: the verifier's own node must report the pinned block 1 hash
 * (64 lowercase hex, the CometBFT header hash of height 1). The chain ID may
 * change in an upgrade; block 1 never does. `pinnedBlock1Hash` null means a lab
 * build, which skips the check.
 */
export function checkLedgerNetwork(input: { pinnedBlock1Hash: string | null; nodeBlock1Hash: string | null }): NetworkCheck {
  const pin = input.pinnedBlock1Hash;
  return pin === null || (isBareHex(pin, 64) && pin === input.nodeBlock1Hash)
    ? { ok: true } : { ok: false, code: "NETWORK_MISMATCH" };
}

// --- Primitives and encodings ------------------------------------------------

/** `D(m) = SHA-512(m) || SHA3-512(m)` as 256 lowercase hex. Text is hashed as UTF-8. */
export function ledgerDigest(input: Uint8Array | string): string {
  return digestHex(input);
}

/** canonicalJson. Throws on a value it cannot write (fraction, -0, > 2^53 - 1, lone surrogate, too deep). */
export { ledgerCanonicalJson } from "./encoding.js";

/** Parsed JSON or a refusal for a noncanonical payload. */
export type CanonicalParse = { ok: true; value: unknown } | { ok: false; code: "PAYLOAD_NOT_CANONICAL" };

/** Parse bytes that must equal canonicalJson(parse(bytes)), within the canonical encoding limits. */
export { parseCanonicalJson } from "./encoding.js";

/** The one strict CID check: CIDv1, raw, sha2-256, base32 lower; decode, re-encode, compare. */
export { isStrictCid } from "./encoding.js";

/** The pinned CID of one raw block. Throws for content over 1 MiB. */
export { strictCidOf } from "./encoding.js";

/** A `kem-1` public key that passes every check, the ML-KEM modulus check included. */
export function isWellFormedKemPublicKey(text: string): boolean {
  return isKemPublicKey(text);
}

/**
 * The strict holder-signature verify: `signWithSuite(secret, "message", utf8(text))`
 * semantics, and a `sig-1` signature's P-384 half must be low-S. False for a
 * well-formed signature that fails; throws for text that is not suite text.
 */
export function verifyHolderSignature(publicKey: string, text: string, signature: string): boolean {
  if (!isSigPublicKey(publicKey) || !isLedgerSignature(signature)) throw new TypeError("Malformed signing key or signature");
  if (!verifyMessage(publicKey, text, signature).ok) return false;
  if (signature.startsWith("sig-1.sig.")) {
    const bytes = fromBase64Url(signature.slice("sig-1.sig.".length))!;
    return !p384.Signature.fromBytes(bytes.subarray(SIG_1_LENGTHS.mlDsaSignature)).hasHighS();
  }
  return true;
}

/** Ledger grammar helpers. */
export function isLedgerIssuedAt(text: string): boolean {
  if (typeof text !== "string" || !/^[0-9]{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/u.test(text)) return false;
  const date = new Date(text);
  return date.getUTCFullYear() >= 2020 && date.toISOString() === text;
}
/** Check a two-digit vault slot in the supported range. */
export function isSlotNumber(text: string): boolean {
  return typeof text === "string" && /^(0[0-9]|1[0-5])$/u.test(text);
}
/** Check the lowercase hexadecimal ledger key identifier. */
export function isLedgerKid(text: string): boolean {
  return isBareHex(text, 16);
}
/** An integer in a signed string: ASCII decimal, no sign, no leading zero, at most 2^53 - 1. */
export { isLedgerIntegerText };
/** Bare lowercase hex of exactly `width` characters. */
export function isBareHex(text: string, width: number): boolean {
  return typeof text === "string" && text.length === width && /^[a-f0-9]+$/u.test(text);
}
/** Base64url without padding whose last character has zero unused bits. */
export function isStrictBase64url(text: string): boolean {
  return fromBase64Url(text) !== null;
}

/** Return the self-signed authority identifier for a handle. */
export function selfSignedAuthority(handle: string): string {
  return "self-signed:" + handle;
}
/** Identify a subject root by handle and key epoch. */
export function subjectRootRecordId(handle: string, keyEpoch: number): string {
  return ["ultidem", handle, "subject-root", keyEpoch].join(":");
}
/** Identify a document revision by handle, label and sequence. */
export function docRecordId(handle: string, label: string, seq: number): string {
  return ["ultidem", handle, label, seq].join(":");
}
/** Identify a profile revision by handle and sequence. */
export function profileRecordId(handle: string, seq: number): string {
  return ["ultidem", handle, "profile", seq].join(":");
}

// --- Devices and the device root -------------------------------------------

/** Compute the digest committed by a device for its encryption key. */
export function encryptionKeyDigest(encPublicKey: string): string {
  return digestHex(encPublicKey);
}
/** Commit to a device controller and its encryption key digest. */
export function deviceLeaf(ctrl: string, encDigest: string): string {
  return digestHex(["device", "v2", ctrl, encDigest].join("|"));
}
/** Compute the device set commitment from its leaves. */
export function deviceRoot(leaves: readonly string[]): string {
  if (!leaves.length) return digestHex("node|v1|empty");
  let level = [...leaves].sort();
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      next.push(digestHex("node|v1|" + left + (level[i + 1] ?? left)));
    }
    level = next;
  }
  return level[0]!;
}

// --- Statements --------------------------------------------------------------------

/** Record position within a block, transaction and message. */
export type LedgerCoord = { height: number; tx: number; msg: number; rec: number };
/**
 * A checkpoint head. `ref` names an anchored, eligible occurrence of the
 * stream by its coordinates; its sequence and payload are read from that
 * occurrence, never from the head. `ref` null is the empty-stream baseline
 * (sequence 0, `body` 256 zeros).
 */
export type LedgerHead = { stream: string; body: string; ref: LedgerCoord | null; after: LedgerCoord | null };

/** Allowed operations on the subject root. */
export type SubjectRootOp = "genesis" | "enroll" | "revoke" | "leave" | "rekey" | "checkpoint" | "migrate";

/** Fields bound by a subject root operation. */
export interface SubjectRootStatement {
  t: "root";
  v: 4;
  op: SubjectRootOp;
  handle: string;
  keyEpoch: number;
  revEpoch: number;
  devices: string[];
  added: { ctrl: string; encDigest: string } | null;
  addedSig: string | null;
  genesis: { removalKey: string; slots: string[] } | null;
  keyring: { cid: string; digest: string };
  prevSrrHash: string | null;
  /** Non-null exactly for leave (`[signer]`) and revoke. */
  targets: string[] | null;
  targetRuleId: string | null;
  heads: LedgerHead[] | null;
  nonce: string;
  issuedAt: string;
  signer: string;
  sig: string;
  removal: { sig: string } | null;
}

/** Fields bound by a document update. */
export interface DocStatement {
  t: "doc";
  v: 3;
  handle: string;
  label: string;
  seq: number;
  prev: string;
  kid: string;
  digest: string;
  headHash: string;
  signer: string;
  sig: string;
}

/** Fields bound by a profile update. */
export interface ProfileStatement {
  t: "profile";
  v: 2;
  handle: string;
  kind: "person" | "agent";
  seq: number;
  prev: string;
  kid: string;
  digest: string;
  cid: string;
  headHash: string;
  signer: string;
  sig: string;
}

/** Discriminator selecting the signed statement grammar. */
export type StatementKind = "subject-root" | "doc" | "profile";
/** Parsed statement type for the selected grammar. */
export type StatementOf<K extends StatementKind> = K extends "subject-root"
  ? SubjectRootStatement
  : K extends "doc"
    ? DocStatement
    : ProfileStatement;

/** Typed statement or the reason parsing failed. */
export type StatementParse<K extends StatementKind> =
  | { ok: true; statement: StatementOf<K> }
  | { ok: false; code: "PAYLOAD_NOT_CANONICAL" | "HEX_PREFIXED" | "PAYLOAD_MALFORMED" };

/**
 * Validate statement bytes before checking history or signatures. Require canonical
 * bytes, every field present and typed, grammar and widths, each operation's
 * nulls, array orders and bounds.
 */
export { parseLedgerStatement, ledgerStatementKind } from "./statements.js";

// --- Signed strings ------------------------------------------------------------------

/** What later subject roots inherit from the genesis. */
export interface GenesisInheritance {
  removalKey: string;
  slots: readonly string[];
}

/** Reconstruct the canonical subject root text. */
export function subjectRootString(network: LedgerNetwork, statement: SubjectRootStatement, inherited: GenesisInheritance): string {
  const s = statement;
  const fixed = s.genesis ?? inherited;
  return [network, "subject-root", "v5", s.handle, deviceRoot(s.devices), digestHex(fixed.removalKey),
    s.keyEpoch, s.revEpoch, s.keyring.cid, s.keyring.digest, [...fixed.slots].sort().join(","),
    s.op, s.prevSrrHash ?? "-", subjectRootOpData(s)].join("|");
}
/** Hash the subject root with its network and inherited genesis fields. */
export function srrHashOf(network: LedgerNetwork, statement: SubjectRootStatement, inherited: GenesisInheritance): string {
  return digestHex(subjectRootString(network, statement, inherited));
}
/** `migrate:<id>`, `heads:<D(canonicalJson(heads))>` or `-`. */
export function subjectRootOpData(statement: SubjectRootStatement): string {
  if (statement.op === "migrate") return "migrate:" + statement.targetRuleId;
  return statement.heads ? "heads:" + digestHex(ledgerCanonicalJson(statement.heads)) : "-";
}
/** Reconstruct the text signed by an authorizing device. */
export function deviceSignatureString(network: LedgerNetwork, statement: SubjectRootStatement, srrHash: string): string {
  return operationString(network, "subject-root-op", statement, srrHash);
}
/** Reconstruct the text signed by a newly added device. */
export function addedDeviceString(network: LedgerNetwork, statement: SubjectRootStatement, srrHash: string): string {
  return operationString(network, "subject-root-added", statement, srrHash);
}
/** Reconstruct the text authenticated by a removal proof. */
export function removalProofString(network: LedgerNetwork, statement: SubjectRootStatement, srrHash: string): string {
  return operationString(network, "removal", statement, srrHash);
}
/** Reconstruct the signed text for a document revision. */
export function docSignedString(network: LedgerNetwork, statement: DocStatement): string {
  const s = statement;
  return [network, "doc", "v4", s.handle, s.label, s.seq, s.prev, s.kid, s.digest, s.headHash].join("|");
}
/** Reconstruct the signed text for a profile revision. */
export function profileSignedString(network: LedgerNetwork, statement: ProfileStatement): string {
  const s = statement;
  return [network, "profile", "v2", s.handle, s.kind, s.seq, s.prev, s.kid, s.digest, s.cid, s.headHash].join("|");
}
/** `D(canonicalJson(statement with the sig key removed))`, for saved data and the profile. */
export function statementBody(statement: DocStatement | ProfileStatement): string {
  const { sig: _sig, ...body } = statement;
  return digestHex(ledgerCanonicalJson(body));
}

// --- Envelopes and record commitments ------------------------------------------------------

/**
 * A record envelope as a batch carries it (LCD proto-JSON names). The stream
 * decides the record type: `subject-root`, `profile`, or a 64-hex slot label
 * (saved data). Nothing else is carried: the record commitment, the schema
 * name and the record ID are derived.
 */
export interface LedgerEnvelope {
  authority_id: string;
  record_stream: string;
  /** A number, or decimal text for a value too large for a double. */
  sequence: number | string;
  /** The subject-root version ("4.0"); "" for every other record. */
  version: string;
  payload_ref?: { cid: string; digest: string };
  /** The statement's UTF-8 text on a subject root; "" (absent) otherwise. */
  statement: string;
}

/** The envelope a device or the gateway builds for a statement. */
export { buildLedgerEnvelope } from "./envelope.js";

/** The record type a stream names: `subject-root`, `profile`, a 64-hex label (saved data), or null. */
export function ledgerRecordKind(stream: string): StatementKind | null {
  if (stream === "subject-root" || stream === "profile") return stream;
  return isBareHex(stream, 64) ? "doc" : null;
}

/** The record entry bytes of an envelope (the record commitment's input). Throws without a payload_ref. */
export function ledgerRecordEntry(envelope: LedgerEnvelope): Uint8Array {
  return recordEntry(entryFields(envelope));
}

/** The record commitment derived from an envelope: 256 lowercase hex. Throws without a payload_ref. */
export function ledgerRecordCommitment(envelope: LedgerEnvelope): string {
  return computeRecordCommitment(entryFields(envelope));
}

function entryFields(e: LedgerEnvelope) {
  const p = e.payload_ref;
  if (!p) throw new TypeError("Envelope has no payload_ref");
  return { authorityId: e.authority_id, recordStream: e.record_stream, sequence: e.sequence, version: e.version,
    payloadRef: { cid: p.cid, digest: p.digest } };
}

/** The schema name for display, derived from the stream; null for a stream outside the grammar. */
export function ledgerSchemaId(envelope: LedgerEnvelope): string | null {
  const kind = ledgerRecordKind(envelope.record_stream);
  return kind && "ultidem." + kind;
}

/**
 * The record ID for display and lookup, derived from the envelope. It names a
 * record position, never one physical occurrence. Null when the envelope does
 * not place a record.
 */
export function ledgerRecordId(envelope: LedgerEnvelope): string | null {
  const kind = ledgerRecordKind(envelope.record_stream);
  const handle = /^self-signed:[a-f0-9]{128}$/u.test(envelope.authority_id) ? envelope.authority_id.slice(12) : null;
  const n = typeof envelope.sequence === "number" ? envelope.sequence
    : isLedgerIntegerText(envelope.sequence) ? Number(envelope.sequence) : NaN;
  if (!kind || !handle || !Number.isSafeInteger(n) || n < 1) return null;
  if (kind === "subject-root") return subjectRootRecordId(handle, n - 1);
  return kind === "profile" ? profileRecordId(handle, n) : docRecordId(handle, envelope.record_stream, n);
}

/** Result of inspecting a record envelope. */
export type EnvelopeCheck =
  | { ok: true }
  | { ok: false; code: "PROFILE_NOT_HOLDER_SIGNED" | "RULE_NOT_CATALOGUED" | "RULE_UNKNOWN" | "ENVELOPE_INVALID" };

/**
 * Steps 1 (catalog, without ownership or migrate state) and 2 (envelope)
 * for one envelope on its own.
 */
export function checkLedgerEnvelope(envelope: LedgerEnvelope, options?: { knownSubjectRootVersions?: readonly string[] }): EnvelopeCheck {
  return inspectEnvelope(envelope, options?.knownSubjectRootVersions);
}

// --- Rule documents ----------------------------------------------------------------

/** The three rule documents of generation "4.0", pinned byte for byte. */
export interface LedgerRuleDocument {
  readonly schemaId: "ultidem.subject-root" | "ultidem.doc" | "ultidem.profile";
  readonly version: "4.0" | "3.0" | "2.0";
  readonly document: RuleDocument;
  readonly canonical: string;
  readonly ruleId: string;
}
export { ledgerRuleDocuments, ledgerV4RuleIds, ledgerRuleGenerations, type LedgerRuleGeneration } from "./rules.js";

// --- Key rings --------------------------------------------------------------------------

/** Decision on the observable structure of a key ring. */
export type KeyRingVerdict = "VALID" | "KEYRING_MALFORMED" | "RECIPIENTS_MISMATCH" | "EVIDENCE_UNAVAILABLE";

/**
 * The public ring verdict. `bytes` undefined means not fetched; bytes that do
 * not match `cid` and `digest` count as not fetched. Structure is checked
 * before recipients. `recipientEncDigests` are the encDigests of the devices
 * listed by the record that first published the ring.
 */
export function judgeKeyRing(input: {
  bytes: Uint8Array | undefined;
  cid: string;
  digest: string;
  recipientEncDigests: readonly string[];
}): KeyRingVerdict {
  return matches(input.bytes, input.cid, input.digest)
    ? inspectRing(input.bytes, input.recipientEncDigests) : "EVIDENCE_UNAVAILABLE";
}

// --- The evaluator -------------------------------------------------------------------

/** Batch metadata supplied during record evaluation. */
export interface LedgerBatchInfo {
  author: string;
  batchSeq: number;
  merkleRoot?: string;
  /** The batch's authenticated record count. With the root, it identifies one batch. */
  recordCount?: number;
  /** The writer key was later disowned. Never changes a holder record. */
  disowned: boolean;
}

/** Record and evidence submitted for ledger evaluation. */
export interface LedgerCandidate {
  coord: LedgerCoord;
  batch: LedgerBatchInfo;
  envelope: LedgerEnvelope;
  /** Default true. A record of a failed transaction is not a candidate. */
  txSucceeded?: boolean;
}

/** Settings for evaluating a handle's record history. */
export interface LedgerEvaluatorOptions {
  network: LedgerNetwork;
  /** Subject-root versions this verifier can judge. Default ["4.0"]. */
  knownSubjectRootVersions?: readonly string[];
  /** Positive safe integer bounding authenticated results. Omit or use null for every supplied height.
   * Durable resumes may raise this bound, replaying previously unauthenticated
   * candidates. Flush to persist the new bound. Decreases are refused. */
  authenticatedTo?: number | null;
  /** Statements and rings a verifier can fetch, by CID. Bytes are checked against the envelope. */
  fetch: (cid: string) => Uint8Array | undefined;
  /**
   * Optional work counter. The evaluator adds what it does to these fields, so
   * tests can check how operation counts grow with input size without
   * relying on elapsed time.
   */
  work?: LedgerWorkCounts;
}

/** What one evaluation did. Every field only grows. */
export interface LedgerWorkCounts {
  /** Candidates looked at, counting each look (a re-judged candidate counts again). */
  candidateVisits: number;
  /** Public keyring inspections after evidence verification, including malformed rings. */
  ringOpens: number;
  /** Statements parsed from bytes. */
  statementsParsed: number;
  /** Digests computed (D, HMAC and Merkle nodes). */
  hashes: number;
  /** Signature verifications attempted. */
  signatureChecks: number;
  /** Calls to fetch. */
  fetches: number;
  /**
   * Map or list entries copied to keep forks independent: by `fork()` itself
   * and by any later copy-on-write. Zero for `evaluateLedgerHandle`.
   */
  stateCopies: number;
  /** Entries read by `state()`, `settled()`, `refresh()` and lookups through shared (forked) layers. */
  stateVisits: number;
}

/** A zeroed work counter. */
export function newLedgerWorkCounts(): LedgerWorkCounts {
  return { candidateVisits: 0, ringOpens: 0, statementsParsed: 0, hashes: 0, signatureChecks: 0, fetches: 0, stateCopies: 0, stateVisits: 0 };
}

/** Evaluation result for a single record. */
export interface LedgerRecordVerdict {
  coord: string; // "height:tx:msg:rec"
  code: LedgerCode | "VALID";
  class: LedgerVerdictClass;
}

/** Latest accepted state of one stream. */
export interface LedgerStreamHead {
  seq: number;
  body: string;
  /** current: shown; stale: behind a barrier for this verifier; refused: a repair's named head failed. */
  status: "current" | "stale" | "refused";
}

/** Evaluation results and stream heads for a handle. */
export interface LedgerHandleReport {
  handle: string;
  ownership: "unclaimed" | "unresolved" | "claimed";
  /** srrHash of every accepted subject root, in keyEpoch order. */
  deviceHistory: string[];
  /** The device list at the head. */
  devices: string[];
  rekeyDue: boolean;
  /** Verdicts in chain order, one per candidate read. */
  verdicts: LedgerRecordVerdict[];
  /** Coordinates of candidates not read at all (a batch's second commit, a failed transaction). */
  ignored: string[];
  /** Heads of the profile and slot streams by stream name. A stream never written is absent. */
  heads: Record<string, LedgerStreamHead>;
  /** Ring verdicts by ring digest, beside the record verdicts and never folded into them. */
  rings: Record<string, KeyRingVerdict>;
  /** False when a needed height could not be authenticated. */
  conclusive: boolean;
}

/**
 * A candidate given at a place in chain order it does not have yet, to see how
 * it would be judged (a preflight: a gateway checking what it has admitted and
 * not yet seen anchored, or a client checking a write before sending it).
 * It is judged like any other candidate at the coordinate given, except:
 * - no checkpoint's `ref` can name it (CHECKPOINT_HEAD_INVALID), and no
 *   checkpoint's `after` can name it (CHECKPOINT_OUTDATED), since its
 *   coordinate is not the one it will have;
 * - it still becomes its stream's last record, so a checkpoint whose `after`
 *   names the record before it is CHECKPOINT_OUTDATED, as it will be once both
 *   are anchored;
 * - a cached evidence miss is fetched again for preflight. This does not
 *   refresh earlier verdicts or change the parent of a fork.
 * - `authenticatedTo` does not apply to it.
 * Once a provisional candidate is added, only provisional candidates may follow.
 */
export interface LedgerProvisionalCandidate extends LedgerCandidate {
  provisional?: boolean;
}

/** What adding one candidate did. */
export interface LedgerAddResult {
  /** Null when the candidate is ignored (another handle, a failed transaction, a batch's second commit). */
  verdict: LedgerRecordVerdict | null;
  /**
   * The ring a VALID subject root introduced (one whose digest no earlier
   * accepted root named) and its verdict: the same entry `report().rings` gets.
   * Absent for a save, a refused root, and a leave, checkpoint or migrate (they keep the ring).
   */
  ring?: { digest: string; verdict: KeyRingVerdict };
}

/** The handle's state after the candidates added so far; size O(devices + streams). */
export interface LedgerHandleState {
  ownership: LedgerHandleReport["ownership"];
  /** keyEpoch of the head: deviceHistory.length - 1, or -1 before genesis. */
  keyEpoch: number;
  /** srrHash of the head, or null before genesis. */
  srrHash: string | null;
  /**
   * The rule generation governing the saved data and profile records that
   * follow, by subject-root version: the `version` of the last accepted
   * subject root while ownership is claimed (a later version never
   * reinterprets earlier records). Null before genesis, while ownership is
   * unresolved (no generation governs yet), and after an accepted migrate
   * (the target rule governs: see `targetRuleId`).
   */
  rootVersion: string | null;
  /**
   * After an accepted migrate, the ID of the rule that governs from the next
   * record on (this evaluator does not run it: those records are
   * RULE_UNKNOWN). Null otherwise.
   */
  targetRuleId: string | null;
  devices: string[];
  rekeyDue: boolean;
  /**
   * True after an accepted migrate: every later record this evaluator would
   * otherwise judge is RULE_UNKNOWN (checks made before the rule, such as a
   * second genesis being POSITION_TAKEN, still come first). A verifier that learns the target rule is a new version and
   * replays from the start; no evaluator learns a rule while it runs.
   */
  migrated: boolean;
  heads: Record<string, LedgerStreamHead>;
  /** Streams waiting on evidence now: behind a barrier, or named stale by a repair. Sorted. */
  waiting: string[];
  conclusive: boolean;
}

/**
 * The same evaluation as {@link evaluateLedgerHandle}, one candidate at a time. For every sequence of anchored candidates in chain order and every
 * store, adding them one by one gives the same report as `evaluateLedgerHandle`
 * over all of them with that store; after `refresh()` (or `refresh(cids)`
 * naming every CID the store gained), the same report as `evaluateLedgerHandle`
 * with the grown store. Provisional candidates are the exception by design:
 * they are judged as if anchored where given, except as their doc says.
 */
export interface LedgerEvaluator {
  /**
   * Judge the next candidate. Its coordinate must come strictly after every
   * candidate added before, and a non-provisional candidate may not follow a
   * provisional one; otherwise throws a RangeError and changes nothing.
   */
  add(candidate: LedgerProvisionalCandidate): LedgerAddResult;
  /**
   * Reevaluate candidates in chain order when missing evidence arrives.
   * - With `cids`: only what waits on those CIDs is fetched and judged again.
   *   Cost O(CIDs given + what waits on them + records re-judged), however
   *   much else is still missing. A caller that learns of new evidence (a store that gained
   *   bytes, a downloader that fetched them) passes their CIDs.
   * - Without: everything still missing is asked for again, O(misses +
   *   records re-judged).
   * What can wait: a stream's barrier (its held records, from the first,
   * stopping at the next barrier), a repair's named statement, a ring, and a
   * barrier a later checkpoint superseded (its held range is judged again in
   * its own generation: the verdicts in it change, the current head does
   * not). Returns the verdicts that changed, in chain order.
   */
  refresh(cids?: Iterable<string>): LedgerRecordVerdict[];
  /**
   * An independent evaluator in the same state: adding to or refreshing either
   * never changes the other, including what each has fetched or failed to
   * fetch. O(devices + streams) entries copied, whatever the history's length;
   * growing state is shared copy-on-write.
   */
  fork(): LedgerEvaluator;
  /** The current state, O(devices + streams). */
  state(): LedgerHandleState;
  /** Distinct statement CIDs blocking current streams, including named repairs. */
  blockingCids(): string[];
  /** The full report so far (O(history)). */
  report(): LedgerHandleReport;
  /**
   * True when nothing is waiting: no stream behind a barrier or stale, ownership
   * not "unresolved", conclusive. An EVIDENCE_UNAVAILABLE verdict a later repair
   * left behind is history and does not unsettle; nor does a ring whose
   * evidence is missing (its verdict is reported beside the records). False
   * after an accepted migrate: later records are for a rule this evaluator
   * does not run, so nothing it says about the handle is final.
   */
  settled(): boolean;
  /** The last candidate added, or null. */
  readonly last: LedgerCoord | null;
}

/** The one ordered evaluator per handle. A pure function of its input. */
export { resumeLedgerEvaluator, LedgerStorageError, type DurableLedgerEvaluatorOptions, type LedgerPageStore, type DurableLedgerEvaluator, type LedgerResolutionClaim, createLedgerEvaluator, evaluateLedgerHandle } from "./replay.js";

function operationString(network: string, domain: string, s: SubjectRootStatement, hash: string): string {
  const added = s.added ? digestHex(s.added.ctrl + "|" + s.added.encDigest) : "-";
  return [network, domain, "v2", s.handle, s.op, s.keyEpoch, s.prevSrrHash ?? "-", hash,
    s.targets?.join(",") ?? "-", added, s.nonce, s.issuedAt].join("|");
}
