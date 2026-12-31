import { Pages, PageMap, LedgerStorageError, type LedgerPageStore } from "./pages.js";
export { LedgerStorageError, type LedgerPageStore };
import { parseStoredStatement } from "./statements.js";
import { isDigestHex } from "../../suite/hash.js";
import { ReplayMap } from "./replay-map.js";
import { inspectEnvelope, possibleGenesis } from "./envelope.js";
import { inspectRing, matches, matchesDigest, validBlock } from "./rings.js";
import {
  LEDGER_CODES, addedDeviceString, deviceLeaf, deviceSignatureString, docSignedString, ledgerV4RuleIds,
  newLedgerWorkCounts, profileSignedString, removalProofString,
  selfSignedAuthority, srrHashOf, statementBody, verdictClassOf, verifyHolderSignature,
  type KeyRingVerdict, type LedgerAddResult, type LedgerHandleState, type LedgerProvisionalCandidate,
  type LedgerRecordVerdict, type LedgerWorkCounts,
  type GenesisInheritance, type LedgerBatchInfo, type LedgerCandidate, type LedgerCode,
  type LedgerCoord, type LedgerEnvelope, type LedgerEvaluator, type LedgerEvaluatorOptions, type LedgerHandleReport,
  type LedgerHead, type LedgerStreamHead, type StatementParse, type SubjectRootStatement,
} from "./index.js";

type Step<T> = Generator<Promise<void>, T, void>;
function sync<T>(step: Step<T>): T {
  const result = step.next();
  if (!result.done) throw new Error("Unexpected asynchronous page");
  return result.value;
}

type Root = SubjectRootStatement;
type Devices = ReadonlyMap<string, NonNullable<Root["added"]>>;
type Verdict = LedgerCode | "VALID";
type Saved = {
  envelope: LedgerEnvelope;
  hash: string;
  devices: Devices;
};
const zero = "0".repeat(256);

function coordinate({ height, tx, msg, rec }: LedgerCoord): string {
  return [height, tx, msg, rec].join(":");
}

function* firstCommit(pages: Pages | undefined, batch: LedgerBatchInfo, c: LedgerCoord, seen: ReplayMap<string>): Step<boolean> {
  // One batch is (author, number, root, record count): [a,b,c] and [a,b,c,c]
  // fold to one root but are different batches.
  const { author, batchSeq, merkleRoot, recordCount } = batch;
  if (merkleRoot === undefined || recordCount === undefined) return true;
  const id = JSON.stringify([author, batchSeq, merkleRoot, recordCount]);
  const message = [c.height, c.tx, c.msg].join(":");
  const first = (yield* read(pages, seen, id));
  if (first !== undefined) return first === message;
  seen.set(id, message);
  return true;
}

// Filled numbers are contiguous above the last repair. A missing named head
// blocks even old positions, unlike a missing ordinary successor.
function position(seq: number, head: LedgerStreamHead, baseline: number, missingRepair: boolean): LedgerCode | undefined {
  if (head.status === "refused") return "CHECKPOINT_HEAD_INVALID";
  if (missingRepair) return "EVIDENCE_UNAVAILABLE";
  if (seq <= baseline) return "SEQ_INVALID";
  if (seq <= head.seq) return "POSITION_TAKEN";
  if (head.status === "stale") return "EVIDENCE_UNAVAILABLE";
  if (seq !== head.seq + 1) return "SEQ_INVALID";
}

type List<T> = { value: T; tail?: List<T> | undefined; pointer?: string };

// In a durable evaluator the list head is a single page. Prepending a
// waiter or rival never copies the rest of a pending generation.
function prepend<T>(pages: Pages | undefined, value: T, tail?: List<T> | undefined): List<T> {
  if (!pages || !tail) return { value, tail };
  const pointer = String(pages.nextNode++);
  pages.write("nodes", pointer, tail);
  return { value, pointer };
}

function* consume<T>(pages: Pages | undefined, node: List<T>): Step<List<T> | undefined> {
  if (!pages || !node.pointer) return node.tail;
  let next: List<T> | undefined;
  yield pages.load<List<T>>("nodes/" + node.pointer).then(value => { next = value; });
  if (!next) throw new LedgerStorageError("Missing replay node");
  pages.write("nodes", node.pointer, undefined);
  return next;
}
type Stream = {
  established: boolean;
  id: number;
  head: LedgerStreamHead;
  baseline: number;
  claim?: string;
  repair?: Saved | undefined;
  blockingCid?: string | undefined;
  start: number;
  end: number;
  lastHeld?: number | undefined;
};
type Held = { prev?: number | undefined; next?: number | undefined; coord: string; order: number; record: Saved; rekeyDue: boolean };
type Waiter = { stream: string; id: number } | { ring: Root["keyring"]; recipients: string[] };

function initial(work: LedgerWorkCounts) {
  return {
    resolutions: new ReplayMap<"pending" | "valid" | "refused">(work),
    seen: new ReplayMap<string>(work),
    fetched: new ReplayMap<Uint8Array | null>(work),
    parsed: new ReplayMap<StatementParse<"doc" | "profile">>(work),
    last: new ReplayMap<string>(work),
    eligible: new ReplayMap<Saved>(work),
    rings: new ReplayMap<KeyRingVerdict>(work),
    waiting: new ReplayMap<List<Waiter>>(work),
    held: new ReplayMap<Held>(work),
    byPosition: new ReplayMap<List<number>>(work),
    generations: new ReplayMap<Stream>(work),
    verdicts: new ReplayMap<LedgerRecordVerdict>(work),
    streams: new Map<string, Stream>(),
    devices: new Map() as Devices,
    fixed: undefined as GenesisInheritance | undefined,
    previous: undefined as Root | undefined,
    rootVersion: null as string | null,
    history: undefined as List<string> | undefined,
    ignored: undefined as List<string> | undefined,
    ownership: "unclaimed" as LedgerHandleReport["ownership"],
    cursor: null as LedgerCoord | null,
    provisional: false, rekeyDue: false, conclusive: true,
    epoch: -1, count: 0, generation: 0,
  };
}

function compare(a: LedgerCoord, b: LedgerCoord): number {
  return a.height - b.height || a.tx - b.tx || a.msg - b.msg || a.rec - b.rec;
}

function requireHeight(height: number): void {
  if (!Number.isSafeInteger(height) || height <= 0) throw new RangeError("Expected a positive safe integer height");
}

const count = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;
function validCoordinate(c: LedgerCoord): boolean {
  return !!c && count(c.height) && c.height > 0 && count(c.tx) && count(c.msg) && count(c.rec);
}

function requireCoordinate(c: LedgerCoord): void {
  if (!validCoordinate(c)) throw new RangeError("Expected a positive safe integer height and non-negative safe integer indices");
}

function checkedOptions(options: LedgerEvaluatorOptions): LedgerEvaluatorOptions {
  const snapshot = { ...options };
  if (snapshot.authenticatedTo != null) requireHeight(snapshot.authenticatedTo);
  return snapshot;
}

/** Replay one handle in chain order, using only the supplied evidence. */
export function evaluateLedgerHandle(handle: string, candidates: readonly LedgerCandidate[], options: LedgerEvaluatorOptions): LedgerHandleReport {
  options = checkedOptions(options);
  const work = options.work ?? newLedgerWorkCounts();
  // Preserve stable ordering for tied coordinates in batch input. Only
  // incremental callers must prove each coordinate strictly advances.
  const evaluator = resume(handle, options, work, initial(work), true);
  for (const c of candidates) requireCoordinate(c.coord);
  const rows = [...candidates].sort((a, b) => compare(a.coord, b.coord));
  for (const c of rows) evaluator.add(c);
  return evaluator.report();
}

/** Create an incremental evaluator. Invalid height bounds and candidate coordinates throw RangeError. */
export function createLedgerEvaluator(handle: string, options: LedgerEvaluatorOptions): LedgerEvaluator {
  const work = options.work ?? newLedgerWorkCounts();
  return resume(handle, checkedOptions(options), work, initial(work));
}

function resume(handle: string, options: LedgerEvaluatorOptions, work: LedgerWorkCounts,
  data: ReturnType<typeof initial>, sortedBatch = false): LedgerEvaluator {
  const core = engine(handle, options, work, data, sortedBatch);
  return { ...core, get last() { return core.last; }, add: c => sync(core.add(c)), refresh: c => sync(core.refresh(c)) };
}

function engine(
  handle: string, options: LedgerEvaluatorOptions, work: LedgerWorkCounts,
  data: ReturnType<typeof initial>, sortedBatch = false, pages?: Pages,
) {
  const { network } = options;
  const authority = selfSignedAuthority(handle);
  const { seen, fetched, parsed, last, eligible, rings, waiting, held, byPosition, generations, verdicts, streams } = data;
  let { devices, fixed, previous, rootVersion, history, ignored, ownership, cursor, provisional, rekeyDue, conclusive, epoch, count, generation } = data;
  let introduced: LedgerAddResult["ring"];

  function fork(): LedgerEvaluator {
    work.stateCopies += streams.size;
    return resume(handle, options, work, {
      resolutions: data.resolutions.fork(), seen: seen.fork(), fetched: fetched.fork(), parsed: parsed.fork(), last: last.fork(),
      eligible: eligible.fork(), rings: rings.fork(), waiting: waiting.fork(), held: held.fork(), byPosition: byPosition.fork(),
      generations: generations.fork(), verdicts: verdicts.fork(), streams: new Map(streams),
      devices, fixed, previous, rootVersion, history, ignored, ownership, cursor, provisional, rekeyDue, conclusive, epoch, count, generation,
    });
  }

  function* fetchBytes(cid: string): Step<Uint8Array | null> {
    if (pages?.io.fetch) yield pages.fetch(cid);
    work.fetches++;
    let bytes;
    try {
      bytes = pages?.io.fetch ? pages.block : options.fetch(cid);
    } catch {
      bytes = undefined;
    }
    // Keep a private snapshot so a fetch adapter cannot mutate a verified block.
    const block = validBlock(bytes, cid) ? Uint8Array.from(bytes) : null;
    fetched.set(cid, block);
    return block;
  }

  function* evidence({ cid, digest }: Root["keyring"]): Step<Uint8Array | undefined> {
    const cached = (yield* read(pages, fetched, cid));
    const bytes = (cached === undefined || (provisional && cached === null) ? (yield* fetchBytes(cid)) : cached) ?? undefined;
    return bytes && matchesDigest(bytes, digest, work) ? bytes : undefined;
  }

  function* wait(cid: string, value: Waiter): Step<void> {
    waiting.set(cid, prepend(pages, value, yield* read(pages, waiting, cid)));
  }

  function* judgeRing(ring: Root["keyring"], recipients: string[]): Step<KeyRingVerdict> {
    const bytes = (yield* evidence(ring));
    const verdict = bytes ? inspectRing(bytes, recipients, work) : "EVIDENCE_UNAVAILABLE";
    rings.set(ring.digest, verdict);
    if (!bytes) (yield* wait(ring.cid, { ring, recipients }));
    return verdict;
  }

  function verify(key: string, text: string, signature: string): boolean {
    work.signatureChecks++;
    return verifyHolderSignature(key, text, signature);
  }

  // A head's reference names an eligible anchored occurrence of its stream;
  // the repair baseline and the named statement come from that occurrence.
  // Every reference is checked before any `after`.
  function* checkHeads(heads: LedgerHead[]): Step<LedgerCode | undefined> {
    for (const { stream, ref } of heads) {
      if (!ref) continue;
      const e = (yield* read(pages, eligible, coordinate(ref)))?.envelope;
      if (e) work.candidateVisits++;
      if (!e || e.record_stream !== stream) return "CHECKPOINT_HEAD_INVALID";
    }
    for (const { stream, after } of heads) {
      if ((yield* read(pages, last, stream)) !== (after ? coordinate(after) : undefined)) return "CHECKPOINT_OUTDATED";
    }
  }

  function* checkChange(s: Root, leaf: string, next: Map<string, NonNullable<Root["added"]>>): Step<LedgerCode | undefined> {
    const { op, added, targets, keyring } = s;
    if (new Set(s.devices).size !== s.devices.length ||
        (added && [...devices.values()].some(d => d.ctrl === added.ctrl || d.encDigest === added.encDigest))) {
      return "DEVICE_DUPLICATE";
    }
    if (!s.devices.length || (op === "revoke" && [...devices.keys()].every(k => targets!.includes(k)))) return "LAST_DEVICE";
    if (s.devices.length > 10) return "DEVICE_LIMIT_REACHED";
    if (op === "revoke" && targets!.includes(s.signer)) return "REVOKE_TARGET_IS_SIGNER";
    if (op === "leave" && (targets!.length !== 1 || targets![0] !== s.signer)) return "LEAVE_TARGET_NOT_SELF";
    if (op === "leave" || op === "checkpoint" || op === "migrate") {
      if (keyring.cid !== previous!.keyring.cid || keyring.digest !== previous!.keyring.digest) return "LEAVE_RING_CHANGED";
    } else if ((yield* read(pages, rings, keyring.digest)) !== undefined) return "DEVICE_CHANGE_INVALID";

    if (added) next.set(leaf, added);
    if (op === "leave" || op === "revoke") {
      for (const target of targets!) if (!next.delete(target)) return "DEVICE_CHANGE_INVALID";
    }
    if (next.size !== s.devices.length || !s.devices.every(d => next.has(d))) return "DEVICE_CHANGE_INVALID";
    if (s.targetRuleId) {
      work.hashes += 3;
      if (ledgerV4RuleIds().includes(s.targetRuleId)) return "DEVICE_CHANGE_INVALID";
    }
  }

  function* root(e: LedgerEnvelope, seq: number): Step<Verdict> {
    if (seq <= epoch + 1) return "POSITION_TAKEN";
    if (seq !== epoch + 2) return "SEQ_INVALID";
    const bytes = new TextEncoder().encode(e.statement);
    work.statementsParsed++;
    const result = parseStoredStatement("subject-root", bytes);
    if (!result.ok) return result.code;
    const s = result.statement;
    const { op, added, keyring } = s;
    const genesis = s.genesis ?? fixed;
    if (!genesis || s.keyEpoch + 1 !== seq || s.handle !== handle ||
        !matches(bytes, e.payload_ref!.cid, e.payload_ref!.digest, work)) return "COMMITMENT_MISMATCH";

    // Removal key, root string, optional heads and Merkle nodes.
    work.hashes += 2 + Number(!!s.heads) + Number(!s.devices.length);
    for (let n = s.devices.length; n > 1; ) {
      n = Math.ceil(n / 2);
      work.hashes += n;
    }
    const hash = srrHashOf(network, s, genesis);
    const removing = op === "leave" || op === "revoke";
    if (s.revEpoch !== (previous?.revEpoch ?? 0) + Number(removing)) return "SEQ_INVALID";
    if (s.prevSrrHash !== (history?.value ?? null)) return "PREV_MISMATCH";
    if (rekeyDue && (op === "enroll" || op === "leave" || op === "migrate")) return "REKEY_DUE";

    if (added) work.hashes++;
    const leaf = added ? deviceLeaf(added.ctrl, added.encDigest) : "";
    const signer = op === "genesis" && s.signer === leaf ? added : devices.get(s.signer);
    if (!signer) return "SIGNER_NOT_ON_LIST";
    if (added) work.hashes++;
    if (!verify(signer.ctrl, deviceSignatureString(network, s, hash), s.sig)) return "SIGNATURE_INVALID";
    const next = new Map(devices);
    const defect = (yield* checkChange(s, leaf, next));
    if (defect) return defect;
    if (op === "enroll") {
      work.hashes++;
      if (!verify(added!.ctrl, addedDeviceString(network, s, hash), s.addedSig!)) return "ENROL_PROOF_INVALID";
    }
    if (added?.ctrl === genesis.removalKey) return "REMOVAL_KEY_IS_DEVICE";
    if (removing || op === "migrate") {
      if (!s.removal) return "REMOVAL_PROOF_MISSING";
      if (!verify(genesis.removalKey, removalProofString(network, s, hash), s.removal.sig)) return "SIGNATURE_INVALID";
    }
    if (genesis.slots.length !== 16 || new Set(genesis.slots).size !== 16) return "SLOTS_INVALID";
    const heads = s.heads ?? [];
    if (heads.some(h => h.stream !== "profile" && !genesis.slots.includes(h.stream))) return "SLOT_NOT_DECLARED";
    const invalid = (yield* checkHeads(heads));
    if (invalid) return invalid;

    fixed = genesis;
    previous = s;
    rootVersion = e.version;
    devices = next;
    ownership = "claimed";
    epoch++;
    pages?.write("history", String(epoch), hash);
    history = { value: hash, tail: pages ? undefined : history };
    if (op === "leave") rekeyDue = true;
    if (op === "rekey" || op === "revoke") rekeyDue = false;
    pages?.write("ringsByEpoch", String(epoch), keyring.digest);
    if ((yield* read(pages, rings, keyring.digest)) === undefined) {
      introduced = { digest: keyring.digest, verdict: (yield* judgeRing(keyring, [...next.values()].map(d => d.encDigest))) };
    }
    for (const head of heads) (yield* repair(head));
    return "VALID";
  }

  // A repair bypasses position and prev only. The signer and head are
  // always checked against the original anchor's immutable device map.
  function* judgeSaved(record: Saved, prev?: string): Step<{ code: LedgerCode } | { body: string }> {
    const e = record.envelope;
    const p = e.payload_ref!;
    const bytes = (yield* evidence(p));
    if (!bytes) return { code: "EVIDENCE_UNAVAILABLE" };
    const kind = e.record_stream === "profile" ? "profile" : "doc";
    const key = kind + p.cid;
    let result = (yield* read(pages, parsed, key));
    if (!result) {
      work.statementsParsed++;
      result = parseStoredStatement(kind, bytes);
      parsed.set(key, result);
    }
    if (!result.ok) return result;
    const s = result.statement;
    if (s.handle !== handle || s.seq !== Number(e.sequence) || (s.v === 3 && s.label !== e.record_stream)) {
      return { code: "COMMITMENT_MISMATCH" };
    }
    if (prev !== undefined && prev !== s.prev) return { code: "PREV_MISMATCH" };
    if (s.headHash !== record.hash) return { code: "CONTROL_CONTEXT_STALE" };
    const signer = record.devices.get(s.signer);
    if (!signer) return { code: "SIGNER_NOT_ON_LIST" };
    const text = s.v === 3 ? docSignedString(network, s) : profileSignedString(network, s);
    if (!verify(signer.ctrl, text, s.sig)) return { code: "SIGNATURE_INVALID" };
    work.hashes++;
    return { body: statementBody(s) };
  }

  function* checkRepair(g: Stream): Step<void> {
    const record = g.repair!;
    work.candidateVisits++;
    const result = (yield* judgeSaved(record));
    if ("code" in result && result.code === "EVIDENCE_UNAVAILABLE") {
      g.head = { ...g.head, status: "stale" };
      g.blockingCid = record.envelope.payload_ref!.cid;
      (yield* wait(g.blockingCid, { stream: record.envelope.record_stream, id: g.id }));
      return;
    }
    g.repair = undefined;
    g.head = { ...g.head, status: "body" in result && result.body === g.head.body ? "current" : "refused" };
    if (g.claim) data.resolutions.set(g.claim, g.head.status === "current" ? "valid" : "refused");
  }

  // Only a stale generation needs to survive replacement. Its queue and
  // original baseline remain independent of all subsequent checkpoints.
  function* repair({ stream, body, ref }: LedgerHead): Step<void> {
    const old = streams.get(stream);
    if (old?.head.status === "stale") generations.set(String(old.id), old);
    // checkHeads proved the occurrence: its sequence is the baseline.
    const named = ref ? (yield* required(pages, eligible, coordinate(ref))) : undefined;
    const seq = named ? Number(named.envelope.sequence) : 0;
    const g: Stream = {
      established: true, id: generation++, baseline: seq, head: { seq, body, status: "current" }, start: 0, end: 0,
    };
    if (pages) {
      g.claim = claimKey(cursor!, stream, ref ?? null);
      data.resolutions.set(g.claim, ref ? "pending" : "valid");
    }
    if (named) {
      g.repair = named;
      (yield* checkRepair(g));
    }
    streams.set(stream, g);
  }

  function* applySave(g: Stream, record: Saved, blocked: boolean): Step<Verdict> {
    const e = record.envelope;
    const seq = Number(e.sequence);
    const issue = position(seq, g.head, g.baseline, !!g.repair);
    if (issue) return issue;
    if (blocked) return "REKEY_DUE";
    const result = (yield* judgeSaved(record, g.head.body));
    if ("code" in result) {
      if (result.code === "EVIDENCE_UNAVAILABLE") {
        g.head = { ...g.head, status: "stale" };
        g.blockingCid = e.payload_ref!.cid;
        (yield* wait(g.blockingCid, { stream: e.record_stream, id: g.id }));
      }
      return result.code;
    }
    g.established = true;
    g.head = { seq, body: result.body, status: "current" };
    return "VALID";
  }

  function* saved(e: LedgerEnvelope, coord: string, seq: number): Step<Verdict> {
    const stream = e.record_stream;
    const current = streams.get(stream);
    const g: Stream = current ? { ...current } : {
      established: false, id: generation++, baseline: 0, head: { seq: 0, body: zero, status: "current" }, start: 0, end: 0,
    };
    if (!fixed || (stream !== "profile" && !fixed.slots.includes(stream))) {
      return position(seq, g.head, g.baseline, !!g.repair) ?? (fixed ? "SLOT_NOT_DECLARED" : "CONTROL_CONTEXT_STALE");
    }
    // A later repair can name even a losing or out-of-order anchor.
    const record = { envelope: { ...e, payload_ref: { ...e.payload_ref! } }, devices, hash: history!.value };
    if (!provisional && !rekeyDue) eligible.set(coord, record);
    const code = (yield* applySave(g, record, rekeyDue));
    if (code === "EVIDENCE_UNAVAILABLE") {
      // A missing repair also holds positions at or below its baseline.
      const key = g.id + ":" + Math.max(seq, g.baseline);
      byPosition.set(key, prepend(pages, g.end, yield* read(pages, byPosition, key)));
      // Link outstanding records in chain order. Replace nodes so forks retain their own links.
      if (g.lastHeld !== undefined) {
        const tail = g.id + ":" + g.lastHeld;
        held.set(tail, { ...(yield* required(pages, held, tail)), next: g.end });
      }
      held.set(g.id + ":" + g.end, { coord, order: count, record, rekeyDue, prev: g.lastHeld });
      g.lastHeld = g.end++;
    }
    if (code === "VALID" || code === "EVIDENCE_UNAVAILABLE") streams.set(stream, g);
    return code;
  }

  function* retry(stream: string, id: number, changed: number[]): Step<void> {
    work.stateVisits++;
    const current = streams.get(stream);
    const active = current?.id === id;
    const g = { ...(active ? current : (yield* required(pages, generations, String(id)))) };
    function* resolve(key: string, item: Held, code: Verdict): Step<void> {
      verdicts.set(String(item.order), { coord: item.coord, code, class: verdictClassOf(code) });
      changed.push(item.order);
      if (item.prev === undefined) g.start = item.next ?? g.end;
      else {
        const prev = id + ":" + item.prev;
        held.set(prev, { ...(yield* required(pages, held, prev)), next: item.next });
      }
      if (item.next === undefined) g.lastHeld = item.prev;
      else {
        const next = id + ":" + item.next;
        held.set(next, { ...(yield* required(pages, held, next)), prev: item.prev });
      }
      held.set(key, undefined);
    }

    // Occupied positions outrank a later barrier. Resolve just those rivals,
    // including any beyond the next missing statement, in this generation.
    function* closePosition(seq: number, code: LedgerCode): Step<void> {
      const key = id + ":" + seq;
      for (let node = (yield* read(pages, byPosition, key)); node && node.value >= g.start; node = yield* consume(pages, node)) {
        const index = id + ":" + node.value;
        work.candidateVisits++;
        (yield* resolve(index, (yield* required(pages, held, index)), code));
      }
      byPosition.set(key, undefined);
    }

    g.blockingCid = undefined;
    if (g.repair) {
      (yield* checkRepair(g));
      if (g.head.status === "current") (yield* closePosition(g.baseline, "SEQ_INVALID"));
    } else g.head = { ...g.head, status: "current" };
    while (g.start < g.end && g.head.status !== "stale") {
      const key = id + ":" + g.start;
      const item = (yield* required(pages, held, key));
      work.candidateVisits++;
      const code = (yield* applySave(g, item.record, item.rekeyDue));
      if (code === "EVIDENCE_UNAVAILABLE") break;
      (yield* resolve(key, item, code));
      if (code === "VALID") (yield* closePosition(g.head.seq, "POSITION_TAKEN"));
      else {
        const pos = id + ":" + Math.max(Number(item.record.envelope.sequence), g.baseline);
        if ((yield* required(pages, byPosition, pos)).value < g.start) byPosition.set(pos, undefined);
      }
    }
    // A first barrier temporarily exposes a stale head. Only a checkpoint
    // (including an empty one) or an accepted save establishes it.
    if (active && !g.established && g.head.status !== "stale") streams.delete(stream);
    else if (active) streams.set(stream, g);
    else generations.set(String(id), g.head.status === "stale" ? g : undefined);
  }

  function* refresh(cids?: Iterable<string>): Step<LedgerRecordVerdict[]> {
    const changed: number[] = [];
    const pending = cids === undefined ? waiting.entries() : [];
    if (cids !== undefined) {
      for (const cid of new Set(cids)) {
        const list = (yield* read(pages, waiting, cid));
        if (list) pending.push([cid, list]);
      }
    }
    // Populate all requested cache entries first. A resumed queue may
    // immediately reach evidence also requested by a different waiter.
    for (const [cid] of pending) {
      work.stateVisits++;
      waiting.set(cid, undefined);
      (yield* fetchBytes(cid));
    }
    for (const [, list] of pending) {
      work.stateVisits++;
      for (let node: List<Waiter> | undefined = list; node; node = yield* consume(pages, node)) {
        work.stateVisits++;
        const w = node.value;
        if ("ring" in w) (yield* judgeRing(w.ring, w.recipients));
        else (yield* retry(w.stream, w.id, changed));
      }
    }
    return chainOrder(changed).map(i => ({ ...verdicts.get(String(i))! }));
  }

  function* judge(e: LedgerEnvelope, coord: string): Step<Verdict> {
    if (e.record_stream === "profile" && !e.authority_id.startsWith("self-signed:")) return "PROFILE_NOT_HOLDER_SIGNED";
    if (e.authority_id !== authority) return "ENVELOPE_INVALID";
    if (ownership === "claimed" && possibleGenesis(e)) return "POSITION_TAKEN";
    if (ownership === "unresolved" || previous?.op === "migrate") return "RULE_UNKNOWN";
    const check = inspectEnvelope(e, options.knownSubjectRootVersions);
    if (!check.ok) {
      if (check.code === "RULE_UNKNOWN") ownership = "unresolved";
      return check.code;
    }
    const seq = Number(e.sequence);
    return e.record_stream === "subject-root" ? (yield* root(e, seq)) : (yield* saved(e, coord, seq));
  }

  function* add(candidate: LedgerProvisionalCandidate): Step<LedgerAddResult> {
    const { coord: c, envelope, batch, txSucceeded } = candidate;
    requireCoordinate(c);
    const trial = !sortedBatch && candidate.provisional === true;
    if (!sortedBatch && ((cursor && compare(c, cursor) <= 0) || (provisional && !trial))) {
      throw new RangeError("Expected increasing coordinates and a provisional suffix");
    }
    const prior = cursor;
    cursor = { ...c };
    provisional = trial;
    work.candidateVisits++;
    const coord = coordinate(c);
    if (txSucceeded === false ||
        (envelope.authority_id !== authority && /^self-signed:[a-f0-9]{128}$/u.test(envelope.authority_id)) ||
        !(yield* firstCommit(pages, batch, c, seen))) {
      if (pages) pages.write("ignored", String(pages.ignored++), coord);
      else ignored = { value: coord, tail: ignored };
      return { verdict: null };
    }
    introduced = undefined;
    let code: Verdict;
    if (!trial && options.authenticatedTo != null && c.height > options.authenticatedTo) {
      if (pages) pages.aboveTip ??= { prior, index: count };
      conclusive = false;
      code = "EVIDENCE_UNAVAILABLE";
    } else {
      const before = ownership;
      code = (yield* judge(envelope, coord));
      if (pages && code === "RULE_UNKNOWN") {
        pages.hold ??= { prior, ownership: before, index: count, version: envelope.version };
      }
      // Even refused records advance "after". No coordinate can match
      // the sentinel used for a provisional last record.
      if ((!pages || !pages.hold) && envelope.authority_id === authority) last.set(envelope.record_stream, trial ? "" : coord);
    }
    // Replay revisits every verdict in the suffix, including unauthenticated rows.
    if (pages?.hold || pages?.aboveTip) pages.write("unknown", String(count), candidate);
    const verdict = { coord, code, class: verdictClassOf(code) };
    verdicts.set(String(count++), verdict);
    const result: LedgerAddResult = { verdict: { ...verdict } };
    if (introduced) result.ring = introduced;
    return result;
  }

  function state(): LedgerHandleState {
    const heads: LedgerHandleState["heads"] = {};
    const missing: string[] = [];
    for (const [name, g] of streams) {
      work.stateVisits++;
      heads[name] = { ...g.head };
      if (g.head.status === "stale") missing.push(name);
    }
    work.stateVisits += previous?.devices.length ?? 0;
    // The generation governing what follows is the evaluator's own decision
    // here: none before genesis or while ownership is unresolved, and after
    // an accepted migrate the target rule, named by its ID.
    const migrated = previous?.op === "migrate";
    const claimed = ownership === "claimed";
    return {
      ownership, keyEpoch: epoch, srrHash: history?.value ?? null,
      rootVersion: claimed && !migrated ? rootVersion : null,
      targetRuleId: claimed && migrated ? previous!.targetRuleId : null,
      devices: previous?.devices.slice() ?? [],
      rekeyDue, migrated, heads, waiting: missing.sort(), conclusive,
    };
  }

  // Only current generations can block a successor. Historical waiters
  // stay in the refresh index even after a checkpoint replaces a stream.
  function blockingCids(): string[] {
    const cids = new Set<string>();
    for (const g of streams.values()) {
      work.stateVisits++;
      if (g.blockingCid) cids.add(g.blockingCid);
    }
    return [...cids];
  }

  function settled(): boolean {
    if (!conclusive || ownership === "unresolved" || previous?.op === "migrate") return false;
    for (const g of streams.values()) {
      work.stateVisits++;
      if (g.head.status === "stale") return false;
    }
    return true;
  }

  function report(): LedgerHandleReport {
    const { devices, heads } = state();
    return {
      handle, ownership, deviceHistory: chronological(history), devices, rekeyDue, heads, conclusive,
      verdicts: Array.from({ length: count }, (_, i) => {
        const verdict = verdicts.get(String(i));
        if (!verdict) throw new LedgerStorageError("Missing verdict " + i);
        return { ...verdict };
      }),
      ignored: chronological(ignored), rings: Object.fromEntries(rings.entries()),
    };
  }

  function snapshot(): void {
    Object.assign(data, { devices, fixed, previous, rootVersion, history, ignored, ownership, cursor, provisional, rekeyDue, conclusive, epoch, count, generation });
  }
  return { snapshot, add, refresh, fork, report, state, blockingCids, settled, get last() { return cursor && { ...cursor }; } };
}

function chronological(list?: List<string>): string[] {
  const result = [];
  for (; list; list = list.tail) result.push(list.value);
  return result.reverse();
}

// Stable byte passes over insertion ordinals keep even a reverse-order
// refresh linear in the number of changed verdicts.
function chainOrder(indices: number[]): number[] {
  if (indices.length < 2) return indices;
  let max = 0;
  for (const i of indices) max = Math.max(max, i);
  for (let place = 1; place <= max; place *= 256) {
    const buckets = Array.from({ length: 256 }, (): number[] => []);
    for (const i of indices) buckets[Math.floor(i / place) & 255]!.push(i);
    indices = buckets.flat();
  }
  return indices;
}

/** Evidence can come from the asynchronous store instead of a synchronous callback. */
export type DurableLedgerEvaluatorOptions = Omit<LedgerEvaluatorOptions, "fetch"> & {
  fetch?: LedgerEvaluatorOptions["fetch"];
  /** Set when resuming a saved cursor so a lost store cannot look like a new handle. */
  requireExisting?: boolean;
};

/** The target a stream claims at a checkpoint, or null for no target. */
export interface LedgerResolutionClaim { checkpoint: LedgerCoord; stream: string; target: LedgerCoord | null }
/** A single transaction's evaluator. Await each operation before starting the next. */
export interface DurableLedgerEvaluator {
  add(candidate: LedgerCandidate): Promise<LedgerAddResult>;
  state(): Promise<LedgerHandleState>;
  resolution(claim: LedgerResolutionClaim): Promise<"valid" | "refused" | "pending">;
  /**
   * Judge again, in chain order, the records held as `RULE_UNKNOWN` behind a
   * subject-root version this evaluator now knows. `before` sees each held
   * candidate with the state just before it is judged again: the same
   * `rootVersion` / `targetRuleId` an in-order `add` would have read there.
   */
  resumeRules(before?: (candidate: LedgerCandidate, state: LedgerHandleState) => void | Promise<void>): Promise<LedgerRecordVerdict[]>;
  report(): Promise<LedgerHandleReport>;
  blockingCids(): Promise<string[]>;
  refresh(cids: readonly string[]): Promise<LedgerRecordVerdict[]>;
  flush(): Promise<void>;
}

function claimKey(checkpoint: LedgerCoord, stream: string, target: LedgerCoord | null): string {
  return JSON.stringify([coordinate(checkpoint), stream, target && coordinate(target)]);
}

function* required<T>(pages: Pages | undefined, map: ReplayMap<T>, key: string): Step<T> {
  const value = yield* read(pages, map, key);
  if (value === undefined) throw new LedgerStorageError("Missing replay entry " + key);
  return value;
}

function* read<T>(pages: Pages | undefined, map: ReplayMap<T>, key: string): Step<T | undefined> {
  if (pages) yield pages.fault(map, key);
  return map.get(key);
}

async function run<T>(step: Step<T>): Promise<T> {
  for (;;) {
    const next = step.next();
    if (next.done) return next.value;
    await next.value;
  }
}

type ReplayData = ReturnType<typeof initial>;
type DurableRoot = {
  version: string;
  state: { [K in keyof ReplayData as ReplayData[K] extends ReplayMap<unknown> ? never : K]: ReplayData[K] };
  authenticatedTo: number | null;
  aboveTip?: Pages["aboveTip"];
  hold?: Pages["hold"];
  nextNode: number;
  ignored: number;
};

function validRoot(root: DurableRoot): boolean {
  const s = root?.state;
  const position = (c: LedgerCoord | null): boolean => c === null || validCoordinate(c);
  const owners = ["claimed", "unresolved", "unclaimed"];
  return !!s && count(root.nextNode) && count(root.ignored) && count(s.count) && count(s.generation) &&
    Number.isSafeInteger(s.epoch) && s.epoch >= -1 && s.epoch < s.count && owners.includes(s.ownership) &&
    typeof s.conclusive === "boolean" && typeof s.provisional === "boolean" && typeof s.rekeyDue === "boolean" &&
    s.streams instanceof Map && s.devices instanceof Map && position(s.cursor) &&
    (s.cursor === null) === (s.count + root.ignored === 0) &&
    (s.epoch < 0 ? s.previous === undefined && s.fixed === undefined && s.rootVersion === null :
      !!s.fixed && Array.isArray(s.previous?.devices) && isDigestHex(s.history?.value) && typeof s.rootVersion === "string") &&
    (root.authenticatedTo === null || (count(root.authenticatedTo) && root.authenticatedTo > 0)) &&
    (s.conclusive ? root.aboveTip === undefined :
      !!root.aboveTip && root.authenticatedTo !== null && count(root.aboveTip.index) &&
      root.aboveTip.index < s.count && position(root.aboveTip.prior)) &&
    (root.hold === undefined || (!!root.hold && count(root.hold.index) && root.hold.index < s.count &&
      position(root.hold.prior) && owners.includes(root.hold.ownership) && typeof root.hold.version === "string"));
}

/** Hold an exclusive transaction from open through flush and cursor commit. Roll back on failure. */
export async function resumeLedgerEvaluator(handle: string, input: DurableLedgerEvaluatorOptions,
  io: LedgerPageStore): Promise<DurableLedgerEvaluator> {
  if (typeof io.fetch !== "function" && typeof input.fetch !== "function") throw new TypeError("Missing evidence fetch");
  const options = checkedOptions({ ...input, fetch: input.fetch ?? (() => undefined) });
  const pages = new Pages(handle, io);
  const work = options.work ?? newLedgerWorkCounts();
  const data = initial(work);
  const version = JSON.stringify([5, handle, options.network]);
  const authenticatedTo = options.authenticatedTo ?? null;
  const root = input.requireExisting ? await pages.required<DurableRoot>("root/") : await pages.load<DurableRoot>("root/");
  if (root !== undefined) {
    if (root?.version !== version || !validRoot(root)) throw new LedgerStorageError("Incompatible ledger state");
    if ((authenticatedTo ?? Infinity) < (root.authenticatedTo ?? Infinity)) {
      throw new LedgerStorageError("authenticatedTo cannot decrease from " + (root.authenticatedTo ?? "unbounded") + " to " + authenticatedTo);
    }
    pages.aboveTip = root.aboveTip;
    for (const key of Object.keys(root.state)) {
      if (!Object.hasOwn(data, key) || data[key as keyof typeof data] instanceof ReplayMap) {
        throw new LedgerStorageError("Unexpected ledger state field");
      }
    }
    Object.assign(data, root.state);
    pages.hold = root.hold;
    pages.nextNode = root.nextNode;
    pages.ignored = root.ignored;
  }
  for (const [name, map] of Object.entries(data)) if (map instanceof ReplayMap) {
    Object.assign(data, { [name]: new PageMap(name, pages, work) });
  }
  let core = engine(handle, options, work, data, false, pages);
  // Neither a rule hold nor an unauthenticated suffix advances the heads.
  // Reuse the retained candidates, preserving any earlier, independent rule hold.
  async function replaySuffix(held: NonNullable<Pages["aboveTip"]>,
    before?: Parameters<DurableLedgerEvaluator["resumeRules"]>[0]): Promise<LedgerRecordVerdict[]> {
    const advancing = held === pages.aboveTip;
    const end = data.count;
    const highWater = data.cursor;
    data.count = held.index;
    data.cursor = held.prior;
    data.conclusive = true;
    pages.aboveTip = undefined;
    core = engine(handle, options, work, data, false, pages);
    const changed: LedgerRecordVerdict[] = [];
    for (let i = held.index; i < end; i++) {
      const row = await pages.required<LedgerCandidate>("unknown/" + i);
      // On a tip advance the rest of this ordered suffix is still above
      // the bound. Keep its existing verdicts and pages without rewriting them.
      if (advancing && authenticatedTo !== null && row.coord.height > authenticatedTo) {
        core.snapshot();
        pages.aboveTip = { prior: data.cursor, index: i };
        break;
      }
      pages.write("unknown", String(i), undefined);
      if (before) await before(row, core.state());
      const { verdict } = await run(core.add(row));
      if (!advancing && verdict) changed.push(verdict);
    }
    // Ignored rows advance the cursor without producing a replay page.
    core.snapshot();
    data.count = end;
    data.conclusive = pages.aboveTip === undefined;
    data.cursor = highWater;
    core = engine(handle, options, work, data, false, pages);
    return changed;
  }
  let raised = root !== undefined && authenticatedTo !== root.authenticatedTo;
  if (raised && pages.aboveTip) await replaySuffix(pages.aboveTip);
  const validCoord = (text: string): boolean => typeof text === "string" && /^[1-9][0-9]*(?::(?:0|[1-9][0-9]*)){3}$/u.test(text);
  const evaluator: DurableLedgerEvaluator = {
    add: c => run(core.add(c)),
    refresh: cids => run(core.refresh(cids)),
    state: async () => core.state(),
    blockingCids: async () => core.blockingCids(),
    async resolution(c) {
      return await run(read(pages, data.resolutions, claimKey(c.checkpoint, c.stream, c.target))) ?? "pending";
    },
    async resumeRules(before) {
      const held = pages.hold;
      if (!held || !(options.knownSubjectRootVersions ?? ["4.0"]).includes(held.version)) return [];
      core.snapshot();
      // Migration requires the target rule ID. A supported envelope version
      // in its suffix supplies no evidence of support for that rule.
      if (data.previous?.op === "migrate") return [];
      data.ownership = held.ownership;
      pages.hold = undefined;
      return replaySuffix(held, before);
    },
    async report() {
      core.snapshot();
      for (let i = 0; i < data.count; i++) {
        const v = await run(required(pages, data.verdicts, String(i)));
        if (!validCoord(v.coord) || (v.code !== "VALID" && !LEDGER_CODES.includes(v.code)) ||
            v.class !== verdictClassOf(v.code)) throw new LedgerStorageError("Invalid verdict " + i);
      }
      const history: string[] = [];
      for (let i = 0; i <= data.epoch; i++) {
        const hash = await pages.required<string>("history/" + i);
        const ring = await pages.required<string>("ringsByEpoch/" + i);
        if (!isDigestHex(hash) || !isDigestHex(ring)) throw new LedgerStorageError("Invalid history " + i);
        history.push(hash);
        const verdict = await run(required(pages, data.rings, ring));
        if (!["VALID", "RECIPIENTS_MISMATCH", "KEYRING_MALFORMED", "EVIDENCE_UNAVAILABLE"].includes(verdict)) {
          throw new LedgerStorageError("Invalid ring verdict " + i);
        }
      }
      const ignored: string[] = [];
      for (let i = 0; i < pages.ignored; i++) {
        const coord = await pages.required<string>("ignored/" + i);
        if (!validCoord(coord)) throw new LedgerStorageError("Invalid ignored coordinate " + i);
        ignored.push(coord);
      }
      return { ...core.report(), deviceHistory: history, ignored };
    },
    async flush() {
      if (!pages.changed && !raised) return;
      core.snapshot();
      const state = Object.fromEntries(Object.entries(data).filter(([, v]) => !(v instanceof ReplayMap)));
      pages.write("root", "", { version, authenticatedTo, aboveTip: pages.aboveTip, state, hold: pages.hold, nextNode: pages.nextNode, ignored: pages.ignored });
      await pages.flush();
      raised = false;
    },
  };
  let busy = false;
  let failed = false;
  function guard<A extends unknown[], T>(op: (...args: A) => Promise<T>): (...args: A) => Promise<T> {
    return async (...args) => {
      if (busy) throw new Error("Concurrent ledger operation");
      if (failed) throw new LedgerStorageError("Discard failed ledger transaction");
      busy = true;
      try {
        return await op(...args);
      } catch (error) {
        failed = true;
        throw error;
      } finally {
        busy = false;
      }
    };
  }
  const add = guard(evaluator.add);
  return {
    async add(candidate) {
      // Reject invalid input before entering (and potentially failing) the transaction.
      requireCoordinate(candidate.coord);
      return add(candidate);
    },
    state: guard(evaluator.state), resolution: guard(evaluator.resolution),
    resumeRules: guard(evaluator.resumeRules), report: guard(evaluator.report), blockingCids: guard(evaluator.blockingCids),
    refresh: guard(evaluator.refresh), flush: guard(evaluator.flush),
  };
}
