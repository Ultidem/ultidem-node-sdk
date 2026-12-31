/**
 * the shared replay scenarios, run through
 * the one evaluator. Every scenario in replay.json is a test; phases supply
 * more evidence and the evaluator is run again (it is a pure function of its
 * input, so "judged again" is "evaluated again with more").
 */
import { describe, expect, it, vi } from "vitest";

import { newLedgerWorkCounts, resumeLedgerEvaluator, createLedgerEvaluator, evaluateLedgerHandle, type LedgerCandidate, type LedgerHandleReport } from "../src/verify/ledger/index.js";
import { cidOf, oneDigestHex } from "./helpers/ledger-batch.js";
import { rows, utf8, vector , type Vec } from "./helpers/ledger.js";

const replay = vector("replay.json");

function evaluate(s: Vec, store: Record<string, string>): LedgerHandleReport {
  const bytes = new Map(Object.entries(store).map(([cid, text]) => [cid, utf8(text)]));
  return evaluateLedgerHandle(s.handle, s.candidates as LedgerCandidate[], {
    network: s.verifier.C,
    knownSubjectRootVersions: s.verifier.knownVersions,
    authenticatedTo: s.verifier.authenticatedTo,
    fetch: (cid) => bytes.get(cid),
  });
}

/** Expected verdicts are complete; every other expected field is a partial assertion. */
function check(report: LedgerHandleReport, expected: Vec): void {
  expect(report.verdicts.map((v) => [v.coord, v.code, v.class])).toEqual(expected.verdicts.map((v: Vec) => [v.coord, v.code, v.class]));
  expect([...report.ignored].sort()).toEqual([...(expected.ignored ?? [])].sort());
  if ("ownership" in expected) expect(report.ownership).toBe(expected.ownership);
  if ("deviceHistory" in expected) expect(report.deviceHistory).toEqual(expected.deviceHistory);
  if ("finalDevices" in expected) expect([...report.devices].sort()).toEqual([...expected.finalDevices].sort());
  if ("rekeyDue" in expected) expect(report.rekeyDue).toBe(expected.rekeyDue);
  if ("conclusive" in expected) expect(report.conclusive).toBe(expected.conclusive);
  for (const [stream, head] of Object.entries(expected.heads ?? {})) expect(report.heads[stream]).toEqual(head);
}

// Check each scenario independently, sharing the full and empty store
// evaluations across properties so each signature is checked only as needed.
function checkProperties(s: Vec, all: LedgerHandleReport): void {
  const none = evaluate(s, {});
  expect(none.deviceHistory).toEqual(all.deviceHistory);
  expect(none.ownership).toBe(all.ownership);
  const sr = (r: LedgerHandleReport) => r.verdicts.filter((v) => s.candidates.find((c: Vec) => `${c.coord.height}:${c.coord.tx}:${c.coord.msg}:${c.coord.rec}` === v.coord)?.envelope.record_stream === "subject-root");
  expect(sr(none)).toEqual(sr(all));

  // Whatever a verifier with no files decides (accepted or refused), one with every file decides the same way.
  for (const v of none.verdicts) {
    const w = all.verdicts.find((x) => x.coord === v.coord)!;
    if (v.class !== "unresolved") expect(w.code, v.coord).toBe(v.code);
  }

  const disowned = { ...s, candidates: s.candidates.map((c: Vec) => ({ ...c, batch: { ...c.batch, disowned: true } })) };
  expect(evaluate(disowned, s.store).verdicts).toEqual(all.verdicts);
}

describe("replay.json", { timeout: 60_000 }, () => {
  it("has the conventions this driver relies on", () => {
    expect(replay._conventions.join(" ")).toMatch(/partial assertion/);
    expect(replay.scenarios.length).toBeGreaterThanOrEqual(61);
  });

  it.each(rows(replay.scenarios, (s: Vec) => s.name))("%s", (_n, s: Vec) => {
    const report = evaluate(s, s.store);
    expect(report.handle).toBe(s.handle);
    check(report, s.expected);
    checkProperties(s, report);
    let store = { ...s.store };
    for (const phase of s.phases ?? []) {
      store = { ...store, ...phase.supply };
      check(evaluate(s, store), phase.expected);
    }
  });

  it("every record refusal appears in some scenario", () => {
    const codes = new Set(replay.scenarios.flatMap((s: Vec) => s.expected.verdicts.map((v: Vec) => v.code)));
    for (const code of [
      "PROFILE_NOT_HOLDER_SIGNED", "POSITION_TAKEN", "RULE_UNKNOWN", "RULE_NOT_CATALOGUED", "ENVELOPE_INVALID", "CHECKPOINT_HEAD_INVALID",
      "SEQ_INVALID", "EVIDENCE_UNAVAILABLE", "PAYLOAD_NOT_CANONICAL", "HEX_PREFIXED", "PAYLOAD_MALFORMED", "COMMITMENT_MISMATCH", "PREV_MISMATCH",
      "REKEY_DUE", "SIGNER_NOT_ON_LIST", "SIGNATURE_INVALID", "DEVICE_DUPLICATE", "LAST_DEVICE", "DEVICE_LIMIT_REACHED", "REVOKE_TARGET_IS_SIGNER",
      "LEAVE_TARGET_NOT_SELF", "LEAVE_RING_CHANGED", "DEVICE_CHANGE_INVALID", "ENROL_PROOF_INVALID", "REMOVAL_KEY_IS_DEVICE", "REMOVAL_PROOF_MISSING",
      "SLOTS_INVALID", "SLOT_NOT_DECLARED", "CHECKPOINT_OUTDATED", "CONTROL_CONTEXT_STALE",
    ]) expect(codes, code).toContain(code);
  });
});

describe("properties of the evaluator over the shared scenarios", { timeout: 60_000 }, () => {
  it("is a pure function: the same input gives the same report", () => {
    for (const s of replay.scenarios.slice(0, 10)) expect(evaluate(s, s.store)).toEqual(evaluate(s, s.store));
  });

  it("candidate order in the input does not matter: chain order comes from the coordinates", () => {
    for (const s of replay.scenarios.slice(0, 10)) {
      const reversed = { ...s, candidates: [...s.candidates].reverse() };
      expect(evaluate(reversed, s.store)).toEqual(evaluate(s, s.store));
    }
  });
});

describe("durable replay equivalence", { timeout: 60_000 }, () => {
  const s = replay.scenarios.find((v: Vec) => v.name === "accepted") as Vec;
  const options = { network: s.verifier.C, authenticatedTo: 100,
    fetch: (cid: string) => s.store[cid] ? utf8(s.store[cid]) : undefined };
  function store(fetch = options.fetch) {
    const pages = new Map<string, Uint8Array>();
    return (knownSubjectRootVersions = ["4.0"], authenticatedTo: number | null = 100, work = newLedgerWorkCounts()) =>
      resumeLedgerEvaluator(s.handle, { ...options, fetch, authenticatedTo, knownSubjectRootVersions, work }, {
        async load(_, key) { return pages.get(key); },
        async save(_, key, value) { if (value) pages.set(key, value); else pages.delete(key); },
        copy: value => value.slice(),
      });
  }

  it("persists advances even without new verdicts and visits only newly authenticated rows", async () => {
    const open = store();
    const first = await open();
    for (const row of s.candidates) await first.add(row);
    await first.flush();
    const work = newLedgerWorkCounts();
    await (await open(undefined, 101, work)).flush();
    expect(work.candidateVisits).toBe(0);
    await expect(open()).rejects.toThrow(/authenticatedTo/);
    const next = await open(undefined, 110, work);
    expect(work.candidateVisits).toBe(1);
    expect(await next.report()).toEqual(evaluateLedgerHandle(s.handle, s.candidates, { ...options, authenticatedTo: 110 }));
  });

  it.each([true, false])("matches fresh replay as authentication advances (rule hold %s)", async held => {
    const open = store();
    const first = await open(held ? [] : undefined);
    const input = [...s.candidates, { ...s.candidates[0], coord: { height: 240, tx: 0, msg: 0, rec: 0 }, txSucceeded: false }];
    for (const row of input) await first.add(row);
    await first.flush();
    for (const authenticatedTo of [101, 130, 130, 190, 230, null]) {
      const next = await open(undefined, authenticatedTo);
      await next.resumeRules();
      expect(await next.report()).toEqual(evaluateLedgerHandle(s.handle, input, { ...options, authenticatedTo }));
      await next.flush();
      await expect(open(undefined, 100)).rejects.toThrow(/authenticatedTo/);
    }
  });

  it("keeps duplicate batches ignored across a raised bound and a subsequent append", async () => {
    const open = store();
    const first = await open();
    const second = s.candidates[1];
    const row = { ...second, batch: { ...second.batch, merkleRoot: "a".repeat(256), recordCount: 1 } };
    const duplicate = { ...row, coord: { ...row.coord, tx: 1 } };
    const input = [s.candidates[0], row, duplicate];
    for (const candidate of input) await first.add(candidate);
    await first.flush();
    const resumed = await open(undefined, 120);
    await expect((await open(undefined, 120)).add(duplicate)).rejects.toThrow(/increasing/);
    await resumed.add(s.candidates[2]);
    const expected = evaluateLedgerHandle(s.handle, [...input, s.candidates[2]], { ...options, authenticatedTo: 120 });
    expect(expected.ignored).toEqual(["110:1:0:0"]);
    expect(await resumed.report()).toEqual(expected);
  });

  it("flushes and reloads fetched blocks and checksums without a Node Buffer", async () => {
    const open = store();
    const first = await open();
    for (const row of s.candidates) await first.add(row);
    const expected = await first.report();
    vi.stubGlobal("Buffer", undefined);
    try {
      await first.flush();
      const resumed = await open();
      expect(await resumed.report()).toEqual(expected);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("preserves empty evidence across a durable restart", async () => {
    const cid = cidOf("");
    const fetch = (key: string) => key === cid ? new Uint8Array() : options.fetch(key);
    const open = store(fetch);
    const first = await open(undefined, 200);
    const row = s.candidates[3];
    const empty = { ...row, envelope: { ...row.envelope, payload_ref: { cid, digest: oneDigestHex("") } } };
    const again = { ...empty, coord: { ...row.coord, tx: 1 } };
    const input = [...s.candidates.slice(0, 3), empty];
    for (const candidate of input) await first.add(candidate);
    await first.flush();
    const next = await open(undefined, 200);
    await next.add(again);
    const expected = evaluateLedgerHandle(s.handle, [...input, again], { ...options, authenticatedTo: 200, fetch });
    expect(expected.verdicts.at(-1)?.code).not.toBe("EVIDENCE_UNAVAILABLE");
    expect(await next.report()).toEqual(expected);
  });

  it.each([true, false])("resumes a rule hold followed by txSucceeded=%s above the authenticated tip", async txSucceeded => {
    const open = store();
    const first = await open([]);
    const tail = { ...s.candidates[1], txSucceeded };
    const input = [s.candidates[0], tail];
    for (const row of input) await first.add(row);
    await first.flush();
    const next = await open();
    await next.resumeRules();
    const expected = evaluateLedgerHandle(s.handle, input, options);
    expect(await next.report()).toEqual(expected);
    await next.flush();
    const reopened = await open();
    expect(await reopened.report()).toEqual(expected);
    await expect(reopened.add(tail)).rejects.toThrow(/increasing/);
    await expect(next.add(tail)).rejects.toThrow(/increasing/);
  });

  it.each(["tx", "msg", "rec"])("rejects invalid %s before admission", async field => {
    const row = s.candidates[0];
    const live = createLedgerEvaluator(s.handle, options);
    const durable = await store()();
    for (const bad of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      const input = { ...row, coord: { ...row.coord, [field]: bad } };
      await expect(durable.add(input)).rejects.toThrow(RangeError);
      expect(() => live.add(input)).toThrow(RangeError);
      expect(() => evaluateLedgerHandle(s.handle, [input], options)).toThrow(RangeError);
    }
    expect(live.add(row).verdict?.code).toBe("VALID");
    expect((await durable.add(row)).verdict?.code).toBe("VALID");
  });
});
