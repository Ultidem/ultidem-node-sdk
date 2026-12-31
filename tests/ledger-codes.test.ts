/**
 * the reason codes and their classes.
 */
import { describe, expect, it } from "vitest";
import { LEDGER_CODES, verdictClassOf } from "../src/verify/ledger/index.js";

const RECORD_CODES = [
  "PROFILE_NOT_HOLDER_SIGNED", "POSITION_TAKEN", "RULE_UNKNOWN", "RULE_NOT_CATALOGUED", "ENVELOPE_INVALID", "CHECKPOINT_HEAD_INVALID", "SEQ_INVALID",
  "EVIDENCE_UNAVAILABLE", "PAYLOAD_NOT_CANONICAL", "HEX_PREFIXED", "PAYLOAD_MALFORMED", "COMMITMENT_MISMATCH", "PREV_MISMATCH", "REKEY_DUE",
  "SIGNER_NOT_ON_LIST", "SIGNATURE_INVALID", "DEVICE_DUPLICATE", "LAST_DEVICE", "DEVICE_LIMIT_REACHED", "REVOKE_TARGET_IS_SIGNER", "LEAVE_TARGET_NOT_SELF",
  "LEAVE_RING_CHANGED", "DEVICE_CHANGE_INVALID", "ENROL_PROOF_INVALID", "REMOVAL_KEY_IS_DEVICE", "REMOVAL_PROOF_MISSING",
  "SLOTS_INVALID", "SLOT_NOT_DECLARED", "CHECKPOINT_OUTDATED", "CONTROL_CONTEXT_STALE",
] as const;
/** Ledger codes outside the record order: ring verdicts and the setup check. Gateway, device and off-ledger codes live in the reason-code registry. */
const OTHER_CODES = ["KEYRING_MALFORMED", "RECIPIENTS_MISMATCH", "NETWORK_MISMATCH"] as const;

describe("the ledger codes", () => {
  it("include exactly the supported verdicts", () => {
    expect(LEDGER_CODES).toEqual([...RECORD_CODES, ...OTHER_CODES]);
    for (const retired of ["POSITION_GAP", "REMOVAL_PROOF_INVALID", "GENESIS_NOT_FIRST", "RECOVERY_PROOF_INVALID", "KEYRING_INVALID", "POLICY_BITS_NONZERO"]) expect(LEDGER_CODES).not.toContain(retired);
  });

  it("RULE_UNKNOWN and EVIDENCE_UNAVAILABLE leave a record unresolved; every other record code refuses it", () => {
    for (const code of RECORD_CODES) expect(verdictClassOf(code)).toBe(code === "RULE_UNKNOWN" || code === "EVIDENCE_UNAVAILABLE" ? "unresolved" : "refused");
    expect(verdictClassOf("VALID")).toBe("accepted");
  });
});
