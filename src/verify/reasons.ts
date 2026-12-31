/**
 * Stable failure vocabulary. These codes are part of the public contract: they
 * are what a verifier reports, and they must not be renamed silently.
 *
 * Every code means "this record/batch is REJECTED". There is no soft failure —
 * verification fails closed, and a record that cannot be proven is quarantined
 * rather than accepted with a warning.
 */
export type VerifyReason =
  /** The requested verification mode or its pins are missing, incompatible or malformed. */
  | "invalid-verification-policy"
  /** A subject root's inline statement does not have its envelope's payload CID and digest. */
  | "commitment-mismatch"
  /** A record envelope is outside the closed record grammar, or a batch outside its record or statement bounds. */
  | "envelope-invalid"
  /** Payload bytes do not hash to payloadRef.digest. */
  | "blob-digest-mismatch"
  /** Batch tx not found on the Cosmos chain (or the batch carries no txHash). */
  | "chain-anchor-missing"
  /** Tx exists but its content or result code disagrees with the batch. */
  | "chain-anchor-mismatch"
  /** Tx sender is not the expected submitter, or a proof's validator set is not the pinned one. */
  | "chain-sender-mismatch"
  /** The batch's envelopes do not fold to its committed merkle root, or their number is not its record count. */
  | "envelope-fold-mismatch"
  /** The batch authority has no key-list entry on chain, or its entry is revoked from a height at or below the batch. */
  | "authority-unregistered"
  /** The batch authorship signature is absent, mis-encoded, names a kid the key list does not hold, or does not verify. */
  | "authority-signature-invalid"
  /** The batch's merkle root is not a One digest (256 lowercase hex), or a record-less batch's root is not the tick root: not a batch of this ledger. */
  | "batch-digest-invalid"
  /** The key-list state a pass would rest on is older than the freshness bound, or its age is unknown. */
  | "chain-view-stale"
  /** The key that signed the batch is revoked on the key list from a height at or below the batch; the batch is disowned. */
  | "writer-key-revoked"
  /** The key that signed the batch is not one the reader pinned. */
  | "writer-key-untrusted"
  /** The chain's key list, which says how the batch was admitted, could not be read: fail closed. */
  | "key-list-unavailable"
  /** A chunk file's bytes do not match the manifest digest. */
  | "chunk-digest-mismatch"
  /** The manifest signature is absent, malformed, or does not verify. */
  | "manifest-signature-invalid";

/** Human-readable explanation for each code. Safe to show to an operator. */
export const VERIFY_REASON_MESSAGES: Record<VerifyReason, string> = {
  "invalid-verification-policy": "Supply an explicit verification mode and its required pins.",
  "commitment-mismatch":
    "A subject root's statement does not have the payload CID and digest its envelope names.",
  "envelope-invalid":
    "A record envelope is outside the ledger's closed record grammar, or the batch is over its record or statement bounds.",
  "blob-digest-mismatch": "The payload bytes do not match the referenced digest.",
  "chain-anchor-missing": "No on-chain transaction was found for this batch.",
  "chain-anchor-mismatch":
    "The on-chain transaction exists but its content or result code disagrees with the batch.",
  "chain-sender-mismatch":
    "The on-chain transaction was sent by an address other than the expected submitter.",
  "envelope-fold-mismatch":
    "The batch's record envelopes do not fold to its committed Merkle root, or their number is not its signed record count.",
  "authority-unregistered":
    "The batch authority has no entry on the chain's key list, or its entry was revoked from a height at or before this batch.",
  "authority-signature-invalid":
    "The batch authorship signature is absent, mis-encoded, or does not verify against a key on the chain's key list.",
  "batch-digest-invalid":
    "The batch's Merkle root is not a One digest, or a batch without records does not carry the tick root, so it is not a batch of this ledger.",
  "chain-view-stale":
    "The chain state the key-list check read is too old, or its age is unknown, so a later revocation could be missing.",
  "writer-key-revoked":
    "The key that signed this batch was revoked on the chain's key list from a height at or before it; the batch is disowned.",
  "writer-key-untrusted": "The key that signed this batch is not a writer key this reader pinned.",
  "key-list-unavailable":
    "The chain's key list could not be read, so how this batch was admitted cannot be checked.",
  "chunk-digest-mismatch": "A chunk file's bytes do not match the manifest digest.",
  "manifest-signature-invalid": "The feed manifest signature is missing or does not verify."
};

/** A rejection: the stable code plus optional structured evidence. */
export interface VerifyFailure {
  ok: false;
  reason: VerifyReason;
  detail?: Record<string, unknown>;
}

/** Verification completed without a refusal. */
export interface VerifySuccess {
  ok: true;
}

/** Either a successful check or its reason for failure. */
export type VerifyResult = VerifySuccess | VerifyFailure;

/** Construct a successful verification result. */
export const ok = (): VerifySuccess => ({ ok: true });

/** Attach optional evidence to a stable refusal code. */
export const fail = (reason: VerifyReason, detail?: Record<string, unknown>): VerifyFailure =>
  detail ? { ok: false, reason, detail } : { ok: false, reason };
