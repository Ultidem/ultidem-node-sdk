/**
 * `@ultidem/sdk/verify` — independent verification of the Ultidem ledger.
 *
 * Everything here is math over public data. Nothing in this module talks to an
 * external service except the Cosmos LCD, and that is used only to
 * read a batch, the key list, a block header or a transaction by hash, which
 * any Cosmos node serving the chain can answer. There are no credentials, and
 * no step requires trusting us.
 *
 * What a full verification proves, per batch:
 *
 *   1. each record envelope is in the ledger's closed record grammar, and a
 *      subject root's inline statement has its envelope's payload CID and
 *      digest                                                (envelope.ts)
 *   2. the record commitments derived from the envelopes fold to the
 *      batch's Merkle root, and their number is its record count
 *                                                            (record.ts, merkle.ts)
 *   3. the batch root and record count are committed in consensus state, or
 *      carried by the committing transaction                 (anchor-query.ts, batch-tx.ts)
 *   4. a key on the chain's key list signed (authority, batch number, root,
 *      record count)                                         (batch-authorship.ts, key-list.ts)
 *
 * Plus, per feed:
 *
 *   5. each chunk matches its signed page entry        (manifest.ts)
 *   6. the root and pages have valid sig-1 signatures  (manifest.ts)
 *
 * A single record proves membership with a count-aware inclusion proof
 * (`verifyRecordInclusion`): its record commitment, its index and the
 * batch's record count fix every step of the path.
 *
 * What a record means is judged by the ledger evaluator (`evaluateLedgerHandle`
 * and its resumable form) under the three rules of `ledgerRuleDocuments()`.
 *
 * Hashes. Every hash of ours is the One digest,
 * `D(m) = SHA-512(m) || SHA3-512(m)` (`@ultidem/sdk/suite` `digestHex`):
 * record commitments, Merkle leaves, nodes and roots, payload and chunk
 * digests. A digest is 256 lowercase hex characters, and a value of any
 * other length (the 64 characters of a SHA-256 digest and the 128 of a plain
 * SHA-512 included) fails its step; a batch whose root is not a One digest is
 * `batch-digest-invalid`. There is one reading and no other. The node
 * framework's own hashes (a CometBFT header, an ICS23 state proof, a tx
 * hash) are that software's and stay as it defines them.
 *
 * One ledger, one rule. A batch is admitted by a key on the chain's key list
 * (`key-list.ts`): the authority's entry names the key by kid, only the chain
 * authority changes the entry, a key is never removed or re-keyed, and a key
 * revoked from a height disowns what it signed from there.
 *
 * Fail closed. A check that cannot run is not a check that passed: if the LCD
 * is unreachable, treat the batch as unconfirmed rather than assuming it is
 * fine. `verifyBatchTx` throws on transport errors specifically so callers can
 * tell "could not check" apart from "checked and rejected".
 *
 * Pin the manifest public key from somewhere other than the feed. See
 * `readFeedRoot`, `readFeedErasures` and `readFeedChunks`.
 *
 * ## Which batch check to use
 *
 * {@link verifyBatchAnchored} confirms a batch against consensus STATE: root
 * at the sequence position, plus the stored authorship signature checked
 * under the key-list key that admitted the batch at its height. Needs no
 * `txHash` and supports enumeration (so an omitted batch is still
 * discoverable).
 *
 * {@link verifyBatchTx} verifies the committing TRANSACTION, which carries
 * the batch's record envelopes: it re-proves the record grammar, the fold
 * and (given a key or pinned writer keys) authorship, and returns the
 * envelopes. Use it when RECOVERING records from block
 * history, not just confirming roots.
 *
 * {@link verifyBatchProof} confirms a batch offline from a separate state proof under the requested policy.
 *
 * @example Confirm a batch on chain, authorship included.
 * ```ts
 * import { verifyBatchAnchored } from "@ultidem/sdk/verify";
 *
 * const onChain = await verifyBatchAnchored(batch, {
 *   lcdUrl: "https://lcd.ultidem.com",
 *   expectedSubmitter: "cosmos1jduwn5t47amea5sn3u69g0zce6nz7q39xw2ftr",
 * });
 * if (!onChain.ok) throw new Error(onChain.reason);
 * ```
 * Check `submitters` for `ultidem` at https://lcd.ultidem.com/ultidem/anchor/v1/authorities
 * and pin the address in your configuration instead of fetching it during verification.
 */

export * from "./types.js";
export {
  type VerifyReason,
  VERIFY_REASON_MESSAGES,
  type VerifyFailure,
  type VerifySuccess,
  type VerifyResult,
} from "./reasons.js";
export * from "./record.js";
export * from "./merkle.js";
export * from "./envelope.js";
export * from "./batch-authorship.js";
export * from "./manifest.js";
export type { LcdQueryFetch, LcdResponseHeaders } from "./lcd.js";
export {
  queryAnchorBatch,
  queryGreatestBatch,
  verifyBatchAnchored,
  type AnchorQueryResponse,
  type AnchorQueryFetch,
  type OnChainBatch,
  type AnchorBatchLookup,
  type AnchorBatchQuery,
  type GreatestBatchQuery,
  type VerifyBatchAnchoredOptions,
} from "./anchor-query.js";
export {
  queryAuthorityEntry,
  revocationReaches,
  keyListDisowns,
  checkKeyListAdmission,
  queryBlockTime,
  checkStateFresh,
  type AuthorityRegistryKey,
  type AuthorityRegistryEntry,
  type AuthorityEntryLookup,
  type KeyListCheckContext,
  type AdmittedListKey,
  type KeyListCheckResult,
  DEFAULT_MAX_STATE_AGE_MS,
  type BlockTimeLookup,
} from "./key-list.js";
export {
  parseCommitmentProof,
  calculateRoot,
  computeAppHash,
  type LeafOp,
  type InnerOp,
  type ExistenceProof,
  APP_HASH_HEIGHT_OFFSET,
} from "./ics23.js";
export {
  merkleRootFromByteSlices,
  hashHeader,
  hashValidatorSet,
  voteSignBytes,
  verifySignedHeader,
  type PartSetHeaderJson,
  type BlockIdJson,
  type HeaderJson,
  type CommitSigJson,
  type CommitJson,
  type SignedHeaderJson,
  type ValidatorJson,
  BLOCK_ID_FLAG_COMMIT,
  MLDSA65_PUBKEY_TYPE,
  MLDSA65_PUBKEY_BYTES,
  MLDSA65_SIGNATURE_BYTES,
  type SignedHeaderVerdict,
} from "./cometbft.js";
export * from "./proof-bundle.js";
export * from "./batch-tx.js";
export * from "./golden-vectors.js";
export * from "./rules/index.js";
// Name derivation is private to holders. Keep the relying-party surface explicit.
export {
  type LedgerCode,
  LEDGER_CODES,
  type LedgerVerdictClass,
  verdictClassOf,
  type LedgerNetwork,
  LEDGER_NETWORKS,
  type NetworkCheck,
  checkLedgerNetwork,
  ledgerDigest,
  ledgerCanonicalJson,
  type CanonicalParse,
  parseCanonicalJson,
  isStrictCid,
  strictCidOf,
  isWellFormedKemPublicKey,
  verifyHolderSignature,
  selfSignedAuthority,
  subjectRootRecordId,
  docRecordId,
  profileRecordId,
  encryptionKeyDigest,
  deviceLeaf,
  deviceRoot,
  type LedgerCoord,
  type LedgerHead,
  type SubjectRootOp,
  type SubjectRootStatement,
  type DocStatement,
  type ProfileStatement,
  type StatementKind,
  type StatementOf,
  type StatementParse,
  parseLedgerStatement,
  ledgerStatementKind,
  type GenesisInheritance,
  subjectRootString,
  srrHashOf,
  subjectRootOpData,
  deviceSignatureString,
  addedDeviceString,
  removalProofString,
  docSignedString,
  profileSignedString,
  statementBody,
  type LedgerEnvelope,
  buildLedgerEnvelope,
  ledgerRecordKind,
  ledgerRecordEntry,
  ledgerRecordCommitment,
  ledgerSchemaId,
  ledgerRecordId,
  type EnvelopeCheck,
  checkLedgerEnvelope,
  type LedgerRuleDocument,
  ledgerRuleDocuments,
  ledgerV4RuleIds,
  ledgerRuleGenerations,
  type LedgerRuleGeneration,
  type KeyRingVerdict,
  judgeKeyRing,
  type LedgerBatchInfo,
  type LedgerCandidate,
  type LedgerEvaluatorOptions,
  type LedgerWorkCounts,
  newLedgerWorkCounts,
  type LedgerRecordVerdict,
  type LedgerStreamHead,
  type LedgerHandleReport,
  type LedgerProvisionalCandidate,
  type LedgerAddResult,
  type LedgerHandleState,
  type LedgerEvaluator,
  createLedgerEvaluator,
  resumeLedgerEvaluator, LedgerStorageError, type DurableLedgerEvaluatorOptions, type LedgerPageStore, type DurableLedgerEvaluator, type LedgerResolutionClaim,
  evaluateLedgerHandle,
} from "./ledger/index.js";
