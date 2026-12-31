# SDK API reference

Use this reference to look up an exported function, constant or type by package entry point. Follow its name to the source. For a working integration, start with [OpenID Connect](oidc.md) or [direct sign-in](direct-sign-in.md).

## `@ultidem/sdk`

### [`CreateSchemaResolverResult`](../src/credentials/schema.ts) (type)

Resolver or the first rejected fact address.

### [`createTrustedSchemaResolver`](../src/credentials/schema.ts)

The caller has already checked the definitions against their IDs.
Build a resolver over a set of addressed definitions. `identity:core` is
always resolvable and is never one of them.

IDs are checked for well-formedness, not for trust: a resolver answering for
a fact says only "this is the layout that ID names", and whether a proof
under it is acceptable is the verifier's separate decision.

### [`createVerifiedSchemaResolver`](../src/credentials/schema.ts)

Parse and authenticate every definition against its advertised content ID.

### [`CreateVerifiedSchemaResolverResult`](../src/credentials/schema.ts) (type)

Configuration failures include grammar errors and a valid document under the wrong ID.

### [`fetchClientBinding`](../src/credentials/client-binding.ts)

An RP's own binding, fetched with its client credentials (HTTP Basic, same as
the token endpoint). Cache it until shortly before `expiresAt`.

### [`FetchClientBindingInput`](../src/credentials/client-binding.ts) (type)

Issuer and client credentials used to fetch a binding.

### [`fetchCredentialIssuerKeys`](../src/credentials/discovery.ts)

Fetch and validate the discovery document. Throws on transport failure or
an invalid document; callers cache the result and refresh on a cadence
compatible with issuer key rotation with overlapping validity windows.

### [`FetchCredentialIssuerKeysInput`](../src/credentials/discovery.ts) (type)

Issuer and transport options for discovery.

### [`IssuerKeyRecord`](../src/credentials/types.ts) (type)

Issuer key, validity interval and facts it may sign.

### [`parseVerifiedClaims`](../src/identity/verified-claims.ts)

The released objects in `verified_claims`, whether it arrived as one object,
a list, or not at all. Anything malformed is dropped: an object without a
trust framework and a recognized level is not evidence.

### [`Presentation`](../src/credentials/types.ts) (type)

Versioned sign-in response containing one or more proofs.

### [`PresentationRequest`](../src/credentials/request.ts) (type)

Versioned request binding the origin, client, nonce and requested facts.

### [`PresentationRequestClient`](../src/credentials/client-binding.ts) (type)

The relying-party client a presentation request is made for.

### [`readVerifiedClaims`](../src/identity/verified-claims.ts)

Read `verified_claims` against the level you require.

Pass verified ID token claims, matching UserInfo claims or their
`verified_claims` member. The default minimum is substantial. Restrict
the trust framework as well when a policy requires document evidence.

```ts
import { readVerifiedClaims } from "@ultidem/sdk/identity";

// A missing claim cannot satisfy an age gate.
const reading = readVerifiedClaims(
  { sub: "example" },
  {
    minimum: "substantial",
    trustFrameworks: ["https://ultidem.com/trust-framework/document/v1"],
  },
);
if (reading.isOver(18)) throw new Error("Missing evidence accepted");
```

### [`ReadVerifiedClaimsOptions`](../src/identity/verified-claims.ts) (type)

Minimum assurance and accepted frameworks for released claims.

### [`requestSignInPresentation`](../src/identity/credential-presentation-request.ts)

Request a presentation to send to the site's server for verification.

### [`RequestSignInPresentationInput`](../src/identity/credential-presentation-request.ts) (type)

Inputs for requesting a sign-in presentation from the extension.

Your SERVER builds the request (it generates and stores the single-use
`nonce`, and names the facts and slots it wants), the page
hands it to the extension here, and the resulting presentation goes back to
your server for `verifySignInPresentation` (`@ultidem/sdk/credentials`).
Never treat the presentation as valid on the client.

`request.origin` must be your site's canonical origin: the extension binds
every proof to the verified page origin and refuses a request for another.

### [`SchemaResolver`](../src/credentials/schema.ts) (type)

Resolves a credential ID to its layout. A resolver knows about the facts its
holder has been given definitions for and nothing else — an unknown ID is
`null`, never a guess.

### [`validatePresentationRequest`](../src/credentials/strict-request.ts)

Require every fact in a relying party request to resolve locally.

### [`ValidatePresentationRequestResult`](../src/credentials/request.ts) (type)

Checked request or the reason for refusal.

### [`VerifiedAssuranceLevel`](../src/identity/verified-claims.ts) (type)

The levels a released object can state.

### [`VerifiedClaimsReading`](../src/identity/verified-claims.ts) (type)

Accepted and ignored evidence with policy-filtered claim helpers.

### [`VerifiedClaimsSet`](../src/identity/verified-claims.ts) (type)

One released object, as sent, after shape checks.

### [`VerifiedCredential`](../src/credentials/verifier.ts) (type)

Disclosures and expiration of a verified proof.

### [`VerifyPresentationReason`](../src/credentials/verifier.ts) (type)

Stable reason for a failed presentation verification.

### [`VerifyPresentationResult`](../src/credentials/verifier.ts) (type)

Verified subject, disclosures and omissions, or a refusal.

### [`verifySignInPresentation`](../src/credentials/verifier.ts)

Verify a sign-in against the server's request and issuer policy. A nonce
hook spends the nonce after timestamp validation, even if a later check fails.

### [`VerifySignInPresentationInput`](../src/credentials/verifier.ts) (type)

Server-owned request and policy, presentation and required replay protection.

## `@ultidem/sdk/extension`

### [`createRequestId`](../src/extension/bridge.ts)

Generate a fresh correlation ID for a single request.

### [`ExtensionInfo`](../src/extension/info.ts) (type)

Metadata reported by the installed extension.

### [`ExtensionRequest`](../src/extension/protocol.ts) (type)

Page requests for a presentation or installed extension metadata.

### [`ExtensionResponse`](../src/extension/protocol.ts) (type)

Public extension replies, including errors for either request.

### [`getExtensionInfo`](../src/extension/info.ts)

Read the extension manifest without prompting. Reject on cancellation, error or timeout.

### [`isExtensionResponse`](../src/extension/bridge.ts)

Check the public response shape. Presentation verification belongs on the server.

### [`requestExtension`](../src/extension/bridge.ts)

Ask for manifest metadata, waiting 1800 ms by default.
Ask for a presentation, waiting indefinitely for approval by default.
Send a public request and receive its corresponding reply or an extension error.

## `@ultidem/sdk/identity`

### [`parseVerifiedClaims`](../src/identity/verified-claims.ts)

The released objects in `verified_claims`, whether it arrived as one object,
a list, or not at all. Anything malformed is dropped: an object without a
trust framework and a recognized level is not evidence.

### [`readVerifiedClaims`](../src/identity/verified-claims.ts)

Read `verified_claims` against the level you require.

Pass verified ID token claims, matching UserInfo claims or their
`verified_claims` member. The default minimum is substantial. Restrict
the trust framework as well when a policy requires document evidence.

```ts
import { readVerifiedClaims } from "@ultidem/sdk/identity";

// A missing claim cannot satisfy an age gate.
const reading = readVerifiedClaims(
  { sub: "example" },
  {
    minimum: "substantial",
    trustFrameworks: ["https://ultidem.com/trust-framework/document/v1"],
  },
);
if (reading.isOver(18)) throw new Error("Missing evidence accepted");
```

### [`ReadVerifiedClaimsOptions`](../src/identity/verified-claims.ts) (type)

Minimum assurance and accepted frameworks for released claims.

### [`requestSignInPresentation`](../src/identity/credential-presentation-request.ts)

Request a presentation to send to the site's server for verification.

### [`RequestSignInPresentationInput`](../src/identity/credential-presentation-request.ts) (type)

Inputs for requesting a sign-in presentation from the extension.

Your SERVER builds the request (it generates and stores the single-use
`nonce`, and names the facts and slots it wants), the page
hands it to the extension here, and the resulting presentation goes back to
your server for `verifySignInPresentation` (`@ultidem/sdk/credentials`).
Never treat the presentation as valid on the client.

`request.origin` must be your site's canonical origin: the extension binds
every proof to the verified page origin and refuses a request for another.

### [`VerifiedAssuranceLevel`](../src/identity/verified-claims.ts) (type)

The levels a released object can state.

### [`VerifiedClaimsReading`](../src/identity/verified-claims.ts) (type)

Accepted and ignored evidence with policy-filtered claim helpers.

### [`VerifiedClaimsSet`](../src/identity/verified-claims.ts) (type)

One released object, as sent, after shape checks.

## `@ultidem/sdk/verify`

### [`addedDeviceString`](../src/verify/ledger/index.ts)

Reconstruct the text signed by a newly added device.

### [`AdmittedListKey`](../src/verify/key-list.ts) (type)

Key accepted under the authority and revocation checks.

### [`ANCHOR_STORE_NAME`](../src/verify/proof-bundle.ts)

The `x/anchor` module store name, as it appears in the multistore.

### [`AnchorBatchLookup`](../src/verify/anchor-query.ts) (type)

Result of looking up a particular anchored batch.

### [`AnchorBatchQuery`](../src/verify/anchor-query.ts) (type)

Query parameters for a specific batch.

### [`AnchorQueryFetch`](../src/verify/anchor-query.ts) (type)

Transport for reading chain anchor data.

### [`AnchorQueryResponse`](../src/verify/anchor-query.ts) (type)

Typed batch verification: the batch root IS consensus state.

A batch is committed by a typed `MsgSubmitBatch` message handled by the
chain's `x/anchor` module. You ask the chain what root is committed at
`(authority_id, batch_seq)` and require it to equal the
expected `merkleRoot`.

- It needs no `txHash`. The author and batch sequence identify the entry.
- It is enumerable. `/ultidem/anchor/v1/batches/{authority}` walks
  every committed `batch_seq` independently of the publisher.
- Authorization is consensus-enforced. `ultidemd` rejects `MsgSubmitBatch`
  unless the batch carries a valid authorship signature by a key on the
  authority's key-list entry. The stored signature, kid and record count make
  per-batch authorship independently re-verifiable; `key-list.ts` is the
  reader's side of the rule.

The query path and the proto-JSON field names read in
`queryAnchorBatch` are the ledger node's (`authority_sig` is a
string field carrying the sig-1 text).

### [`APP_HASH_HEIGHT_OFFSET`](../src/verify/ics23.ts)

A state proof queried at height H commits to the `app_hash` carried by the
header at height **H + 1**, because a CometBFT header's `app_hash` is the
application state _after executing the previous block_.

Getting this wrong produces proofs that never verify, so it is stated as a
named constant rather than left implicit. Confirmed against a running
node: a proof queried at one height folds to the `app_hash` of the next
header, not of its own.

### [`AuthorityEntryLookup`](../src/verify/key-list.ts) (type)

Result of consulting the authority registry.

### [`AuthorityRegistryEntry`](../src/verify/key-list.ts) (type)

One authority's entry on the key list (the x/anchor authority registry) as
the chain reports it. `submitters` are the CURRENT ones: an update replaces
them, so they say nothing about an old batch.

### [`AuthorityRegistryKey`](../src/verify/key-list.ts) (type)

One key on an authority's key-list entry.

### [`BATCH_AUTH_DOMAIN`](../src/verify/batch-authorship.ts)

The domain prefix of the signed tuple preimage.

### [`BATCH_AUTH_PURPOSE`](../src/verify/batch-authorship.ts)

The sig-1 purpose of a batch authorship signature.

### [`BatchAuthTuple`](../src/verify/batch-authorship.ts) (type)

The canonical batch tuple the authority signs.

### [`BatchProofBundle`](../src/verify/proof-bundle.ts) (type)

A separately obtained state proof for one batch.

### [`BatchProofVerdict`](../src/verify/proof-bundle.ts) (type)

Evidence and exact decimal voting power when a signed header was verified.

### [`batchStoreKey`](../src/verify/proof-bundle.ts)

Rebuild the `x/anchor` store key for a batch:
`0x01 || authorityId || "|" || bigEndianUint64(seq)`.

Recomputing rather than trusting the bundle's `key` is the point — a proof is
only about the key it is _for_, so the key must be derived from the batch the
caller cares about.

### [`BLOCK_ID_FLAG_COMMIT`](../src/verify/cometbft.ts)

`BlockIDFlagCommit` — the only flag whose signature covers the block ID.

### [`BlockIdJson`](../src/verify/cometbft.ts) (type)

Block hash and part set header from the node.

### [`BlockTimeLookup`](../src/verify/key-list.ts) (type)

Result of reading the timestamp at a chain height.

### [`buildBatchAuthPreimage`](../src/verify/batch-authorship.ts)

The signed preimage:
`ultidem-batch-auth/v3|<authority_id>|<batch_seq>|<merkle_root>|<record_count>`
with `batch_seq` and `record_count` in decimal and no padding.

### [`buildLedgerEnvelope`](../src/verify/ledger/envelope.ts)

Construct the canonical envelope for a ledger record.

### [`BundleHeader`](../src/verify/proof-bundle.ts) (type)

The header fields a bundle carries, enough to root a proof.

### [`calculateRoot`](../src/verify/ics23.ts)

Fold a single IAVL or Tendermint simple proof after checking its profile.
Only the simple leaf has a one-byte prefix. Use computeAppHash to bind
each profile to its required level in a state proof.

### [`canonicalManifestBytes`](../src/verify/manifest.ts)

Canonical signing bytes exclude only the signature descriptor.

### [`CanonicalParse`](../src/verify/ledger/index.ts) (type)

Parsed JSON or a refusal for a noncanonical payload.

### [`canonicalRuleBytes`](../src/verify/rules/document.ts)

The canonical bytes of a rule document — what its ID hashes and what gets pinned.

### [`checkKeyListAdmission`](../src/verify/key-list.ts)

The pure admission check for one batch against its authority's key-list
entry (no I/O). In order:

1. the entry is not revoked at the batch's height (`authority-unregistered`);
2. `authority_kid` names a key on it (`authority-signature-invalid`);
3. neither that key nor another listing of the same public key is revoked
   at the batch's height (`writer-key-revoked`);
4. when the reader pins writer keys, the key is one of them
   (`writer-key-untrusted`).

The caller then verifies the signature under the returned key.

### [`checkLedgerEnvelope`](../src/verify/ledger/index.ts)

Steps 1 (catalog, without ownership or migrate state) and 2 (envelope)
for one envelope on its own.

### [`checkLedgerNetwork`](../src/verify/ledger/index.ts)

Setup check: the verifier's own node must report the pinned block 1 hash
(64 lowercase hex, the CometBFT header hash of height 1). The chain ID may
change in an upgrade; block 1 never does. `pinnedBlock1Hash` null means a lab
build, which skips the check.

### [`checkRecordEnvelope`](../src/verify/envelope.ts)

The closed record grammar, checked on one envelope as the keeper checks it
at admission, plus the stateful statement binding:

- `authorityId` is `self-signed:` and 128 lowercase hex;
- `recordStream` is `subject-root`, `profile` or 64 lowercase hex;
- `sequence` is an integer in 1 .. 2^53 - 1;
- `payloadRef` is present: `cid` the one strict CID form, `digest` a One
  digest;
- a subject root carries a `version` from its grammar and a non-empty
  statement of at most 49,152 bytes; every other record carries neither;

all `envelope-invalid` when broken. Then, on a subject root, the statement's
own CID and digest must be `payloadRef`'s (`commitment-mismatch`).

### [`checkStateFresh`](../src/verify/key-list.ts)

The state the replies came from must be recent. Judged on the OLDEST
reply, since a load-balanced LCD can answer each query from a different
node. Returns null when fresh.

### [`CommitJson`](../src/verify/cometbft.ts) (type)

Votes and block identifier at a given height and round.

### [`CommitSigJson`](../src/verify/cometbft.ts) (type)

One validator's vote in a commit.

### [`computeAppHash`](../src/verify/ics23.ts)

Fold the two-op Cosmos store proof to the block's `app_hash`.

Requires, in order:

- the IAVL proof to be _about the key asked for_ — otherwise a valid proof
  for a different key would be accepted as if it were this one;
- the simple proof's value to equal the IAVL root, which is the link between
  the two levels;
- the simple proof to be about the named store.

Returns the computed app hash. Comparing it to a header is the caller's job.

### [`computeMerkleRoot`](../src/verify/merkle.ts)

Merkle root over an ordered array of leaf digests. Throws on an empty array —
a root over nothing is undefined; a zero-record batch has the fixed tick
root instead — and on a leaf that is not a whole One digest.

### [`computeRecordCommitment`](../src/verify/record.ts)

`hex(D(utf8("ultidem-record/v1|") || recordEntry(envelope)))`: 256 lowercase hex.

### [`computeRuleId`](../src/verify/rules/document.ts)

A rule document's ID: the content address (One digest) of its canonical bytes.

### [`createLedgerEvaluator`](../src/verify/ledger/replay.ts)

Create an incremental evaluator. Invalid height bounds and candidate coordinates throw RangeError.

### [`decodeBatchValue`](../src/verify/proof-bundle.ts)

Decode `ultidem.anchor.v1.Batch` from the proven store value, canonically.

Decoding matters as much as the proof: a proof establishes that _these bytes_
are in state, and only reading them tells you they are the batch you meant.
There is one encoding of a batch, the one the chain writes, and anything
else is refused (throws): a field number that is not one of the seven (the
numbers of an older layout included), a field of the wrong wire type, a
field out of ascending order or repeated, a field present with its default
value (proto3 omits those), a non-minimal varint, truncated bytes, a number
above 2^53 - 1, a negative height, and text that is not UTF-8 or carries
NUL.

### [`DEFAULT_MAX_STATE_AGE_MS`](../src/verify/key-list.ts)

Maximum age of the chain state used to accept a proof. Defaults to ten minutes.

### [`deviceLeaf`](../src/verify/ledger/index.ts)

Commit to a device controller and its encryption key digest.

### [`deviceRoot`](../src/verify/ledger/index.ts)

Compute the device set commitment from its leaves.

### [`deviceSignatureString`](../src/verify/ledger/index.ts)

Reconstruct the text signed by an authorizing device.

### [`docRecordId`](../src/verify/ledger/index.ts)

Identify a document revision by handle, label and sequence.

### [`docSignedString`](../src/verify/ledger/index.ts)

Reconstruct the signed text for a document revision.

### [`DocStatement`](../src/verify/ledger/index.ts) (type)

Fields bound by a document update.

### [`DurableLedgerEvaluator`](../src/verify/ledger/replay.ts) (type)

A single transaction's evaluator. Await each operation before starting the next.

### [`DurableLedgerEvaluatorOptions`](../src/verify/ledger/replay.ts) (type)

Evidence can come from the asynchronous store instead of a synchronous callback.

### [`EMPTY_BATCH_MARKER`](../src/verify/envelope.ts)

The fixed marker whose leaf is the root of every empty liveness tick.

### [`encryptionKeyDigest`](../src/verify/ledger/index.ts)

Compute the digest committed by a device for its encryption key.

### [`EnvelopeCheck`](../src/verify/ledger/index.ts) (type)

Result of inspecting a record envelope.

### [`evaluateLedgerHandle`](../src/verify/ledger/replay.ts)

Replay one handle in chain order, using only the supplied evidence.

### [`ExistenceProof`](../src/verify/ics23.ts) (type)

ICS23 membership witness for one key and value.

### [`ExportedBatch`](../src/verify/types.ts) (type)

One broadcast batch. Natural key: (authorityId, batchSeq).

### [`FeedChunk`](../src/verify/types.ts) (type)

Exact file digest and row count.

### [`FeedErasure`](../src/verify/types.ts) (type)

Permanent suppression of an explicitly erased profile.

### [`FeedFetch`](../src/verify/manifest.ts) (type)

Load a relative path with a hard byte limit while streaming.

### [`FeedHead`](../src/verify/types.ts) (type)

The block named by a publisher. Authenticate it independently.

### [`FeedPage`](../src/verify/types.ts) (type)

Independently signed page at a zero-based directory position.

### [`FeedPin`](../src/verify/manifest.ts) (type)

Independently configured publisher and ledger network.

### [`FeedReference`](../src/verify/types.ts) (type)

Content address of a canonical unsigned page.

### [`FeedRoot`](../src/verify/types.ts) (type)

Signed v5 directory. Empty directories have no references.

### [`FeedRow`](../src/verify/types.ts) (type)

Physical position and payload reference in one JSONL line.

### [`foldEnvelopes`](../src/verify/envelope.ts)

Fold a batch's envelopes to their Merkle root, a One digest: each record
commitment is derived from its envelope and becomes a leaf, in batch
order. Zero envelopes is a liveness tick and folds to `TICK_ROOT`.

### [`GenesisInheritance`](../src/verify/ledger/index.ts) (type)

What later subject roots inherit from the genesis.

### [`GOLDEN_MERKLE`](../src/verify/golden-vectors.ts)

Merkle tree over three record commitments — deliberately ODD, so the vector
exercises the rule that the last node of an odd level pairs with itself,
which an even-sized tree would hide.

The commitments are D("a"), D("b"), D("c"): arbitrary fixed strings, chosen
so anyone can regenerate them without this repository. `proofForLast`
shows the `null` entry where the last leaf pairs with itself.

### [`GOLDEN_RECORD_COMMITMENT`](../src/verify/golden-vectors.ts)

The record commitment of a profile record (empty version, no statement).

### [`GOLDEN_SUBJECT_ROOT_RECORD_COMMITMENT`](../src/verify/golden-vectors.ts)

The record commitment of a subject root (version "4.0"; the statement is bound through payloadRef).

### [`GOLDEN_TICK_ROOT`](../src/verify/golden-vectors.ts)

The root of a zero-record liveness tick: `leafFor("ultidem-batch/tick/v1")`.
Derived from the documented scheme, as the Merkle vector above.

### [`GreatestBatchQuery`](../src/verify/anchor-query.ts) (type)

Query parameters for the highest anchored batch.

### [`hashHeader`](../src/verify/cometbft.ts)

The header hash — the value a commit's `block_id.hash` refers to, and thus
what the validators actually signed over.

### [`hashValidatorSet`](../src/verify/cometbft.ts)

The validator-set hash, which a header commits to via `validators_hash`.

Checking it is what binds a supplied validator set to the header. Without it
a verifier would happily check signatures against _any_ set handed to it.

### [`HeaderJson`](../src/verify/cometbft.ts) (type)

Block header fields used to reconstruct the signed commitment.

### [`inclusionDepth`](../src/verify/merkle.ts)

The number of levels a tree of `count` leaves reduces through (0 for one leaf).

### [`InclusionProof`](../src/verify/types.ts) (type)

A count-aware inclusion proof: one entry per level from the leaf up, the
sibling digest (256 lowercase hex), or `null` where the node is the last of
an odd level and is paired with itself. Directions are not carried: they
follow from the record's index (see `verifyInclusion`).

### [`InnerOp`](../src/verify/ics23.ts) (type)

ICS23 operation that combines a child hash with surrounding bytes.

### [`isFeedFresh`](../src/verify/manifest.ts)

Time window only. Supply the authenticated successor of this exact head and the reader clock in ms.

### [`isRecordStream`](../src/verify/envelope.ts)

True when `stream` is one the record grammar admits.

### [`isRuleId`](../src/verify/rules/document.ts)

Well-formedness of a rule ID. Not a trust test: trust comes from the catalog.

### [`isStrictCid`](../src/verify/ledger/encoding.ts)

Check the ledger's canonical content identifier syntax.

### [`isWellFormedKemPublicKey`](../src/verify/ledger/index.ts)

A `kem-1` public key that passes every check, the ML-KEM modulus check included.

### [`judgeKeyRing`](../src/verify/ledger/index.ts)

The public ring verdict. `bytes` undefined means not fetched; bytes that do
not match `cid` and `digest` count as not fetched. Structure is checked
before recipients. `recipientEncDigests` are the encDigests of the devices
listed by the record that first published the ring.

### [`KeyListCheckContext`](../src/verify/key-list.ts) (type)

Chain evidence used to evaluate signing key admission.

### [`KeyListCheckResult`](../src/verify/key-list.ts) (type)

Admission decision for a key list entry.

### [`keyListDisowns`](../src/verify/key-list.ts)

The revocation on `entry` that disowns a batch signed by `publicKey` at
`blockHeight`, or null when none does. Checks the entry itself, then every
key on it that IS that public key, whatever its kid.

### [`KeyRingVerdict`](../src/verify/ledger/index.ts) (type)

Decision on the observable structure of a key ring.

### [`LcdQueryFetch`](../src/verify/lcd.ts) (type)

Injectable fetch (same shape as the rest of the verify module). `headers`
is optional in the type, but the freshness check needs it: without
`x-cosmos-block-height` a pass is `chain-view-stale`.

### [`LcdResponseHeaders`](../src/verify/lcd.ts) (type)

The part of a fetch `Headers` the freshness check reads.

### [`LcdTxByHashResponse`](../src/verify/batch-tx.ts) (type)

Minimal shape of the LCD `GET /cosmos/tx/v1beta1/txs/{hash}` response.

### [`leafFor`](../src/verify/merkle.ts)

leafHash = D(0x00 || utf8(recordCommitment)), 256 lowercase hex.

### [`LeafOp`](../src/verify/ics23.ts) (type)

ICS23 operation that hashes a key and value into a leaf.

### [`LEDGER_CODES`](../src/verify/ledger/index.ts)

Stable list of record verdict codes.

### [`LEDGER_NETWORKS`](../src/verify/ledger/index.ts)

Network identifiers used for ledger domain separation.

### [`LedgerAddResult`](../src/verify/ledger/index.ts) (type)

What adding one candidate did.

### [`LedgerBatchInfo`](../src/verify/ledger/index.ts) (type)

Batch metadata supplied during record evaluation.

### [`LedgerCandidate`](../src/verify/ledger/index.ts) (type)

Record and evidence submitted for ledger evaluation.

### [`ledgerCanonicalJson`](../src/verify/ledger/encoding.ts)

Serialize a value using the ledger's canonical JSON grammar.

### [`LedgerCode`](../src/verify/ledger/index.ts) (type)

Every code a ledger verifier can give a record, a ring or its own setup.

### [`LedgerCoord`](../src/verify/ledger/index.ts) (type)

Record position within a block, transaction and message.

### [`ledgerDigest`](../src/verify/ledger/index.ts)

`D(m) = SHA-512(m) || SHA3-512(m)` as 256 lowercase hex. Text is hashed as UTF-8.

### [`LedgerEnvelope`](../src/verify/ledger/index.ts) (type)

A record envelope as a batch carries it (LCD proto-JSON names). The stream
decides the record type: `subject-root`, `profile`, or a 64-hex slot label
(saved data). Nothing else is carried: the record commitment, the schema
name and the record ID are derived.

### [`LedgerEvaluator`](../src/verify/ledger/index.ts) (type)

The same evaluation as `evaluateLedgerHandle `, one candidate at a time. For every sequence of anchored candidates in chain order and every
store, adding them one by one gives the same report as `evaluateLedgerHandle`
over all of them with that store; after `refresh()` (or `refresh(cids)`
naming every CID the store gained), the same report as `evaluateLedgerHandle`
with the grown store. Provisional candidates are the exception by design:
they are judged as if anchored where given, except as their doc says.

### [`LedgerEvaluatorOptions`](../src/verify/ledger/index.ts) (type)

Settings for evaluating a handle's record history.

### [`LedgerHandleReport`](../src/verify/ledger/index.ts) (type)

Evaluation results and stream heads for a handle.

### [`LedgerHandleState`](../src/verify/ledger/index.ts) (type)

The handle's state after the candidates added so far; size O(devices + streams).

### [`LedgerHead`](../src/verify/ledger/index.ts) (type)

A checkpoint head. `ref` names an anchored, eligible occurrence of the
stream by its coordinates; its sequence and payload are read from that
occurrence, never from the head. `ref` null is the empty-stream baseline
(sequence 0, `body` 256 zeros).

### [`LedgerNetwork`](../src/verify/ledger/index.ts) (type)

The network literal `C`: `<chain-id>|ultidem`.

### [`LedgerPageStore`](../src/verify/ledger/pages.ts) (type)

Transactional pages scoped by handle. Only external evidence fetches may fail softly.

### [`LedgerProvisionalCandidate`](../src/verify/ledger/index.ts) (type)

A candidate given at a place in chain order it does not have yet, to see how
it would be judged (a preflight: a gateway checking what it has admitted and
not yet seen anchored, or a client checking a write before sending it).
It is judged like any other candidate at the coordinate given, except:

- no checkpoint's `ref` can name it (CHECKPOINT_HEAD_INVALID), and no
  checkpoint's `after` can name it (CHECKPOINT_OUTDATED), since its
  coordinate is not the one it will have;
- it still becomes its stream's last record, so a checkpoint whose `after`
  names the record before it is CHECKPOINT_OUTDATED, as it will be once both
  are anchored;
- a cached evidence miss is fetched again for preflight. This does not
  refresh earlier verdicts or change the parent of a fork.
- `authenticatedTo` does not apply to it.
  Once a provisional candidate is added, only provisional candidates may follow.

### [`ledgerRecordCommitment`](../src/verify/ledger/index.ts)

The record commitment derived from an envelope: 256 lowercase hex. Throws without a payload_ref.

### [`ledgerRecordEntry`](../src/verify/ledger/index.ts)

The record entry bytes of an envelope (the record commitment's input). Throws without a payload_ref.

### [`ledgerRecordId`](../src/verify/ledger/index.ts)

The record ID for display and lookup, derived from the envelope. It names a
record position, never one physical occurrence. Null when the envelope does
not place a record.

### [`ledgerRecordKind`](../src/verify/ledger/index.ts)

The record type a stream names: `subject-root`, `profile`, a 64-hex label (saved data), or null.

### [`LedgerRecordVerdict`](../src/verify/ledger/index.ts) (type)

Evaluation result for a single record.

### [`LedgerResolutionClaim`](../src/verify/ledger/replay.ts) (type)

The target a stream claims at a checkpoint, or null for no target.

### [`LedgerRuleDocument`](../src/verify/ledger/index.ts) (type)

The three rule documents of generation "4.0", pinned byte for byte.

### [`ledgerRuleDocuments`](../src/verify/ledger/rules.ts)

Immutable rule documents with their canonical bytes and content IDs.

### [`LedgerRuleGeneration`](../src/verify/ledger/rules.ts) (type)

The rule IDs of one generation, named by its subject-root version: the
subject-root rule and the saved-data and profile rules it governs.

### [`ledgerRuleGenerations`](../src/verify/ledger/rules.ts)

Immutable generation mapping indexed by subject-root version.

### [`ledgerSchemaId`](../src/verify/ledger/index.ts)

The schema name for display, derived from the stream; null for a stream outside the grammar.

### [`ledgerStatementKind`](../src/verify/ledger/statements.ts)

The type a statement declares in `t`, for an entry point that holds the
bytes alone. Accept up to 49,152 bytes of canonical JSON whose `t` is one of "root",
"doc" or "profile". Null otherwise. Where an envelope is at hand, its stream
decides the type and `t` must agree (`parseLedgerStatement`).

### [`LedgerStorageError`](../src/verify/ledger/pages.ts)

A failed page operation or corrupt persisted evaluator. Roll back and discard the evaluator.

### [`LedgerStreamHead`](../src/verify/ledger/index.ts) (type)

Latest accepted state of one stream.

### [`ledgerV4RuleIds`](../src/verify/ledger/rules.ts)

The rule IDs of generation "4.0" in subject root, saved data and profile order.

### [`LedgerVerdictClass`](../src/verify/ledger/index.ts) (type)

A record's verdict class: only RULE_UNKNOWN and EVIDENCE_UNAVAILABLE leave it unresolved.

### [`LedgerWorkCounts`](../src/verify/ledger/index.ts) (type)

What one evaluation did. Every field only grows.

### [`MANIFEST_SIGNATURE_PURPOSE`](../src/verify/manifest.ts)

Purpose shared by signed roots and pages.

### [`MAX_BATCH_RECORDS`](../src/verify/envelope.ts)

The most records one batch may carry.

### [`MAX_BATCH_STATEMENT_BYTES`](../src/verify/envelope.ts)

The largest sum of inline statement bytes in one batch.

### [`MAX_RULE_DESCRIPTION_CHARS`](../src/verify/rules/document.ts)

Longest `description`, in characters.

### [`MAX_RULE_PARAMS`](../src/verify/rules/document.ts)

Most `params` entries a document may carry.

### [`MAX_STATEMENT_BYTES`](../src/verify/envelope.ts)

The largest inline subject-root statement, in UTF-8 bytes.

### [`merkleProof`](../src/verify/merkle.ts)

The inclusion proof for the leaf at `index`: one entry per level from the
leaf up, the sibling digest, or `null` where the node is the last of an odd
level and is paired with itself. Throws for an index outside the leaves.

### [`merkleRootFromByteSlices`](../src/verify/cometbft.ts)

Compute a CometBFT Merkle root over the supplied byte slices.

### [`MLDSA65_PUBKEY_BYTES`](../src/verify/cometbft.ts)

Byte lengths of an ML-DSA-65 public key and signature (FIPS 204).

### [`MLDSA65_PUBKEY_TYPE`](../src/verify/cometbft.ts)

The amino JSON type of an ML-DSA-65 consensus key (CometBFT v0.40).

### [`MLDSA65_SIGNATURE_BYTES`](../src/verify/cometbft.ts)

Encoded length of an ML-DSA-65 signature in bytes.

### [`NetworkCheck`](../src/verify/ledger/index.ts) (type)

Result of checking the requested ledger network.

### [`newLedgerWorkCounts`](../src/verify/ledger/index.ts)

A zeroed work counter.

### [`OnChainBatch`](../src/verify/anchor-query.ts) (type)

A batch as the chain reports it.

### [`parseCanonicalJson`](../src/verify/ledger/encoding.ts)

Require the supplied representation to match canonical JSON.

### [`parseCommitmentProof`](../src/verify/ics23.ts)

Parse a `CommitmentProof`, requiring the `exist` variant (field 1).

Fails closed on every other variant. `nonexist`, `batch` and `compressed`
are not implemented, and treating one as an existence proof would be a
verification bypass rather than a missing feature.

### [`parseEnvelopeJson`](../src/verify/envelope.ts)

Parse one envelope out of LCD protobuf-JSON (snake_case field names,
uint64 rendered as strings, defaults omitted). Returns null when the shape
is not an envelope of this ledger, including one that carries any field
outside the six (`sidechain_commitment`, `anchor_commitment`, `schema_id`,
`locator`, `ext` and `payload_ref.content_encoding` are not fields of this
format): the caller treats that as an anomaly, never as an empty batch.
The statement is `bytes` on the wire, so proto-JSON carries it as
standard base64; it is returned as its UTF-8 text. The grammar itself is
`checkRecordEnvelope`'s.

### [`parseLedgerStatement`](../src/verify/ledger/statements.ts)

Parse up to 49,152 signed bytes using the specified statement grammar.

### [`parseRuleCatalogue`](../src/verify/rules/catalogue.ts)

Validate a catalog document (as fetched, or as a reader's override).

### [`ParseRuleCatalogueResult`](../src/verify/rules/catalogue.ts) (type)

Parsed rule catalog or its rejection reason.

### [`parseRuleDocument`](../src/verify/rules/document.ts)

Validate a rule document. Unknown keys are rejected, not ignored: an unknown
key changes the ID, so tolerating one would let a document carry data no
reader checks under an ID that looks curated.

### [`ParseRuleDocumentResult`](../src/verify/rules/document.ts) (type)

Parsed rule document or its rejection reason.

### [`PartSetHeaderJson`](../src/verify/cometbft.ts) (type)

Block part count and commitment as returned by the node.

### [`profileRecordId`](../src/verify/ledger/index.ts)

Identify a profile revision by handle and sequence.

### [`profileSignedString`](../src/verify/ledger/index.ts)

Reconstruct the signed text for a profile revision.

### [`ProfileStatement`](../src/verify/ledger/index.ts) (type)

Fields bound by a profile update.

### [`ProofTrustLevel`](../src/verify/proof-bundle.ts) (type)

A supplied header alone establishes internal consistency. An independent
app hash authenticates membership under that root. A signed header needs
over two thirds of validator voting power. Consensus verification also
checks the independently pinned validator set hash. Check freshness separately.

### [`ProvenBatch`](../src/verify/proof-bundle.ts) (type)

The `Batch` message decoded from proven store bytes.

### [`queryAnchorBatch`](../src/verify/anchor-query.ts)

Ask the chain which root is committed at `(authority_id, batch_seq)`.

The response is required to ECHO the pair asked about. That is not paranoia
about the keeper (which reads by exact store key) but about everything between
you and it: an `lcdUrl` pointed at a different chain, or a proxy serving a
cached or rewritten body, would otherwise let a root from a DIFFERENT batch
be compared against your row. A pair that does not echo is an `anomaly`
rather than a mismatch — the reply is not evidence either way.

### [`queryAuthorityEntry`](../src/verify/key-list.ts)

Read one authority's key-list entry: who the chain admits under that
`authority_id`, and from which height each revoked key (or the whole entry)
is disowned.

The entry is required to echo the `authority_id` asked about: an `lcdUrl`
pointed at another chain, or a proxy serving a rewritten body, must not let
a different authority's keys stand in.

### [`queryBlockTime`](../src/verify/key-list.ts)

Read a block's header time (`/cosmos/base/tendermint/v1beta1/blocks/{h}`),
the clock the freshness of a state reply is judged by. The header must
echo the height asked about.

### [`queryGreatestBatch`](../src/verify/anchor-query.ts)

Ask the chain for an authority's greatest batch: the stored batch with the
greatest `batch_seq` (not the one committed last), at
`/ultidem/anchor/v1/greatest-batch/{authority_id}`. The reply must echo the
authority; `not_found` when the authority has written no batch.

### [`readFeedChunks`](../src/verify/manifest.ts)

Stage ordered rows chunk by chunk. Commit only after the whole directory succeeds.

### [`readFeedErasures`](../src/verify/manifest.ts)

Authenticate the complete append-only erasure sequence before fetching any chunks.

### [`readFeedPage`](../src/verify/manifest.ts)

Verify one page against a previously authenticated root. Directory readers also check continuity.

### [`readFeedRoot`](../src/verify/manifest.ts)

Authenticate canonical manifest.json bytes. This establishes no chain trust or freshness.

### [`RECORD_COMMITMENT_DOMAIN`](../src/verify/record.ts)

Domain prefix hashed ahead of the record entry.

### [`recordEntry`](../src/verify/record.ts)

The record entry bytes (see the module comment). Throws for a sequence outside uint64.

### [`RecordEntryFields`](../src/verify/record.ts) (type)

The fields the record entry encodes.

### [`RecordEnvelope`](../src/verify/record.ts) (type)

One record envelope as a batch carries it.

### [`RecordPayloadRef`](../src/verify/record.ts) (type)

A payload pointer: the content's CID and the One digest of its bytes.

### [`removalProofString`](../src/verify/ledger/index.ts)

Reconstruct the text authenticated by a removal proof.

### [`resumeLedgerEvaluator`](../src/verify/ledger/replay.ts)

Hold an exclusive transaction from open through flush and cursor commit. Roll back on failure.

### [`revocationReaches`](../src/verify/key-list.ts)

Whether `revokedAtHeight` reaches a batch at `blockHeight`. 0 is active and
reaches nothing. A positive height reaches every batch at or above it. A
height that is not a non-negative safe integer reaches everything, and so
does an unknown batch height under any revocation: a reader that cannot
place the two must not accept.

### [`RuleCatalogue`](../src/verify/rules/catalogue.ts) (type)

Parsed collection of verification rules.

### [`RuleCatalogueEntry`](../src/verify/rules/catalogue.ts) (type)

A rule catalog: a `(schemaId, version) → rule ID` map, and its grammar.

A record's `schemaId` is a curated NAME. The catalog resolves it to the
content address of a rule document, which authenticates itself by hashing
to that address (its One digest, 256 lowercase hex characters). A bare
content address or CID in `schemaId` is refused: admitting one would let a
writer point readers at rules it wrote itself.

The ledger's own three rules and their IDs are `ledgerRuleDocuments()`
(`@ultidem/sdk/verify`); this parser checks a catalog document's shape.

### [`RuleCatalogueError`](../src/verify/rules/catalogue.ts) (type)

Reason a rule catalog could not be parsed.

### [`RuleDocument`](../src/verify/rules/document.ts) (type)

A parsed verification rule and its parameters.

### [`RuleDocumentError`](../src/verify/rules/document.ts) (type)

Reason a rule document could not be parsed.

### [`RuleHolderSignature`](../src/verify/rules/document.ts) (type)

How the holder signs a record: `statement/v1`, a listed device's signature over the statement. The only value.

### [`RuleId`](../src/verify/rules/document.ts) (type)

A rule ID: the One digest of a rule document's canonical bytes, 256 lowercase hex.

### [`ruleIdForBytes`](../src/verify/rules/document.ts)

Content address of canonical bytes: their One digest, 256 lowercase hex characters.

### [`RuleParamValue`](../src/verify/rules/document.ts) (type)

A parameter value. Integers only: the canonical form has no float spelling.

### [`RuleRecordType`](../src/verify/rules/document.ts) (type)

Record category to which a verification rule applies.

### [`selfSignedAuthority`](../src/verify/ledger/index.ts)

Return the self-signed authority identifier for a handle.

### [`SignedHeaderJson`](../src/verify/cometbft.ts) (type)

Block header paired with its commit.

### [`SignedHeaderVerdict`](../src/verify/cometbft.ts) (type)

Exact decimal power totals are safe to serialize even above 2^53.

### [`srrHashOf`](../src/verify/ledger/index.ts)

Hash the subject root with its network and inherited genesis fields.

### [`statementBody`](../src/verify/ledger/index.ts)

`D(canonicalJson(statement with the sig key removed))`, for saved data and the profile.

### [`StatementKind`](../src/verify/ledger/index.ts) (type)

Discriminator selecting the signed statement grammar.

### [`StatementOf`](../src/verify/ledger/index.ts) (type)

Parsed statement type for the selected grammar.

### [`StatementParse`](../src/verify/ledger/index.ts) (type)

Typed statement or the reason parsing failed.

### [`strictCidOf`](../src/verify/ledger/encoding.ts)

Compute the ledger content identifier for the supplied bytes.

### [`SubjectRootOp`](../src/verify/ledger/index.ts) (type)

Allowed operations on the subject root.

### [`subjectRootOpData`](../src/verify/ledger/index.ts)

`migrate:<id>`, `heads:<D(canonicalJson(heads))>` or `-`.

### [`subjectRootRecordId`](../src/verify/ledger/index.ts)

Identify a subject root by handle and key epoch.

### [`SubjectRootStatement`](../src/verify/ledger/index.ts) (type)

Fields bound by a subject root operation.

### [`subjectRootString`](../src/verify/ledger/index.ts)

Reconstruct the canonical subject root text.

### [`TICK_ROOT`](../src/verify/envelope.ts)

Root of a zero-record liveness tick: `leafFor(EMPTY_BATCH_MARKER)`, a One digest.

### [`ValidatorJson`](../src/verify/cometbft.ts) (type)

Validator data used to check a signed header.

### [`verdictClassOf`](../src/verify/ledger/index.ts)

Classify a ledger decision by its effect on evaluation.

### [`VerifiedBatchTx`](../src/verify/batch-tx.ts) (type)

The decoded content of a verified batch transaction.

### [`VERIFY_REASON_MESSAGES`](../src/verify/reasons.ts)

Human-readable explanation for each code. Safe to show to an operator.

### [`verifyBatchAnchored`](../src/verify/anchor-query.ts)

Confirm a batch against typed consensus state. In order:

1. the expected `merkleRoot` is a One digest (`batch-digest-invalid`);
2. the chain holds a batch at the sequence position
   (`chain-anchor-missing`), and its root equals ours
   (`chain-anchor-mismatch`);
3. the stored record count is well formed, a record-less batch has the
   tick root (`batch-digest-invalid`), the expected count matches
   the chain's (`chain-anchor-mismatch`), and the batch carries
   an authorship signature (`authority-signature-invalid`);
4. the key list admits it (`resolveListAdmission `): the authority
   has an entry that is not revoked at the batch's height
   (`authority-unregistered`; unreadable: `key-list-unavailable`),
   `authority_kid` names a key on it (`authority-signature-invalid`),
   that key is not revoked from a height at or below the batch, under
   any kid (`writer-key-revoked`), and it is one of `writerKeys` when
   you pin them (`writer-key-untrusted`);
5. `expectedSubmitter`, when given, is one of the entry's submitters
   (`chain-sender-mismatch`);
6. the signature verifies over (authority, number, root, record count)
   under that key (`authority-signature-invalid`);
7. the key-list state the pass rests on is current (`chain-view-stale`).

A key retired by rotation is revoked at the height it stopped signing, so
what it signed before still verifies; a compromised key is revoked from a
height in the past and what it signed from there is disowned.

Fails closed throughout: an unreadable reply is a failure, never a pass,
and a transport error throws so callers can distinguish "could not check"
from "checked and rejected".

### [`VerifyBatchAnchoredOptions`](../src/verify/anchor-query.ts) (type)

Chain lookup settings for checking a batch against its anchor.

### [`verifyBatchAuthorship`](../src/verify/batch-authorship.ts)

Verify a batch authorship signature (`sig-1.sig.…`) under a `sig-1` key
from the authority's key-list entry (`checkKeyListAdmission` returns it).
False, never a throw, for a key or signature of another suite, malformed
text, a signature over a different tuple or for another purpose.

### [`verifyBatchProof`](../src/verify/proof-bundle.ts)

Verify a batch against a separately supplied state proof. Fully offline.

Invalid modes and pins return `invalid-verification-policy`.
Checks, in order — each one closes a way a bundle could otherwise lie: 0. the expected batch's `merkleRoot` is a One digest (`batch-digest-invalid`; every
later failure is `chain-anchor-mismatch`, or `chain-sender-mismatch`
for a validator set that is not the pinned one);

1.  the bundle is about the batch asked about (tuple match);
2.  the header belongs to the expected chain;
3.  the header sits at `queryHeight + 1` — the offset a proof roots to;
4.  the ICS23 proof folds, under a key **recomputed** from the tuple, to an
    app hash matching the header (or the caller's trusted value);
5.  the proven bytes decode to a batch with the same tuple;
6.  the proven `merkle_root` and `record_count` equal the expected batch's — the
    claim that matters — and a record-less batch has the tick root.

### [`VerifyBatchProofOptions`](../src/verify/proof-bundle.ts) (type)

Minimum evidence required for a proof on an independently selected chain.

### [`verifyBatchTx`](../src/verify/batch-tx.ts)

Verify a batch against its committing transaction. In order:

1. the expected `merkleRoot` is a One digest (`batch-digest-invalid`) and
   the batch names a tx (`chain-anchor-missing`);
2. the tx exists (`chain-anchor-missing`), executed with code 0, and
   carries exactly one well-typed `MsgSubmitBatch` committing our tuple
   (`chain-anchor-mismatch`);
3. `expectedSender`, when given, is its signer (`chain-sender-mismatch`);
4. every envelope is well-typed (`envelope-fold-mismatch`), in the
   record grammar (`envelope-invalid`, `commitment-mismatch`), and the
   derived record commitments fold to the root (`envelope-fold-mismatch`);
5. with `writerKeys`: the key list admits the batch at the tx height
   (`resolveListAdmission`), the signature verifies under the listed key
   (`authority-signature-invalid`), and the list state is current
   (`chain-view-stale`);
6. with `authorityPublicKey`: the signature verifies under that key
   (`authority-signature-invalid`).

Fails closed: a transport error throws (so the caller can distinguish
"could not check" from "checked and rejected"), while a definitive absence
returns `chain-anchor-missing`.

On success, returns the verified tx content, envelopes included, so a
caller recovering records does not re-parse the response.

### [`VerifyBatchTxOptions`](../src/verify/batch-tx.ts) (type)

Choose record recovery, pinned authorship or admission under pinned writer keys.

### [`verifyChunkBytes`](../src/verify/manifest.ts)

Verify a chunk's exact file bytes against its signed page entry.

### [`verifyEnvelopesFoldToRoot`](../src/verify/envelope.ts)

Verify a batch's envelopes against its committed root: every envelope is in
the record grammar (`checkRecordEnvelope`), the batch is within its
record and statement bounds (`envelope-invalid`), the record count is
given and is the number of envelopes (a missing or ill-typed count fails
closed: `[a,b,c]` and `[a,b,c,c]` are different batches), and the derived record commitments fold to
`merkleRoot` exactly (`envelope-fold-mismatch`). The same rule the keeper
enforces at acceptance, so a batch read back from a transaction can be
re-proven by anyone.

### [`VerifyFailure`](../src/verify/reasons.ts) (type)

A rejection: the stable code plus optional structured evidence.

### [`VerifyFetch`](../src/verify/batch-tx.ts) (type)

Injectable fetch so callers can supply timeouts, proxies, or a test double.

### [`verifyHolderSignature`](../src/verify/ledger/index.ts)

The strict holder-signature verify: `signWithSuite(secret, "message", utf8(text))`
semantics, and a `sig-1` signature's P-384 half must be low-S. False for a
well-formed signature that fails; throws for text that is not suite text.

### [`verifyInclusion`](../src/verify/merkle.ts)

Low-level, count-aware fold: is `leaf` the record at `index` of a batch of
`count` records whose root is `root`?

The proof carries no directions: they follow from `index`. At each level of
width `w` with position `i`, the entry MUST be `null` when `i` is even and
the last of the level (the node pairs with itself), and a digest otherwise:
the left sibling when `i` is odd, the right one when it is even. The proof's
length must be the depth `count` implies. Any violation is false, never a
throw: an index outside `0 .. count-1`, a count below 1 (so a tick root is
never an inclusion root), a short or long proof, a digest where the node
must pair with itself or `null` where a sibling exists.

⚠️ PRECONDITION (security-critical): `leaf` MUST be a domain-separated digest
produced by `leafFor`. If you hold a record commitment, use
`verifyRecordInclusion`, which computes the leaf itself.

### [`verifyManifestSignature`](../src/verify/manifest.ts)

Authenticate the descriptor and signature only. Use the byte readers for grammar checks.

### [`VerifyReason`](../src/verify/reasons.ts) (type)

Stable failure vocabulary. These codes are part of the public contract: they
are what a verifier reports, and they must not be renamed silently.

Every code means "this record/batch is REJECTED". There is no soft failure —
verification fails closed, and a record that cannot be proven is quarantined
rather than accepted with a warning.

### [`verifyRecordInclusion`](../src/verify/merkle.ts)

Verify inclusion of a record commitment (`computeRecordCommitment`) at
`index` of a batch of `count` records under `root`. The safe boundary:
the leaf is computed here, so a pre-hashed value cannot be supplied.

### [`VerifyResult`](../src/verify/reasons.ts) (type)

Either a successful check or its reason for failure.

### [`verifySignedHeader`](../src/verify/cometbft.ts)

Verify that a signed header really was committed by the given validator set.

Validates RPC shapes and ranges before encoding. Each slot belongs to one
unique validator whose address derives from its key. The committed set
and block hashes must match. Nil votes are verified but carry no power
for this block. A quorum requires strictly more than two thirds.

Returns a failed verdict for malformed input.

### [`VerifySuccess`](../src/verify/reasons.ts) (type)

Verification completed without a refusal.

### [`voteSignBytes`](../src/verify/cometbft.ts)

The bytes a validator signs for a precommit: a length-delimited
`CanonicalVote`.

A nil vote omits the block ID.
`round` is omitted when zero under the protobuf default-value rule — emitting it produces
bytes no real signature verifies against.

## `@ultidem/sdk/oidc`

### [`createIdTokenVerifier`](../src/oidc/index.ts)

Construct one verifier per trusted issuer. Only the explicit modes below
allow a request without an expected nonce.

### [`IdTokenVerificationReason`](../src/oidc/index.ts) (type)

Stable reason for refusing a token or its signing keys.

### [`IdTokenVerifier`](../src/oidc/index.ts) (type)

Verifier sharing one issuer’s key cache across requests.

### [`IdTokenVerifierOptions`](../src/oidc/index.ts) (type)

Trusted provider configuration, cache lifetimes and injectable clock and transport.

### [`IdTokenVerifyOptions`](../src/oidc/index.ts) (type)

Per-token checks for a verifier with a configured issuer and key cache.

### [`VerifiedIdTokenClaims`](../src/oidc/index.ts) (type)

Verified standard claims with additional provider fields of unknown type.

### [`verifyIdToken`](../src/oidc/index.ts)

Verify an ID token on the server against the issuer configured by your app.

### [`VerifyIdTokenOptions`](../src/oidc/index.ts) (type)

Server expectations for one ID token and its saved nonce.

### [`VerifyIdTokenResult`](../src/oidc/index.ts) (type)

Verified claims on success or a refusal reason.

## `@ultidem/sdk/suite`

### [`DIGEST_BYTES`](../src/suite/hash.ts)

The length of a One digest, in bytes: 64 of SHA-512, then 64 of SHA3-512.

### [`DIGEST_HEX_LENGTH`](../src/suite/hash.ts)

The length of a One digest in lowercase hex.

### [`digestBytes`](../src/suite/hash.ts)

The One digest of bytes, or of a text's UTF-8 bytes:
`SHA-512(m) || SHA3-512(m)`, 128 bytes. A truncated value (a key ID, a
check code) takes its leading bytes.

### [`digestHex`](../src/suite/hash.ts)

The One digest as 256 lowercase hex characters.

### [`generateJwsKeyPair`](../src/suite/jws.ts)

A new `jws-1` key pair; `seed` (32 bytes) reproduces one.

### [`generateKemKeyPair`](../src/suite/kem.ts)

A new `kem-1` key pair. `secretBytes` (224 bytes: the ML-KEM seed, the 112
bytes the HQC key pair is made from, then a valid P-384 scalar) reproduces
a pair; leave it out for a fresh one.

### [`generateSigKeyPair`](../src/suite/signatures.ts)

A new `sig-1` key pair. `secretBytes` (80 bytes: the ML-DSA seed, then a
valid P-384 scalar) reproduces a pair, for vectors and for importing a key
made elsewhere; leave it out for a fresh one.

### [`hkdfSha512`](../src/suite/hash.ts)

HKDF-SHA-512 (RFC 5869): `length` bytes from `ikm`. An absent salt is the
RFC's default (64 zero bytes); `length` is what the site needs (32 for an
AES-256-GCM key), at most 255 x 64.

### [`HMAC_SHA512_BYTES`](../src/suite/hash.ts)

The length of a whole HMAC-SHA-512, in bytes.

### [`HMAC_SHA512_HEX_LENGTH`](../src/suite/hash.ts)

The length of a whole HMAC-SHA-512 in lowercase hex.

### [`hmacSha512`](../src/suite/hash.ts)

HMAC-SHA-512 of `message` under `key`: 64 bytes.

### [`hmacSha512Hex`](../src/suite/hash.ts)

HMAC-SHA-512 as 128 lowercase hex characters.

### [`isDigestHex`](../src/suite/hash.ts)

Is `value` a One digest in its text form: exactly 256 lowercase hex characters?

### [`isHmacSha512Hex`](../src/suite/hash.ts)

Is `value` a whole HMAC-SHA-512 in its text form: exactly 128 lowercase hex characters?

### [`isKemPublicKey`](../src/suite/kem.ts)

True when `text` is a well-formed `kem-1` public key:
all three parts, an HQC part whose unused high bits are clear and a P-384
part on the curve. A two-part key (no HQC) is not one.

### [`isKemWrap`](../src/suite/kem.ts)

True when `text` is a well-formed `kem-1` wrap (not that it opens): all
three ciphertexts, a P-384 point, a nonce, and at least a tag. With
`plaintextLength`, the wrap must be exactly the size a wrap of that many
bytes is (16,114 more): what a device that cannot open a wrap (it is for
another device) can still check before it publishes it.

### [`isSigPublicKey`](../src/suite/signatures.ts)

True when `text` is a well-formed signing public key, of `sig-1` or
`sig-1p`: the suite, the kind, the canonical encoding, the length and, for
`sig-1`, a P-384 half that is a point on the curve. For schemas and guards:
a key that fails this can verify nothing. `sigSuiteOf` says which.

### [`isSigSignature`](../src/suite/signatures.ts)

True when `text` is a well-formed `sig-1` or `sig-1p` signature (not that it verifies).

### [`JWS_1`](../src/suite/core.ts)

The token-signing suite's name: ML-DSA-87 as a JOSE algorithm.

### [`JWS_1_ALG`](../src/suite/jws.ts)

The JOSE `alg` of `jws-1`.

### [`JWS_1_LENGTHS`](../src/suite/jws.ts)

Byte lengths of `jws-1`.

### [`Jws1Jwk`](../src/suite/jws.ts) (type)

A published `jws-1` key.

### [`JwsKeyPair`](../src/suite/jws.ts) (type)

A `jws-1` key pair.

### [`jwsPublicJwk`](../src/suite/jws.ts)

The JWK a `jws-1` public key is published as (a JWKS entry).

### [`jwsPublicKey`](../src/suite/jws.ts)

The public key of a `jws-1` secret key.

### [`jwsPublicKeyFromJwk`](../src/suite/jws.ts)

The `jws-1` public key a JWK holds, or null when the JWK is not one: any
other `kty` or `alg`, a `pub` of the wrong length, or private members
(`priv`) present, which a published key never carries.

### [`KEM_1`](../src/suite/core.ts)

The key-wrap suite's name.

### [`KEM_1_LENGTHS`](../src/suite/kem.ts)

Byte lengths of `kem-1`. A secret key is the ML-KEM seed, the 112 bytes the
HQC key pair is made from, then the P-384 scalar; a public key the three
public keys in that order; a wrap the ML-KEM and HQC ciphertexts, the
ephemeral P-384 key, the nonce, then the AES-256-GCM ciphertext and tag.

### [`KemKeyPair`](../src/suite/kem.ts) (type)

A `kem-1` key pair: who a secret can be wrapped to.

### [`kemPublicKey`](../src/suite/kem.ts)

The public key of a `kem-1` secret key.

### [`MESSAGE_PURPOSE`](../src/suite/signatures.ts)

The purpose of a signature over a text message that names its own use in
its first field (`sign-in|…`, `create-id-origin-binding|v1|…`, a canonical
JSON with a `type`). The message keeps the job of saying what it is; this
purpose keeps such a signature apart from every other use of the key (a
gateway write, a token).

### [`SIG_1`](../src/suite/core.ts)

The signature suite's name.

### [`SIG_1_LENGTHS`](../src/suite/signatures.ts)

Byte lengths of `sig-1`. A value of any other length is malformed.

### [`SIG_1P`](../src/suite/core.ts)

The phone-hardware signature suite's name.

### [`SIG_1P_LENGTHS`](../src/suite/signatures.ts)

Byte lengths of `sig-1p`. A value of any other length is malformed.

### [`sigKeyId`](../src/suite/signatures.ts)

The key ID of a `sig-1` public key: the first 16 bytes of a domain-separated One digest, in hex.

### [`SigKeyPair`](../src/suite/signatures.ts) (type)

A `sig-1` key pair, in the text forms that cross boundaries.

### [`signJws`](../src/suite/jws.ts)

The signature part of a compact JWS with `alg: "ML-DSA-87"`, over `<header>.<payload>`.

### [`signMessage`](../src/suite/signatures.ts)

Sign a text message (see `MESSAGE_PURPOSE`). Returns `sig-1.sig.<base64url>`.

### [`SignOptions`](../src/suite/signatures.ts) (type)

Options for `signWithSuite`.

### [`signWithSuite`](../src/suite/signatures.ts)

Sign `message` for `purpose`. Returns `sig-1.sig.<base64url>` (4,723 bytes
inside); with a software `sig-1p` secret key (tests), `sig-1p.sig.…`.

### [`sigPublicKey`](../src/suite/signatures.ts)

The public key of a `sig-1` secret key.

### [`sigSuiteOf`](../src/suite/signatures.ts)

Which signature suite a public key belongs to, or null when it is not a
well-formed signing key. A site that must have a software hybrid key (a
server's own key) requires `sig-1` with this.

### [`SuiteError`](../src/suite/core.ts)

Thrown by the operations that have no result to return a failure in.

### [`SuiteFailure`](../src/suite/core.ts) (type)

Why a suite operation refused. Stable strings.

### [`unwrapAsRecipient`](../src/suite/kem.ts)

Open what `wrapForRecipient` sealed. Never throws on a hostile wrap:
anything that does not open is a failure with its reason. A wrong secret
key and a tampered wrap are the same failure, on purpose. A runtime with no
HQC-256 implementation is `SUITE_UNSUPPORTED`.

### [`UnwrapResult`](../src/suite/kem.ts) (type)

The result of `unwrapAsRecipient`.

### [`verifyJws`](../src/suite/jws.ts)

Verify the signature part of an `alg: "ML-DSA-87"` compact JWS. Never throws on hostile input.

### [`verifyMessage`](../src/suite/signatures.ts)

Verify what `signMessage` made. Never throws on hostile input.

### [`VerifyResult`](../src/suite/core.ts) (type)

Verification success or a stable suite failure.

### [`verifyWithSuite`](../src/suite/signatures.ts)

Verify a signature by the key's own suite. For a `sig-1` key both halves
are checked, always, and both must pass; a `sig-1p` key (a phone's
hardware key) verifies a `sig-1p` signature, and neither suite's signature
verifies under the other's key. The signature text is not unique to what it signs (its ECDSA half can
be re-spelled): do not use it as a replay or dedupe key. Never throws on hostile input: a value that is not a `sig-1`
signature or key is a failure with its reason.

### [`wrapForRecipient`](../src/suite/kem.ts)

Seal `plaintext` so only the holder of `publicKey`'s secret key can open it.
Returns `kem-1.wrap.<base64url>`: the ML-KEM ciphertext (1,568 bytes), the
HQC ciphertext (14,421), the ephemeral P-384 public key (97), the nonce
(12), then the AES-256-GCM ciphertext and tag: 16,114 bytes plus the
plaintext.

`testEntropy` — Fixed randomness for test vectors only. Omit in production.

### [`WrapTestEntropy`](../src/suite/kem.ts) (type)

Fixed randomness for `wrapForRecipient`. For test vectors only.

## `@ultidem/sdk/credentials`

### [`AddressFactDefinitionResult`](../src/credentials/definition.ts) (type)

Validated definition with its content address, or a grammar error.

### [`BbsEngine`](../src/credentials/verifier.ts) (type)

The only engine operation a relying party needs to implement.

### [`canonicalOrigin`](../src/internal/origin.ts)

Canonical origin: scheme + host + non-default port, lowercased, no
path — the IdP's redirect-URI origin rule. https, or http solely for
loopback and `.onion`. `null` when the input has no acceptable origin.

### [`CLIENT_BINDING_PATH`](../src/credentials/client-binding.ts)

Where an RP fetches its binding: `GET {issuer}/api/oauth/client-binding`.

### [`CLIENT_BINDING_SKEW_SECONDS`](../src/credentials/client-binding.ts)

Clock skew tolerated on `iat`/`exp`, in seconds.

### [`CLIENT_BINDING_TYPE`](../src/credentials/client-binding.ts)

JOSE `typ` of a client binding.

### [`ClientBindingError`](../src/credentials/client-binding.ts) (type)

Reason a client binding was refused.

### [`ClientBindingJwk`](../src/credentials/client-binding.ts) (type)

One JSON Web Key as published in the IdP's JWKS. Only a `jws-1` key is
used: `kty: "AKP"`, `alg: "ML-DSA-87"`, `pub` the base64url of the 2,592
public-key bytes (`Jws1Jwk` in `@ultidem/sdk/suite`). Any other entry is
passed over.

### [`ClientBindingPayload`](../src/credentials/client-binding.ts) (type)

Signed association between a client and its permitted origins.

### [`clientPseudonymContext`](../src/credentials/client-binding.ts)

The pseudonym context for a client: `"client" 0x00 issuer 0x00 client_id`.
Namespaced by issuer, because a client_id is only unique within the IdP that
issued it.

### [`computeFactId`](../src/credentials/definition.ts)

`fact_id` for a definition. The canonical serialization is the SDK's own
`canonicalJson` — recursively sorted keys, no whitespace, `undefined`
dropped — which for this document's value space (no floats, no absent
fields beyond the optional boolean) is byte-identical to RFC 8785 JCS.

Match all 256 lowercase hexadecimal characters exactly. Do not normalize
an incoming ID before comparison.

### [`CreateSchemaResolverResult`](../src/credentials/schema.ts) (type)

Resolver or the first rejected fact address.

### [`createTrustedSchemaResolver`](../src/credentials/schema.ts)

The caller has already checked the definitions against their IDs.
Build a resolver over a set of addressed definitions. `identity:core` is
always resolvable and is never one of them.

IDs are checked for well-formedness, not for trust: a resolver answering for
a fact says only "this is the layout that ID names", and whether a proof
under it is acceptable is the verifier's separate decision.

### [`createVerifiedSchemaResolver`](../src/credentials/schema.ts)

Parse and authenticate every definition against its advertised content ID.

### [`CreateVerifiedSchemaResolverResult`](../src/credentials/schema.ts) (type)

Configuration failures include grammar errors and a valid document under the wrong ID.

### [`CREDENTIAL_ISSUER_DISCOVERY_PATH`](../src/credentials/discovery.ts)

Path under the IdP origin (`https://oauth.ultidem.com`).

### [`CREDENTIAL_REGISTRY`](../src/credentials/registry.ts)

The one enumerated credential.

### [`CREDENTIAL_SHAPES`](../src/credentials/definition.ts)

Supported layouts keyed by shape ID.

### [`CredentialIssuerDiscoveryDocument`](../src/credentials/types.ts) (type)

`GET https://oauth.ultidem.com/.well-known/ultidem-credential-issuers`.

### [`CredentialRegistry`](../src/credentials/registry.ts) (type)

Lookup of enumerated credential layouts by type.

### [`CredentialSchema`](../src/credentials/schema.ts) (type)

Resolved signed layout for one credential.

### [`CredentialSchemaId`](../src/credentials/schema.ts) (type)

`identity:core` or a `fact_id`. The one string that names a credential.

### [`CredentialTypeEntry`](../src/credentials/registry.ts) (type)

Fixed layout and expiration rules for a registered credential.

### [`CredentialTypeId`](../src/credentials/registry.ts) (type)

The one enumerated credential ID. Everything else is a `fact_id`.

### [`decodeClientBinding`](../src/credentials/client-binding.ts)

Decode a binding WITHOUT verifying its signature. For consistency checks and
display only; trust comes from `verifyClientBinding`.

### [`definitionLayout`](../src/credentials/definition.ts)

The known-message layout a definition produces, in wire order after index 0
(`s`), exactly as `CredentialTypeEntry.messages` does for an enumerated
type. Wire names are slot names (`v1`…); the definition's human names are
for the consent prompt only, so a definition cannot move a value's index by
renaming it.

### [`DisclosureRule`](../src/credentials/registry.ts) (type)

When the holder discloses a message:

- `never`: not disclosable at all (`s`, `sidc`, `iat`).
- `always`: disclosed unconditionally (`exp`, identity `assurance`).
- `request`: only when the request names it.
- `max-age`: only when the request carries `maxAgeDays` (`verified_at`).

### [`DiscoveryDocumentError`](../src/credentials/discovery.ts) (type)

Reason an issuer discovery document was rejected.

### [`ExpGrid`](../src/credentials/registry.ts) (type)

`exp` snapping grids.

### [`FactDefinition`](../src/credentials/definition.ts) (type)

Public description of a fact, its signed values and consent text.

### [`FactDefinitionError`](../src/credentials/definition.ts) (type)

Reason a fact definition failed validation.

### [`FactId`](../src/credentials/definition.ts) (type)

A `fact_id`: the content address of a definition, the One digest of its canonical bytes as 256 lowercase hex.

### [`FactValueSpec`](../src/credentials/definition.ts) (type)

A slot is either a PREDICATE — `u64`, established as exactly `1`, absent as
the constant `0` — or a VALUE the issuer always establishes.

`0` means "not established", and
disclosing it would prove a negative. A predicate is disclosable only when
it is `1`; otherwise the holder omits the proof, which is deliberately
indistinguishable from declining or not holding.

### [`fetchClientBinding`](../src/credentials/client-binding.ts)

An RP's own binding, fetched with its client credentials (HTTP Basic, same as
the token endpoint). Cache it until shortly before `expiresAt`.

### [`FetchClientBindingInput`](../src/credentials/client-binding.ts) (type)

Issuer and client credentials used to fetch a binding.

### [`fetchCredentialIssuerKeys`](../src/credentials/discovery.ts)

Fetch and validate the discovery document. Throws on transport failure or
an invalid document; callers cache the result and refresh on a cadence
compatible with issuer key rotation with overlapping validity windows.

### [`FetchCredentialIssuerKeysInput`](../src/credentials/discovery.ts) (type)

Issuer and transport options for discovery.

### [`IDENTITY_CREDENTIAL_TYPE`](../src/credentials/registry.ts)

Mandatory identity proof type in every presentation.

### [`identitySchema`](../src/credentials/schema.ts)

The `identity:core` schema, lifted from the enumerated registry.

### [`isFactId`](../src/credentials/definition.ts)

Shape check for a `fact_id` on the wire. This is a well-formedness test, not
a trust test: a verifier accepts a fact because it asked for that ID, never
because the string parses.

### [`isShapeId`](../src/credentials/definition.ts)

Check whether a value names a supported shape.

### [`IssuerId`](../src/credentials/registry.ts) (type)

Issuer ID as it appears in the discovery document's `issuer` field.

### [`IssuerKeyId`](../src/credentials/registry.ts) (type)

Key ID as it appears in the discovery document and in every proof.

### [`IssuerKeyRecord`](../src/credentials/types.ts) (type)

Issuer key, validity interval and facts it may sign.

### [`MAX_CLIENT_BINDING_CHARS`](../src/credentials/client-binding.ts)

Largest binding a request may carry, in characters. An ML-DSA-87 signature
is 6,170 of them, which leaves the header and the payload the room they had
under the 8,192 cap of ES256 bindings.

### [`MAX_NONCE_CHARS`](../src/credentials/CIPHERSUITE.ts)

Maximum nonce length accepted in a presentation request.

### [`MAX_PRESENTATION_BYTES`](../src/credentials/CIPHERSUITE.ts)

A presentation body above this is rejected unread.

### [`MAX_PROOFS_PER_REQUEST`](../src/credentials/CIPHERSUITE.ts)

Counts request entries — an entry accepting three
revisions of one fact is one proof and one consent row.

### [`MessageEncoding`](../src/credentials/registry.ts) (type)

Encoding of one signed message.

### [`MessageSpec`](../src/credentials/registry.ts) (type)

Slot name, encoding and disclosure policy.

### [`MessageValue`](../src/credentials/encoding.ts) (type)

A disclosed string or numeric value before wire encoding.

### [`MIN_NONCE_CHARS`](../src/credentials/CIPHERSUITE.ts)

Presentation-request nonce bounds: ≥128 bits of RP entropy, bounded length.

### [`monthNumber`](../src/credentials/encoding.ts)

Months since 1970-01 (2026-08 = 679). The month-granular `verified_at`.

### [`NonceProtection`](../src/credentials/verifier.ts) (type)

Choose exactly one way to spend the server's single-use nonce.

### [`parseAndAddressFactDefinition`](../src/credentials/definition.ts)

Parse and address a document in one step, so an ID always names a valid definition.

### [`parseDiscoveryDocument`](../src/credentials/discovery.ts)

Validate a discovery document. A document pinning a different ciphersuite,
signer entropy or pseudonym DST describes a different wire format and is
rejected whole: its keys would verify nothing this SDK produces.

### [`ParseDiscoveryResult`](../src/credentials/discovery.ts) (type)

Parsed issuer keys or the reason the document was refused.

### [`parseFactDefinition`](../src/credentials/definition.ts)

Validate a definition document. Unknown keys are rejected rather than
ignored: an unknown key changes the address, so tolerating one would let a
minter carry arbitrary data under a fact ID that looks like a fact everyone
has already agreed to.

### [`ParseFactDefinitionResult`](../src/credentials/definition.ts) (type)

Validated fact definition or a grammar error.

### [`parseIssuerKeyRecord`](../src/credentials/discovery.ts)

A key record. `facts` accepts a `fact_id` or the reserved literal
`identity:core` — the core credential.

### [`Presentation`](../src/credentials/types.ts) (type)

Versioned sign-in response containing one or more proofs.

### [`PRESENTATION_TS_SKEW_SECONDS`](../src/credentials/CIPHERSUITE.ts)

`ts` must be within this many seconds of the verifier's clock.

### [`PRESENTATION_VERSION`](../src/credentials/CIPHERSUITE.ts)

Presentation envelope version. Proof headers bind each fact ID.

### [`PresentationProof`](../src/credentials/types.ts) (type)

One issuer proof with its client pseudonym and disclosures.

### [`PresentationRequest`](../src/credentials/request.ts) (type)

Versioned request binding the origin, client, nonce and requested facts.

### [`PresentationRequestClient`](../src/credentials/client-binding.ts) (type)

The relying-party client a presentation request is made for.

### [`PresentationRequestCredential`](../src/credentials/request.ts) (type)

Alternative fact IDs and the disclosures requested from one of them.

### [`PresentationRequestError`](../src/credentials/request.ts) (type)

Reason a request failed validation.

### [`ProofVerifyInput`](../src/credentials/engine.ts) (type)

Proof, public key, bound context and disclosed messages for one verification.

### [`requestableMessages`](../src/credentials/registry.ts)

Messages a request may name in `disclose`.

### [`schemaFromDefinition`](../src/credentials/schema.ts)

The schema a fact definition produces. `factId` is passed rather than
recomputed: it is the caller's job to have addressed the document, and a
schema built from a definition whose ID was never checked would let a
mismatched pair through to the header binding, which is the one place the
ID must be right.

### [`SchemaResolver`](../src/credentials/schema.ts) (type)

Resolves a credential ID to its layout. A resolver knows about the facts its
holder has been given definitions for and nothing else — an unknown ID is
`null`, never a guess.

### [`SchemaResolverError`](../src/credentials/schema.ts) (type)

Address errors that prevent building a resolver.

### [`SHAPE_IDS`](../src/credentials/definition.ts)

All supported fact shape IDs.

### [`ShapeId`](../src/credentials/definition.ts) (type)

Shape IDs fix the number of slots. Adding a shape requires a new
presentation version. Prefer padding to the next supported width because
proof size reveals the width and a rare width can identify a holder.

### [`ShapeSpec`](../src/credentials/definition.ts) (type)

Slot capacity and message layout for a fact shape.

### [`slotDisplayName`](../src/credentials/definition.ts)

The human name a slot renders as in the consent prompt, if it is in use.

### [`validatePresentationRequest`](../src/credentials/strict-request.ts)

Require every fact in a relying party request to resolve locally.

### [`ValidatePresentationRequestResult`](../src/credentials/request.ts) (type)

Checked request or the reason for refusal.

### [`ValueKind`](../src/credentials/registry.ts) (type)

A message is either a PREDICATE — `u64`, established as exactly `1`, absent
as the constant `0`, disclosable only when `1` — or a plain value.
Absent means plain value.

### [`valueSlotName`](../src/credentials/definition.ts)

Slot name for value index `i` (0-based): `v1`, `v2`, …

### [`VerifiedCredential`](../src/credentials/verifier.ts) (type)

Disclosures and expiration of a verified proof.

### [`VerifiedFact`](../src/credentials/verifier.ts) (type)

Verified disclosures with the signing key and issuer.

### [`VERIFY_PRESENTATION_REASONS`](../src/credentials/verifier.ts)

Every reason `verifySignInPresentation` can return, grouped by verification phase.

### [`verifyClientBinding`](../src/credentials/client-binding.ts)

Verify a client binding: well-formed, from `issuer`, for `clientId`, signed
ML-DSA-87 (`jws-1`) by a key in the IdP's JWKS, within its validity window,
and listing every required origin.

### [`VerifyClientBindingInput`](../src/credentials/client-binding.ts) (type)

Binding, expected client and issuer verification material.

### [`VerifyClientBindingResult`](../src/credentials/client-binding.ts) (type)

Verified client binding or the reason for refusal.

### [`VerifyPresentationReason`](../src/credentials/verifier.ts) (type)

Stable reason for a failed presentation verification.

### [`VerifyPresentationResult`](../src/credentials/verifier.ts) (type)

Verified subject, disclosures and omissions, or a refusal.

### [`VerifyPresentationWithProvenanceResult`](../src/credentials/verifier.ts) (type)

Verification result retaining issuer provenance for policy checks.

### [`verifySignInPresentation`](../src/credentials/verifier.ts)

Verify a sign-in against the server's request and issuer policy. A nonce
hook spends the nonce after timestamp validation, even if a later check fails.

### [`VerifySignInPresentationInput`](../src/credentials/verifier.ts) (type)

Server-owned request and policy, presentation and required replay protection.

### [`verifySignInPresentationWithProvenance`](../src/credentials/verifier.ts)

Verify once and retain each proof's signing identity and assurance level.
Use a verified schema resolver and require the fact your policy depends on.

## `@ultidem/sdk/credentials/wire`

### [`AddressFactDefinitionResult`](../src/credentials/definition.ts) (type)

Validated definition with its content address, or a grammar error.

### [`BBS_API_ID`](../src/credentials/CIPHERSUITE.ts)

The draft's `api_id` for the pseudonym extension of this ciphersuite. It is
the domain-separation tag of every hash-to-curve and hash-to-scalar call,
including `H2C(context)` for the pseudonym base point.

### [`BBS_BLIND_DRAFT`](../src/credentials/CIPHERSUITE.ts)

Blind issuance draft pinned by this wire format.

### [`BBS_DRAFT`](../src/credentials/CIPHERSUITE.ts)

IETF CFRG drafts this module implements.

### [`BBS_PSEUDONYM_DRAFT`](../src/credentials/CIPHERSUITE.ts)

Pseudonym draft pinned by this wire format.

### [`canonicalJson`](../src/credentials/encoding.ts)

Deterministic JSON: recursively sorted object keys, `undefined` dropped, no whitespace.

### [`canonicalOrigin`](../src/internal/origin.ts)

Canonical origin: scheme + host + non-default port, lowercased, no
path — the IdP's redirect-URI origin rule. https, or http solely for
loopback and `.onion`. `null` when the input has no acceptable origin.

### [`CIPHERSUITE_ID`](../src/credentials/CIPHERSUITE.ts)

BBS ciphersuite.

### [`COMMITMENT_BYTES`](../src/credentials/CIPHERSUITE.ts)

Blind commitment to exactly one committed scalar (`s`): C ‖ s^ ‖ m^ ‖ challenge.

### [`computeFactId`](../src/credentials/definition.ts)

`fact_id` for a definition. The canonical serialization is the SDK's own
`canonicalJson` — recursively sorted keys, no whitespace, `undefined`
dropped — which for this document's value space (no floats, no absent
fields beyond the optional boolean) is byte-identical to RFC 8785 JCS.

Match all 256 lowercase hexadecimal characters exactly. Do not normalize
an incoming ID before comparison.

### [`computePresentationHeader`](../src/credentials/encoding.ts)

`presentation_header = D(origin || 0x00 || nonce || 0x00 || ts || 0x00 || request_hash)`
with `D` the One digest, `ts` as its decimal ASCII digits and `request_hash`
as 128 raw bytes. The header is 128 bytes; a request hash of any other
length is refused.

### [`computeRequestHash`](../src/credentials/encoding.ts)

`request_hash = D(canonical JSON of the request)`, `D` the One digest: 128 bytes.

### [`countryName`](../src/credentials/registry.ts)

The consent-prompt name of an ISO 3166-1 alpha-2 code. Falls back to the
code itself, which only happens for a code outside the frozen table — i.e.
never for a registered credential type.

### [`CREDENTIAL_SHAPES`](../src/credentials/definition.ts)

Supported layouts keyed by shape ID.

### [`credentialHeader`](../src/credentials/encoding.ts)

BBS `header` for every credential: `utf8(schema_id)` — `identity:core`, or a
`fact_id` (the definition's content address).

The header is public input to signing and verification, and the verifier
supplies it because the verifier is the party that chose which fact to ask
for. That is what makes it the binding: a credential over one fact does not
verify against a request for another, and because a definition commits its
values' encodings, a value cannot be reinterpreted under a different one.
Neither is a policy check a call site can forget — both are the signature
failing. It also costs nothing: the header is not a message, so no proof
bytes and no disclosed value, and two relying parties asking for the same
fact see an identical header carrying no per-user entropy.

### [`dayNumber`](../src/credentials/encoding.ts)

Days since 1970-01-01 UTC.

### [`decodeSubject`](../src/credentials/encoding.ts)

Decode a canonical subject identifier.

### [`definitionLayout`](../src/credentials/definition.ts)

The known-message layout a definition produces, in wire order after index 0
(`s`), exactly as `CredentialTypeEntry.messages` does for an enumerated
type. Wire names are slot names (`v1`…); the definition's human names are
for the consent prompt only, so a definition cannot move a value's index by
renaming it.

### [`encodeCredentialMessages`](../src/credentials/layout.ts)

Encode a complete known-message set in layout order. Every message must be
present and well-typed, nothing extra may be present, and `exp` must lie on
the schema's grid.

### [`EncodeLayoutResult`](../src/credentials/layout.ts) (type)

Ordered message bytes or the failed layout check.

### [`encodeMessage`](../src/credentials/encoding.ts)

Message bytes handed to the draft's `messages_to_scalars`. `utf8` is the
UTF-8 bytes as given (issuers normalize — lowercase, NFC — before signing);
integer encodings are 8-byte big-endian.

### [`encodeSubject`](../src/credentials/encoding.ts)

Encode the client pseudonym as a subject identifier.

### [`expectedProofLength`](../src/credentials/proof-length.ts)

Exact proof length for a credential with `L` known messages and `R`
disclosed, given one committed message (`s`) plus its blind:
`PROOF_FLOOR + 32 × (L − R + 2)`.

### [`FactDefinition`](../src/credentials/definition.ts) (type)

Public description of a fact, its signed values and consent text.

### [`FactDefinitionError`](../src/credentials/definition.ts) (type)

Reason a fact definition failed validation.

### [`FactId`](../src/credentials/definition.ts) (type)

A `fact_id`: the content address of a definition, the One digest of its canonical bytes as 256 lowercase hex.

### [`FactValueSpec`](../src/credentials/definition.ts) (type)

A slot is either a PREDICATE — `u64`, established as exactly `1`, absent as
the constant `0` — or a VALUE the issuer always establishes.

`0` means "not established", and
disclosing it would prove a negative. A predicate is disclosable only when
it is `1`; otherwise the holder omits the proof, which is deliberately
indistinguishable from declining or not holding.

### [`fromBase64Url`](../src/suite/base64url.ts)

Canonical unpadded base64url. Check spare bits without re-encoding.

### [`G1_POINT_BYTES`](../src/credentials/CIPHERSUITE.ts)

Byte length of a compressed G1 point.

### [`G2_POINT_BYTES`](../src/credentials/CIPHERSUITE.ts)

Byte length of a compressed G2 point.

### [`isFactId`](../src/credentials/definition.ts)

Shape check for a `fact_id` on the wire. This is a well-formedness test, not
a trust test: a verifier accepts a fact because it asked for that ID, never
because the string parses.

### [`ISO_3166_1_ALPHA_2`](../src/credentials/registry.ts)

ISO 3166-1 alpha-2, frozen alphabetical. Appending a code appends an index.

### [`ISO_3166_1_COUNTRY_NAMES`](../src/credentials/registry.ts)

ISO 3166-1 alpha-2 → the country's ISO English short name, frozen
alphabetical by code.

The consent prompt must display `consent.label` verbatim, and a bare alpha-2 code is not
something a user can consent to: "Citizenship (BQ)" tells them nothing,
"Citizenship (Bonaire, Sint Eustatius and Saba)" tells them exactly what
they are about to prove. Holders must not substitute their own table — a
label the RP's request and the holder's prompt disagree about is a consent
bug, which is why the names live here beside the codes.

Appending a country appends a code AND its name. Names may be corrected
(ISO renames countries) but the code → credential-type mapping never moves.

### [`isOnExpGrid`](../src/credentials/encoding.ts)

Whether a disclosed `exp` lies exactly on the grid.

### [`isShapeId`](../src/credentials/definition.ts)

Check whether a value names a supported shape.

### [`LayoutError`](../src/credentials/layout.ts) (type)

Reason the supplied values failed layout checks.

### [`MAX_NONCE_CHARS`](../src/credentials/CIPHERSUITE.ts)

Maximum nonce length accepted in a presentation request.

### [`MAX_PRESENTATION_BYTES`](../src/credentials/CIPHERSUITE.ts)

A presentation body above this is rejected unread.

### [`MAX_PROOFS_PER_REQUEST`](../src/credentials/CIPHERSUITE.ts)

Counts request entries — an entry accepting three
revisions of one fact is one proof and one consent row.

### [`MessageValue`](../src/credentials/encoding.ts) (type)

A disclosed string or numeric value before wire encoding.

### [`MIN_NONCE_CHARS`](../src/credentials/CIPHERSUITE.ts)

Presentation-request nonce bounds: ≥128 bits of RP entropy, bounded length.

### [`monthNumber`](../src/credentials/encoding.ts)

Months since 1970-01 (2026-08 = 679). The month-granular `verified_at`.

### [`monthNumberEnd`](../src/credentials/encoding.ts)

Exclusive end in Unix seconds, the first second of the next UTC month.

### [`parseAndAddressFactDefinition`](../src/credentials/definition.ts)

Parse and address a document in one step, so an ID always names a valid definition.

### [`parseFactDefinition`](../src/credentials/definition.ts)

Validate a definition document. Unknown keys are rejected rather than
ignored: an unknown key changes the address, so tolerating one would let a
minter carry arbitrary data under a fact ID that looks like a fact everyone
has already agreed to.

### [`ParseFactDefinitionResult`](../src/credentials/definition.ts) (type)

Validated fact definition or a grammar error.

### [`PRESENTATION_TS_SKEW_SECONDS`](../src/credentials/CIPHERSUITE.ts)

`ts` must be within this many seconds of the verifier's clock.

### [`PRESENTATION_VERSION`](../src/credentials/CIPHERSUITE.ts)

Presentation envelope version. Proof headers bind each fact ID.

### [`PresentationHeaderInput`](../src/credentials/encoding.ts) (type)

Origin, nonce, timestamp and request digest bound into a proof.

### [`PROOF_FLOOR_BYTES`](../src/credentials/CIPHERSUITE.ts)

Proof length floor; every hidden scalar (known or committed) adds SCALAR_BYTES.

### [`PSEUDONYM_DST`](../src/credentials/CIPHERSUITE.ts)

Domain separation for the pseudonym context. The draft fixes
the hash-to-curve DST to `api_id`, so the Ultidem tag enters as a prefix of
the context bytes: `context = utf8(PSEUDONYM_DST) || 0x00 || utf8(O)`.

### [`pseudonymContext`](../src/credentials/encoding.ts)

Bytes hashed to the pseudonym base point for a context `O`:
`utf8(PSEUDONYM_DST) || 0x00 || utf8(O)`. `O` is
`clientPseudonymContext(issuer, client_id)` for relying parties (client-keyed
pseudonyms, client-binding.ts).

### [`REFERENCE_ENGINE`](../src/credentials/CIPHERSUITE.ts)

Reference engine for the pinned vectors. New randomized proofs may differ in bytes.

### [`SCALAR_BYTES`](../src/credentials/CIPHERSUITE.ts)

BLS12-381 sizes under this ciphersuite.

### [`SCALAR_FIELD_ORDER`](../src/credentials/CIPHERSUITE.ts)

Order of the BLS12-381 scalar field `r`.

### [`SHAPE_IDS`](../src/credentials/definition.ts)

All supported fact shape IDs.

### [`ShapeId`](../src/credentials/definition.ts) (type)

Shape IDs fix the number of slots. Adding a shape requires a new
presentation version. Prefer padding to the next supported width because
proof size reveals the width and a rare width can identify a holder.

### [`ShapeSpec`](../src/credentials/definition.ts) (type)

Slot capacity and message layout for a fact shape.

### [`SIGNATURE_BYTES`](../src/credentials/CIPHERSUITE.ts)

Byte length of a credential signature.

### [`SIGNER_NYM_ENTROPY`](../src/credentials/CIPHERSUITE.ts)

issuers contribute no entropy to the nym secret. The pseudonym draft's
`signer_nym_entropy` is the fixed public constant 1 everywhere, so
`nym_secret = s + 1` is identical across every issuer and re-issuance.
Zero is rejected by the curve arithmetic; 1 is the smallest valid value.

### [`slotDisplayName`](../src/credentials/definition.ts)

The human name a slot renders as in the consent prompt, if it is in use.

### [`snapExp`](../src/credentials/encoding.ts)

Snap an `exp` onto the type's grid from `iat` and the default validity.

### [`SUBJECT_PREFIX`](../src/credentials/CIPHERSUITE.ts)

`sub` prefix.

### [`toBase64Url`](../src/suite/base64url.ts)

Encode bytes as unpadded base64url.

### [`ValueKind`](../src/credentials/registry.ts) (type)

A message is either a PREDICATE — `u64`, established as exactly `1`, absent
as the constant `0`, disclosable only when `1` — or a plain value.
Absent means plain value.

### [`valueSlotName`](../src/credentials/definition.ts)

Slot name for value index `i` (0-based): `v1`, `v2`, …

## `@ultidem/sdk/credentials/protocol`

### [`beginIssuance`](../src/credentials/holder.ts)

Step 1: commit to `s` with a fresh blind. Rejects with code ENGINE_UNAVAILABLE on load failure.

### [`BeginIssuanceInput`](../src/credentials/holder.ts) (type)

Test holder secret, requested fact and commitment options.

### [`buildPresentation`](../src/credentials/holder.ts)

Produce the presentation for a validated request. Every proof is bound to
`presentation_header(origin, nonce, ts, request_hash)` and carries the
pseudonym for the request's client; `sub` is that pseudonym encoded.

### [`BuildPresentationError`](../src/credentials/holder.ts) (type)

Reason a fixture presentation could not be built.

### [`BuildPresentationInput`](../src/credentials/holder.ts) (type)

Holder credentials, request and signing context for a fixture.

### [`BuildPresentationResult`](../src/credentials/holder.ts) (type)

Generated presentation with omissions or a refusal.

### [`completeIssuance`](../src/credentials/holder.ts)

Step 3: unblind-verify the signature and produce the stored credential.

### [`CompleteIssuanceError`](../src/credentials/holder.ts) (type)

Reason a test holder refused an issuance response.

### [`CompleteIssuanceInput`](../src/credentials/holder.ts) (type)

Local commitment state, response and expected issuer key.

### [`CompleteIssuanceResult`](../src/credentials/holder.ts) (type)

Completed credential or issuance failure.

### [`completeIssuedMessages`](../src/credentials/layout.ts)

Issuer-side: complete a known-message set from the values the issuer
established, stamping `iat` and the grid-snapped `exp`.

`verified_at`, absent, defaults to the issuance month.

A PREDICATE the issuer did not establish is encoded as the constant `0`,
which is what makes "not established" and "declined" indistinguishable
downstream. An unused shape slot is a predicate by construction, so
padding a definition into a wider shape costs nothing here. Anything else
missing is a programming error, not a default: a value the issuer forgot to
supply must never be silently signed as zero.

### [`disclosureFor`](../src/credentials/holder.ts)

Names the holder discloses for one credential against one request entry.
Returns `null` when the credential cannot satisfy the entry — a requested
predicate is held as 0, i.e. was never established. The holder omits the
proof entirely rather than disclosing the 0, which is what makes "not
established" indistinguishable from "declined".

### [`establishedBySlot`](../src/credentials/definition.ts)

Translate values keyed by their DEFINITION names into the slot names the
layout signs (`v1`…). Issuers think in `{ over_18: 1 }`; the wire is
`{ v1: 1 }`, and the mapping is positional, so hand-writing it is an
off-by-one waiting to happen.

An unknown name is an error rather than a silent drop: a value the issuer
believed it established but that never reached the signature would produce
a credential asserting less than the issuer intended.

### [`establishPredicates`](../src/credentials/definition.ts)

All-`1` establishment for a set of predicate names — the
fact-family helper, slot-addressed. `completeIssuedMessages` fills the
unestablished predicates with hidden `0`, so the caller passes only what it
vouches for. An unknown name, or one that is not a predicate, throws: an
issuer vouching for something the definition does not describe is a bug,
never a silent omission.

### [`generateNymSecret`](../src/credentials/holder.ts)

A fresh `s`. Call once per identity (or on explicit rotation).

### [`HolderCredential`](../src/credentials/types.ts) (type)

Completed credential and blind retained by a test holder.

### [`isExpired`](../src/credentials/holder.ts)

Check expiration at the supplied Unix second.

### [`IssuanceRequest`](../src/credentials/types.ts) (type)

Holder → issuer. The transport authenticates it with the enclave-held identity key.

### [`IssuanceResponse`](../src/credentials/types.ts) (type)

Issuer → holder.

### [`issuanceSchemaFor`](../src/credentials/schema.ts)

The schema an issuer signs a request under. For `identity:core`, the
default is seven days on the `weekly-sunday` grid. The issuer uses one
day on the `daily` grid only if the holder lists it in `expGrids`.
Every other schema keeps the grid in its content-addressed definition.

### [`OmitReason`](../src/credentials/holder.ts) (type)

Why a requested fact was omitted from a plan.

### [`PendingIssuance`](../src/credentials/holder.ts) (type)

Commitment request and the local blind needed to complete issuance.

### [`PlannedProof`](../src/credentials/holder.ts) (type)

Selected credential, schema and disclosures.

### [`planPresentation`](../src/credentials/holder.ts)

Choose, per request entry, a held, unexpired credential that satisfies it.

### [`PlanPresentationInput`](../src/credentials/holder.ts) (type)

Available credentials and consent choices for one request.

### [`PlanPresentationResult`](../src/credentials/holder.ts) (type)

Proof plan or a refusal when the identity proof is unavailable.

### [`PresentationPlan`](../src/credentials/holder.ts) (type)

Selected proofs and omissions for a request.

### [`scalarFromHex`](../src/credentials/encoding.ts)

Decode a fixed-width lowercase scalar or return null.

### [`scalarToHex`](../src/credentials/encoding.ts)

Scalar ↔ 32-byte big-endian hex, the storage form of `s` and blinds.

### [`selectPresentationCredential`](../src/credentials/holder.ts)

Select one consent row without requiring an identity credential. Success
returns the exact proof inputs. Failure identifies the relevant member
(null when none is held), for local display only.

### [`validateWalletRequest`](../src/credentials/request.ts)

Validate request fields and resolve the requested facts under the supplied policy.

### [`ValidateWalletRequestOptions`](../src/credentials/request.ts) (type)

Holder validation can omit unknown facts. Relying parties must resolve every requested layout.

## `@ultidem/sdk/credentials/issuer-testkit`

### [`createTestClientBindingIssuer`](../src/credentials/issuer-testkit.ts)

Create a test provider that signs client bindings.

### [`createTestIssuer`](../src/credentials/issuer-testkit.ts)

Create an in-memory issuer for fixture credentials.

### [`TestClientBindingIssuer`](../src/credentials/issuer-testkit.ts) (type)

A test IdP that signs client bindings (client-binding.ts): a `jws-1` key
pair (ML-DSA-87), its JWKS, and a minter. Production bindings come from the
IdP's id_token key. The header's `kid` is the key's own (its JWK thumbprint).

### [`TestIssueInput`](../src/credentials/issuer-testkit.ts) (type)

Committed request and values to sign at the fixture timestamp.

### [`TestIssuer`](../src/credentials/issuer-testkit.ts) (type)

Fixture key pair, discovery record and issuance operation.

### [`TestIssuerOptions`](../src/credentials/issuer-testkit.ts) (type)

Fixture key seed, authorized facts, validity and schema resolution.

## `@ultidem/sdk/credentials/vectors`

### [`buildVectorResolver`](../src/credentials/vectors/index.ts)

Authenticate the definitions supplied by a fixture before verifying its proofs.

### [`CREDENTIAL_VECTORS`](../src/credentials/vectors/index.ts)

Conformance fixtures with pinned proof bytes and verifier outcomes.

### [`CredentialVectorFile`](../src/credentials/vectors/index.ts) (type)

Versioned engine inputs, definitions, keys and outcomes.

### [`NegativeVector`](../src/credentials/vectors/index.ts) (type)

A rejected presentation and the required refusal.

### [`PositiveVector`](../src/credentials/vectors/index.ts) (type)

A presentation and its exact verified result.

### [`VectorDefinition`](../src/credentials/vectors/index.ts) (type)

A definition as it travels in the vector file, beside the ID it must hash to.

## `@ultidem/sdk/age`

### [`AGE_ESTIMATE_PREDICATES`](../src/age/estimate.ts)

Shared slot order for document and estimate thresholds.

### [`AgeEstimatePredicate`](../src/age/estimate.ts) (type)

Threshold that an age estimate can assert.

### [`AgeEstimatorIdentity`](../src/age/estimate.ts) (type)

Who estimated, and under what rule.

Disclosed on every `age_estimate` credential, always, because an estimate is
worth exactly what the estimator is worth and a credential outlives the
deployment that minted it. One issued a year ago against a model nobody can
now name asserts something nobody can evaluate.

The version identifies both the model weights and the decision rule.
Changing either requires a new version.

### [`estimatorLabel`](../src/age/estimate.ts)

The disclosed form: `id@version`, e.g. `fairface-vit-b16@2`.

### [`parseEstimatorLabel`](../src/age/estimate.ts)

Read a label back, or null.

Null and not a throw: this parses a value that arrived from a device, and a
malformed one is a declined issuance rather than a crashed route.

### [`PREDICATE_AGE`](../src/age/estimate.ts)

The legal age each predicate is about. Not the age the model must clear.

## `@ultidem/sdk/mrtd`

### [`ASSURANCE_BIT`](../src/mrtd/assurance.ts)

Bit positions of signed document evidence.

### [`ASSURANCE_BIT_DESCRIPTIONS`](../src/mrtd/assurance.ts)

One plain sentence per bit, for showing a person what their own check
established.

Written in the second person and about the CHECK, not about them: "the chip
proved it was not a copy" is a fact someone can act on; "assurance bit 5" is
not. These are the strings a UI renders, so they live beside the bit
definitions rather than in whichever UI got there first.

### [`ASSURANCE_FACT`](../src/mrtd/fact-level.ts)

Fact names whose level is defined. `citizen_xx` is a prefix,
one fact per country, so it is matched by `CITIZEN_FACT_PREFIX`.

### [`ASSURANCE_HIGHEST_BIT`](../src/mrtd/assurance.ts)

The highest bit this version assigns. Everything above it is reserved.

### [`ASSURANCE_ISSUER`](../src/mrtd/fact-level.ts)

Issuer key IDs whose facts have a defined level.

### [`ASSURANCE_LEVEL_ORDER`](../src/mrtd/assurance.ts)

The levels, weakest first. OIDC4IDA orders `low < substantial < high`.
`none` sits below them all and is never a level a relying
party can ask for — it is what a check that established nothing reads as.

Compare levels through this, or `meetsAssuranceLevel`, never with string
comparison: `"high" < "low"` alphabetically, and a gate written that way
can admit the wrong levels.

### [`ASSURANCE_LEVEL_SUMMARIES`](../src/mrtd/assurance.ts)

What an `assurance_level` actually means, stated so nobody has to infer it.

Each level now spans more than one kind of evidence, and the
wording names the weakest thing a level admits rather than the strongest:
`low` includes a plastic card a forger could print and an estimate a model
made, and a summary that described only the signed-document case would be
the one a person believed.

### [`AssuranceBitName`](../src/mrtd/assurance.ts) (type)

Name of a defined evidence bit.

### [`assuranceBitNames`](../src/mrtd/assurance.ts)

Which named bits are set, in bit order.

### [`assuranceLevel`](../src/mrtd/assurance.ts)

OIDC4IDA `assurance_level` from the bitfield.

A trusted, in-date chip with verified data and a valid signer reaches
`substantial` with either an anti-clone check or a live face match.
Only the issuer can tell whether the chip offered an anti-clone check.
It must require that check when offered.

`high` needs the holder actually bound to the document, and either form of
that binding counts — the issuer-verified one (bits 8, 9) or the
device-attested one (bits 11, 12). That mirrors what bit 6 already does for
the anti-clone check: two forms, both real, and the bitfield says which, so
a relying party that will only accept the stronger one reads the bit rather
than the level.

Bit 5 stays required, and is the one asymmetry. Without it a `high`
credential could rest entirely on ONE device attestation — the anti-clone
check and the holder binding both — so a single compromised device would
carry the whole claim. Server-verified Active Authentication keeps one
independently-verified leg underneath.

This reads the BITS only. The level of a proof is capped by its fact name
first, and `factAssuranceLevel` is what applies that cap — a
relying party deciding whether to accept a proof wants that, not this.

### [`AssuranceLevel`](../src/mrtd/assurance.ts) (type)

Ordered evidence strength for authorization checks.

### [`CITIZEN_FACT_PREFIX`](../src/mrtd/fact-level.ts)

Prefix of a country-specific citizenship fact.

### [`FactAssuranceInput`](../src/mrtd/fact-level.ts) (type)

Fact, issuer and evidence used to determine the effective level.

### [`factAssuranceLevel`](../src/mrtd/fact-level.ts)

Read the level of a verified fact.

| fact                                                  | issuer                 | level                                                   |
| ----------------------------------------------------- | ---------------------- | ------------------------------------------------------- |
| `age`, `document_identity`                            | `ultidem-document`     | from the bits; `none` without them                      |
| `citizen_xx`                                          | `ultidem-document`     | `substantial`                                           |
| `age_low`, `document_identity_low`, `citizenship_low` | `ultidem-document-low` | the bits' level, never above `low`; `none` without bits |
| `age_estimate`                                        | `ultidem-age`          | `low`                                                   |
| anything else                                         | —                      | `none`                                                  |

Missing required assurance bits give no assurance.

### [`hasAssuranceBit`](../src/mrtd/assurance.ts)

Invalid bitfields have no interpretable bits.

### [`hasReservedBits`](../src/mrtd/assurance.ts)

Reserved bits are set: this credential was minted by a newer version.

### [`holderBindingIsAttestedOnly`](../src/mrtd/assurance.ts)

True if any part of a complete holder binding relies on device attestation,
including mixed evidence. False if the issuer verified both checks. Null if
either face matching or liveness is missing from both sources.

### [`meetsAssuranceLevel`](../src/mrtd/assurance.ts)

Whether `level` is at least `minimum`.

`none` never meets anything, including a minimum of `none`: a gate that asks
"is this at least nothing?" is a gate that has forgotten to ask, and the
answer that fails closed is the safe one to give it.

## `@ultidem/sdk/button`

### [`attachSignInHandoff`](../src/button/handoff.ts)

Play the handoff when a click inside `root` follows a link in this tab,
and follow the link once the dark has nearly filled the screen. `root` is a
sign-in link itself or an element holding one; a `transition="none"`
attribute on it turns the handoff off. Returns a function that detaches
it. The decision is taken last, once the click has reached every other
listener, so a page that cancels the click (a client-side router) gets no
cover and no wait.

### [`attachSignInPortal`](../src/button/portal.ts)

Open the portal when a click inside `root` follows a sign-in link in this
tab and `root` (or the link) says `transition="portal"`. Where the portal
does not suit the screen, the link is followed as usual, with the handoff.
Returns a function that detaches it.

### [`createSignInButton`](../src/button/index.ts)

Build the button element. It is not styled until the stylesheet is on the
page (`installSignInButtonStyles()` or `one-signin.css`).

### [`CreateSignInButtonOptions`](../src/button/index.ts) (type)

DOM, navigation and styling options for a new button.

### [`defineSignInButtonElement`](../src/button/index.ts)

Register `<one-signin-button>` (or `name`), once. Attributes: `href`,
`theme`, `shape`, `size`, `text`, `block`, `disabled`; the same values as
the options. With `href` it renders a link; without, a button whose clicks
reach the element's own listeners. It puts the stylesheet on the page the
first time one connects (`nonce` attribute honoured), unless `one-signin.css`
is already loaded and `styles="none"` is set. A link hands off to the
sign-in page unless `transition="none"` is set; with `transition="portal"`
it opens the sign-in page inside this one, from the provider named by the
`issuer` attribute (default `https://oauth.ultidem.com`).

Call it in the browser only; on a server it does nothing.

### [`installSignInButtonStyles`](../src/button/index.ts)

Put the stylesheet in the page as a `<style>`, once. Not needed when the app
already loads `one-signin.css`. Under a Content Security Policy that limits
inline styles, pass the page's style nonce, or load the file instead.

### [`openSignInPortal`](../src/button/portal.ts)

Open the portal from `from` (the button) to `href` (the app's sign-in
route). Returns null, having changed nothing, when the portal does not
suit this screen or one is already open: navigate as usual then.

### [`playSignInHandoff`](../src/button/handoff.ts)

Play the handoff from `from` (the button, or its mark), now. Call it just
before you navigate to the sign-in route yourself, for a `<button>` that
has no `href`. Returns `false`, having changed nothing, when it does not
play: reduced motion, no Web Animations API, or a handoff already showing.

### [`portalSuits`](../src/button/portal.ts)

A screen where the portal makes sense: a fine pointer, and room for a hole
that holds the sign-in without crowding it. Anywhere else the button goes
to the sign-in page itself, with the handoff.

### [`SIGN_IN_BUTTON_CSS`](../src/button/styles.ts)

The standard "Sign in with One" button's stylesheet.

This string is the source of truth. The build writes it out unchanged as
`@ultidem/sdk/button/one-signin.css` (scripts/write-button-css.mjs), the
developer portal serves the same bytes at
https://developer.ultidem.com/sign-in-with-one/one-signin.css, and the
examples carry copies of it. Change it here first.

### [`SIGN_IN_BUTTON_LABELS`](../src/button/index.ts)

The only words the button carries.

### [`SIGN_IN_BUTTON_MARK_CLASS`](../src/button/index.ts)

The class of the ring inside the button.

### [`signInButtonClass`](../src/button/index.ts)

The class list for the button element, e.g. `"one-signin one-signin--dark"`.

### [`signInButtonHtml`](../src/button/index.ts)

The button as an HTML string: an `<a>` to `href`, the route in your app that
starts the OAuth redirect. For server-rendered pages; serve the stylesheet too.

### [`signInButtonLabel`](../src/button/index.ts)

The words for these options. For `icon` this is the accessible name, not visible text.

### [`SignInButtonOptions`](../src/button/index.ts) (type)

Presentation settings shared by button renderers.

### [`SignInButtonShape`](../src/button/index.ts) (type)

Corner style for the button.

### [`SignInButtonSize`](../src/button/index.ts) (type)

Preset height for the button.

### [`SignInButtonText`](../src/button/index.ts) (type)

The words on the button. `icon` is the ring alone, labeled for screen readers.

### [`SignInButtonTheme`](../src/button/index.ts) (type)

Color scheme for the sign-in button.

### [`SignInHandoffOptions`](../src/button/handoff.ts) (type)

Motion and navigation settings for a sign-in handoff.

### [`SignInPortal`](../src/button/portal.ts) (type)

Controls for an open sign-in portal.

### [`SignInPortalOptions`](../src/button/portal.ts) (type)

Provider origin, document and timing for the portal.

## `@ultidem/sdk/button/one-signin.css`

Button stylesheet. Import this file through a bundler that supports CSS.

## `@ultidem/sdk/suite/backends`

### [`bytesToHex`](../src/suite/backends.ts)

Encode bytes as lowercase hexadecimal.

### [`concat`](../src/suite/core.ts)

Join byte arrays in order.

### [`encode`](../src/suite/core.ts)

Serialize suite bytes with their suite and kind tags.

### [`HQC_256_LENGTHS`](../src/suite/hqc256.ts)

Byte lengths of HQC-256 (PQClean api.h).

### [`Hqc256Backend`](../src/suite/hqc256.ts) (type)

An implementation of HQC-256 over the interface of
native/hqc-256/ultidem_hqc256.h. Each call throws on any failure.

### [`mlDsaPublic`](../src/suite/primitives.ts)

Compute the verification key for a signing seed.

### [`mustParse`](../src/suite/core.ts)

Decode a suite value or throw a suite error.

### [`p384ScalarFromBytes`](../src/suite/backends.ts)

A P-384 scalar from 72 uniform bytes (reduced mod n; the bias is below 2^-190).

### [`parse`](../src/suite/core.ts)

`<suite>.<kind>.<base64url>` of an expected suite and kind, to bytes.

### [`purposeBytes`](../src/suite/core.ts)

What a signature is FOR, bound into what is signed, so a signature made for
one purpose never verifies for another. Lowercase words joined by `-` or
`/`, 1 to 64 characters.

### [`randomBytes`](../src/suite/backends.ts)

Generate cryptographically secure random bytes (32 by default).

### [`setHqc256Backend`](../src/suite/hqc256.ts)

Install the HQC-256 implementation every kem-1 operation uses, in place of
the WebAssembly one. The phone sets its native module here, after checking
it against a known-answer vector. Pass `null` to return to the default.

### [`setSuiteAccelerator`](../src/suite/accelerator.ts)

Install trusted primitives for this SDK instance; ones left out stay portable. Pass null to reset.

### [`sha512`](../src/suite/sha512.ts)

SHA-512 of bytes, or of a text's UTF-8 bytes: 64 bytes.

### [`SIG_1P_DOMAIN`](../src/suite/backends.ts)

A copy keeps backend consumers from mutating the verifier's domain separator.

### [`signingInput`](../src/suite/signatures.ts)

What both halves sign:
"ultidem/sig-1" || 0x00 || len(purpose) || purpose || D(message)
(`D` the One digest, 128 bytes: a signature is only as good as the hash
under it) so neither half is a signature over the bare message, and a signature made
for one purpose is not one for another.

The separation lives in this preimage and NOT in ML-DSA's own context
string (FIPS 204), which stays empty. A signer that cannot set a
context can therefore still produce the ML-DSA half: Android's keystore,
a KMS in raw-message mode, a default `openssl pkeyutl -sign`.

### [`startsWithSuite`](../src/suite/signatures.ts)

Check a tagged value's suite prefix before parsing it.

### [`SuiteAccelerator`](../src/suite/accelerator.ts) (type)

Synchronous primitives a host runs in place of the portable ones. Inputs are
borrowed, read-only views. Return fresh bytes. An installed primitive is the
only one used for its operation: what it returns is final, and what it throws
reaches the caller as a failure (a verification or an opening that throws is
refused). ML-DSA uses pure mode with empty context.

### [`utf8`](../src/internal/utf8.ts)

Encode well-formed Unicode text without normalization.

## `@ultidem/sdk/credentials/engine`

### [`BbsEngine`](../src/credentials/engine.ts) (type)

Complete credential engine used for issuance and conformance.

### [`BlindSignInput`](../src/credentials/engine.ts) (type)

Key material, commitment and ordered messages to sign.

### [`BlindVerifyInput`](../src/credentials/engine.ts) (type)

Issued signature, holder opening and signed layout.

### [`BlindVerifyResult`](../src/credentials/engine.ts) (type)

Signature verdict and the resulting pseudonym secret.

### [`getDefaultEngine`](../src/credentials/engine.ts)

Load the configured engine for calls without an explicit backend.

### [`IssuerKeyPair`](../src/credentials/engine.ts) (type)

BBS secret and public keys for a fixture issuer.

### [`loadReferenceEngine`](../src/credentials/engine.ts)

The pure-JS reference engine, loaded once.

### [`NymCommitResult`](../src/credentials/engine.ts) (type)

Blinded commitment and its local opening.

### [`ProofGenInput`](../src/credentials/engine.ts) (type)

Signed credential and disclosure selection for proof generation.

### [`ProofGenResult`](../src/credentials/engine.ts) (type)

Proof and pseudonym bound to the client context.

### [`ProofVerifyInput`](../src/credentials/engine.ts) (type)

Proof, public key, bound context and disclosed messages for one verification.

## `@ultidem/sdk/verify/grammar`

### [`isBareHex`](../src/verify/ledger/index.ts)

Bare lowercase hex of exactly `width` characters.

### [`isLedgerIntegerText`](../src/verify/ledger/encoding.ts)

Check the canonical unsigned decimal representation of a safe integer.

### [`isLedgerIssuedAt`](../src/verify/ledger/index.ts)

Ledger grammar helpers.

### [`isLedgerKid`](../src/verify/ledger/index.ts)

Check the lowercase hexadecimal ledger key identifier.

### [`isSlotNumber`](../src/verify/ledger/index.ts)

Check a two-digit vault slot in the supported range.

### [`isStrictBase64url`](../src/verify/ledger/index.ts)

Base64url without padding whose last character has zero unused bits.
