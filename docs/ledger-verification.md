# Verify the public ledger

The ledger is an ordered history of records. Writers group records into batches and commit a digest of each batch to a blockchain. Use `@ultidem/sdk/verify` if you run a mirror, audit a record or rebuild state from that history. Ordinary sign-in integrations can use the [ID token](oidc.md) or [presentation](direct-sign-in.md) guides instead.

Three checks answer different questions.

- A **publisher signature** identifies who signed a snapshot of the feed. A publisher can sign an old or incomplete inventory.
- A **membership proof** connects a record to a batch. Checking the batch against independently authenticated chain state establishes that the chain committed it.
- A **freshness check** compares authenticated block times to your clock. Repeat it before serving data.

## 1. Authenticate the snapshot

The manifest is a signed index. Its root lists pages and names the **head**, the last block covered, by height (block number), hash and time.

1. Configure the expected network. Pin the [public signing key](keys/ledger-manifest.pub) from an SDK release you authenticated independently. Trim its final newline. Never select a key from the mirror or the signature’s key ID (`kid`).
2. Pass the exact bytes of `manifest.json` to `readFeedRoot(bytes, pin)`. It checks `feedVersion: 5`, canonical UTF-8 JSON and the exact allowed fields, including network, head, ordered page references and signature descriptor.
3. Verify the root and every page independently for purpose `manifest`. Only `manifestSignature` is excluded from the signing bytes. The descriptor must use `sig-1` and name `sigKeyId(pin.publicKey)`.

Supply a `FeedFetch` adapter that resolves relative paths under your chosen origin, rejects redirects and stops at the supplied byte limit. Metadata is limited to 1 MiB per file.

Each reference names `pages/<sha256>.json`, using SHA-256 of the canonical unsigned page body. Re-signing preserves the page’s identity. `readFeedPage(bytes, pin, root, kind, index)` checks one position in an authenticated root. Pages hold 1,024 entries except for the last, which holds 1 through 1,024.

## 2. Apply erasures before fetching data

A content identifier (CID) names a file by its bytes. An erasure tells you which CIDs to remove and the block height at which each occurred.

1. Run `readFeedErasures(root, pin, fetch, priorErasures)` first. Pass the last accepted sequence, initially an empty array. Require every prior CID and occurrence height in order, with no duplicate CIDs.
2. Save the sequence. Mark each erased CID permanently unavailable (a tombstone), delete its bytes and suppress future fetches. Commit this separately even if the head is stale, the chain is behind or data retrieval fails.

## 3. Replace the inventory

A chunk is a file of rows listing the records in chain order. Run `readFeedChunks(root, pin, fetch, priorChunks, stage)`. Pass the last accepted chunk descriptors, initially an empty array. The callback receives every row of each verified chunk, including previously seen rows.

Stage a replacement inventory. Commit it with the returned descriptors only on success. Readers throw on malformed or inconsistent input. Discard staged changes on failure and preserve accepted erasures.

- Chunk paths start at `chunks/000000.jsonl`. Each has at most 1,024 rows and 4 MiB, with one LF per canonical line. Only the last chunk can be partial. Its first previously accepted rows must still hash to the old digest, including their LFs.
- Rows advance strictly by height, transaction, message and record through the named height. Match each row to the authenticated record at that position.
- Check blobs at `blobs/<cid>` against both the strict raw CID and the One digest (SHA-512 followed by SHA3-512 of the same bytes), skipping erased CIDs.

## 4. Check the chain and the time

Obtain the head independently from a trusted node or verified header chain. Match network, height, hash and time. Authenticate the successor (the very next block), including parent hash, validator continuity and strictly increasing timestamps at full precision. Reject authenticated headers more than 10 seconds ahead of your clock before saving progress.

`isFeedFresh(head, successorTimeMs, nowMs)` evaluates time only. The authenticated successor must be later than the head and within the inclusive interval from 60 seconds before now to 10 seconds after now. The interval comparison truncates to integer milliseconds. Recheck before serving. The head alone has no age limit. Without an authenticated successor, do not claim liveness.

Try the time check with synthetic timestamps. In production, supply the authenticated head (with a UTC timestamp including milliseconds) and successor time and read the current time from your own clock.

```ts
import { isFeedFresh } from "@ultidem/sdk/verify";

const now = Date.parse("2026-01-01T12:00:00Z");
const head = {
  height: 50,
  time: "2026-01-01T11:59:50.000Z",
  hash: "fc".repeat(32),
};
const successor = now - 5000;
if (!isFeedFresh(head, successor, now)) throw new Error("Stale feed");
if (isFeedFresh(head, successor, now + 60000))
  throw new Error("Expected expiry");
```

## 5. Choose the evidence you trust

Obtain the batch details (authority, sequence, root and record count), transaction hashes and state proofs separately. A trusted Cosmos node’s REST interface (LCD) can supply chain state. The app hash commits to application state. Validators are the nodes whose votes commit blocks.

For offline proof verification, specify `expectedChainId` and the minimum evidence required.

| Proof mode         | Required evidence                                                    | What success establishes                          |
| ------------------ | -------------------------------------------------------------------- | ------------------------------------------------- |
| `consistency-only` | Store proofs under the supplied app hash                             | Internal consistency                              |
| `app-hash`         | Independent `trustedAppHash` at the header height                    | Membership under that root                        |
| `signed-header`    | Signed header and validator set                                      | A quorum of the supplied set committed the header |
| `consensus`        | Signed header, validator set and independent `trustedValidatorsHash` | A quorum of the pinned set committed the header   |

Both hash pins use 64 hex characters. Supplied signed evidence is always checked. Inspect `verdict.trustLevel` after success. A proof does not establish freshness.

For transactions choose one mode.

- `recovery` extracts record envelopes (metadata and payload references) and combines their commitments to reconstruct the batch root.
- `authorship` checks the signature with one `authorityPublicKey`.
- `key-list` checks admission and revocation against nonempty `writerKeys`.

Both key modes require valid `sig-1` public keys. Successful transactions carry `verified.mode`. Handle `invalid-verification-policy` as a configuration error.

## 6. Save progress when replaying records

Replay applies the ledger rules in order to reconstruct state for one handle. The handle identifies the record history to evaluate. A cursor records where to resume.

Use a trusted transactional store. Keep an exclusive writer lock for the handle across all processes. Start a consistent read/write transaction **before** opening the evaluator. Supply a `LedgerPageStore` bound to that transaction. Its `load` returns undefined only for absent keys, `save` deletes on null and `copy` returns independent bytes. Store opaque page keys and values exactly, including checksums. Read your own writes.

Open with `resumeLedgerEvaluator`, passing the handle, network, requireExisting flag and store. Add authenticated candidates in height, transaction, message and record order. If a rule cannot be evaluated, later records may have to wait. Resolve the missing evidence before relying on those records. Await `report` and `flush`, then save the cursor and report in the same transaction.

The store can supply an asynchronous `fetch(cid)`. A synchronous `options.fetch` is required only if the store has no fetch. Unavailable evidence can leave a record or key ring unresolved. A key ring holds encrypted entries and identifies the recipients allowed to open them. Missing or malformed mandatory state and page I/O errors throw `LedgerStorageError`. A checksum detects accidental page damage. The database remains responsible for atomicity, completeness and protection against rollback.

Await every operation, including reads. The evaluator refuses overlapping calls and cannot serialize separate instances. Publish results only after commit. On any exception, roll back, discard the evaluator and reopen in a new transaction. Set `requireExisting` when resuming a saved cursor. If the store has been lost, rebuild from authenticated history. Never treat a completely empty store as a resumed cursor. Rebuild evaluator state and its cursor together. Preserve erasures and tombstones independently.

## Record checks

A valid batch record count is mandatory. Use `parseEnvelopeJson` for raw proto-JSON and `checkRecordEnvelope` for normalized camel-case envelopes. Both reject surplus keys, including inside the payload reference. The ledger evaluator checks the ledger representation separately. Keep batch metadata so you can match a later statement disowning a writer to the original record by its position. The evaluator report does not add it to record verdicts.
