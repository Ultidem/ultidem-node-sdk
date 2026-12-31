import { utf8 } from "../internal/utf8.js";
import {
  verifySignedHeader,
  parseRfc3339,
  type SignedHeaderJson,
  type ValidatorJson
} from "./cometbft.js";
import { isDigestHex } from "../suite/hash.js";
import { bytesEqual } from "../internal/bytes.js";
import { APP_HASH_HEIGHT_OFFSET, computeAppHash } from "./ics23.js";
import { checkBatchDigests } from "./anchor-query.js";
import { fail, ok, type VerifyFailure } from "./reasons.js";
import type { ExportedBatch } from "./types.js";

/** The `x/anchor` module store name, as it appears in the multistore. */
export const ANCHOR_STORE_NAME = "anchor";

/** Store key prefix for an individual batch (`BatchKeyPrefix`). */
const BATCH_KEY_PREFIX = 0x01;
/** Separator ending the authority component of a batch store key. */
const TUPLE_SEPARATOR = "|";

/**
 * Rebuild the `x/anchor` store key for a batch:
 * `0x01 || authorityId || "|" || bigEndianUint64(seq)`.
 *
 * Recomputing rather than trusting the bundle's `key` is the point — a proof is
 * only about the key it is *for*, so the key must be derived from the batch the
 * caller cares about.
 */
export function batchStoreKey(authorityId: string, batchSeq: number): Uint8Array {
  const text = utf8(`${authorityId}${TUPLE_SEPARATOR}`);
  const out = new Uint8Array(1 + text.length + 8);
  out[0] = BATCH_KEY_PREFIX;
  out.set(text, 1);
  const view = new DataView(out.buffer, out.byteOffset + 1 + text.length, 8);
  view.setBigUint64(0, BigInt(batchSeq), false); // big-endian
  return out;
}

/** The header fields a bundle carries, enough to root a proof. */
export interface BundleHeader {
  /** MUST equal the proof's query height + 1 (see APP_HASH_HEIGHT_OFFSET). */
  height: number;
  chainId: string;
  /** Uppercase hex, as CometBFT reports it. */
  appHash: string;
  time?: string;
}

/** A separately obtained state proof for one batch. */
export interface BatchProofBundle {
  authorityId: string;
  batchSeq: number;
  /** Height the ABCI query executed at. */
  queryHeight: number;
  /** base64 store key. */
  key: string;
  /** base64 serialized `ultidem.anchor.v1.Batch`. */
  value: string;
  /** base64 `ics23:iavl` CommitmentProof. */
  iavlProof: string;
  /** base64 `ics23:simple` CommitmentProof. */
  simpleProof: string;
  header: BundleHeader;
  /**
   * The full signed header, so the app hash above can be checked against a
   * validator signature rather than taken on faith. A bundle without one
   * reaches no more than `self-asserted-header` or `trusted-app-hash`.
   */
  signedHeader?: SignedHeaderJson;
  /** The validator set at `header.height`, hashed into `validators_hash`. */
  validators?: ValidatorJson[];
}

/** The `Batch` message decoded from proven store bytes. */
export interface ProvenBatch {
  authorityId: string;
  batchSeq: number;
  merkleRoot: string;
  /** The number of records in the batch; 0 for a liveness tick. */
  recordCount: number;
  blockHeight: number;
  authorityKid: string;
  /** The `sig-1.sig.…` authorship text, or "" when absent. */
  authoritySig: string;
}

type BatchField = { name: keyof ProvenBatch; type: "string" | "uint" | "int" };

/**
 * `ultidem.anchor.v1.Batch`, field by number (`anchor.proto`). Any other
 * number is not a field of this ledger's batch.
 */
const BATCH_FIELDS: ReadonlyMap<number, BatchField> = new Map([
  [1, { name: "authorityId", type: "string" }],
  [2, { name: "batchSeq", type: "uint" }],
  [3, { name: "merkleRoot", type: "string" }],
  [4, { name: "recordCount", type: "uint" }],
  [5, { name: "blockHeight", type: "int" }],
  [6, { name: "authorityKid", type: "string" }],
  [7, { name: "authoritySig", type: "string" }]
] as const);

/**
 * A minimal varint at `pos`: at most ten bytes, no trailing zero byte (a
 * longer spelling of a shorter number), as a bigint.
 */
function readVarint(buf: Uint8Array, pos: number): [bigint, number] {
  let result = 0n;
  for (let i = 0; i < 10; i++) {
    if (pos + i >= buf.length) throw new Error("batch: truncated varint");
    const byte = buf[pos + i] as number;
    result |= BigInt(byte & 0x7f) << BigInt(7 * i);
    if ((byte & 0x80) === 0) {
      if (byte === 0 && i > 0) throw new Error("batch: non-minimal varint");
      if (result >= 1n << 64n) throw new Error("batch: varint overflow");
      return [result, pos + i + 1];
    }
  }
  throw new Error("batch: varint overflow");
}

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * Decode `ultidem.anchor.v1.Batch` from the proven store value, canonically.
 *
 * Decoding matters as much as the proof: a proof establishes that *these bytes*
 * are in state, and only reading them tells you they are the batch you meant.
 * There is one encoding of a batch, the one the chain writes, and anything
 * else is refused (throws): a field number that is not one of the seven (the
 * numbers of an older layout included), a field of the wrong wire type, a
 * field out of ascending order or repeated, a field present with its default
 * value (proto3 omits those), a non-minimal varint, truncated bytes, a number
 * above 2^53 - 1, a negative height, and text that is not UTF-8 or carries
 * NUL.
 */
export function decodeBatchValue(bytes: Uint8Array): ProvenBatch {
  const out: ProvenBatch = {
    authorityId: "",
    batchSeq: 0,
    merkleRoot: "",
    recordCount: 0,
    blockHeight: 0,
    authorityKid: "",
    authoritySig: ""
  };
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let pos = 0;
  let last = 0;
  while (pos < bytes.length) {
    const [tag, afterTag] = readVarint(bytes, pos);
    pos = afterTag;
    if (tag > 0xffffffffn) throw new Error("batch: tag out of range");
    const fieldNo = Number(tag >> 3n);
    const wire = Number(tag & 7n);
    const field = BATCH_FIELDS.get(fieldNo);
    if (field === undefined) throw new Error(`batch: unknown field ${fieldNo}`);
    if (fieldNo <= last) throw new Error(`batch: field ${fieldNo} repeated or out of order`);
    last = fieldNo;
    if (field.type === "string") {
      if (wire !== 2) throw new Error(`batch: field ${fieldNo} has wire type ${wire}`);
      const [len, afterLen] = readVarint(bytes, pos);
      pos = afterLen;
      if (len === 0n) throw new Error(`batch: field ${fieldNo} carries its default`);
      if (len > BigInt(bytes.length - pos)) throw new Error("batch: truncated bytes");
      const text = decoder.decode(bytes.subarray(pos, pos + Number(len)));
      if (text.includes("\0")) throw new Error(`batch: field ${fieldNo} carries NUL`);
      pos += Number(len);
      (out as unknown as Record<string, unknown>)[field.name] = text;
    } else {
      if (wire !== 0) throw new Error(`batch: field ${fieldNo} has wire type ${wire}`);
      const [raw, afterValue] = readVarint(bytes, pos);
      pos = afterValue;
      if (raw === 0n) throw new Error(`batch: field ${fieldNo} carries its default`);
      // int64 is two's complement over 64 bits: a set top bit is negative.
      if (field.type === "int" && raw >= 1n << 63n) throw new Error(`batch: field ${fieldNo} is negative`);
      if (raw > MAX_SAFE) throw new Error(`batch: field ${fieldNo} is above 2^53 - 1`);
      (out as unknown as Record<string, unknown>)[field.name] = Number(raw);
    }
  }
  return out;
}

function b64(value: string): Uint8Array {
  if (typeof value !== "string" || value.length % 4 || !/^[A-Za-z0-9+/]+={0,2}$/u.test(value)) {
    throw new Error("invalid base64");
  }
  const bytes = Buffer.from(value, "base64");
  if (bytes.toString("base64") !== value) throw new Error("noncanonical base64");
  return bytes;
}

/** Minimum evidence required for a proof on an independently selected chain. */
export type VerifyBatchProofOptions = { expectedChainId: string } & (
  | { mode: "consensus"; trustedValidatorsHash: string; trustedAppHash?: never }
  | { mode: "app-hash"; trustedAppHash: string; trustedValidatorsHash?: never }
  | { mode: "signed-header" | "consistency-only"; trustedAppHash?: never; trustedValidatorsHash?: never }
);

function validPolicy(options: VerifyBatchProofOptions): boolean {
  if (!options || typeof options !== "object" || typeof options.expectedChainId !== "string" || !options.expectedChainId.trim() ||
      "requireSignedHeader" in options) return false;
  const hash = (value: unknown): boolean => typeof value === "string" && /^[0-9a-f]{64}$/iu.test(value);
  switch (options.mode) {
    case "consensus": return hash(options.trustedValidatorsHash) && !("trustedAppHash" in options);
    case "app-hash": return hash(options.trustedAppHash) && !("trustedValidatorsHash" in options);
    case "signed-header":
    case "consistency-only": return !("trustedAppHash" in options || "trustedValidatorsHash" in options);
    default: return false;
  }
}

/**
 * A supplied header alone establishes internal consistency. An independent
 * app hash authenticates membership under that root. A signed header needs
 * over two thirds of validator voting power. Consensus verification also
 * checks the independently pinned validator set hash. Check freshness separately.
 */
export type ProofTrustLevel =
  | "self-asserted-header"
  | "trusted-app-hash"
  | "signed-header"
  | "consensus-verified";

/** Evidence and exact decimal voting power when a signed header was verified. */
export interface BatchProofVerdict {
  trustLevel: ProofTrustLevel;
  provenBatch: ProvenBatch;
  appHash: string;
  /** Present when a signed header was verified. */
  signedPower?: string;
  totalPower?: string;
}

/**
 * Verify a batch against a separately supplied state proof. Fully offline.
 *
 * Invalid modes and pins return `invalid-verification-policy`.
 * Checks, in order — each one closes a way a bundle could otherwise lie:
 *  0. the expected batch's `merkleRoot` is a One digest (`batch-digest-invalid`; every
 *     later failure is `chain-anchor-mismatch`, or `chain-sender-mismatch`
 *     for a validator set that is not the pinned one);
 *  1. the bundle is about the batch asked about (tuple match);
 *  2. the header belongs to the expected chain;
 *  3. the header sits at `queryHeight + 1` — the offset a proof roots to;
 *  4. the ICS23 proof folds, under a key **recomputed** from the tuple, to an
 *     app hash matching the header (or the caller's trusted value);
 *  5. the proven bytes decode to a batch with the same tuple;
 *  6. the proven `merkle_root` and `record_count` equal the expected batch's — the
 *     claim that matters — and a record-less batch has the tick root.
 */
export function verifyBatchProof(
  batch: ExportedBatch,
  bundle: BatchProofBundle,
  options: VerifyBatchProofOptions
): (VerifyFailure & { verdict?: never }) | { ok: true; verdict: BatchProofVerdict } {
  options = { ...options };
  if (!validPolicy(options)) return fail("invalid-verification-policy");
  if (!isDigestHex(batch?.merkleRoot)) {
    return fail("batch-digest-invalid", { why: "merkleRoot is not a One digest (256 lowercase hex)" });
  }
  if (!bundle || !bundle.header || typeof bundle.authorityId !== "string" ||
      !Number.isSafeInteger(bundle.batchSeq) || bundle.batchSeq < 0 ||
      !Number.isSafeInteger(bundle.queryHeight) || bundle.queryHeight < 1 ||
      !Number.isSafeInteger(bundle.header.height) || typeof bundle.header.chainId !== "string" ||
      typeof bundle.header.appHash !== "string" || !/^[0-9a-f]{64}$/iu.test(bundle.header.appHash)) {
    return fail("chain-anchor-mismatch", { why: "invalid proof bundle" });
  }
  if (
    bundle.authorityId !== batch.authorityId ||
    bundle.batchSeq !== batch.batchSeq
  ) {
    return fail("chain-anchor-mismatch", {
      why: "proof bundle is about a different batch",
      bundle: { authorityId: bundle.authorityId, batchSeq: bundle.batchSeq },
      batch: { authorityId: batch.authorityId, batchSeq: batch.batchSeq }
    });
  }
  if (bundle.header.chainId !== options.expectedChainId) {
    return fail("chain-anchor-mismatch", {
      why: "proof is from a different chain",
      expectedChainId: options.expectedChainId,
      actualChainId: bundle.header.chainId
    });
  }
  if (bundle.header.height !== bundle.queryHeight + APP_HASH_HEIGHT_OFFSET) {
    return fail("chain-anchor-mismatch", {
      why: "header height is not queryHeight + 1, so it cannot carry this proof's app hash",
      queryHeight: bundle.queryHeight,
      headerHeight: bundle.header.height
    });
  }

  let value: Uint8Array;
  let appHash: Uint8Array;
  let summary: ReturnType<typeof parseRfc3339> | undefined;
  try {
    if (bundle.header.time !== undefined) summary = parseRfc3339(bundle.header.time);
    const key = batchStoreKey(bundle.authorityId, bundle.batchSeq);
    if (!bytesEqual(key, b64(bundle.key))) {
      return fail("chain-anchor-mismatch", { why: "bundle key does not match the key derived from the batch" });
    }
    value = b64(bundle.value);
    appHash = computeAppHash({
      iavlProof: b64(bundle.iavlProof),
      simpleProof: b64(bundle.simpleProof),
      key,
      value,
      storeName: ANCHOR_STORE_NAME
    });
  } catch (error) {
    return fail("chain-anchor-mismatch", {
      why: "state proof did not fold",
      error: (error as Error).message
    });
  }

  const appHashHex = Buffer.from(appHash).toString("hex").toUpperCase();
  const expectedAppHash = (options.trustedAppHash ?? bundle.header.appHash).toUpperCase();
  if (appHashHex !== expectedAppHash || appHashHex !== bundle.header.appHash.toUpperCase()) {
    return fail("chain-anchor-mismatch", {
      why: "proof folds to a different app hash than the header",
      computed: appHashHex,
      expected: expectedAppHash
    });
  }

  let proven: ProvenBatch;
  try {
    proven = decodeBatchValue(value);
  } catch (error) {
    return fail("chain-anchor-mismatch", {
      why: "proven bytes are not a decodable Batch",
      error: (error as Error).message
    });
  }

  if (
    proven.authorityId !== batch.authorityId ||
    proven.batchSeq !== batch.batchSeq
  ) {
    return fail("chain-anchor-mismatch", {
      why: "proven batch is a different batch than the one asked about",
      proven
    });
  }
  if (proven.merkleRoot !== batch.merkleRoot) {
    return fail("chain-anchor-mismatch", {
      why: "proven merkle root differs from the expected batch's",
      provenMerkleRoot: proven.merkleRoot,
      feedMerkleRoot: batch.merkleRoot
    });
  }

  if (proven.recordCount !== batch.recordCount) {
    return fail("chain-anchor-mismatch", {
      why: "proven record count differs from the expected batch's",
      provenRecordCount: proven.recordCount,
      feedRecordCount: batch.recordCount
    });
  }
  const shape = checkBatchDigests(proven.merkleRoot, proven.recordCount);
  if (shape !== null) {
    return shape;
  }

  return checkHeaderTrust(bundle, options, proven, appHashHex, summary);
}

function checkHeaderTrust(
  bundle: BatchProofBundle,
  options: VerifyBatchProofOptions,
  proven: ProvenBatch,
  appHashHex: string,
  summary: ReturnType<typeof parseRfc3339> | undefined,
): ReturnType<typeof verifyBatchProof> {
  const signedHeader = bundle.signedHeader;
  if (signedHeader === undefined && bundle.validators === undefined) {
    if (options.mode === "signed-header" || options.mode === "consensus") {
      return fail("chain-anchor-mismatch", {
        why: "bundle carries no signed header for the requested mode"
      });
    }
    return {
      ...ok(),
      verdict: {
        trustLevel: options.trustedAppHash ? "trusted-app-hash" : "self-asserted-header",
        provenBatch: proven,
        appHash: appHashHex
      }
    };
  }

  if (!signedHeader || !bundle.validators) {
    return fail("chain-anchor-mismatch", { why: "incomplete signed header evidence" });
  }
  const headerVerdict = verifySignedHeader(signedHeader, bundle.validators);
  if (!headerVerdict.ok) {
    return fail("chain-anchor-mismatch", {
      why: "signed header did not verify against its validator set",
      reason: headerVerdict.reason,
      signedPower: headerVerdict.signedPower,
      totalPower: headerVerdict.totalPower
    });
  }

  // The signed header must be the SAME header the proof was checked against —
  // otherwise a valid signature over an unrelated block would launder a forged
  // app hash.
  if ((signedHeader.header.app_hash ?? "").toUpperCase() !== appHashHex) {
    return fail("chain-anchor-mismatch", {
      why: "signed header commits to a different app hash than the proof folds to",
      signedHeaderAppHash: signedHeader.header.app_hash ?? null,
      proofAppHash: appHashHex
    });
  }
  if (signedHeader.header.height !== String(bundle.header.height)) {
    return fail("chain-anchor-mismatch", {
      why: "signed header is at a different height than the bundle claims",
      signedHeaderHeight: signedHeader.header.height,
      bundleHeight: bundle.header.height
    });
  }
  if (summary) {
    const signed = parseRfc3339(signedHeader.header.time);
    if (summary.seconds !== signed.seconds || summary.nanos !== signed.nanos) {
      return fail("chain-anchor-mismatch", { why: "signed header time differs from the bundle" });
    }
  }
  if (signedHeader.header.chain_id !== options.expectedChainId) {
    return fail("chain-anchor-mismatch", {
      why: "signed header is from a different chain",
      expectedChainId: options.expectedChainId,
      actualChainId: signedHeader.header.chain_id
    });
  }

  // A verified signature proves *a* validator set committed this header. Which
  // set is only established by pinning it — without that, an attacker running
  // their own chain under the same chain-id would also verify.
  let trustLevel: ProofTrustLevel = options.mode === "app-hash" ? "trusted-app-hash" : "signed-header";
  if (options.mode === "consensus") {
    const actual = (signedHeader.header.validators_hash ?? "").toUpperCase();
    if (actual !== options.trustedValidatorsHash.toUpperCase()) {
      return fail("chain-sender-mismatch", {
        why: "validator set does not match the pinned set",
        expected: options.trustedValidatorsHash.toUpperCase(),
        actual
      });
    }
    trustLevel = "consensus-verified";
  }

  return {
    ...ok(),
    verdict: {
      trustLevel,
      provenBatch: proven,
      appHash: appHashHex,
      signedPower: headerVerdict.signedPower,
      totalPower: headerVerdict.totalPower
    }
  };
}
