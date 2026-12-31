/**
 * A count-aware inclusion proof: one entry per level from the leaf up, the
 * sibling digest (256 lowercase hex), or `null` where the node is the last of
 * an odd level and is paired with itself. Directions are not carried: they
 * follow from the record's index (see `verifyInclusion`).
 */
export type InclusionProof = readonly (string | null)[];

/** One broadcast batch. Natural key: (authorityId, batchSeq). */
export interface ExportedBatch {
  /** Operator/batch authority owning `batchSeq`; may span member authorities. */
  authorityId: string;
  batchSeq: number;
  /** The batch Merkle root: a One digest, 256 lowercase hex characters. */
  merkleRoot: string;
  /** On-chain tx pointer. The BATCH carries the tx, not the member anchors. */
  txHash: string | null;
  txHeight: number | null;
  /** The number of records in the batch (0 for a liveness tick); signed with the root. */
  recordCount: number;
}

/** The block named by a publisher. Authenticate it independently. */
export interface FeedHead { height: number; time: string; hash: string }

/** Content address of a canonical unsigned page. */
export interface FeedReference { path: string; sha256: string }

/** Exact file digest and row count. */
export interface FeedChunk { path: string; count: number; digest: string }

/** Permanent suppression of an explicitly erased profile. */
export interface FeedErasure { cid: string; fromHeight: number }

/** Physical position and payload reference in one JSONL line. */
export interface FeedRow {
  blockHeight: number;
  blockTime: string;
  locator: { tx: number; msg: number; rec: number };
  cid: string;
  digest: string;
}

interface SignedMetadata {
  feedVersion: 5;
  network: string;
  manifestSignature: { alg: "sig-1"; kid: string; sig: string };
}

/** Signed v5 directory. Empty directories have no references. */
export interface FeedRoot extends SignedMetadata {
  head: FeedHead;
  chunkPages: FeedReference[];
  erasurePages: FeedReference[];
}

/** Independently signed page at a zero-based directory position. */
export type FeedPage = SignedMetadata & { index: number } & (
  | { kind: "chunks"; entries: FeedChunk[] }
  | { kind: "erasures"; entries: FeedErasure[] }
);
