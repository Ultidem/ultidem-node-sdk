import { utf8 } from "../internal/utf8.js";
import { SIG_1, sigSuiteOf, verifyWithSuite } from "../suite/index.js";

/**
 * Batch authorship: every `MsgSubmitBatch` carries a signature by a key on
 * the batch authority's key-list entry over the canonical batch
 * tuple. The cosmos account that pays for the transaction is transport; this
 * signature is authorship. The keeper verifies it in consensus; this module
 * lets any third party re-verify it from public chain data.
 *
 * The signed bytes are one line of text:
 *
 *   ultidem-batch-auth/v3|<authority_id>|<batch_seq>|<merkle_root>|<record_count>
 *
 * `merkle_root` folds the record commitments every reader derives from the
 * envelopes, so it covers every envelope byte; it is a One digest, 256
 * lowercase hex characters. `record_count` is the number of records, signed
 * because `[a,b,c]` and `[a,b,c,c]` fold to one root: the count is what tells
 * them apart. A zero-record liveness tick has the fixed tick root.
 *
 * The signature is `sig-1` (ML-DSA-87 AND ECDSA P-384, both
 * verified), purpose `batch-auth`, over the line above, written as
 * `sig-1.sig.<base64url>`; the listed key is `sig-1.pub.<base64url>`. The
 * cross-language cases are in `tests/vectors/node/sig1-batch-auth.json`. A key or signature of any other suite (`sig-1p`,
 * a P-256 key, an ES256 `r||s`) is refused before any cryptography runs.
 */

/** The domain prefix of the signed tuple preimage. */
export const BATCH_AUTH_DOMAIN = "ultidem-batch-auth/v3";

/** The canonical batch tuple the authority signs. */
export interface BatchAuthTuple {
  authorityId: string;
  batchSeq: number;
  /** The batch Merkle root: a One digest, 256 lowercase hex. */
  merkleRoot: string;
  /** The number of records in the batch; 0 for a liveness tick. */
  recordCount: number;
}

/**
 * The signed preimage:
 * `ultidem-batch-auth/v3|<authority_id>|<batch_seq>|<merkle_root>|<record_count>`
 * with `batch_seq` and `record_count` in decimal and no padding.
 */
export function buildBatchAuthPreimage(tuple: BatchAuthTuple): string {
  return [
    BATCH_AUTH_DOMAIN,
    tuple.authorityId,
    String(tuple.batchSeq),
    tuple.merkleRoot,
    String(tuple.recordCount)
  ].join("|");
}

/** The sig-1 purpose of a batch authorship signature. */
export const BATCH_AUTH_PURPOSE = "batch-auth";

/**
 * Verify a batch authorship signature (`sig-1.sig.…`) under a `sig-1` key
 * from the authority's key-list entry (`checkKeyListAdmission` returns it).
 * False, never a throw, for a key or signature of another suite, malformed
 * text, a signature over a different tuple or for another purpose.
 */
export function verifyBatchAuthorship(tuple: BatchAuthTuple, signature: string, publicKey: string): boolean {
  if (sigSuiteOf(publicKey) !== SIG_1) {
    return false;
  }
  try {
    return verifyWithSuite(
      publicKey,
      BATCH_AUTH_PURPOSE,
      utf8(buildBatchAuthPreimage(tuple)),
      signature
    ).ok;
  } catch {
    return false;
  }
}
