import { fromBase64Url } from "../../credentials/encoding.js";
import { isKemWrap } from "../../suite/index.js";
import { parseCanonicalJson, strictCidOf } from "./encoding.js";
import { exact } from "./statements.js";
import {
  encryptionKeyDigest, isBareHex, isWellFormedKemPublicKey, ledgerDigest,
  type KeyRingVerdict, type LedgerWorkCounts,
} from "./index.js";

/** Check block size and content identifier. */
export function validBlock(bytes: Uint8Array | undefined, cid: string): bytes is Uint8Array {
  return !!bytes && bytes.length <= 1048576 && strictCidOf(bytes) === cid;
}

/** Check both the block identifier and the ledger digest. */
export function matches(bytes: Uint8Array | undefined, cid: string, digest: string, work?: LedgerWorkCounts): bytes is Uint8Array {
  return validBlock(bytes, cid) && matchesDigest(bytes, digest, work);
}

/** Check the One digest and count the hash when requested. */
export function matchesDigest(bytes: Uint8Array, digest: string, work?: LedgerWorkCounts): boolean {
  if (work) work.hashes++;
  return ledgerDigest(bytes) === digest;
}

/** Validate a key ring against the expected recipients. */
export function inspectRing(bytes: Uint8Array, expected: readonly string[], work?: LedgerWorkCounts): KeyRingVerdict {
  if (work) work.ringOpens++;
  const parsed = parseCanonicalJson(bytes);
  if (!parsed.ok || !exact(parsed.value, "v header entries")) return "KEYRING_MALFORMED";
  const { v, header, entries } = parsed.value;
  if (v !== 2 || !Array.isArray(header) || !Array.isArray(entries) || entries.length !== 32) return "KEYRING_MALFORMED";
  let previous = "";
  for (const entry of entries) {
    if (!exact(entry, "id iv ct") || typeof entry.id !== "string" || !isBareHex(entry.id, 32) ||
        entry.id <= previous || typeof entry.iv !== "string" || fromBase64Url(entry.iv)?.length !== 12 ||
        typeof entry.ct !== "string" || fromBase64Url(entry.ct)?.length !== 528) return "KEYRING_MALFORMED";
    previous = entry.id;
  }
  previous = "";
  const recipients = new Set<string>();
  for (const item of header) {
    if (!exact(item, "recipient wrap") || typeof item.recipient !== "string" || item.recipient <= previous ||
        !isWellFormedKemPublicKey(item.recipient) || typeof item.wrap !== "string" || !isKemWrap(item.wrap, 32)) {
      return "KEYRING_MALFORMED";
    }
    previous = item.recipient;
    if (work) work.hashes++;
    recipients.add(encryptionKeyDigest(item.recipient));
  }
  return header.length === expected.length && expected.every(d => recipients.delete(d)) ? "VALID" : "RECIPIENTS_MISMATCH";
}
