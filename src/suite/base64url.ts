const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const values = new Int8Array(128).fill(-1);
for (let i = 0; i < alphabet.length; i++) values[alphabet.charCodeAt(i)] = i;

/** Encode bytes as unpadded base64url. */
export function toBase64Url(bytes: Uint8Array): string {
  const chunks: string[] = [];
  let block = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    block += alphabet[n >>> 18]! + alphabet[(n >>> 12) & 63]! + alphabet[(n >>> 6) & 63]! + alphabet[n & 63]!;
    if (block.length === 4096) {
      chunks.push(block);
      block = "";
    }
  }
  if (i < bytes.length) {
    const n = (bytes[i]! << 8) | (bytes[i + 1] ?? 0);
    block += alphabet[n >>> 10]! + alphabet[(n >>> 4) & 63]!;
    if (i + 1 < bytes.length) block += alphabet[(n & 15) << 2];
  }
  return chunks.length ? chunks.concat(block).join("") : block;
}

/** Canonical unpadded base64url. Check spare bits without re-encoding. */
export function fromBase64Url(text: string): Uint8Array | null {
  if (typeof text !== "string" || text.length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor(text.length * 3 / 4));
  let acc = 0, bits = 0, at = 0;
  for (let i = 0; i < text.length; i++) {
    const value = values[text.charCodeAt(i)] ?? -1;
    if (value < 0) return null;
    acc = (acc << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[at++] = acc >>> bits;
    }
  }
  return (acc & ((1 << bits) - 1)) === 0 ? out : null;
}
