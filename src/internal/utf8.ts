/** Encode text as UTF-8 bytes. */
const encoder = new TextEncoder();

// TextEncoder silently replaces unpaired surrogates with U+FFFD.
/** Check for a string without unpaired UTF-16 surrogates. */
export function isUnicodeText(value: unknown): value is string {
  return typeof value === "string" && !/[\ud800-\udfff]/u.test(value);
}

/** Reject unpaired surrogates before encoding signed text. */
export function checkedText(value: string): string {
  if (!isUnicodeText(value)) throw new TypeError("Unpaired surrogate");
  return value;
}

/** Encode well-formed Unicode text without normalization. */
export function utf8(value: string): Uint8Array {
  return encoder.encode(checkedText(value));
}
