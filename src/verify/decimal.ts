/** Proto-JSON uint64 as the node's gateway writes it: canonical decimal text, never omitted. */
export function parseUintField(value: unknown): number | null {
  if (typeof value === "string" && /^(0|[1-9][0-9]*)$/u.test(value)) {
    const parsed = Number(value);
    return Number.isSafeInteger(parsed) ? parsed : null;
  }
  return null;
}
