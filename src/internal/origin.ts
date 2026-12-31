const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * Canonical origin: scheme + host + non-default port, lowercased, no
 * path — the IdP's redirect-URI origin rule. https, or http solely for
 * loopback and `.onion`. `null` when the input has no acceptable origin.
 */
export function canonicalOrigin(input: string): string | null {
  if (typeof input !== "string" || input.length === 0 || input.length > 2048) return null;
  let parsed: URL;
  try {
    parsed = new URL(input);
  } catch {
    return null;
  }
  const acceptable =
    parsed.protocol === "https:" ||
    (parsed.protocol === "http:" &&
      (LOOPBACK_HOSTS.has(parsed.hostname) || parsed.hostname.endsWith(".onion")));
  if (!acceptable || parsed.username || parsed.password) return null;
  const origin = parsed.origin;
  return origin === "null" ? null : origin;
}

/** Require a bare issuer origin before resolving discovery endpoints. */
export function issuerOrigin(input: string): string {
  const origin = canonicalOrigin(input);
  if (!origin || input.replace(/\/+$/u, "") !== origin) throw new Error("Invalid issuer origin");
  return origin;
}
