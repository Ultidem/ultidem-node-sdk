/** Status, byte stream and optional response headers. */
export interface JsonResponse {
  status: number;
  body: ReadableStream<Uint8Array> | null;
  headers?: { get(name: string): string | null };
}

/** Injectable transport for bounded JSON reads. */
export type JsonFetch = (url: string, init?: RequestInit) => Promise<JsonResponse>;

/** Return the milliseconds left in a shared timeout budget. */
export function deadline(timeoutMs: number): () => number {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2147483647) {
    throw new RangeError("Invalid timeoutMs");
  }
  const end = performance.now() + timeoutMs;
  return () => {
    const left = Math.ceil(end - performance.now());
    if (left <= 0) throw new Error("Operation timed out");
    return left;
  };
}

/** Stop waiting even if an injected transport ignores cancellation. */
export async function waitFor<T>(work: Promise<T>, signal?: AbortSignal | undefined): Promise<T> {
  if (!signal) return work;
  if (signal.aborted) {
    void work.catch(() => {});
    throw signal.reason;
  }
  let abort!: () => void;
  const cancelled = new Promise<never>((_, reject) => {
    abort = () => reject(signal.reason);
    signal.addEventListener("abort", abort, { once: true });
  });
  try {
    return await Promise.race([work, cancelled]);
  } finally {
    signal.removeEventListener("abort", abort);
  }
}

interface ReadOptions {
  fetch: JsonFetch;
  timeoutMs: number;
  maxBytes: number;
  signal?: AbortSignal | undefined;
  authorization?: string;
  lcd?: boolean;
}

/** Read a bounded JSON response within the operation deadline. */
export async function readJson(url: string, options: ReadOptions): Promise<{
  status: 200 | 404;
  payload: unknown;
  headers?: JsonResponse["headers"];
}> {
  const remaining = deadline(options.timeoutMs);
  const { maxBytes, authorization } = options;
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) throw new RangeError("Invalid byte limit");
  const controller = new AbortController();
  const { signal } = controller;
  const abort = () => controller.abort(options.signal?.reason);
  options.signal?.throwIfAborted();
  options.signal?.addEventListener("abort", abort, { once: true });
  const timer = setTimeout(() => controller.abort(), options.timeoutMs);
  async function read() {
    const { status, body, headers } = await options.fetch(url, {
      signal, redirect: "error", credentials: "omit",
      headers: { accept: "application/json", ...(authorization ? { authorization } : {}) },
    });
    if (signal.aborted || status !== 200) {
      void body?.cancel().catch(() => {});
      signal.throwIfAborted();
      if (options.lcd && status === 404) return { status: 404 as const, payload: null };
      throw new Error(`HTTP ${status}`);
    }
    if (!body) throw new Error("Missing JSON body");
    const reader = body.getReader();
    const cancel = () => { void reader.cancel().catch(() => {}); };
    signal.addEventListener("abort", cancel, { once: true });
    try {
      const decoder = new TextDecoder("utf-8", { fatal: true });
      let size = 0;
      let text = "";
      for (;;) {
        const chunk = await reader.read();
        signal.throwIfAborted();
        remaining();
        if (chunk.done) break;
        size += chunk.value.byteLength;
        if (size > maxBytes) throw new Error("JSON byte limit exceeded");
        text += decoder.decode(chunk.value, { stream: true });
      }
      const payload: unknown = JSON.parse(text + decoder.decode());
      remaining();
      // LCD callers classify malformed replies separately from transport failures.
      if (!options.lcd && (typeof payload !== "object" || !payload || Array.isArray(payload))) {
        throw new Error("Expected a JSON object");
      }
      return { status: 200 as const, payload, headers };
    } catch (error) {
      cancel();
      throw error;
    } finally {
      signal.removeEventListener("abort", cancel);
      reader.releaseLock();
    }
  }
  try {
    return await waitFor(read(), signal);
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", abort);
  }
}
