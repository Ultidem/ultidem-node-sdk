/** Send one window message and wait for a correlated, protocol-checked reply. */
export async function exchange<T>(
  request: { type: string; requestId: string },
  accepts: (data: unknown) => data is T,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<T> {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 0 || timeoutMs > 0x7fffffff) {
    throw new RangeError("timeoutMs must be an integer from 0 to 2147483647.");
  }
  signal?.throwIfAborted();
  if (typeof window === "undefined") throw new Error("Extension messaging is only available in the browser.");
  const win = window;
  const { requestId, type } = request;
  return new Promise<T>((resolve, reject) => {
    let timer: number | undefined;
    const settle = (result: { response: T } | { error: unknown }): void => {
      if (timer !== undefined) win.clearTimeout(timer);
      win.removeEventListener("message", onMessage);
      signal?.removeEventListener("abort", onAbort);
      if ("error" in result) reject(result.error);
      else resolve(result.response);
    };
    const onAbort = (): void => settle({ error: signal?.reason });
    const onMessage = ({ source, data }: MessageEvent<unknown>): void => {
      if (source !== win || !data || typeof data !== "object") return;
      // Posting to the same window also delivers our own request.
      if (!("requestId" in data) || data.requestId !== requestId || !("type" in data) || data.type === type) return;
      if (accepts(data)) settle({ response: data });
    };
    try {
      win.addEventListener("message", onMessage);
      signal?.addEventListener("abort", onAbort);
      if (timeoutMs > 0) {
        timer = win.setTimeout(() => settle({
          error: new Error("Identity extension did not respond. Confirm it is installed and unlocked."),
        }), timeoutMs);
      }
      win.postMessage(request, win.location.origin);
    } catch (error) {
      settle({ error });
    }
  });
}
