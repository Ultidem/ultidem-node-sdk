import { afterEach, beforeEach, describe, expect, expectTypeOf, it, vi } from "vitest";
import {
  createRequestId,
  isExtensionResponse,
  type ExtensionResponse,
  requestExtension,
} from "../src/extension/index.js";

/**
 * Minimal window double reproducing the browser behavior the bridge relies
 * on: postMessage to the same window ECHOES the message back to "message"
 * listeners on that window (source === window), asynchronously.
 */
type Listener = (event: { source: unknown; data: unknown }) => void;

class FakeWindow {
  public location = { origin: "http://localhost:3000" };
  public listeners: Listener[] = [];

  public addEventListener(_type: string, fn: Listener): void {
    this.listeners.push(fn);
  }

  public removeEventListener(_type: string, fn: Listener): void {
    this.listeners = this.listeners.filter((l) => l !== fn);
  }

  public postMessage(data: unknown, _origin: string): void {
    // Structured-clone approximation + async delivery, like the real thing.
    this.deliver(structuredClone(data));
  }

  public deliver(data: unknown): void {
    queueMicrotask(() => {
      for (const fn of [...this.listeners]) {
        fn({ source: this, data });
      }
    });
  }

  public setTimeout(fn: () => void, ms: number): number {
    return setTimeout(fn, ms) as unknown as number;
  }

  public clearTimeout(id: number): void {
    clearTimeout(id);
  }
}

let fake: FakeWindow;

beforeEach(() => {
  vi.useFakeTimers();
  fake = new FakeWindow();
  (globalThis as { window?: unknown }).window = fake;
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  delete (globalThis as { window?: unknown }).window;
});

describe("requestExtension", () => {
  it("ignores the request's own echo and resolves with the real response", async () => {
    const requestId = createRequestId();
    const pending = requestExtension({
      request: {
        type: "ULTIDEM_EXTENSION_GET_INFO",
        requestId,
        payload: {},
      },
    });

    // The postMessage echo (same type + requestId) arrives first — it must
    // NOT settle the promise. Then the actual response arrives.
    fake.deliver({
      type: "ULTIDEM_EXTENSION_INFO",
      requestId,
      payload: { name: "Ultidem", version: "0.2.0", manifestVersion: 3 },
    });

    const response = await pending;
    expectTypeOf(response.type).toEqualTypeOf<"ULTIDEM_EXTENSION_INFO" | "ULTIDEM_ERROR">();
    expect(response.type).toBe("ULTIDEM_EXTENSION_INFO");
    expect(fake.listeners).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("times out when only the echo ever arrives", async () => {
    const pending = requestExtension({
      request: {
        type: "ULTIDEM_EXTENSION_GET_INFO",
        requestId: createRequestId(),
        payload: {},
      },
      timeoutMs: 50,
    });

    const failed = expect(pending).rejects.toThrow(/did not respond/);
    // Deliver the queued echo before firing the deadline.
    await vi.advanceTimersByTimeAsync(50);
    await failed;
    expect(fake.listeners).toHaveLength(0);
  });

  it("ignores responses for other requestIds", async () => {
    const requestId = createRequestId();
    const pending = requestExtension({
      request: {
        type: "ULTIDEM_EXTENSION_GET_INFO",
        requestId,
        payload: {},
      },
    });

    fake.deliver({
      type: "ULTIDEM_EXTENSION_INFO",
      requestId: createRequestId(),
      payload: info,
    });
    fake.deliver({
      type: "ULTIDEM_ERROR",
      requestId,
      payload: { code: "X", message: "boom" },
    });

    const response = await pending;
    expect(response.type).toBe("ULTIDEM_ERROR");
  });

  const request = { type: "ULTIDEM_EXTENSION_GET_INFO", requestId: "a", payload: {} } as const;
  const info = { name: "One", version: "1", manifestVersion: 3 };

  it("rejects non-public requests before posting", async () => {
    const post = vi.spyOn(fake, "postMessage").mockImplementation(() => { throw Error("posted"); });
    const other = { type: "ULTIDEM_OTHER", requestId: "a", payload: {} } as const;
    // @ts-expect-error callers cannot widen the protocol
    await expect(requestExtension<typeof other>({ request: other })).rejects.toThrow();
    // @ts-expect-error only public requests are accepted
    await expect(requestExtension({ request: other })).rejects.toThrow();
    // @ts-expect-error metadata probes have an empty payload
    await expect(requestExtension({ request: { ...request, payload: { other: true } } })).rejects.toThrow();
    expect(post).not.toHaveBeenCalled();
  });

  it("ignores unrelated and malformed replies even with a matching id", async () => {
    const pending = requestExtension({ request });
    const presentation = { v: 2, sub: "s", ts: 1, proofs: [] };
    for (const [type, payload] of [
      ["ULTIDEM_OTHER", {}],
      ["ULTIDEM_CREDENTIAL_PRESENTED", { presentation }],
      ["ULTIDEM_ERROR", { message: "bad" }],
      ["ULTIDEM_EXTENSION_INFO", { ...info, manifestVersion: "3" }],
    ]) fake.deliver({ type, requestId: "a", payload });
    fake.deliver({ type: "ULTIDEM_EXTENSION_INFO", requestId: "a", payload: info });
    expect((await pending).payload).toEqual(info);
  });

  it("checks the disclosed fields inside every proof", () => {
    const proof = { fact: "f", kid: "k", disclosed: { x: 2 }, proof: "p", nym: "n" };
    const valid = (item: unknown) => isExtensionResponse({
      type: "ULTIDEM_CREDENTIAL_PRESENTED", requestId: "a",
      payload: { presentation: { v: 2, sub: "s", ts: 1, proofs: [item] } },
    });
    expect(valid(proof)).toBe(true);
    expect(valid({ ...proof, disclosed: { x: false } })).toBe(false);
    expect(valid({ ...proof, nym: null })).toBe(false);
  });

  it.each([-1, 0.5, NaN, Infinity, 2 ** 31])("refuses timeout %s", async (timeoutMs) => {
    const post = vi.spyOn(fake, "postMessage").mockImplementation(() => { throw Error("posted"); });
    await expect(requestExtension({ request, timeoutMs })).rejects.toThrow(RangeError);
    expect(post).not.toHaveBeenCalled();
  });

  it.each(["reply", "timeout", "abort"])("releases all listeners on %s", async (mode) => {
    const controller = new AbortController();
    const { signal } = controller;
    const add = vi.spyOn(signal, "addEventListener");
    const remove = vi.spyOn(signal, "removeEventListener");
    const pending = requestExtension({ request, signal });
    if (mode === "reply") {
      fake.deliver({ type: "ULTIDEM_EXTENSION_INFO", requestId: "a", payload: info });
      await pending;
    } else {
      if (mode === "abort") controller.abort(new Error("cancelled"));
      else vi.advanceTimersByTime(1800);
      await expect(pending).rejects.toThrow(mode === "abort" ? /cancelled/ : /did not respond/);
    }
    expect(add).toHaveBeenCalledTimes(1);
    expect(remove).toHaveBeenCalledWith("abort", add.mock.calls[0]![1]);
    expect(fake.listeners).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("cleans up after a synchronous clone failure", async () => {
    const { signal } = new AbortController();
    const remove = vi.spyOn(signal, "removeEventListener");
    vi.spyOn(fake, "postMessage").mockImplementation(() => structuredClone(() => 1));
    await expect(requestExtension({ request, signal })).rejects.toMatchObject({ name: "DataCloneError" });
    expect(remove).toHaveBeenCalledWith("abort", expect.any(Function));
    expect(fake.listeners).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("cancels one of two independent requests", async () => {
    const controller = new AbortController();
    const first = requestExtension({ request, signal: controller.signal });
    const second: Promise<ExtensionResponse> = requestExtension({ request: { ...request, requestId: "b" } });
    controller.abort();
    expect(fake.listeners).toHaveLength(1);
    await expect(first).rejects.toMatchObject({ name: "AbortError" });
    fake.deliver({ type: "ULTIDEM_EXTENSION_INFO", requestId: "b", payload: info });
    expect((await second).payload).toEqual(info);
    expect(fake.listeners).toHaveLength(0);
  });
});

it("rejects pre-launch v1 presentations", () => {
  expect(isExtensionResponse({
    type: "ULTIDEM_CREDENTIAL_PRESENTED", requestId: "abc",
    payload: { presentation: { v: 1, sub: "nym_x", ts: 0, proofs: [] } },
  })).toBe(false);
});
