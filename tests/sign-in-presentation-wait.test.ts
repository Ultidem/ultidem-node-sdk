import { afterEach, beforeEach, describe, expect, expectTypeOf, it, vi } from "vitest";
import { requestExtension } from "../src/extension/bridge.js";
import { requestSignInPresentation } from "../src/identity/credential-presentation-request.js";
import type { PresentationRequest } from "../src/credentials/request.js";

/** A person takes as long as they take; a missing extension must not. */

type Message = { type: string; requestId: string; payload: object };
type Listener = (event: { source: unknown; data: unknown }) => void;

const MINUTE = 60_000;
const request: PresentationRequest = {
  v: 2, origin: "https://app.example", nonce: "n-1", credentials: [],
  client: { issuer: "https://issuer.example", id: "app", binding: "binding" },
};
const presentation = { v: 2, sub: "s", ts: 1, proofs: [] };

let sent: Message[];
let listeners: Listener[];
let fakeWindow: object;

const answer = (to: Message, type: string, payload: object): void => {
  for (const listener of [...listeners]) {
    listener({ source: fakeWindow, data: { type, requestId: to.requestId, payload } });
  }
};

/** An installed extension: it answers the info request by itself. */
const install = (): void => {
  listeners.push((event) => {
    const message = event.data as Message;
    if (message.type !== "ULTIDEM_EXTENSION_GET_INFO") return;
    answer(message, "ULTIDEM_EXTENSION_INFO", { name: "One", version: "1.0.0", manifestVersion: 3 });
  });
};

beforeEach(() => {
  vi.useFakeTimers();
  sent = [];
  listeners = [];
  fakeWindow = {
    location: { origin: "https://app.example" },
    addEventListener: (_type: string, fn: Listener) => listeners.push(fn),
    removeEventListener: (_type: string, fn: Listener) => {
      listeners = listeners.filter((other) => other !== fn);
    },
    postMessage: (data: Message) => {
      sent.push(data);
      for (const listener of [...listeners]) listener({ source: fakeWindow, data });
    },
    setTimeout: (fn: () => void, ms: number) => setTimeout(fn, ms),
    clearTimeout: (id: ReturnType<typeof setTimeout>) => clearTimeout(id),
  };
  (globalThis as { window?: unknown }).window = fakeWindow;
});

afterEach(() => {
  vi.useRealTimers();
  delete (globalThis as { window?: unknown }).window;
});

describe("waiting for a sign-in approval", () => {
  it("waits as long as the person takes", async () => {
    install();
    const pending = requestSignInPresentation({ request });
    await vi.advanceTimersByTimeAsync(10 * MINUTE);

    const ask = sent.find((message) => message.type === "ULTIDEM_CREDENTIAL_PRESENT");
    expect(ask).toBeDefined();
    answer(ask as Message, "ULTIDEM_CREDENTIAL_PRESENTED", { presentation });
    await expect(pending).resolves.toEqual(presentation);
  });

  it("fails within two seconds when the extension is not there, without asking", async () => {
    const failed = expect(requestSignInPresentation({ request })).rejects.toThrow(/did not respond/u);
    await vi.advanceTimersByTimeAsync(2_000);
    await failed;
    expect(sent.map((message) => message.type)).toEqual(["ULTIDEM_EXTENSION_GET_INFO"]);
  });

  it("keeps to a limit the caller sets", async () => {
    const failed = expect(requestSignInPresentation({ request, timeoutMs: 500 })).rejects.toThrow(/did not respond/u);
    await vi.advanceTimersByTimeAsync(500);
    await failed;
    expect(sent.map((message) => message.type)).toEqual(["ULTIDEM_CREDENTIAL_PRESENT"]);
  });

  it("has no limit on the bare message either, and keeps one on the rest", async () => {
    let settled = false;
    const pending = requestExtension({
      request: { type: "ULTIDEM_CREDENTIAL_PRESENT", requestId: "a", payload: { request } },
    }).finally(() => { settled = true; });
    const info = expect(
      requestExtension({ request: { type: "ULTIDEM_EXTENSION_GET_INFO", requestId: "b", payload: {} } }),
    ).rejects.toThrow(/did not respond/u);
    await vi.advanceTimersByTimeAsync(10 * MINUTE);
    await info;
    expect(settled).toBe(false);
    answer(sent[0]!, "ULTIDEM_CREDENTIAL_PRESENTED", { presentation });
    const result = await pending;
    expectTypeOf(result.type).toEqualTypeOf<"ULTIDEM_CREDENTIAL_PRESENTED" | "ULTIDEM_ERROR">();
    expect(listeners).toHaveLength(0);
  });
});

it.each(["before", "availability", "approval"])("aborts at %s", async (stage) => {
  const controller = new AbortController();
  if (stage === "before") controller.abort();
  if (stage === "approval") install();
  const result = expect(requestSignInPresentation({ request, signal: controller.signal })).rejects.toMatchObject({ name: "AbortError" });
  await vi.advanceTimersByTimeAsync(0);
  controller.abort();
  expect(sent).toHaveLength(stage === "before" ? 0 : stage === "approval" ? 2 : 1);
  expect(listeners).toHaveLength(stage === "approval" ? 1 : 0);
  expect(vi.getTimerCount()).toBe(0);
  await result;
});
