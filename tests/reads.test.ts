import { createTestClientBindingIssuer } from "../src/credentials/issuer-testkit.js";
import { verifyBatchAnchored } from "../src/verify/anchor-query.js";
import { BATCH_PATH, ENTRY_PATH, LCD, makeSignedBatch, mockLcd } from "./helpers/ledger-batch.js";
import { expect, it, vi } from "vitest";
import { fetchCredentialIssuerKeys, fetchClientBinding } from "../src/credentials/index.js";

const issuer = "https://i.example";
it("validates the issuer and timeout before sending credentials", async () => {
  const fetchImpl = vi.fn(async () => Response.json({}));
  const input = { clientId: "app", clientSecret: "test", fetchImpl, issuer };
  for (const invalid of ["http://example.org", issuer + "/path", issuer + "?query", "https://user@host"]) {
    await expect(fetchClientBinding({ ...input, issuer: invalid })).rejects.toThrow();
  }
  await expect(fetchClientBinding({ ...input, timeoutMs: Infinity })).rejects.toThrow();
  expect(fetchImpl).not.toHaveBeenCalled();
});

it("counts chunks and cancels an oversized body", async () => {
  const cancel = vi.fn();
  const fetchImpl = async () => new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(5));
      controller.enqueue(new Uint8Array(5));
      controller.enqueue(new Uint8Array(1));
    },
    cancel,
  }));
  await expect(fetchCredentialIssuerKeys({ issuer, fetchImpl, maxBytes: 8 })).rejects.toThrow(/limit/u);
  expect(cancel).toHaveBeenCalled();
});

it("bounds stalled bodies and propagates caller cancellation after headers", async () => {
  vi.useFakeTimers();
  try {
    for (const abort of [true, false]) {
      const cancel = vi.fn();
      const fetchImpl = async () => new Response(new ReadableStream({ cancel }));
      const controller = new AbortController();
      const result = fetchCredentialIssuerKeys({ issuer, fetchImpl, timeoutMs: 10, signal: controller.signal });
      const rejected = expect(result).rejects.toThrow();
      await vi.advanceTimersByTimeAsync(0);
      if (abort) controller.abort();
      else await vi.advanceTimersByTimeAsync(10);
      await rejected;
      expect(cancel).toHaveBeenCalled();
    }
  } finally {
    vi.useRealTimers();
  }
});

it("requires the returned issuer and client, including on loopback and onion origins", { timeout: 60_000 }, async () => {
  for (const origin of ["http://localhost:3000", "http://example.onion"]) {
    const idp = await createTestClientBindingIssuer(origin);
    const binding = await idp.mint({ clientId: "app", origins: [issuer], iat: 1, exp: 100 });
    const fetchImpl = vi.fn(async (_url: unknown, init?: RequestInit) => {
      expect(init?.redirect).toBe("error");
      return Response.json({ binding });
    });
    const input = { issuer: origin, clientId: "app", clientSecret: "test", fetchImpl };
    expect(await fetchClientBinding(input)).toMatchObject({ binding });
    await expect(fetchClientBinding({ ...input, issuer })).rejects.toThrow(/invalid/u);
    await expect(fetchClientBinding({ ...input, clientId: "other" })).rejects.toThrow(/invalid/u);
  }
});

it("does not reset the ledger deadline at the admission query", { timeout: 60_000 }, async () => {
  const signed = makeSignedBatch();
  const lcd = mockLcd(signed);
  const requests: string[] = [];
  vi.useFakeTimers();
  try {
    const result = verifyBatchAnchored(signed.exported, {
      lcdUrl: LCD, timeoutMs: 10,
      fetchFn: async url => {
        requests.push(url);
        await new Promise(resolve => setTimeout(resolve, 6));
        return lcd.fetchFn(url);
      },
    });
    const rejected = expect(result).rejects.toMatchObject({ name: "AbortError" });
    await vi.advanceTimersByTimeAsync(10);
    expect(requests).toEqual([LCD + BATCH_PATH(signed), LCD + ENTRY_PATH(signed)]);
    await rejected;
  } finally {
    vi.useRealTimers();
  }
});
