import { beforeAll, describe, expect, it } from "vitest";
import {
  clientPseudonymContext,
  decodeClientBinding,
  fetchClientBinding,
  verifyClientBinding,
} from "../src/credentials/client-binding.js";
import { createTestClientBindingIssuer } from "../src/credentials/issuer-testkit.js";
import type { TestClientBindingIssuer } from "../src/credentials/issuer-testkit.js";

const NOW = 1_800_000_000;
let idp: TestClientBindingIssuer;
let binding: string;

beforeAll(async () => {
  idp = await createTestClientBindingIssuer("https://idp.test");
  binding = await idp.mint({
    clientId: "cli_rp",
    origins: ["https://app.rp.example", "https://www.rp.example"],
    iat: NOW,
    exp: NOW + 3600,
  });
}, 60_000);

const verify = (overrides: Partial<Parameters<typeof verifyClientBinding>[0]> = {}) =>
  verifyClientBinding({ binding, issuer: "https://idp.test", clientId: "cli_rp", jwks: idp.jwks, now: NOW, ...overrides });

describe("client binding", () => {
  it.each([NOW, NOW - 1])("rejects an empty or inverted interval ending at %i", async exp => {
    const token = await idp.mint({ clientId: "cli_rp", origins: ["https://app.rp.example"], iat: NOW, exp });
    expect((await verify({ binding: token })).ok).toBe(false);
  });

  it("verifies, and lists every origin of the client", async () => {
    const result = await verify({ requireOrigins: ["https://www.rp.example", "https://app.rp.example"] });
    expect(result.ok && result.payload.origins).toEqual(["https://app.rp.example", "https://www.rp.example"]);
  });

  it("refuses an origin the client does not own — the page naming someone else's client", async () => {
    expect(await verify({ requireOrigins: ["https://evil.example"] })).toEqual({
      ok: false,
      reason: "CLIENT_BINDING_ORIGIN_NOT_ALLOWED",
    });
  });

  it("refuses another issuer, another client, an expired binding and a foreign key", async () => {
    expect((await verify({ issuer: "https://other-idp.test" })).ok).toBe(false);
    expect(await verify({ clientId: "cli_other" })).toEqual({ ok: false, reason: "CLIENT_BINDING_CLIENT_MISMATCH" });
    expect(await verify({ now: NOW + 7200 })).toEqual({ ok: false, reason: "CLIENT_BINDING_EXPIRED" });
    const stranger = await createTestClientBindingIssuer("https://idp.test");
    expect(await verify({ jwks: stranger.jwks })).toEqual({ ok: false, reason: "CLIENT_BINDING_UNKNOWN_KEY" });
    const sameKid = { keys: stranger.jwks.keys.map((k) => ({ ...k, kid: idp.jwks.keys[0]!.kid })) };
    expect(await verify({ jwks: sameKid })).toEqual({ ok: false, reason: "CLIENT_BINDING_SIGNATURE_INVALID" });
  });

  it("refuses a tampered payload", async () => {
    const [h, , s] = binding.split(".") as [string, string, string];
    const forged = decodeClientBinding(binding)!.payload;
    const payload = Buffer.from(JSON.stringify({ ...forged, origins: ["https://evil.example"] })).toString("base64url");
    expect(await verify({ binding: `${h}.${payload}.${s}`, requireOrigins: ["https://evil.example"] })).toEqual({
      ok: false,
      reason: "CLIENT_BINDING_SIGNATURE_INVALID",
    });
  });

  it("namespaces the pseudonym context by issuer and client", () => {
    expect(clientPseudonymContext("https://idp.test", "cli_rp")).not.toBe(clientPseudonymContext("https://idp2.test", "cli_rp"));
    expect(clientPseudonymContext("https://idp.test", "cli_rp")).toBe("client\u0000https://idp.test\u0000cli_rp");
  });

  it("fetches an RP's own binding with its client credentials", async () => {
    let authorization = "";
    const fetched = await fetchClientBinding({
      issuer: "https://idp.test/",
      clientId: "cli_rp",
      clientSecret: "s3cret",
      fetchImpl: async (url, init) => {
        expect(String(url)).toBe("https://idp.test/api/oauth/client-binding");
        authorization = new Headers(init?.headers).get("authorization") ?? "";
        return Response.json({ binding });
      },
    });
    expect(authorization).toBe(`Basic ${Buffer.from("cli_rp:s3cret").toString("base64")}`);
    expect(fetched).toEqual({ binding, expiresAt: NOW + 3600, origins: ["https://app.rp.example", "https://www.rp.example"] });
  });
});
