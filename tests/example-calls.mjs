import assert from "node:assert/strict";
import { generateJwsKeyPair, jwsPublicJwk, signJws } from "@ultidem/sdk/suite";
import { CREDENTIAL_VECTORS as vectors } from "@ultidem/sdk/credentials/vectors";

const v = vectors.positive.find(
  (item) => item.name === "email-disclosed-with-max-age",
);
Date.now = () => v.now * 1000;
const issuer = "https://oauth.ultidem.com";
const pair = generateJwsKeyPair(new Uint8Array(32).fill(3));
const key = jwsPublicJwk(pair.publicKey);
const uri = issuer + "/keys";
globalThis.fetch = async (url) => {
  assert.ok(
    [issuer + "/.well-known/openid-configuration", uri].includes(String(url)),
  );
  return Response.json(
    String(url) === uri ? { keys: [key] } : { issuer, jwks_uri: uri },
  );
};

/** Drive callback and browser examples with local signed evidence. */
export async function exercise({
  README1,
  README2,
  README3,
  README4,
  oidc1,
  assurance1,
  assurance2,
  "direct-sign-in1": server,
  "direct-sign-in2": page,
  "direct-sign-in3": callback,
}) {
  const encode = (value) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  const body = (assurance_level = "high", age_over_18 = true) =>
    encode({ alg: key.alg, kid: key.kid, typ: "JWT" }) +
    "." +
    encode({
      iss: issuer,
      sub: "subject",
      iat: v.now,
      exp: v.now + 100,
      aud: "client",
      nonce: "saved",
      verified_claims: {
        verification: {
          trust_framework: "https://ultidem.com/trust-framework/document/v1",
          assurance_level,
        },
        claims: { age_over_18 },
      },
    });
  const sign = (message) => message + "." + signJws(pair.secretKey, message);
  const token = sign(body());
  const html = README1.loginPage();
  assert.match(html, /<a [^>]*href="\/login"/);
  assert.match(html, /Sign in with One/);
  assert.deepEqual(JSON.parse(README3.claims), {
    id_token: {
      verified_claims: {
        verification: { trust_framework: null },
        claims: { age_over_18: null },
      },
    },
  });
  assert.equal(assurance1.claims, README3.claims);
  const protectedAge = (bits) =>
    assurance2.hasChipProtection({
      factName: "age",
      assuranceLevel: "substantial",
      disclosed: { v5: bits },
    });
  const signedChip = 0b10001111;
  assert.equal(protectedAge(signedChip | (1 << 11) | (1 << 12)), false);
  assert.equal(protectedAge(signedChip | (1 << 5)), true);
  assert.equal(protectedAge(signedChip | (1 << 6)), true);
  for (const assurance of ["substantial", "high"]) {
    assert.deepEqual(
      await assurance1.verifyAge(sign(body(assurance)), "client", "saved"),
      { over18: true, assurance },
    );
    assert.deepEqual(
      await README3.verifyAge(sign(body(assurance)), "client", "saved"),
      { over18: true, assurance },
    );
  }
  for (const rejected of [body("low"), body("high", false)]) {
    await assert.rejects(
      assurance1.verifyAge(sign(rejected), "client", "saved"),
      /Age evidence required/,
    );
    await assert.rejects(
      README3.verifyAge(sign(rejected), "client", "saved"),
      /Age evidence required/,
    );
  }
  assert.equal(
    await README4.failureReason(token, "client", "other"),
    "TOKEN_NONCE_MISMATCH",
  );
  assert.equal(await README4.failureReason(token, "client", "saved"), null);
  assert.deepEqual(await README2.signIn(token, "client", "saved"), {
    issuer,
    subject: "subject",
  });
  await assert.rejects(
    README2.signIn(token, "client", "other"),
    /TOKEN_NONCE_MISMATCH/,
  );
  assert.deepEqual(await oidc1.adultAccount(token, "client", "saved"), [
    issuer,
    "subject",
  ]);
  const id = v.request.credentials[0].facts[0];
  const { definition } = vectors.definitions.find((d) => d.factId === id);
  const { request, resolver } = await server.begin(
    v.origin,
    v.request.client,
    id,
    definition,
    v.request.nonce,
  );
  assert.deepEqual(request, v.request);
  const win = (globalThis.window = Object.assign(new EventTarget(), {
    location: { origin: v.origin },
    setTimeout: () => 1,
    clearTimeout() {},
    postMessage({ type, requestId }, origin) {
      assert.equal(origin, v.origin);
      const info = type === "ULTIDEM_EXTENSION_GET_INFO";
      const data = {
        requestId,
        type: info ? "ULTIDEM_EXTENSION_INFO" : "ULTIDEM_CREDENTIAL_PRESENTED",
        payload: info
          ? { name: "One", version: "1", manifestVersion: 3 }
          : { presentation: v.presentation },
      };
      win.dispatchEvent(
        Object.assign(new Event("message"), { source: win, data }),
      );
    },
  }));
  const presentation = await page.approve(
    request,
    new AbortController().signal,
  );
  const pending = new Set([request.nonce]);
  const finish = () =>
    callback.finish(
      presentation,
      request,
      v.origin,
      resolver,
      vectors.issuerKeys,
      id,
      async (n) => pending.delete(n),
    );
  assert.deepEqual(await finish(), {
    subject: v.expected.sub,
    email: v.expected.credentials[1].disclosed.v1,
  });
  await assert.rejects(finish(), /NONCE_REPLAYED/);
}
