# Test your integration

Before connecting to a live issuer, exercise your app’s login and failure paths with synthetic evidence. Run these tests against the installed package in Node.js.

## Test the routes your users visit

1. Start a login in a test session. Check that only a valid callback creates a session. Try the callback from another browser and submit two matching callbacks concurrently. At most one should succeed.
2. For OpenID Connect, inject a fetch implementation and a clock in seconds into `createIdTokenVerifier`. Test expiry, unknown signing keys, a wrong audience and a missing nonce. Confirm that failures leave the session unauthenticated.
3. For direct sign-in, decline a required fact and check that your app withholds access. Replay a nonce against your real single-use store. Check that an omitted fact never grants a privilege.

## Create local credentials

Use `@ultidem/sdk/credentials/issuer-testkit` only for test issuers. Keep test keys separate from trusted keys. Fix seeds, timestamps, layout IDs and fetch responses so failures are reproducible. The protocol entry provides holder operations and the engine entry supplies the reference engine and backend interface.

```ts
import { createTestIssuer } from "@ultidem/sdk/credentials/issuer-testkit";
import { buildVectorResolver } from "@ultidem/sdk/credentials/vectors";

const fixture = await createTestIssuer({
  issuer: "test",
  kid: "fixture",
  facts: ["identity:core"],
  seed: new Uint8Array(32).fill(7),
  resolver: await buildVectorResolver(),
  notBefore: 1000,
  notAfter: 2000,
});
if (fixture.record.kid !== "fixture") throw new Error("Unexpected test key");
```

The optional `testEntropy` argument to `wrapForRecipient` (`WrapTestEntropy`) is for test vectors only. Omit it in production.

## Replay the packaged test vectors

A vector pairs a fixed input with the expected result. This offline smoke test runs the reference BBS proof engine and checks the subject of each valid presentation. Only the fixture harness owns these attempts. In an app, use `nonceAlreadyConsumed: true` only after atomically consuming the saved attempt.

```ts
import {
  CREDENTIAL_VECTORS,
  buildVectorResolver,
} from "@ultidem/sdk/credentials/vectors";
import { verifySignInPresentation } from "@ultidem/sdk/credentials";

const resolver = await buildVectorResolver();
for (const v of CREDENTIAL_VECTORS.positive) {
  const result = await verifySignInPresentation({
    request: v.request,
    presentation: v.presentation,
    origin: v.origin,
    now: v.now,
    resolver,
    issuerKeys: CREDENTIAL_VECTORS.issuerKeys,
    nonceAlreadyConsumed: true,
  });
  if (!result.ok || result.sub !== v.expected.sub) throw new Error(v.name);
}
```

For full conformance, replay the eight positive cases and compare the exact subject, credentials and omitted sets. Check all 33 negative cases against their expected reasons. Use each case’s key override when present. Keep pinned inputs unchanged. Newly generated randomized proofs can differ.
