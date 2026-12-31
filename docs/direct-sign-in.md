# Direct sign-in with the One extension

Choose this flow if you want people to approve a sign-in on your page and your server to verify the proof locally. For a hosted sign-in page or a phone QR code, use [OpenID Connect](oidc.md).

Suppose your app needs an email address. A **fact** is something an issuer has checked, such as control of an address. Its definition describes the signed fields, called **slots**. In the definition used here, the first slot (`v1`) holds the address. The **fact ID** is a digest of the definition. A new revision has a different ID and can assign different meanings to its slots.

A **presentation request** tells the extension which app is asking, which site it is on and which fields to share. The extension returns a **presentation**, a set of proofs bound to that request. Every presentation needs an identity proof. A person can decline to share the email and still prove their identity.

## 1. Prepare your server

Provide a session store and two HTTPS routes, one to start sign-in and one to finish it. Configure the expected issuer and your canonical origin (scheme, host and any non-default port) on the server.

- Fetch the signed list of origins registered for your client with `fetchClientBinding`. Use server-side client credentials and refresh the binding before expiry.
- Load trusted keys with `fetchCredentialIssuerKeys` from the configured issuer. Refresh them on rotation.
- Choose an email definition from [One’s fact catalog](https://one.ultidem.com/api/credentials/facts). Check that the first slot holds the email and pin the ID independently. The resolver below checks that the definition matches the ID.

## 2. Create a request for this session

Generate a fresh nonce (a single-use challenge) from at least 128 random bits, encoded as unpadded base64url. Pass it to `begin` with the client details and binding. The example asks for the address and limits the age of its verification to 365 days.

```ts
import {
  createVerifiedSchemaResolver,
  validatePresentationRequest,
  type PresentationRequestClient,
} from "@ultidem/sdk/credentials";

export async function begin(
  origin: string,
  client: PresentationRequestClient,
  emailId: string,
  definition: unknown,
  nonce: string,
) {
  const checked = await createVerifiedSchemaResolver([[emailId, definition]]);
  if (!checked.ok) throw new Error(checked.reason);
  const result = validatePresentationRequest(
    {
      v: 2,
      origin,
      client,
      nonce,
      credentials: [{ facts: [emailId], disclose: ["v1"], maxAgeDays: 365 }],
    },
    checked.resolver,
  );
  if (!result.ok) throw new Error(result.reason);
  return { request: result.request, resolver: checked.resolver };
}
```

Keep the request, resolver, fact ID, origin and issuer key snapshot in the initiating session with a short expiry. Send only the request to the page.

## 3. Ask for approval in the browser

```ts
import { requestSignInPresentation } from "@ultidem/sdk/identity";
import type { PresentationRequest } from "@ultidem/sdk/credentials";

export async function approve(
  request: PresentationRequest,
  signal: AbortSignal,
) {
  return requestSignInPresentation({ request, signal });
}
```

Call on a user gesture. Abort on page exit. POST the presentation to the same session over HTTPS. Window messages are untrusted.

## 4. Verify the proof on your server

Limit the body to 65,536 bytes. Retrieve the original attempt from the session. Ignore any request or keys sent back by the browser.

Implement `consumeNonce` as a single atomic delete conditional on the session, nonce and expiry. Return `true` only if exactly one live attempt was deleted. Keep the request available for verification and let this callback consume it exactly once.

```ts
import {
  verifySignInPresentationWithProvenance,
  type PresentationRequest,
  type SchemaResolver,
  type IssuerKeyRecord,
} from "@ultidem/sdk/credentials";

export async function finish(
  presentation: unknown,
  request: PresentationRequest,
  origin: string,
  resolver: SchemaResolver,
  issuerKeys: IssuerKeyRecord[],
  emailId: string,
  consumeNonce: (nonce: string) => Promise<boolean>,
) {
  const result = await verifySignInPresentationWithProvenance({
    presentation,
    request,
    origin,
    resolver,
    issuerKeys,
    consumeNonce,
  });
  if (!result.ok) throw new Error(result.reason);
  const email = result.credentials.find((c) => c.fact === emailId)?.disclosed
    .v1;
  if (typeof email !== "string" || !email) throw new Error("Email required");
  return { subject: result.sub, email };
}
```

A valid identity proof can accompany omitted facts. Use the verified subject for the account. Apply [assurance policy](assurance.md) before granting any privilege. Start a new attempt after a spent nonce.

## Waiting for approval

By default the SDK first calls `getExtensionInfo` with a 1,800 ms deadline.
After that it waits indefinitely for approval. Passing `timeoutMs` skips
the probe and applies the limit directly to the presentation. Use whole
milliseconds from 0 through 2,147,483,647. Zero means unlimited.
Invalid limits reject with `RangeError`. Aborting rejects with the signal's
reason and stops the local wait, including during the probe. The extension
may still show its prompt.

## Button and portal

Set the custom element's `nonce` before connecting it to a page with
nonce-restricted styles. Set `disabled` on the element to suppress its
link. Remove the attribute to restore the destination. Recreate a disabled
factory link with `disabled: false` when enabling it.

The attached portal listener keeps normal link navigation available if
opening fails. If calling `openSignInPortal` directly, navigate to the same
sign-in route when it returns `null`. The portal restores page interaction,
scrolling and focus on close or page exit. A stalled redirect gives the
page back after five seconds. Verify the authorization response and ID
token before displaying success.

## Low-level messages and request validation

Apps must use `validatePresentationRequest` to resolve every requested fact. Use `createTrustedSchemaResolver` only for definitions already checked against their IDs. Wallets can use `validateWalletRequest` from `@ultidem/sdk/credentials/protocol` with `allowUnresolved: true` to omit unavailable facts.

Use `createRequestId()` from `@ultidem/sdk/extension` for every call to
`requestExtension({ request, signal, timeoutMs })`. Omit optional fields
to use the defaults. Both requests can return `ULTIDEM_ERROR`.

| Request                      | Success                        | Default wait |
| ---------------------------- | ------------------------------ | ------------ |
| `ULTIDEM_EXTENSION_GET_INFO` | `ULTIDEM_EXTENSION_INFO`       | 1,800 ms     |
| `ULTIDEM_CREDENTIAL_PRESENT` | `ULTIDEM_CREDENTIAL_PRESENTED` | Unlimited    |

The bridge ignores unrelated types, malformed replies and mismatched
request IDs. A malformed reply during an unlimited wait leaves the call
pending until a valid reply or cancellation. Handle extension errors in
the returned union. The higher-level helpers reject on extension errors.

Use `isExtensionResponse` for public replies. Keep other protocols in
their own transport. Use `getExtensionInfo({ signal })` for installed
metadata. Treat the version as an opaque string. A site offering update
advice needs its own release data and comparison policy.
