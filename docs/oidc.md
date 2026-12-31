# OpenID Connect sign-in

Use OpenID Connect (OIDC) to send a visitor to One for approval and bring them back to your app. Your OAuth library handles the redirects and code exchange. The SDK verifies the resulting ID token on your server.

## From login to a signed-in session

1. **Register your app.** Save the exact callback URL in the [developer portal](https://developer.ultidem.com). Keep the client secret on your server. Configure the issuer independently of incoming tokens.
2. **Start a login.** Generate independent random `state` and `nonce` values and a fresh Proof Key for Code Exchange (PKCE) verifier. Store all three with a short expiry in the browser’s server-side session.
3. **Redirect to One.** Request an authorization code with the `openid` scope, callback URL, state, nonce and the S256 challenge derived from the verifier. For the example below, also [request evidence of age](assurance.md).
4. **Check the callback.** Match state to the initiating session and atomically take the matching unexpired attempt. Reject missing, expired or reused attempts and authorization errors.
5. **Exchange the code on the server.** Use your client credentials, the same callback URL and the saved PKCE verifier. Pass the returned ID token to the verifier with your configured client ID and the nonce from the session. Never take the expected nonce from the token.
6. **Apply your access rules.** Create a session only after verification and your policy both succeed. Key the account by verified issuer and subject together. If you fetch UserInfo, require the same subject before using any fields.

## Example callback check

The [quickstart](../README.md) uses the default One issuer. This service reuses a verifier for that issuer and requires document evidence that the visitor is over 18.

```ts
import { createIdTokenVerifier } from "@ultidem/sdk/oidc";
import { readVerifiedClaims } from "@ultidem/sdk/identity";

const verifier = createIdTokenVerifier({ issuer: "https://oauth.ultidem.com" });

export async function adultAccount(
  token: string,
  clientId: string,
  nonce: string,
) {
  const result = await verifier.verify(token, { clientId, nonce });
  if (!result.ok) throw new Error(result.reason);
  const evidence = readVerifiedClaims(result.claims, {
    minimum: "substantial",
    trustFrameworks: ["https://ultidem.com/trust-framework/document/v1"],
  });
  if (!evidence.isOver(18)) throw new Error("Age evidence required");
  return [result.claims.iss, result.claims.sub];
}
```

## Verification options

The verifier checks compact encoding, signing key, signature, issuer, audience, authorized party, subject, time claims and nonce. Fail the login on any error, including unavailable keys. Never log tokens.

- **Clock tolerance.** The default is 60 seconds. Set `clockToleranceSeconds` to change it.
- **Key discovery.** Discovery supplies a same-origin URL for the JSON Web Key Set (JWKS), the issuer’s public signing keys. Set a trusted `jwksUri` to skip discovery.
- **Key rotation.** Reuse one verifier per trusted issuer. Keys are cached for ten minutes by default. Concurrent refreshes share a request. An unknown key can trigger a refresh with a shared 30-second cooldown. Keep overlapping keys available during rotation.
- **Token type and nonce.** Use access-token mode only for access tokens. The explicit missing-nonce option is for flows that never sent a nonce. Keep both exceptions off for this flow.
