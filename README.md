<p align="center">
  <a href="https://one.ultidem.com"><img src="https://raw.githubusercontent.com/Ultidem/ultidem-node-sdk/main/.github/assets/banner.png" alt="One SDK: Sign in with One, verified in your code. TypeScript for Node.js and the browser, post-quantum by design." width="100%"></a>
</p>

<h1 align="center">@ultidem/sdk: Sign in with One, the passwordless, post-quantum identity SDK for Node.js and browsers</h1>

<p align="center">
  <a href="https://one.ultidem.com"><img alt="Sign in with One" src="https://img.shields.io/badge/Sign_in_with-One-6937f5?style=for-the-badge&labelColor=1c1630"></a>
  <a href="https://one.ultidem.com/encryption"><img alt="ML-DSA-87 and ML-KEM-1024" src="https://img.shields.io/badge/post--quantum-ML--DSA--87_·_ML--KEM--1024-744dfe?style=for-the-badge&labelColor=1c1630"></a>
  <a href="#install"><img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-Node_22.13.0+_·_browser-8a5cf6?style=for-the-badge&labelColor=1c1630"></a>
  <a href="https://github.com/Ultidem/ultidem-node-sdk/blob/main/LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-bf2ab9?style=for-the-badge&labelColor=1c1630"></a>
</p>

<p align="center"><b>Add passwordless sign-in to your website or Node.js service with JavaScript or TypeScript. Verify OpenID Connect ID tokens signed with ML-DSA-87, or ask for proof of a single fact without collecting an identity document.</b></p>

<p align="center">
  <a href="https://one.ultidem.com/get"><b>Get One</b></a> &nbsp;·&nbsp; <a href="https://developer.ultidem.com"><b>Developer portal</b></a> &nbsp;·&nbsp; <a href="https://developer.ultidem.com/docs/sdk"><b>SDK docs</b></a> &nbsp;·&nbsp; <a href="https://github.com/Ultidem/ultidem-oauth-examples"><b>Examples</b></a> &nbsp;·&nbsp; <a href="https://one.ultidem.com/encryption"><b>Encryption</b></a>
</p>

<p align="center"><img src="https://raw.githubusercontent.com/Ultidem/ultidem-node-sdk/main/.github/assets/how-it-works.png" alt="One on the person's phone or browser makes a zero-knowledge proof for your app alone; your server checks it offline with verifySignInPresentation and gets your app's pseudonym for the person plus only the claims they shared." width="100%"></p>

## What is One?

[One](https://one.ultidem.com) is a digital identity that belongs to the person who uses it. Sign-in is passwordless. One creates and keeps post-quantum keys on the person’s own devices. Each app gets a different pseudonym. Sharing an email address can still link accounts across apps.

People choose which facts to share. For example, they can prove they’re over 18 without giving your app a copy of their passport.

[Get One for Chrome, Firefox and Android](https://one.ultidem.com/get).

## Install

Use Node.js 22.13 or later. Install with `npm install @ultidem/sdk`.

## Choose a sign-in flow

Start with OpenID Connect for a hosted sign-in page. Choose direct sign-in if your site uses the One extension and your server will verify the proofs locally. Both paths give the same subject for a One ID and client.

### What the SDK includes

- A sign-in button that links to your login route.
- A server verifier for signed ID tokens, with issuer discovery and key caching.
- A claims reader that keeps each fact with its assurance level.
- A direct sign-in flow for apps that verify credential presentations themselves.

## Put the button on a page

Serve the HTML returned by this function from your web server.
The link opens your own `/login` route. The SDK includes the button styles.

```ts
import { signInButtonHtml, SIGN_IN_BUTTON_CSS } from "@ultidem/sdk/button";

export function loginPage() {
  const button = signInButtonHtml({ href: "/login" });
  return `<!doctype html>
    <html lang="en">
      <head>
        <title>Sign in</title>
        <style>${SIGN_IN_BUTTON_CSS}</style>
      </head>
      <body><main>${button}</main></body>
    </html>`;
}
```

## Verify a redirect on the server

Register your callback URL in the [developer portal](https://developer.ultidem.com).
At `/login`, start the authorization code flow with Proof Key for Code Exchange (PKCE, S256) and the `openid` scope.
Generate independent random state and nonce values and save them with the PKCE verifier in a short-lived server session.

On callback, check state and atomically consume the matching unexpired login attempt for that session.
Exchange the code using the saved PKCE verifier. Pass the returned ID token,
your client ID and the saved nonce to this function.

```js
import { verifyIdToken } from "@ultidem/sdk/oidc";

/** @param {string} idToken @param {string} clientId @param {string} nonce */
export async function signIn(idToken, clientId, nonce) {
  const result = await verifyIdToken(idToken, { clientId, nonce });
  if (!result.ok) throw new Error(result.reason);
  return { issuer: result.claims.iss, subject: result.claims.sub };
}
```

Use the verified issuer and subject together as your account key. Start with [OpenID Connect](https://github.com/Ultidem/ultidem-node-sdk/blob/main/docs/oidc.md) for a redirect flow. Choose [direct sign-in](https://github.com/Ultidem/ultidem-node-sdk/blob/main/docs/direct-sign-in.md) to verify a presentation on your own server.

## Ask for one fact without collecting a document

An age gate can ask whether someone is over 18 without asking for a birth date or a document image.
Register `verified_claims.age_over_18` for your client.
Pass the string below as the `claims` parameter on the authorization request above.

```ts
import { verifyIdToken } from "@ultidem/sdk/oidc";
import { readVerifiedClaims } from "@ultidem/sdk/identity";

export const claims = JSON.stringify({
  id_token: {
    verified_claims: {
      verification: { trust_framework: null },
      claims: { age_over_18: null },
    },
  },
});

export async function verifyAge(
  token: string,
  clientId: string,
  nonce: string,
) {
  const result = await verifyIdToken(token, { clientId, nonce });
  if (!result.ok) throw new Error(result.reason);

  const evidence = readVerifiedClaims(result.claims, {
    minimum: "substantial",
    trustFrameworks: ["https://ultidem.com/trust-framework/document/v1"],
  });
  const proof = evidence.accepted.find((set) => set.ageOver.includes(18));
  if (!proof) throw new Error("Age evidence required");
  return { over18: true, assurance: proof.assuranceLevel };
}
```

Use `verifyAge` after the code exchange. This policy accepts substantial or high assurance
from the document trust framework. A missing claim leaves the question unanswered.
The level comes from the same evidence as the age claim.

## Handle a failed sign-in

Check `ok` before using claims. Keep the reason for diagnostics and leave the session
unauthenticated on failure. Never log the token.

```ts
import { verifyIdToken } from "@ultidem/sdk/oidc";

export async function failureReason(
  token: string,
  clientId: string,
  nonce: string,
) {
  const result = await verifyIdToken(token, { clientId, nonce });
  return result.ok ? null : result.reason;
}
```

| Reason                    | What to do                                                |
| ------------------------- | --------------------------------------------------------- |
| `TOKEN_NONCE_MISMATCH`    | Discard the attempt and start a new login.                |
| `TOKEN_EXPIRED`           | Start a fresh login and check the server clock.           |
| `TOKEN_AUDIENCE_MISMATCH` | Check the client ID for this deployment.                  |
| `TOKEN_ISSUER_MISMATCH`   | Check the configured issuer.                              |
| `TOKEN_SIGNATURE_INVALID` | Reject the token and check the signing key configuration. |
| `JWKS_UNAVAILABLE`        | Check issuer connectivity and try again later.            |

## Runtime support

The SDK ships as ESM with TypeScript declarations. Node.js 22.13 is the minimum. CI covers 22.13, 24 and 26 for server verification, including the reference credential engine. Chromium tests cover the sign-in button, portal and extension messaging.

## Entry points

Append the path to `@ultidem/sdk`. For example, import the token verifier from `@ultidem/sdk/oidc`.

| Path                          | Use                                                       |
| ----------------------------- | --------------------------------------------------------- |
| Package root                  | Request and verify sign-in presentations and read claims. |
| `/button`                     | Render the button or start a browser handoff.             |
| `/button/one-signin.css`      | Load button styles through a bundler.                     |
| `/oidc`                       | Verify ID tokens on the server.                           |
| `/identity`                   | Request presentations and read verified claims.           |
| `/extension`                  | Exchange messages with the browser extension.             |
| `/credentials`                | Resolve schemas, discover keys and verify proofs.         |
| `/credentials/wire`           | Work with wire encodings.                                 |
| `/credentials/protocol`       | Use credential protocol primitives.                       |
| `/credentials/engine`         | Load the reference engine or supply your own per call.    |
| `/credentials/issuer-testkit` | Issue synthetic credentials in tests.                     |
| `/credentials/vectors`        | Replay credential test cases.                             |
| `/age`                        | Interpret age estimates and thresholds.                   |
| `/mrtd`                       | Read assurance levels for documents and other facts.      |
| `/verify`                     | Verify ledger records and proofs.                         |
| `/verify/grammar`             | Validate individual ledger fields.                        |
| `/suite`                      | Sign, verify, encrypt and hash data.                      |
| `/suite/backends`             | Access cryptographic backends.                            |

## Developer guides

- [API reference](https://github.com/Ultidem/ultidem-node-sdk/blob/main/docs/api.md)
- [Evaluate assurance and age thresholds](https://github.com/Ultidem/ultidem-node-sdk/blob/main/docs/assurance.md)
- [Verify ledger records](https://github.com/Ultidem/ultidem-node-sdk/blob/main/docs/ledger-verification.md)
- [Read the credential wire contract](https://github.com/Ultidem/ultidem-node-sdk/blob/main/docs/credentials-wire-contract.md)
- [Test an integration](https://github.com/Ultidem/ultidem-node-sdk/blob/main/docs/testing.md) · [Agent guide](https://github.com/Ultidem/ultidem-node-sdk/blob/main/llms.txt)

## About Ultidem

[Ultidem](https://ultidem.com) builds [One](https://one.ultidem.com), a digital identity protected by post-quantum cryptography.

- [Get One](https://one.ultidem.com/get)
- [Developer portal](https://developer.ultidem.com)
- [Sign-in examples](https://github.com/Ultidem/ultidem-oauth-examples)
- [Ultidem](https://ultidem.com)

---

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Ultidem/ultidem-node-sdk/main/.github/assets/ultidem-logo-dark.svg">
    <img src="https://raw.githubusercontent.com/Ultidem/ultidem-node-sdk/main/.github/assets/ultidem-logo.svg" alt="Ultidem" height="34">
  </picture>
</p>

<p align="center">
  <b>Identity that belongs to the person, protected by post-quantum cryptography.</b><br>
  <a href="https://one.ultidem.com">One</a> &nbsp;·&nbsp;
  <a href="https://one.ultidem.com/get">Get One</a> &nbsp;·&nbsp;
  <a href="https://developer.ultidem.com">Developers</a> &nbsp;·&nbsp;
  <a href="https://ultidem.com">Ultidem</a>
</p>
