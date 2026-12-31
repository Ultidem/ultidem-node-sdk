# Decide which evidence to accept

Use this guide when a signed-in person needs to qualify for a feature. A signature tells you which key signed the evidence. **Assurance** describes how the issuer checked a particular fact. A trust framework identifies the rules used for that check.

## Ask for evidence that someone is over 18

1. Register `verified_claims.age_over_18` for your client. Send the `claims` string below as the `claims` parameter in the [authorization request](oidc.md). This asks for a yes or no condition without requesting a birth date.
2. After the code exchange, verify the ID token against your client ID and saved nonce. Pass only verified claims to `readVerifiedClaims`. It handles a single evidence object or a list.
3. Restrict both the trust framework and minimum level. Read the level from the same accepted object as the age claim. If no object qualifies, leave access disabled.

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

## Choose a level

- **Low** includes printed evidence and facial age estimates. Use `@ultidem/sdk/age` to interpret the estimator and thresholds. An estimate cannot satisfy a document requirement.
- **Substantial** is the claims reader’s default minimum. A signed document can establish a fact without establishing that the presenter is the person named.
- **High** is the strongest level. Require it when your policy needs evidence binding the presenter to the document.

Use `meetsAssuranceLevel` from `@ultidem/sdk/mrtd` for comparisons. A level of `none` never passes. Never apply the strongest level to other claims in the response.

## Check a direct presentation

For [direct sign-in](direct-sign-in.md), a slot is a field in a signed credential. Check each revision of the document age definition before pinning its fact ID. In the layout with four age thresholds (13, 16, 18 and 21), the third field (`v3`) means over 18. Request just that threshold with `disclose: ["v3"]`. The fifth field (`v5`) carries the mandatory assurance bits.

Use `verifySignInPresentationWithProvenance`. On the **same credential**, require the pinned fact ID, an accepted issuer, the value `1` for the requested threshold and sufficient assurance as interpreted by `@ultidem/sdk/mrtd`. Missing required bits give no assurance. A missing threshold is unknown.

Request only what you need. Each app gets a different pseudonym, but disclosing an email address can link accounts.
