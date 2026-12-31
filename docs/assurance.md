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
- **Substantial** is the claims reader’s default minimum. For a chip, the issuer verifies the government signature, trust chain, signer validity and document expiry. Either an anti-clone check or a face match with liveness suffices. The issuer can accept a device report for Chip Authentication or an attested live face match. The issuer requires an anti-clone check whenever the signed document offers one. The level alone guarantees neither check individually. Citizenship carries the level without the bits.
- **High** requires server-verified Active Authentication plus a live face match for a chip, or a verified, device-bound mobile driving licence.

Use `meetsAssuranceLevel` from `@ultidem/sdk/mrtd` for comparisons. A level of `none` never passes. Never apply the strongest level to other claims in the response.

## Check a direct presentation

For [direct sign-in](direct-sign-in.md), a slot is a field in a signed credential. Check each revision of the document age definition before pinning its fact ID. In the layout with four age thresholds (13, 16, 18 and 21), the third field (`v3`) means over 18. Request just that threshold with `disclose: ["v3"]`. The fifth field (`v5`) carries the mandatory assurance bits.

Use `verifySignInPresentationWithProvenance`. On the **same credential**, require the pinned fact ID, an accepted issuer, the value `1` for the requested threshold and sufficient assurance as interpreted by `@ultidem/sdk/mrtd`. Missing required bits give no assurance. A missing threshold is unknown.

Request only what you need. Each app gets a different pseudonym, but disclosing an email address can link accounts.

## Require a passport anti-clone check

Use a direct presentation when you need the bits. An OpenID Connect assurance level alone cannot identify which check passed. For the age layout above, apply this additional test to the same verified age proof. The device reports Chip Authentication. For server-verified Active Authentication only, accept just `CHIP_AUTH_ACTIVE`.

```ts
import type { VerifiedFact } from "@ultidem/sdk/credentials";
import { hasAssuranceBit, meetsAssuranceLevel } from "@ultidem/sdk/mrtd";

export function hasChipProtection(age: VerifiedFact) {
  const bits = age.disclosed.v5;
  return (
    age.factName === "age" &&
    meetsAssuranceLevel(age.assuranceLevel, "substantial") &&
    typeof bits === "number" &&
    hasAssuranceBit(bits, "EVIDENCE_CHIP") &&
    !hasAssuranceBit(bits, "EVIDENCE_MDL") &&
    (hasAssuranceBit(bits, "CHIP_AUTH_ACTIVE") ||
      hasAssuranceBit(bits, "CHIP_AUTH_DEVICE_ATTESTED"))
  );
}
```
