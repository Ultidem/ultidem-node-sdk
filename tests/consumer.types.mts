import { verifyIdToken } from "@ultidem/sdk/oidc";
import { signInButtonClass } from "@ultidem/sdk/button";
import type { NonceProtection } from "@ultidem/sdk/credentials";
import { verifyBatchProof, canonicalManifestBytes } from "@ultidem/sdk/verify";
import { requestExtension } from "@ultidem/sdk/extension";

const bytes: Uint8Array = canonicalManifestBytes({});
const replay: NonceProtection = { consumeNonce: async () => true };
// @ts-expect-error A replay policy is mandatory.
const absent: NonceProtection = {};
// @ts-expect-error A caller cannot spend twice.
const double: NonceProtection = { ...replay, nonceAlreadyConsumed: true };
signInButtonClass({ size: "medium" });
// @ts-expect-error Unsupported size.
signInButtonClass({ size: "huge" });
const invalid = { type: "OTHER", payload: {}, requestId: "x" } as const;
// @ts-expect-error Only public request types are accepted.
void requestExtension({ request: invalid });
declare const args: Parameters<typeof verifyBatchProof>;
// @ts-expect-error Consensus needs an independent validator pin.
verifyBatchProof(args[0], args[1], {
  mode: "consensus",
  expectedChainId: "chain",
});
// @ts-expect-error An ID token needs a saved nonce.
void verifyIdToken("token", { clientId: "client" });
const result = await verifyIdToken("token", {
  clientId: "client",
  nonce: "nonce",
});
// @ts-expect-error Narrow before accessing claims.
void result.claims;
if (result.ok) {
  const subject: string = result.claims.sub;
  void subject;
}
void [bytes, absent, double];

import type { IdTokenVerifyOptions, IdTokenVerifier } from "@ultidem/sdk/oidc";
import type {
  DurableLedgerEvaluator,
  LedgerResolutionClaim,
  LedgerRuleDocument,
  RuleDocument,
} from "@ultidem/sdk/verify";
import {
  validateWalletRequest,
  type ValidateWalletRequestOptions,
} from "@ultidem/sdk/credentials/protocol";

declare const options: IdTokenVerifyOptions;
declare const claim: LedgerResolutionClaim;
declare const rule: LedgerRuleDocument;
const tokenOptions: Parameters<IdTokenVerifier["verify"]>[1] = options;
const resolution: Parameters<DurableLedgerEvaluator["resolution"]>[0] = claim;
const document: RuleDocument = rule.document;
const wallet: ValidateWalletRequestOptions = { allowUnresolved: true };
const policy: Parameters<typeof validateWalletRequest>[2] = wallet;
void [tokenOptions, resolution, document, policy];
