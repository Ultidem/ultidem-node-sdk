/** Wallet and issuer protocol operations. Relying parties do not need this entry point. */
export {
  establishedBySlot,
  establishPredicates,
} from "./definition.js";
export {
  issuanceSchemaFor,
} from "./schema.js";
export {
  completeIssuedMessages,
} from "./layout.js";
export {
  type IssuanceRequest,
  type IssuanceResponse,
  type HolderCredential,
} from "./types.js";
export {
  generateNymSecret,
  beginIssuance,
  completeIssuance,
  isExpired,
  disclosureFor,
  selectPresentationCredential,
  planPresentation,
  buildPresentation,
  type PendingIssuance,
  type BeginIssuanceInput,
  type CompleteIssuanceError,
  type CompleteIssuanceResult,
  type CompleteIssuanceInput,
  type OmitReason,
  type PlannedProof,
  type PresentationPlan,
  type PlanPresentationInput,
  type PlanPresentationResult,
  type BuildPresentationError,
  type BuildPresentationResult,
  type BuildPresentationInput,
} from "./holder.js";
export {
  scalarToHex,
  scalarFromHex,
} from "./encoding.js";
/** Wallets can omit unavailable facts when planning consent. */
export { validateWalletRequest, type ValidateWalletRequestOptions } from "./request.js";
