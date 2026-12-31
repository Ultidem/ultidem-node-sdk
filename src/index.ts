/** Browser sign-in, verified claims and server-side presentation verification. */
export {
  requestSignInPresentation, parseVerifiedClaims, readVerifiedClaims,
  type RequestSignInPresentationInput, type ReadVerifiedClaimsOptions,
  type VerifiedAssuranceLevel, type VerifiedClaimsReading, type VerifiedClaimsSet,
} from "./identity/index.js";
export {
  verifySignInPresentation, validatePresentationRequest, createVerifiedSchemaResolver,
  createTrustedSchemaResolver, fetchCredentialIssuerKeys, fetchClientBinding,
  type VerifySignInPresentationInput, type VerifyPresentationResult, type VerifiedCredential,
  type VerifyPresentationReason, type PresentationRequest, type Presentation,
  type ValidatePresentationRequestResult, type CreateSchemaResolverResult,
  type CreateVerifiedSchemaResolverResult, type SchemaResolver, type FetchCredentialIssuerKeysInput,
  type FetchClientBindingInput, type IssuerKeyRecord, type PresentationRequestClient,
} from "./credentials/index.js";
