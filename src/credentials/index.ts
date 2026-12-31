/** Request construction, issuer discovery and presentation verification. */
export {
  PRESENTATION_VERSION,
  MAX_PROOFS_PER_REQUEST,
  MAX_PRESENTATION_BYTES,
  PRESENTATION_TS_SKEW_SECONDS,
  MIN_NONCE_CHARS,
  MAX_NONCE_CHARS,
} from "./CIPHERSUITE.js";
export {
  requestableMessages,
  type IssuerId,
  type IssuerKeyId,
  type MessageEncoding,
  type DisclosureRule,
  type ValueKind,
  type MessageSpec,
  type ExpGrid,
  type CredentialTypeId,
  type CredentialTypeEntry,
  type CredentialRegistry,
  CREDENTIAL_REGISTRY,
  IDENTITY_CREDENTIAL_TYPE,
} from "./registry.js";
export {
  identitySchema,
  schemaFromDefinition,
  createVerifiedSchemaResolver,
  createTrustedSchemaResolver,
  type CredentialSchemaId,
  type CredentialSchema,
  type SchemaResolver,
  type SchemaResolverError,
  type CreateSchemaResolverResult,
  type CreateVerifiedSchemaResolverResult,
} from "./schema.js";
export {
  type PresentationRequestCredential,
  type PresentationRequest,
  type PresentationRequestError,
  type ValidatePresentationRequestResult,
} from "./request.js";
export {
  clientPseudonymContext,
  decodeClientBinding,
  verifyClientBinding,
  fetchClientBinding,
  CLIENT_BINDING_TYPE,
  CLIENT_BINDING_PATH,
  MAX_CLIENT_BINDING_CHARS,
  CLIENT_BINDING_SKEW_SECONDS,
  type PresentationRequestClient,
  type ClientBindingPayload,
  type ClientBindingError,
  type ClientBindingJwk,
  type VerifyClientBindingInput,
  type VerifyClientBindingResult,
  type FetchClientBindingInput,
} from "./client-binding.js";
export {
  parseFactDefinition,
  definitionLayout,
  slotDisplayName,
  computeFactId,
  parseAndAddressFactDefinition,
  isFactId,
  type ShapeId,
  type ShapeSpec,
  CREDENTIAL_SHAPES,
  SHAPE_IDS,
  isShapeId,
  valueSlotName,
  type FactId,
  type FactValueSpec,
  type FactDefinition,
  type FactDefinitionError,
  type ParseFactDefinitionResult,
  type AddressFactDefinitionResult,
} from "./definition.js";
export {
  monthNumber,
  type MessageValue,
  canonicalOrigin,
} from "./encoding.js";
export {
  type ProofVerifyInput,
} from "./engine.js";
export {
  type PresentationProof,
  type Presentation,
  type IssuerKeyRecord,
  type CredentialIssuerDiscoveryDocument,
} from "./types.js";
export {
  parseDiscoveryDocument,
  parseIssuerKeyRecord,
  fetchCredentialIssuerKeys,
  CREDENTIAL_ISSUER_DISCOVERY_PATH,
  type DiscoveryDocumentError,
  type ParseDiscoveryResult,
  type FetchCredentialIssuerKeysInput,
} from "./discovery.js";
export {
  verifySignInPresentation,
  verifySignInPresentationWithProvenance,
  VERIFY_PRESENTATION_REASONS,
  type VerifyPresentationReason,
  type VerifiedCredential,
  type VerifyPresentationResult,
  type NonceProtection,
  type VerifySignInPresentationInput,
  type VerifiedFact,
  type VerifyPresentationWithProvenanceResult,
} from "./verifier.js";
export { validatePresentationRequest } from "./strict-request.js";
export type { BbsEngine } from "./verifier.js";
