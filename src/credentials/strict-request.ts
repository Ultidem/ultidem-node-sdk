import { validateWalletRequest, type ValidatePresentationRequestResult } from "./request.js";
import type { SchemaResolver } from "./schema.js";

/** Require every fact in a relying party request to resolve locally. */
export function validatePresentationRequest(input: unknown, resolver: SchemaResolver): ValidatePresentationRequestResult {
  return validateWalletRequest(input, resolver);
}
