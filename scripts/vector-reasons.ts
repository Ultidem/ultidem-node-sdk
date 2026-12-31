import type { VerifyPresentationReason } from "../dist/credentials/verifier.js";

/**
 * Reasons no wire vector can express, because they depend on RP-side state the
 * vector file does not carry. Unit tests cover nonce checks and engine availability.
 */
export const HOOK_ONLY_REASONS: ReadonlySet<VerifyPresentationReason> = new Set<VerifyPresentationReason>([
  "NONCE_REPLAYED",
  "ENGINE_UNAVAILABLE",
]);
