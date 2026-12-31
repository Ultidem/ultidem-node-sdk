import { createRequestId, requestExtension } from "../extension/bridge.js";
import { getExtensionInfo } from "../extension/info.js";
import type { Presentation } from "../credentials/types.js";
import type { PresentationRequest } from "../credentials/request.js";

/**
 * Inputs for requesting a sign-in presentation from the extension.
 *
 * Your SERVER builds the request (it generates and stores the single-use
 * `nonce`, and names the facts and slots it wants), the page
 * hands it to the extension here, and the resulting presentation goes back to
 * your server for `verifySignInPresentation` (`@ultidem/sdk/credentials`).
 * Never treat the presentation as valid on the client.
 *
 * `request.origin` must be your site's canonical origin: the extension binds
 * every proof to the verified page origin and refuses a request for another.
 */
export interface RequestSignInPresentationInput {
  request: PresentationRequest;
  /**
   * Milliseconds to wait for the person to approve. Leave it out: the call
   * first checks that the extension is there, which fails within two seconds
   * if it is not, and then waits as long as the person takes. When you pass a
   * value that check is skipped and the value is the only limit (`0` is none).
   */
  timeoutMs?: number;
  /** Cancel either the availability check or the approval wait. */
  signal?: AbortSignal;
}

/** Request a presentation to send to the site's server for verification. */
export const requestSignInPresentation = async (
  input: RequestSignInPresentationInput,
): Promise<Presentation> => {
  if (typeof input.request?.nonce !== "string" || input.request.nonce.length === 0) {
    throw new Error(
      "A server-generated single-use nonce is required — without one the presentation is replayable.",
    );
  }
  if (input.timeoutMs === undefined) await getExtensionInfo({ signal: input.signal });
  const response = await requestExtension({
    request: {
      type: "ULTIDEM_CREDENTIAL_PRESENT",
      requestId: createRequestId(),
      payload: { request: input.request },
    },
    timeoutMs: input.timeoutMs,
    signal: input.signal,
  });
  if (response.type === "ULTIDEM_ERROR") {
    const { message, code } = response.payload;
    throw new Error(message || `Extension error (${code})`);
  }
  return response.payload.presentation;
};
