import type { PresentationRequest } from "../credentials/request.js";
import type { Presentation } from "../credentials/types.js";

/** Page requests for a presentation or installed extension metadata. */
export type ExtensionRequest =
  | {
      type: "ULTIDEM_CREDENTIAL_PRESENT";
      requestId: string;
      /** Direct requests bind the browser origin to the registered client. */
      payload: { request: PresentationRequest };
    }
  | {
      type: "ULTIDEM_EXTENSION_GET_INFO";
      requestId: string;
      payload: Record<string, never>;
    };

/** Public extension replies, including errors for either request. */
export type ExtensionResponse =
  | {
      type: "ULTIDEM_CREDENTIAL_PRESENTED";
      requestId: string;
      payload: { presentation: Presentation };
    }
  | {
      type: "ULTIDEM_EXTENSION_INFO";
      requestId: string;
      payload: {
        name: string;
        /** Version string from manifest.json. */
        version: string;
        /** Manifest schema version (3 for MV3). */
        manifestVersion: number;
      };
    }
  | {
      type: "ULTIDEM_ERROR";
      requestId: string;
      payload: { code: string; message: string };
    };
