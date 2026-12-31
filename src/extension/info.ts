import { createRequestId, requestExtension } from "./bridge.js";

/** Metadata reported by the installed extension. */
export interface ExtensionInfo {
  name: string;
  version: string;
  manifestVersion: number;
}

/** Read the extension manifest without prompting. Reject on cancellation, error or timeout. */
export const getExtensionInfo = async ({ signal }: { signal?: AbortSignal | undefined } = {}): Promise<ExtensionInfo> => {
  const response = await requestExtension({
    request: { type: "ULTIDEM_EXTENSION_GET_INFO", requestId: createRequestId(), payload: {} },
    signal,
  });
  if (response.type === "ULTIDEM_ERROR") throw new Error(response.payload.message);
  const { name, version, manifestVersion } = response.payload;
  return { name, version, manifestVersion };
};
