import { writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// Write the button's stylesheet out of the built module, so the CSS file a
// bundler imports (`@ultidem/sdk/button/one-signin.css`) is the very string
// `SIGN_IN_BUTTON_CSS` carries. Runs after tsc in `npm run build`.
const out = process.argv[2] ?? path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "dist");
// Convert Windows drive paths to file URLs before importing.
const { SIGN_IN_BUTTON_CSS } = await import(pathToFileURL(path.join(out, "button/styles.js")).href);
writeFileSync(path.join(out, "button/one-signin.css"), SIGN_IN_BUTTON_CSS);
