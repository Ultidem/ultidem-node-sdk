/**
 * Regenerate `src/credentials/vectors/credential-vectors.json` from the built
 * SDK. Run via `npm run vectors:generate` (which builds first). Seeded keys and
 * fixed clocks make every vector's verdict stable; proof bytes re-randomize.
 */
import { writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
// A file: URL, so the import also works on Windows (see write-button-css.mjs).
const { generateCredentialVectors } = await import(pathToFileURL(path.join(ROOT, ".tools/generate.js")).href);

const vectors = await generateCredentialVectors();
const out = path.join(ROOT, "src/credentials/vectors/credential-vectors.json");
writeFileSync(out, `${JSON.stringify(vectors, null, 2)}\n`);
process.stdout.write(`wrote ${out}: ${vectors.positive.length} positive, ${vectors.negative.length} negative\n`);
