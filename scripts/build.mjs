import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, renameSync, rmSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

// Stage on the same filesystem for atomic renames. A failed compile can
// emit partial results, and a linked consumer may read dist during a rebuild.
const stage = mkdtempSync(".build-");
try {
  const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");
  execFileSync(process.execPath, [tsc, "-p", "tsconfig.build.json", "--outDir", stage], { stdio: "inherit" });
  execFileSync(process.execPath, ["scripts/write-button-css.mjs", stage], { stdio: "inherit" });

  // Rename over each live file atomically before dropping obsolete outputs.
  mkdirSync("dist", { recursive: true });
  const emitted = new Set(readdirSync(stage, { recursive: true }));
  for (const name of emitted) {
    const from = join(stage, name);
    const to = join("dist", name);
    if (statSync(from).isDirectory()) mkdirSync(to, { recursive: true });
    else renameSync(from, to);
  }
  for (const name of readdirSync("dist", { recursive: true })) {
    if (!emitted.has(name)) rmSync(join("dist", name), { recursive: true, force: true });
  }
} finally {
  rmSync(stage, { recursive: true, force: true });
}
