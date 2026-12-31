import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

// In the isolated rebuild process, check the live files immediately after
// each operation that could remove one, before a later rename can restore it.
const keep = process.argv.slice(2);
let checks = 0;
for (const name of ["renameSync", "rmSync", "rmdirSync", "unlinkSync"]) {
  const original = fs[name];
  fs[name] = (...args) => {
    const result = original(...args);
    for (const file of keep) assert.ok(fs.existsSync(file), "Missing live output: " + file);
    checks++;
    return result;
  };
}
syncBuiltinESMExports();
await import(pathToFileURL(resolve("scripts/build.mjs")).href);
assert.ok(checks > 0, "No build mutations observed");
