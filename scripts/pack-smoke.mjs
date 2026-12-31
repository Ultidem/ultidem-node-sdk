import { checkExamples } from "../tests/packed-examples.mjs";
import { copyFileSync, statSync } from "node:fs";
import { execFile } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { promisify } from "node:util";
import { checkPublicText } from "./boundary.mjs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Does the package we would PUBLISH actually work when installed?
 *
 * `npm test` runs against `src/`, which is not what a relying party gets. They
 * get the tarball: `dist/` plus whatever `files` and `exports` say. Every gap
 * between those two views is invisible to the test suite and visible to the
 * first person who installs it —
 *
 *   - an `exports` subpath pointing at a file the build does not emit (a new
 *     entrypoint added to package.json but not to `src/`, or vice versa);
 *   - a `files` list that drops something the exports map needs;
 *   - a bare import of a package that is only ever present because it is a
 *     devDependency here. Limit the probe to files installed in the consumer.
 *
 * None of those can be caught by importing from the source tree, because the
 * source tree has node_modules and does not go through the exports map. So this
 * builds the real tarball, installs it into a throwaway project that has
 * nothing else in it, and imports every advertised subpath the way a consumer
 * would.
 *
 * It also asserts the tarball does NOT carry `src/` or `tests/`: this is the
 * public package, and what ships is a published interface, not an accident of
 * the `files` list.
 */

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const execute = promisify(execFile);
const run = async (cmd, args, opts = {}) => {
  const { stdout } = await execute(cmd, args, { encoding: "utf8", timeout: 60_000, ...opts });
  return stdout;
};

const failures = [];
const fail = (message) => failures.push(message);

const readJson = (file) => JSON.parse(readFileSync(file, "utf8"));

/** Every file the exports map promises, as tarball-relative paths. */
const exportedFiles = (exportsMap) => {
  const out = [];
  for (const [subpath, entry] of Object.entries(exportsMap ?? {})) {
    if (typeof entry === "string") {
      out.push({ subpath, condition: "default", file: entry });
      continue;
    }
    for (const [condition, file] of Object.entries(entry ?? {})) {
      if (typeof file === "string") out.push({ subpath, condition, file });
    }
  }
  return out;
};

const main = async () => {
  const pkg = readJson(path.join(ROOT_DIR, "package.json"));
  const work = mkdtempSync(path.join(ROOT_DIR, ".pack-"));

  try {
    // 1. The real tarball. `npm pack` runs `prepare`, so this is a fresh build.
    process.stdout.write("pack: building the tarball...\n");
    await run("npm", ["pack", "--silent", "--pack-destination", work], { cwd: ROOT_DIR });
    const packed = readdirSync(work).filter(name => name.endsWith(".tgz"));
    if (packed.length !== 1) throw new Error("Expected one SDK tarball");
    const tarball = path.join(work, packed[0]);

    // 2. What is actually inside it.
    const extracted = path.join(work, "extracted");
    mkdirSync(extracted, { recursive: true });
    await run("tar", ["-xzf", tarball, "-C", extracted]);
    const packageDir = path.join(extracted, "package");
    const contents = new Set(
      (await run("tar", ["-tzf", tarball]))
        .split("\n")
        .filter(Boolean)
        // npm tarballs root everything under `package/`.
        .map((entry) => entry.replace(/^package\//, "")),
    );

    const inventory = readJson(path.join(ROOT_DIR, "tests/__snapshots__/packed-files.json"));
    const expected = readJson(path.join(ROOT_DIR, "tests/__snapshots__/compiled-exports.json"));
    for (const file of contents) {
      if (!inventory.includes(file)) fail("Unexpected packed file " + file);
      checkPublicText(file, readFileSync(path.join(packageDir, file), "utf8"));
    }
    for (const file of inventory) if (!contents.has(file)) fail("Missing packed file " + file);

    if (statSync(tarball).size > 400_000 || [...contents].reduce((size, name) =>
      size + statSync(path.join(packageDir, name)).size, 0) > 1_850_000) fail("Package exceeds size budget");

    // 3. Nothing internal leaked out. `files` is the whole gate here, and it is
    //    one line in package.json that nothing else checks.
    for (const forbidden of ["src/", "tests/"]) {
      const leaked = [...contents].filter((entry) => entry.startsWith(forbidden));
      if (leaked.length) {
        fail(`tarball carries ${leaked.length} ${forbidden} file(s) — check "files" in package.json`);
      }
    }
    for (const required of ["README.md", "LICENSE", "package.json"]) {
      if (!contents.has(required)) fail(`tarball is missing ${required}`);
    }

    // 4. Every advertised entrypoint exists as a file. Cheaper than an import
    //    and it names the exact `exports` key that is wrong.
    for (const { subpath, condition, file } of exportedFiles(pkg.exports)) {
      const rel = file.replace(/^\.\//, "");
      if (!contents.has(rel)) {
        fail(`exports["${subpath}"].${condition} -> ${file} is not in the tarball`);
      }
    }
    if (pkg.main && !contents.has(pkg.main.replace(/^\.\//, ""))) fail(`"main" (${pkg.main}) is not in the tarball`);
    if (pkg.types && !contents.has(pkg.types.replace(/^\.\//, ""))) fail(`"types" (${pkg.types}) is not in the tarball`);

    if (failures.length) throw new Error(failures.join("\n"));

    // 5. Install it somewhere with nothing else in it and import it as a
    //    consumer does — through the exports map, with no node_modules to fall
    //    back on. Installing the TARBALL rather than the directory matters:
    //    npm links a `file:` directory dependency, which would put the source
    //    tree's node_modules back on the resolution path and hide exactly the
    //    undeclared-dependency bug this is here to find.
    process.stdout.write("pack: installing the tarball into a clean project...\n");
    const consumer = path.join(work, "consumer");
    mkdirSync(consumer, { recursive: true });
    writeFileSync(
      path.join(consumer, "package.json"),
      `${JSON.stringify({ name: "pack-smoke-consumer", private: true, version: "1.0.0", type: "module" }, null, 2)}\n`,
    );
    await run("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", tarball], { cwd: consumer });

    // A stylesheet subpath (e.g. ./button/one-signin.css) is a file for a
    // bundler, not a module: step 4 already proved it is in the tarball.
    const isModule = (entry) => typeof entry !== "string" || entry.endsWith(".js");
    const subpaths = Object.entries(pkg.exports ?? { ".": {} })
      .filter(([, entry]) => isModule(entry))
      .map(([subpath]) => subpath);
    const specifiers = subpaths.map((s) => (s === "." ? pkg.name : `${pkg.name}/${s.replace(/^\.\//, "")}`));
    if (JSON.stringify(Object.keys(expected).sort()) !== JSON.stringify([...specifiers].sort())) {
      fail("The advertised module list changed");
    }
    const probe = path.join(consumer, "probe.mjs");
    writeFileSync(
      probe,
      `import { deepStrictEqual } from "node:assert";
const expected = ${JSON.stringify(expected)};
import { verifyIdToken, createIdTokenVerifier } from "@ultidem/sdk/oidc";
import { readFileSync } from "node:fs";
import * as extension from "@ultidem/sdk/extension";
import { requestSignInPresentation } from "@ultidem/sdk/identity";
import { defineSignInButtonElement, openSignInPortal } from "@ultidem/sdk/button";
if ([extension.requestExtension, extension.getExtensionInfo, requestSignInPresentation,
     defineSignInButtonElement, openSignInPortal].some(fn => typeof fn !== "function") ||
    ["checkExtensionFreshness", "LATEST_KNOWN_EXTENSION_VERSION", "compareSemver",
     "isExtensionResponseEnvelope", "exchange"].some(name => name in extension) ||
    extension.isExtensionResponse({ type: "ULTIDEM_EXTENSION_INFO", requestId: "r", payload: {} })) {
  throw new Error("Browser API boundary check failed");
}
import { sigSuiteOf } from "@ultidem/sdk/suite";
import {
  readFeedRoot, readFeedPage, readFeedErasures, readFeedChunks, isFeedFresh,
  LedgerStorageError, resumeLedgerEvaluator, verifyBatchProof, verifyBatchTx
} from "@ultidem/sdk/verify";
const key = readFileSync("node_modules/@ultidem/sdk/docs/keys/ledger-manifest.pub", "utf8").trim();
if (sigSuiteOf(key) !== "sig-1" ||
    [readFeedRoot, readFeedPage, readFeedErasures, readFeedChunks, isFeedFresh,
      LedgerStorageError, resumeLedgerEvaluator].some(fn => typeof fn !== "function") ||
    verifyBatchProof({}, {}, {}).reason !== "invalid-verification-policy" ||
    (await verifyBatchTx({}, {})).reason !== "invalid-verification-policy") {
  throw new Error("Ledger verification exports or policy checks failed");
}
if (typeof createIdTokenVerifier !== "function" ||
    (await verifyIdToken("bad", { clientId: "app", nonce: "expected" })).reason !== "TOKEN_MALFORMED") {
  throw new Error("OIDC verification failed");
}
${specifiers
        .map(
          (spec) =>
            `{\n  const m = await import(${JSON.stringify(spec)});\n` +
            `  const names = Object.keys(m).filter((k) => k !== "default");\n` +
            `  deepStrictEqual(names.sort(), expected[${JSON.stringify(spec)}]);\n` +
            `  if (names.length === 0) throw new Error(${JSON.stringify(`${spec} resolves but exports nothing`)});\n` +
            `  console.log("  ok", ${JSON.stringify(spec)}, "->", names.length, "export(s)");\n}`,
        )
        .join("\n")}\n`,
    );
    try {
      process.stdout.write(await run(process.execPath, ["--permission", "--allow-fs-read=" + consumer, probe], { cwd: consumer }));
    } catch (error) {
      fail(error.message);
      fail("importing the installed package failed — see the error above");
    }

    // 6. Types are only useful if a consumer's tsc can find them, which means
    //    every `import` condition needs its `types` sibling to exist too.
    for (const [subpath, entry] of Object.entries(pkg.exports ?? {})) {
      if (entry && typeof entry === "object" && entry.import && !entry.types) {
        fail(`exports["${subpath}"] has "import" but no "types" — consumers get \`any\``);
      }
    }
    await checkExamples(consumer, specifiers, run);
    const declared = readJson(path.join(packageDir, "package.json"));
    if (declared.version !== pkg.version) fail("packed version does not match package.json");
    if (!failures.length && process.env.SDK_ARCHIVE) copyFileSync(tarball, process.env.SDK_ARCHIVE);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  if (failures.length) {
    process.stderr.write(`\npack smoke: ${failures.length} problem(s)\n`);
    for (const f of failures) process.stderr.write(`  - ${f}\n`);
    process.exit(1);
  }
  process.stdout.write("pack smoke: the published tarball installs and every exported subpath imports\n");
};

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.stack : String(error)}\n`);
  process.exit(1);
});
