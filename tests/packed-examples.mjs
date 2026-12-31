import {
  readFileSync,
  writeFileSync,
  readdirSync,
  copyFileSync,
} from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { rolldown } from "rolldown";
import { chromium } from "playwright-core";

/** Compile the installed documentation and run its modules as a consumer. */
export async function checkExamples(consumer, specifiers, run) {
  const sdk = join(consumer, "node_modules/@ultidem/sdk");
  const examples = [];
  const write = (name, body) => writeFileSync(join(consumer, name), body);
  for (const file of [
    "README.md",
    "llms.txt",
    // The generated API reference lives on GitHub, outside the tarball.
    "docs/api.md",
    ...readdirSync(join(sdk, "docs"), { recursive: true })
      .filter((f) => f.endsWith(".md"))
      .map((f) => "docs/" + f),
  ]) {
    const source = readFileSync(
      file === "docs/api.md" ? file : join(sdk, file),
      "utf8",
    );
    let index = 0;
    for (const [, lang, code] of source.matchAll(
      /^```(\w*)\n([\s\S]*?)^```$/gmu,
    )) {
      if (lang !== "ts" && lang !== "js")
        throw Error("Unsupported example in " + file);
      const name = file.split("/").pop().split(".")[0] + ++index;
      write(name + "." + lang, code);
      examples.push(name);
    }
    if (source.split("```").length !== 2 * index + 1)
      throw Error("Unchecked example in " + file);
  }
  write(
    "entries.ts",
    specifiers.map((s, i) => `import * as entry${i} from "${s}";`).join("\n"),
  );
  copyFileSync("tests/consumer.types.mts", join(consumer, "consumer.mts"));
  const tsc = join(process.cwd(), "node_modules/typescript/bin/tsc");
  for (const browser of [false, true]) {
    const compilerOptions = {
      strict: true,
      skipLibCheck: false,
      exactOptionalPropertyTypes: true,
      module: browser ? "ESNext" : "NodeNext",
      moduleResolution: browser ? "Bundler" : "NodeNext",
      target: "ES2022",
      types: browser ? [] : ["node"],
      outDir: "out",
      allowJs: true,
      checkJs: true,
      resolveJsonModule: true,
      noEmit: browser,
    };
    write(
      "tsconfig.json",
      JSON.stringify({ compilerOptions, include: ["*.ts", "*.js", "*.mts"] }),
    );
    try {
      await run(process.execPath, [tsc], { cwd: consumer });
    } catch (err) {
      throw Error([err.stdout, err.stderr, err.message, err.signal].join("\n"));
    }
  }
  copyFileSync("tests/example-calls.mjs", join(consumer, "calls.mjs"));
  write(
    "examples.mjs",
    `import { exercise } from "./calls.mjs";
    const modules = {};
    for (const name of ${JSON.stringify(examples)}) modules[name] = await import("./out/" + name + ".js");
    await exercise(modules);`,
  );
  try {
    await run(
      process.execPath,
      ["--permission", "--allow-fs-read=" + consumer, "examples.mjs"],
      { cwd: consumer },
    );
  } catch (err) {
    throw Error(err.stderr || err.message);
  }

  const browser =
    process.env.SDK_BROWSER === "1"
      ? await chromium.launch({
          timeout: 60_000,
          args: [
            "--disable-background-networking",
            "--host-resolver-rules=MAP * ~NOTFOUND",
          ],
        })
      : null;
  try {
    const page = await browser?.newPage();
    page?.setDefaultTimeout(60_000);
    for (const [entry, limit] of Object.entries({
      button: 16000,
      extension: 2600,
      identity: 5500,
    })) {
      write(
        "bundle.js",
        `import * as api from "@ultidem/sdk/${entry}"; globalThis.sdk = api;`,
      );
      const build = await rolldown({
        cwd: consumer,
        input: "bundle.js",
        platform: "browser",
        onwarn(w) {
          throw Error(w.message);
        },
      });
      try {
        const { output } = await build.generate({
          format: "iife",
          minify: true,
        });
        const code = output[0].code;
        const size = gzipSync(code).length;
        if (output.length !== 1 || size > limit)
          throw Error(entry + " browser bundle exceeds budget: " + size);
        if (page) {
          await page.addScriptTag({ content: code });
          if (!(await page.evaluate(() => Object.keys(globalThis.sdk).length)))
            throw Error("Empty browser API");
        }
        console.log(`  ${entry} browser gzip: ${size} bytes`);
      } finally {
        await build.close();
      }
    }
  } finally {
    await browser?.close();
  }
}
