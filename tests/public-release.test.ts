import { expect, it } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { checkPublicText } from "../scripts/boundary.mjs";

it("keeps the public version in sync across the package, lockfile and changelog", () => {
  const { version } = JSON.parse(readFileSync("package.json", "utf8"));
  const lock = JSON.parse(readFileSync("package-lock.json", "utf8"));
  expect(version).toBe("1.0.0");
  expect(lock.version).toBe(version);
  expect(lock.packages[""].version).toBe(version);
  const headings = readFileSync("CHANGELOG.md", "utf8").match(/^## \[\d.*$/gm);
  expect(headings?.[0]).toBe(`## [${version}]`);
});

it("checks public prose, file paths and comments", () => {
  for (const marker of [
    "ISSUE" + "-123",
    "<tool-" + "context>",
    "localhost:" + "37700",
    ["user", "example.org"].join("@"),
    "ultidem-" + "unknown",
    "ultidem-node-sdk" + "-unknown",
    "NOT YET" + " IMPLEMENTED",
    "future" + " suites",
  ]) {
    for (const file of ["AGENTS.md", "README.md", "llms.txt"])
      expect(() => checkPublicText(file, marker)).toThrow();
    expect(() =>
      checkPublicText("case.test.ts", `it("${marker}", run)`),
    ).toThrow();
    expect(() => checkPublicText("source.ts", "// " + marker)).toThrow();
  }
  // A long gap before an inline comment must still expose editorial text.
  const gap = " ".repeat(49_153);
  const marker = "ISSUE" + "-123";
  expect(() =>
    checkPublicText("source.ts", `run();${gap}// ${marker}`),
  ).toThrow(/private reference/);
  expect(() =>
    checkPublicText("vector.json", JSON.stringify({ input: gap + marker })),
  ).not.toThrow();
  const unknown = "ULTIDEM-" + "Unlisted";
  expect(() => checkPublicText(unknown + ".ts", "")).toThrow();
  expect(() =>
    checkPublicText("source.ts", `const name = "${unknown}"`),
  ).toThrow();
  expect(() =>
    checkPublicText("guide.md", "ultidem-node-sdk.git"),
  ).not.toThrow();
  expect(() => checkPublicText("tests/ad" + "r012.test.ts", "")).toThrow();
});

it("publishes only tested archives with an isolated identity", () => {
  const release = readFileSync(".github/workflows/release.yml", "utf8");
  const [gate, publish] = release.split("\n  publish:");
  expect(gate).not.toContain("id-token: write");
  expect(publish).toContain("id-token: write");
  expect(publish).toContain("--provenance");
  expect(publish).toContain("sha256sum --check sdk.tgz.sha256");
  expect(publish).not.toMatch(/npm ci|checkout@|NPM_TOKEN/);
  for (const file of [
    release,
    readFileSync(".github/workflows/ci.yml", "utf8"),
  ]) {
    for (const [, ref] of file.matchAll(/uses: actions\/[^@]+@(\S+)/g))
      expect(ref).toMatch(/^[a-f0-9]{40}$/);
  }
});

it("checks public scripts, comments, guides, workflows and paths", () => {
  for (const root of [
    "tests",
    "src",
    ".github",
    "native",
    "scripts",
    "docs",
    "bench",
    ".",
  ]) {
    for (const entry of readdirSync(root, {
      recursive: root !== ".",
      withFileTypes: true,
    })) {
      if (!entry.isFile() || entry.name === ".git") continue;
      const file = entry.parentPath + "/" + entry.name;
      if (/(^|[/\\])(?:\.env|secrets)/i.test(file)) continue;
      const bytes = readFileSync(file);
      checkPublicText(file, bytes.includes(0) ? "" : bytes.toString());
    }
  }
}, 60_000);

it("keeps vector descriptions public without rewriting protocol inputs", () => {
  const root = "tests/vectors/";
  for (const name of readdirSync(root, { recursive: true, encoding: "utf8" })) {
    if (!name.endsWith(".json")) continue;
    JSON.parse(readFileSync(root + name, "utf8"), (key, value) => {
      if (
        /^(?:_|about$|note$|description$)/u.test(key) &&
        typeof value === "string"
      ) {
        checkPublicText(name + ".txt", value);
        expect(value, name).not.toMatch(
          /(?:ROADMAP|scripts\/|\.mjs\b|§\d|\bGV ?\d+)/u,
        );
      }
      return value;
    });
  }
}, 60_000);
