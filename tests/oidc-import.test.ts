import { readFileSync } from "node:fs";
import ts from "typescript";
import { expect, it } from "vitest";

it("keeps credentials, ledger verification, HQC and BBS outside the OIDC import graph", () => {
  const seen = new Set<string>();
  function visit(url: URL) {
    if (seen.has(url.href)) return;
    seen.add(url.href);
    expect(url.pathname).not.toMatch(/\/(credentials|verify)\//u);
    const source = readFileSync(url, "utf8");
    for (const { fileName } of ts.preProcessFile(source).importedFiles) {
      expect(fileName).not.toContain("bbs-signatures");
      expect(fileName).not.toContain("hqc256");
      if (fileName.startsWith(".")) visit(new URL(fileName.replace(/\.js$/u, ".ts"), url));
    }
  }
  visit(new URL("../src/oidc/index.ts", import.meta.url));
});
