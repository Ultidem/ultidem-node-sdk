import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import * as barrel from "../src/index.js";
import * as credentials from "../src/credentials/index.js";
import { isExtensionResponse } from "../src/extension/bridge.js";
import type { ExtensionRequest } from "../src/extension/protocol.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

describe("public surface", () => {
  it("exposes sign-in helpers at the package root", () => {
    expect(Object.keys(barrel)).toContain("verifySignInPresentation");
    expect(Object.keys(barrel)).toContain("validatePresentationRequest");
    expect(Object.keys(barrel)).toContain("requestSignInPresentation");
  });

  it("excludes global identity messages from the public protocol", () => {
    const protocol = readFileSync(
      path.join(ROOT, "src", "extension/protocol.ts"),
      "utf8",
    );
    // Check protocol declarations separately from explanatory comments.
    const code = protocol.replace(/\/\*[\s\S]*?\*\//gu, "");
    expect(code).not.toMatch(/ULTIDEM_IDENTITY_/u);
  });

  it("rejects global identity responses on the public bridge", () => {
    expect(
      isExtensionResponse({
        type: "ULTIDEM_IDENTITY_SIGNED_IN",
        requestId: "r",
        payload: {},
      }),
    ).toBe(false);
    expect(
      isExtensionResponse({
        type: "ULTIDEM_IDENTITY_CONNECTED",
        requestId: "r",
        payload: {},
      }),
    ).toBe(false);
    expect(
      isExtensionResponse({
        type: "ULTIDEM_CREDENTIAL_PRESENTED",
        requestId: "r",
        payload: { presentation: { v: 2, sub: "s", ts: 1, proofs: [] } },
      }),
    ).toBe(true);
  });

  it("rejects requests carrying a global identifier at compile time", () => {
    const bundle = {
      type: "ULTIDEM_IDENTITY_SIGN_IN",
      requestId: "r",
      payload: { challenge: "c", audience: "https://rp.example" },
    } as const;
    // @ts-expect-error The public surface excludes global identity requests.
    const forbidden: ExtensionRequest = bundle;
    expect(forbidden.type).toBe("ULTIDEM_IDENTITY_SIGN_IN");
  });

  it("keeps the issuer testkit out of the credentials barrel", () => {
    // Importing the verifier must not give callers a test issuer.
    expect(Object.keys(credentials)).not.toContain("createTestIssuer");
    expect(Object.keys(barrel)).not.toContain("createTestIssuer");
  });
});

const expected: Record<string, string[]> = JSON.parse(
  readFileSync("tests/__snapshots__/compiled-exports.json", "utf8"),
);

it("pins every module and its public exports", { timeout: 60_000 }, async () => {
  const pkg = JSON.parse(readFileSync("package.json", "utf8"));
  const actual: Record<string, string[]> = {};
  for (const [name, entry] of Object.entries<string | { import: string }>(
    pkg.exports,
  )) {
    if (name === "./button/one-signin.css") continue;
    const target = typeof entry === "string" ? entry : entry.import;
    const file = target.replace("./dist/", "../src/").replace(/\.js$/u, ".ts");
    const api = await import(/* @vite-ignore */ file);
    actual[pkg.name + name.slice(1)] = Object.keys(api).sort();
  }
  expect(actual).toEqual(expected);
});

it("pins type-only exports", { timeout: 60_000 }, async () => {
  const ts = await import("typescript");
  const pkg = JSON.parse(readFileSync("package.json", "utf8"));
  const entries = Object.entries<{ types: string }>(pkg.exports)
    .filter(([, entry]) => entry.types)
    .map(
      ([name, entry]) =>
        [
          name,
          entry.types.replace("./dist/", "src/").replace(/\.d\.ts$/, ".ts"),
        ] as const,
    );
  const program = ts.createProgram(
    entries.map(([, file]) => file),
    { module: ts.ModuleKind.NodeNext },
  );
  const checker = program.getTypeChecker();
  const names = Object.fromEntries(
    entries.map(([name, file]) => {
      const symbol = checker.getSymbolAtLocation(program.getSourceFile(file)!)!;
      const values = expected[pkg.name + name.slice(1)]!;
      return [
        name,
        checker
          .getExportsOfModule(symbol)
          .map((s) => s.name)
          .filter((key) => !values.includes(key))
          .sort(),
      ];
    }),
  );
  expect(names).toMatchSnapshot();
});
