import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

/**
 * The reason-code registry: every reason code the package exports, per entry
 * point, pinned in `tests/__snapshots__/reason-codes.json`.
 *
 * A reason code is a wire contract. Relying parties branch on
 * `result.reason === "NONCE_REPLAYED"`, dashboards map codes to messages, and
 * other Ultidem repos persist them. Renaming or dropping one is a breaking
 * change even when every type in this repo still checks — the consumer's
 * string literal is in THEIR repo. So any change to the set fails this test
 * until it is made deliberately:
 *
 *   1. bump the version (removing/renaming a code is a breaking change; adding
 *      one is a minor change — consumers with exhaustive switches must handle it);
 *   2. record it in CHANGELOG.md;
 *   3. regenerate: `npx vitest run tests/reason-code-registry.test.ts -u`.
 *
 * What counts as a reason code (derived from the compiler, not a hand list, so
 * a new code cannot be forgotten):
 *   - an exported type alias named `*Reason`, `*Error`, `*Refusal` or `*Code`
 *     whose type is a union of string literals — every literal;
 *   - an exported const that is a tuple/array of string literals whose name
 *     ends in `_REASONS` / `_CODES`;
 *   - any exported type, interface, or function return type (Promises
 *     unwrapped) with a `reason` or `code` property typed as string literals.
 */

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

type Registry = Record<string, Record<string, string[]>>;

const NAME_RE = /(Reason|Error|Refusal|Code)$/;
const CONST_NAME_RE = /_(REASONS|CODES)$/;
const PROPS = ["reason", "code"] as const;

const entryPoints = (): Array<{ subpath: string; file: string }> => {
  const pkg = JSON.parse(readFileSync(path.join(ROOT, "package.json"), "utf8")) as {
    exports: Record<string, { types: string } | string>;
  };
  // A bare string is a non-module file (the button stylesheet): no reason codes.
  const modules = Object.entries(pkg.exports).filter(
    (e): e is [string, { types: string }] => typeof e[1] !== "string",
  );
  return modules.map(([subpath, entry]) => ({
    subpath,
    file: path.join(ROOT, entry.types.replace(/^\.\/dist\//, "src/").replace(/\.d\.ts$/, ".ts")),
  }));
};

const stringLiterals = (type: ts.Type): string[] => {
  const members = type.isUnion() ? type.types : [type];
  const out: string[] = [];
  for (const member of members) {
    if (member.isStringLiteral()) out.push(member.value);
  }
  return out;
};

const allStringLiterals = (type: ts.Type): boolean => {
  const members = type.isUnion() ? type.types : [type];
  return members.length > 0 && members.every((m) => m.isStringLiteral());
};

const buildRegistry = (): Registry => {
  const entries = entryPoints();
  const program = ts.createProgram(
    entries.map((e) => e.file),
    {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.NodeNext,
      moduleResolution: ts.ModuleResolutionKind.NodeNext,
      strict: true,
      skipLibCheck: true,
      noEmit: true,
    },
  );
  const checker = program.getTypeChecker();

  const reasonProps = (type: ts.Type, seen: Set<ts.Type>): string[] => {
    if (seen.has(type)) return [];
    seen.add(type);
    const out: string[] = [];
    // Unwrap Promise<T>.
    if (type.getSymbol()?.getName() === "Promise") {
      const [promised] = checker.getTypeArguments(type as ts.TypeReference);
      return promised ? reasonProps(promised, seen) : [];
    }
    const members = type.isUnion() ? type.types : [type];
    for (const member of members) {
      for (const prop of PROPS) {
        const symbol = member.getProperty(prop);
        if (!symbol) continue;
        const propType = checker.getTypeOfSymbol(symbol);
        if (allStringLiterals(checker.getNonNullableType(propType))) {
          out.push(...stringLiterals(checker.getNonNullableType(propType)));
        }
      }
    }
    return out;
  };

  const registry: Registry = {};
  for (const { subpath, file } of entries) {
    const source = program.getSourceFile(file);
    if (!source) throw new Error(`entry point ${subpath} -> ${file} is not in the program`);
    const moduleSymbol = checker.getSymbolAtLocation(source);
    if (!moduleSymbol) continue;
    const found: Record<string, string[]> = {};
    for (const exported of checker.getExportsOfModule(moduleSymbol)) {
      const name = exported.getName();
      const symbol =
        exported.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(exported) : exported;
      const codes = new Set<string>();

      if (symbol.flags & (ts.SymbolFlags.TypeAlias | ts.SymbolFlags.Interface)) {
        const type = checker.getDeclaredTypeOfSymbol(symbol);
        if (NAME_RE.test(name) && allStringLiterals(type)) {
          for (const code of stringLiterals(type)) codes.add(code);
        }
        for (const code of reasonProps(type, new Set())) codes.add(code);
      }

      if (symbol.flags & ts.SymbolFlags.Variable && CONST_NAME_RE.test(name)) {
        const type = checker.getTypeOfSymbol(symbol);
        const element = checker.isArrayType(type) || checker.isTupleType(type)
          ? checker.getIndexTypeOfType(type, ts.IndexKind.Number)
          : undefined;
        if (element && allStringLiterals(element)) {
          for (const code of stringLiterals(element)) codes.add(code);
        }
      }

      if (symbol.flags & ts.SymbolFlags.Function) {
        const type = checker.getTypeOfSymbol(symbol);
        for (const signature of type.getCallSignatures()) {
          for (const code of reasonProps(signature.getReturnType(), new Set())) codes.add(code);
        }
      }

      if (codes.size > 0) found[name] = [...codes].sort();
    }
    if (Object.keys(found).length > 0) {
      registry[subpath] = Object.fromEntries(
        Object.entries(found).sort(([a], [b]) => a.localeCompare(b)),
      );
    }
  }
  return registry;
};

describe("reason-code registry", () => {
  it("every exported reason code matches the committed registry", async () => {
    const registry = buildRegistry();
    // Guard the extractor itself: if it silently found nothing, the snapshot
    // would pin an empty object and every rename would pass.
    expect(registry["./credentials"]?.["VerifyPresentationReason"]).toContain("NONCE_REPLAYED");
    expect(registry["./verify"]?.["VerifyReason"]?.length ?? 0).toBeGreaterThan(0);
    const credentials = registry["./credentials"]!;
    for (const name of ["verifySignInPresentation", "verifySignInPresentationWithProvenance"]) {
      expect(credentials[name]).toEqual(credentials.VERIFY_PRESENTATION_REASONS);
    }
    expect(registry["./credentials/protocol"]?.buildPresentation).toContain("ORIGIN_MISMATCH");
    // Cancellation rejects the local wait without adding a protocol reason.
    expect(registry["./extension"]?.["requestExtension"]).toBeUndefined();
    expect(registry["./identity"]?.["requestSignInPresentation"]).toBeUndefined();
    // The ledger format has no envelope-extras root, so no reason names one;
    // a record outside the grammar has its own.
    expect(registry["./verify"]?.["VerifyReason"]).not.toContain("envelope-extras-mismatch");
    expect(registry["./verify"]?.["VerifyReason"]).toContain("envelope-invalid");
    for (const name of ["VerifyReason", "verifyBatchProof", "verifyBatchTx"]) {
      expect(registry["./verify"]?.[name]).toContain("invalid-verification-policy");
    }
    await expect(`${JSON.stringify(registry, null, 2)}\n`).toMatchFileSnapshot(
      "./__snapshots__/reason-codes.json",
    );
  }, 60_000);
});
