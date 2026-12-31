import { readFileSync, writeFileSync } from "node:fs";
import { format } from "prettier";
import ts from "typescript";
import pkg from "../package.json" with { type: "json" };

const entries = Object.entries(pkg.exports);
const program = ts.createProgram(
  entries.flatMap(([, entry]) => entry.types ?? []),
  {
    module: ts.ModuleKind.NodeNext,
  },
);
const checker = program.getTypeChecker();
const lines = [
  "# SDK API reference",
  "Use this reference to look up an exported function, constant or type by package entry point. Follow its name to the source. For a working integration, start with [OpenID Connect](oidc.md) or [direct sign-in](direct-sign-in.md).",
];
for (const [path, entry] of entries) {
  lines.push("## `" + pkg.name + path.slice(1) + "`");
  if (!entry.types) {
    lines.push(
      "Button stylesheet. Import this file through a bundler that supports CSS.",
    );
    continue;
  }
  const file = program.getSourceFile(entry.types);
  const symbols = checker.getExportsOfModule(checker.getSymbolAtLocation(file));
  for (const symbol of symbols.sort((a, b) =>
    a.name.localeCompare(b.name, "en"),
  )) {
    const target =
      symbol.flags & ts.SymbolFlags.Alias
        ? checker.getAliasedSymbol(symbol)
        : symbol;
    const source = target.declarations[0].getSourceFile().fileName;
    const name = "`" + symbol.name + "`";
    const path = source
      .split("dist/")
      .pop()
      .replace(/\.d\.ts$/, ".ts");
    const link = source.includes("node_modules")
      ? name
      : `[${name}](../src/${path})`;
    const kind = target.flags & ts.SymbolFlags.Value ? "" : " (type)";
    const comment = ts.displayPartsToString(
      target.getDocumentationComment(checker),
    );
    if (!comment) throw Error("Missing documentation for " + name);
    lines.push(
      "### " + link + kind,
      comment.replace(/\{@link ([^}]+)\}/g, "`$1`"),
      ...target
        .getJsDocTags(checker)
        .filter((tag) => tag.name === "param")
        .map((tag) =>
          ts.displayPartsToString(tag.text).replace(/^(\w+)/, "`$1` —"),
        ),
    );
  }
}
const page = await format(lines.join("\n\n"), { parser: "markdown" });
const output = "docs/api.md";
if (process.argv.includes("--check")) {
  if (readFileSync(output, "utf8") !== page)
    throw Error("Run npm run docs:api to update " + output);
} else writeFileSync(output, page);
