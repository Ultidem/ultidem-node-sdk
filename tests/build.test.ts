import { exec, execFile } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { expect, it } from "vitest";

const build = (cwd: string) => promisify(exec)("npm run build", { cwd, timeout: 60_000 });

it.each([false, true])("keeps live outputs available, prunes deleted modules and preserves the last good build on error (maps: %s)", { timeout: 60_000 }, async maps => {
  const cwd = mkdtempSync(resolve(".build-test-"));
  const file = (name: string) => join(cwd, name);
  try {
    for (const name of ["package.json", "tsconfig.json", "tsconfig.build.json", "scripts"]) {
      cpSync(name, file(name), { recursive: true });
    }
    // Exercise atomic replacement and cleanup for both current and legacy outputs.
    if (maps) {
      const config = file("tsconfig.build.json");
      const settings = JSON.parse(readFileSync(config, "utf8"));
      Object.assign(settings.compilerOptions, { sourceMap: true, declarationMap: true });
      writeFileSync(config, JSON.stringify(settings));
    }
    mkdirSync(file("src/button"), { recursive: true });
    const styles = file("src/button/styles.ts");
    writeFileSync(styles, 'export const SIGN_IN_BUTTON_CSS: string = "button {}";');
    writeFileSync(file("src/obsolete.ts"), "export const old: number = 1;");
    await build(cwd);

    const extensions = maps ? [".js", ".js.map", ".d.ts", ".d.ts.map"] : [".js", ".d.ts"];
    const outputs = (base: string) => extensions.map(ext => file("dist/" + base + ext));
    const keep = outputs("button/styles");
    keep.push(file("dist/button/one-signin.css"));
    const stale = outputs("obsolete");
    expect([...keep, ...stale].every(existsSync)).toBe(true);
    rmSync(file("src/obsolete.ts"));
    // Observe each mutation in the rebuild process, including gaps too short to poll.
    await promisify(execFile)(process.execPath, [resolve("tests/check-live-build.mjs"), ...keep], { cwd, timeout: 60_000 });
    expect(stale.filter(existsSync)).toEqual([]);
    const snapshot = () => keep.map(path => readFileSync(path, "utf8"));
    const before = snapshot();
    writeFileSync(styles, "export const SIGN_IN_BUTTON_CSS: string = 42;");
    await expect(build(cwd)).rejects.toThrow();
    expect(snapshot()).toEqual(before);
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});
