import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

const ci = readFileSync(".github/workflows/ci.yml", "utf8");

it("tests the advertised Node floor and both newer major versions", () => {
  for (const path of ["package.json", "package-lock.json"]) {
    const pkg = JSON.parse(readFileSync(path, "utf8"));
    expect((pkg.packages?.[""] ?? pkg).engines.node).toBe(">=22.13.0");
  }
  expect(ci).toContain("node-version: [22.13.0, 24, 26]");
  expect(ci).toContain("if: matrix.node-version == 24");
  expect(ci).toMatch(/^ +node-version: 24$/m);
});

it("runs read-only CI for fork PRs including branches named staging", () => {
  expect(ci).toMatch(/permissions:\s+contents: read/);
  expect(ci).not.toMatch(/pull_request:\s+branches:/);
  for (const line of ci.split("\n").filter(line => line.includes("github.head_ref"))) {
    expect(line).toContain("|| github.event.pull_request.head.repo.full_name != github.repository");
  }
});
