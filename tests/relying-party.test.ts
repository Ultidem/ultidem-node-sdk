import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import * as credentials from "../src/credentials/index.js";

it("verifies a signed fixture through the relying-party entry alone", { timeout: 60_000 }, async () => {
  const fixture = JSON.parse(readFileSync(new URL("../src/credentials/vectors/credential-vectors.json", import.meta.url), "utf8"));
  const result = await credentials.createVerifiedSchemaResolver(
    fixture.definitions.map((d: { factId: string; definition: unknown }) => [d.factId, d.definition]),
  );
  if (!result.ok) throw new Error(result.reason);
  const { request, presentation, origin, now, expected } = fixture.positive[1];
  expect(await credentials.verifySignInPresentation({
    request, presentation, origin, now, nonceAlreadyConsumed: true,
    resolver: result.resolver, issuerKeys: fixture.issuerKeys,
  })).toEqual({ ok: true, ...expected });
  for (const name of ["generateNymSecret", "beginIssuance", "buildPresentation", "createTestIssuer", "getDefaultEngine"]) {
    expect(credentials).not.toHaveProperty(name);
  }
});
