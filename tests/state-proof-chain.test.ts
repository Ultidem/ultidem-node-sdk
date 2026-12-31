import { expect, it } from "vitest";
import { verifySignedHeader } from "../src/verify/cometbft.js";
import { computeAppHash } from "../src/verify/ics23.js";
import chain from "./vectors/node/state-proof-chain.json" with { type: "json" };

for (const name of ["single", "multi"] as const) {
  it(`accepts the recorded ${name} validator commit`, () => {
    const { commit, validators } = chain[name];
    expect(verifySignedHeader(commit.signed_header, validators.validators).ok).toBe(true);
    expect(commit.signed_header.header.app_hash.toLowerCase()).toBe(chain.appHash);
  });
}

it("refuses a repeated signer in the recorded commit", () => {
  const header = structuredClone(chain.multi.commit.signed_header);
  header.commit.signatures[1] = header.commit.signatures[0]!;
  expect(verifySignedHeader(header, chain.multi.validators.validators).ok).toBe(false);
});

for (const { name, key, abci: { response } } of chain.queries) {
  it(`checks the recorded proof for ${name}`, () => {
    const [iavl, simple] = response.proofOps.ops;
    const fold = () => computeAppHash({
      key: Buffer.from(key, "hex"),
      value: Buffer.from(response.value ?? "", "base64"),
      iavlProof: Buffer.from(iavl!.data, "base64"),
      simpleProof: Buffer.from(simple!.data, "base64"),
      storeName: "anchor",
    });
    if (name.endsWith("_absent")) expect(fold).toThrow(/not an existence proof/u);
    else expect(Buffer.from(fold()).toString("hex")).toBe(chain.appHash);
  });
}
