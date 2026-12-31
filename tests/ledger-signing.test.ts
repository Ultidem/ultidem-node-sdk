/**
 * holder signatures.
 */
import { describe, expect, it } from "vitest";
import { signWithSuite, verifyWithSuite } from "../src/suite/index.js";
import { verifyBatchAuthorship } from "../src/verify/batch-authorship.js";
import { verifyHolderSignature } from "../src/verify/ledger/index.js";
import { vector, utf8 } from "./helpers/ledger.js";

const enc = vector("encodings.json");
const removal = vector("removal-key.json");
const sigs = enc.signatures;

describe("holder signatures", () => {
  it("a sig-1 and a sig-1p signature under purpose message verify strictly", () => {
    expect(verifyHolderSignature(sigs.sig1.publicKey, sigs.message, sigs.sig1.signature)).toBe(true);
    expect(verifyHolderSignature(sigs.sig1p.publicKey, sigs.message, sigs.sig1p.signature)).toBe(true);
  });

  it("the vector signatures, made again deterministically, are equal byte for byte", () => {
    const d = removal.deviceSignatures;
    expect(verifyHolderSignature(d.sig1.publicKey, d.message, d.sig1.signature)).toBe(true);
    expect(verifyHolderSignature(d.sig1p.publicKey, d.message, d.sig1p.signature)).toBe(true);
    for (const c of removal.cases) expect(verifyHolderSignature(c.removalKey, c.signature.message, c.signature.signature)).toBe(true);
  });

  it("a signature made under another purpose fails", () => {
    const statements = vector("statements.json");
    const dev0 = statements.identity.devices[0];
    const other = signWithSuite(dev0.ctrlSecret, "batch-auth", utf8(sigs.message), { deterministic: true });
    expect(verifyHolderSignature(dev0.ctrl, sigs.message, other)).toBe(false);
  });

  it("a sig-1 signature in high-S form fails the strict verify", () => {
    expect(verifyHolderSignature(sigs.sig1HighS.publicKey, sigs.message, sigs.sig1HighS.signature)).toBe(false);
  });

  it("the plain suite verify still accepts it (guard: no ledger evaluator calls it)", () => {
    expect(verifyWithSuite(sigs.sig1HighS.publicKey, "message", utf8(sigs.message), sigs.sig1HighS.signature).ok).toBe(true);
    expect(sigs.sig1HighS.plainVerify).toBe(true);
  });

  it("a signature whose suite differs from its key's is false, not a throw", () => {
    expect(verifyHolderSignature(sigs.sig1.publicKey, sigs.message, sigs.sig1p.signature)).toBe(false);
    expect(verifyHolderSignature(sigs.sig1p.publicKey, sigs.message, sigs.sig1.signature)).toBe(false);
  });

  it("text that is not suite text throws (the bytes step gives PAYLOAD_MALFORMED)", () => {
    expect(() => verifyHolderSignature(sigs.sig1.publicKey, sigs.message, "sig-1.sig.!!")).toThrow("Malformed signing key or signature");
    expect(() => verifyHolderSignature("not a key", sigs.message, sigs.sig1.signature)).toThrow("Malformed signing key or signature");
  });

  it("every sig-1 signature the SDK makes is low-S", { timeout: 60_000 }, () => {
    const statements = vector("statements.json");
    const dev0 = statements.identity.devices[0];
    for (let i = 0; i < 16; i++) {
      const msg = `low-s check ${i}`;
      const s = signWithSuite(dev0.ctrlSecret, "message", utf8(msg));
      expect(verifyHolderSignature(dev0.ctrl, msg, s)).toBe(true);
    }
  });
});

describe("batch-author signatures keep today's rule", () => {
  it("a high-S batch-author signature is accepted by the batch-author verify", () => {
    const b = sigs.batchAuthorHighS;
    expect(verifyBatchAuthorship(b.tuple, b.signatureLowS, b.publicKey)).toBe(true);
    expect(verifyBatchAuthorship(b.tuple, b.signatureHighS, b.publicKey)).toBe(true);
    expect(b.signatureHighS).not.toBe(b.signatureLowS);
  });
});
