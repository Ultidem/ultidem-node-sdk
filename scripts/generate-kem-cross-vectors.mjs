// Keys made and wraps sealed by
// each kem-1 implementation (this SDK in Node, the extension's suite bundle,
// the phone) open in every other.
//
// This writes this SDK's fixture, tests/vectors/kem-1-cross/sdk.json: a kem-1
// key pair made here, a wrap sealed here to that key, and a wrap sealed here
// to the key in every other implementation's fixture already in that
// directory (copied in from its repo). An existing key is kept, so the wraps
// the other fixtures seal to it stay valid; only missing wraps are added.
// tests/kem-cross.test.ts opens every fixture in the directory.
//
//   npm run build && node scripts/generate-kem-cross-vectors.mjs
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";

import {
  generateKemKeyPair,
  wrapForRecipient,
} from "../dist/suite/index.js";

/** Purpose shared across interoperability fixtures. */
export const CROSS_PURPOSE = "kem-1-cross-check";
const ME = "sdk";
const DIR = new URL("../tests/vectors/kem-1-cross/", import.meta.url);
const file = new URL(`${ME}.json`, DIR);

const others = readdirSync(DIR)
  .filter((name) => name.endsWith(".json") && name !== `${ME}.json`)
  .map((name) => JSON.parse(readFileSync(new URL(name, DIR), "utf8")));

const mine = existsSync(file)
  ? JSON.parse(readFileSync(file, "utf8"))
  : {
      about:
        "kem-1 (ML-KEM-1024 + HQC-256 + P-384) made by @ultidem/sdk in Node: open in every other implementation.",
      implementation: ME,
      purpose: CROSS_PURPOSE,
      plaintextHex: Buffer.from(
        Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 1) & 0xff),
      ).toString("hex"),
      key: generateKemKeyPair(),
      wraps: {},
    };
const plaintext = new Uint8Array(Buffer.from(mine.plaintextHex, "hex"));
mine.wraps[ME] ??= wrapForRecipient(mine.key.publicKey, CROSS_PURPOSE, plaintext);
for (const other of others) {
  mine.wraps[other.implementation] ??= wrapForRecipient(
    other.key.publicKey,
    CROSS_PURPOSE,
    plaintext,
  );
}
writeFileSync(file, `${JSON.stringify(mine, null, 2)}\n`);
console.log(`wrote ${file.pathname}: wraps to ${Object.keys(mine.wraps).join(", ")}`);
