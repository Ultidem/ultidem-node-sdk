// Statistical timing test of HQC-256 decapsulation on the WebAssembly build,
// in Node: the same two experiments, cropping and threshold as
// native/hqc-256/timing/dudect.c (read its header). Times are
// process.hrtime.bigint() nanoseconds around the backend's decapsulate()
// (which copies fixed-size inputs and outputs, the same for every input).
//
//   npm run build && node scripts/hqc-timing.mjs [measurements per experiment]
// (default 20000; npm run test:timing runs this after the native test.)
import { randomBytes } from "node:crypto";

import { hqc256Wasm } from "../dist/suite/hqc256.js";

const measurements = Number(process.argv[2] ?? 20000);
const POOL = 512;
const PERCENTILES = [1, 0.99, 0.95, 0.9, 0.75, 0.5];
const hqc = hqc256Wasm();
const { publicKey, secretKey } = hqc.keypair(new Uint8Array(randomBytes(112)));
const pool = Array.from(
  { length: POOL },
  () => hqc.encapsulate(publicKey, new Uint8Array(randomBytes(48))).cipherText,
);

const welch = () => ({ n: [0, 0], mean: [0, 0], m2: [0, 0] });
const add = (w, c, x) => {
  w.n[c] += 1;
  const d = x - w.mean[c];
  w.mean[c] += d / w.n[c];
  w.m2[c] += d * (x - w.mean[c]);
};
const tOf = (w) => {
  if (w.n[0] < 2 || w.n[1] < 2) return 0;
  const v0 = w.m2[0] / (w.n[0] - 1);
  const v1 = w.m2[1] / (w.n[1] - 1);
  return (w.mean[0] - w.mean[1]) / Math.sqrt(v0 / w.n[0] + v1 / w.n[1]);
};

const run = (experiment) => {
  const warm = Math.min(2000, Math.floor(measurements / 10));
  const first = [];
  let cut = [];
  const ws = PERCENTILES.map(welch);
  const coin = new Uint8Array(randomBytes(measurements + warm));
  for (let i = 0; i < measurements + warm; i += 1) {
    const c = coin[i] & 1;
    const src =
      experiment === 1 && c === 0 ? pool[0] : pool[Math.floor(Math.random() * POOL)];
    const input = Uint8Array.from(src);
    if (experiment === 0 && c === 1) {
      input[Math.floor(Math.random() * input.length)] ^= 1 << Math.floor(Math.random() * 8);
    }
    const t0 = process.hrtime.bigint();
    hqc.decapsulate(input, secretKey);
    const dt = Number(process.hrtime.bigint() - t0);
    if (i < warm) {
      first.push(dt);
      if (i === warm - 1) {
        first.sort((a, b) => a - b);
        cut = PERCENTILES.map((p) =>
          p >= 1 ? Infinity : first[Math.floor(p * (warm - 1))],
        );
      }
      continue;
    }
    PERCENTILES.forEach((_, k) => {
      if (dt <= cut[k]) add(ws[k], c, dt);
    });
  }
  let worst = 0;
  PERCENTILES.forEach((p, k) => {
    const t = tOf(ws[k]);
    console.log(
      `    crop ${String(p * 100).padStart(3)}%: n=${ws[k].n[0]}/${ws[k].n[1]} mean=${ws[k].mean[0].toFixed(0)}/${ws[k].mean[1].toFixed(0)} t=${t.toFixed(2)}`,
    );
    if (Math.abs(t) > Math.abs(worst)) worst = t;
  });
  return Math.abs(worst);
};

let failed = false;
console.log(`WebAssembly (Node ${process.version}):`);
for (const [x, name] of ["valid-vs-invalid", "fixed-vs-random"].entries()) {
  console.log(`${name} (${measurements} measurements, ns):`);
  const t = run(x);
  const ok = t < 10;
  console.log(`  ${name}: max |t| = ${t.toFixed(2)}: ${ok ? "pass" : "FAIL (|t| >= 10)"}`);
  failed ||= !ok;
}
process.exitCode = failed ? 1 : 0;
