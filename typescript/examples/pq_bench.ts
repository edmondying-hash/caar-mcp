/** Sign/verify timings per alg in node:crypto (Node 24.7+ for the PQ rows). */
import { performance } from "node:perf_hooks";
import {
  ALG_MLDSA65,
  ALG_MLDSA65_ED25519,
  ALG_SLHDSA_SHA2_128F,
  ALG_SLHDSA_SHA2_128S,
  Ed25519Signer,
  ES256Signer,
  PqSigner,
  pqSupported,
  type PqAlgorithm,
} from "../src/index.js";
import { signBytes, verifyBytes } from "../src/keys.js";
import { signEncodedSync } from "../src/signer.js";

const payload = Buffer.alloc(600, 120);
const median = (xs: number[]) => xs.sort((a, b) => a - b)[Math.floor(xs.length / 2)];

function bench(name: string, signer: { publicKey(): unknown; signSync(p: Uint8Array): Uint8Array; alg: string }, n: number) {
  const s: number[] = [];
  const v: number[] = [];
  for (let i = 0; i < n; i++) {
    let t = performance.now();
    const sig = signEncodedSync(signer as never, payload);
    s.push(performance.now() - t);
    t = performance.now();
    verifyBytes(signer.publicKey() as never, sig, payload, "hop");
    v.push(performance.now() - t);
  }
  console.log(`${name.padEnd(20)} sign ${median(s).toFixed(3).padStart(9)} ms   verify ${median(v).toFixed(3).padStart(7)} ms`);
}

void signBytes;
bench("EdDSA", new Ed25519Signer(), 200);
bench("ES256", new ES256Signer(), 200);
for (const alg of [ALG_MLDSA65, ALG_MLDSA65_ED25519, ALG_SLHDSA_SHA2_128S, ALG_SLHDSA_SHA2_128F] as PqAlgorithm[]) {
  if (!pqSupported(alg)) {
    console.log(`${alg.padEnd(20)} not available on this Node build`);
    continue;
  }
  bench(alg, new PqSigner(null, null, alg), alg === ALG_SLHDSA_SHA2_128S ? 5 : 50);
}
