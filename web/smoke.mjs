// Loads the built browser lab (web/pkg) in Node and checks it gives the lab's answers:
// every single break survived, and 40 of 45 pairs. Run web/build.sh first.
//   node web/smoke.mjs
import { readFileSync } from 'node:fs';
import { initSync, Lab } from './pkg/ropework_web.js';

initSync({ module: readFileSync(new URL('./pkg/ropework_web_bg.wasm', import.meta.url)) });

const NAMES = ['ML-KEM', 'HQC', 'RSA', 'NTRU Prime', 'AES-256', 'ChaCha20', 'ML-DSA', 'SLH-DSA', 'SHA-2', 'SHA-3'];
const lab = new Lab('Pay Ana 100 euros on Friday.');
const safe = (broken) => {
  const attack = lab.attack(broken);
  const result = !attack.read && !attack.changed && !attack.faked;
  attack.free();
  return result;
};

const fail = (message) => {
  console.error(`FAIL: ${message}`);
  process.exit(1);
};

if (!safe([])) fail('the attacker won with nothing broken');
const singles = NAMES.filter((name) => safe([name])).length;
if (singles !== 10) fail(`survived ${singles} of 10 single breaks`);

let pairs = 0;
let survived = 0;
for (let i = 0; i < NAMES.length; i++) {
  for (let j = i + 1; j < NAMES.length; j++) {
    pairs++;
    if (safe([NAMES[i], NAMES[j]])) survived++;
  }
}
if (pairs !== 45 || survived !== 40) fail(`survived ${survived} of ${pairs} pairs`);
if (safe(['AES-256', 'ChaCha20'])) fail('breaking both ciphers should reveal the message');

console.log('browser lab: 10 of 10 single breaks and 40 of 45 pairs survived');
