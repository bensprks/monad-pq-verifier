// Checks the page's Keccak code without a GPU: runs the JavaScript reference against known answers,
// then translates the generated WGSL kernel body to JavaScript and compares 300 random PoW digests
// (and the low-bit PoW test) with the reference.   Usage: node check_kernel.mjs
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import url from 'node:url';

const here = path.dirname(url.fileURLToPath(import.meta.url));
const html = fs.readFileSync(path.join(here, 'index.html'), 'utf8');
const js = html.match(/<script>\n([\s\S]*)<\/script>/)[1];
const pure = js.split('// ---------------------------------------------------------------- WebGPU plumbing')[0];
const m = new Function(pure + '\nreturn {keccak256, hex, powInput, powOk, genShader, RC};')();

const enc = new TextEncoder();
let fails = 0;
const expect = (name, ok) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}`); if (!ok) fails++; };
expect('keccak256("")', m.hex(m.keccak256(enc.encode(''))) === 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
expect('keccak256("abc")', m.hex(m.keccak256(enc.encode('abc'))) === '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');

const body = m.genShader(64).split('for (var j = 0u; j < prm.iters; j = j + 1u) {')[1].split('if (prm.mode == 1u)')[0];
const jsb = body
  .replace(/(\d+)u\b/g, '$1').replace(/0x80000000u/g, '0x80000000')
  .replace(/\bvar\b/g, 'let')
  .replace(/for \(let r = 0; r < 24; r = r \+ 1\) \{/, 'for (let r = 0; r < 24; r++) {')
  .replace(/let w = prm\.base \+ idx \* prm\.iters \+ j;/, '')
  .replace(/s([01])\.([xyzw])/g, (_, v, c) => `S[${4 * +v + 'xyzw'.indexOf(c)}]`)
  .replace(/ >> /g, ' >>> ');
const kernel = new Function('S', 'w', 'RCL', 'RCH', jsb + '\nreturn [a0l,a0h,a1l,a1h,a2l,a2h,a3l,a3h].map(x => x >>> 0);');
const rcl = m.RC.map(v => Number(v & 0xffffffffn)), rch = m.RC.map(v => Number(v >> 32n));
const P = 2 ** 31 - 2 ** 24 + 1;
let bad = 0;
for (let t = 0; t < 300; t++) {
  const seed = crypto.randomBytes(32);
  const S = Array.from({ length: 8 }, (_, i) => seed.readUInt32LE(4 * i));
  const w = crypto.randomInt(0, P);
  const words = kernel(S, w, rcl, rch);
  const got = Buffer.alloc(32);
  words.forEach((x, i) => got.writeUInt32LE(x, 4 * i));
  const want = m.keccak256(m.powInput(seed, w));
  if (got.toString('hex') !== m.hex(want)) bad++;
  const h = words[7];
  const bs = ((h << 24) | ((h << 8) & 0x00ff0000) | ((h >>> 8) & 0x0000ff00) | (h >>> 24)) >>> 0;
  for (const bits of [1, 4, 8, 13]) if (((bs & (2 ** bits - 1)) === 0) !== m.powOk(want, bits)) bad++;
}
expect('generated kernel = reference on 300 random PoW inputs (digest and low-bit test)', bad === 0);
process.exit(fails ? 1 : 0);
