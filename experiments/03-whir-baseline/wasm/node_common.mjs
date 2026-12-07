// Shared by the Node-side runners: run metadata and the cold-download size of a build.

import { execSync } from 'node:child_process';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';

export const here = path.dirname(fileURLToPath(import.meta.url));

function walk(dir) {
  return readdirSync(dir).flatMap((f) => {
    const p = path.join(dir, f);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

// What a browser fetches before it can prove: the .wasm and the JS glue (plus, for threads,
// the worker helper). Type declarations are not fetched.
export function download(variant) {
  const dir = path.join(here, 'pkg', variant);
  const rows = walk(dir)
    .filter((p) => p.endsWith('.wasm') || p.endsWith('.js'))
    .sort()
    .map((p) => {
      const b = readFileSync(p);
      return { file: path.relative(dir, p), bytes: b.length, gzip9_bytes: gzipSync(b, { level: 9 }).length };
    });
  return { files: rows, bytes: rows.reduce((s, r) => s + r.bytes, 0), gzip9_bytes: rows.reduce((s, r) => s + r.gzip9_bytes, 0) };
}

export function hostInfo() {
  return {
    platform: process.platform,
    arch: process.arch,
    cpus: os.cpus().length,
    cpu: os.cpus()[0]?.model,
    mem_bytes: os.totalmem(),
    node: process.version,
    v8: process.versions.v8,
  };
}

export function gitHead() {
  try {
    return execSync('git rev-parse HEAD', { cwd: here, encoding: 'utf8' }).trim();
  } catch {
    return null;
  }
}

export function parseArgs(argv, defaults) {
  const a = { ...defaults };
  for (let i = 0; i < argv.length; i++) {
    const f = argv[i];
    if (f === '--no-prove') a.noProve = true;
    else if (f === '--no-grind') a.noGrind = true;
    else if (f === '--resume') a.resume = true;
    else if (f.startsWith('--')) a[f.slice(2)] = argv[++i];
  }
  return a;
}

export const DEFAULTS = {
  variant: 'st',
  threads: '1',
  ks: '16,18,20,22',
  lirs: '2,3,4,5',
  ff: '4',
  pow: '16',
  profile: '100',
  reps: '5',
  grind: '16:20,20:10,24:5,28:3',
  maxRunS: '120', // a warm-up proof slower than this: recorded infeasible, no timed runs (0 = no limit)
  slowRunS: '30', // a warm-up proof slower than this: at most 3 timed runs (0 = always --reps)
};

// The options runProve takes, from the command line.
export function proveOpts(a) {
  return { ff: Number(a.ff), pow: Number(a.pow), profile: Number(a.profile), limitMs: Number(a.maxRunS) * 1000, slowMs: Number(a.slowRunS) * 1000 };
}
