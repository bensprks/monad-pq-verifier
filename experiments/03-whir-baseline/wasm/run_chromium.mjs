// Time the WASM prover in headless Chromium: serve this directory with COOP/COEP, open the
// benchmark page, wait for its report, add host metadata and write it.
//
//   node run_chromium.mjs --variant st --env wasm-chromium-1t --out ../results/wasm/wasm-chromium-1t.json
//   node run_chromium.mjs --variant mt --threads 8 --env wasm-chromium-8t --out ../results/wasm/wasm-chromium-8t.json
//
// Same options as run_node.mjs (except --resume), plus --chrome PATH (default: Playwright's
// Chrome for Testing) and --timeoutMin (per configuration or grinding size, default 20).

import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, readdirSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { startServer } from './serve.mjs';
import { DEFAULTS, download, gitHead, hostInfo, parseArgs } from './node_common.mjs';

function defaultChrome() {
  const base = path.join(os.homedir(), 'Library/Caches/ms-playwright');
  const dirs = readdirSync(base).filter((d) => /^chromium-\d+$/.test(d)).sort((x, y) => Number(y.split('-')[1]) - Number(x.split('-')[1]));
  return path.join(base, dirs[0], 'chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing');
}

const a = parseArgs(process.argv.slice(2), DEFAULTS);
const threads = a.variant === 'mt' ? Number(a.threads) : 1;
const env = a.env ?? `wasm-chromium-${threads}t`;
const chrome = a.chrome ?? defaultChrome();
const loadavg = [];
let finish;
const finished = new Promise((r) => (finish = r));
const { server, port } = await startServer({
  onLog: (m) => {
    loadavg.push({ t: new Date().toISOString(), msg: m, loadavg: os.loadavg() });
    console.error(m);
  },
  onResults: async (r) => finish(r),
});

const q = new URLSearchParams({ variant: a.variant, threads: String(threads), env, ks: a.ks, lirs: a.lirs, reps: a.reps, grind: a.grind, ff: a.ff, pow: a.pow, profile: a.profile, maxRunS: a.maxRunS, slowRunS: a.slowRunS });
if (a.noProve) q.set('noProve', '1');
if (a.noGrind) q.set('noGrind', '1');
if (a.timeoutMin) q.set('timeoutMin', a.timeoutMin);
const url = `http://127.0.0.1:${port}/www/index.html?${q}`;
const profile = mkdtempSync(path.join(os.tmpdir(), 'whir-chromium-'));
const version = execFileSync(chrome, ['--version'], { encoding: 'utf8' }).trim();
const flags = ['--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-background-networking', '--disable-component-update', '--disable-sync', `--user-data-dir=${profile}`];
const proc = spawn(chrome, [...flags, url], { stdio: ['ignore', 'ignore', 'pipe'] });
let stderr = '';
proc.stderr.on('data', (d) => (stderr = (stderr + d).slice(-20000)));
proc.on('exit', (code) => finish({ crashed: true, code, stderr: stderr.slice(-4000) }));

const report = await finished;
if (proc.exitCode === null) {
  const exited = new Promise((r) => proc.once('exit', r));
  proc.kill();
  await exited;
}
server.close();
rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
if (report.crashed) {
  console.error(`Chromium exited (${report.code}) before reporting:\n${report.stderr}`);
  process.exit(1);
}
Object.assign(report, {
  browser: version,
  browser_flags: flags.filter((f) => !f.startsWith('--user-data-dir')),
  host: hostInfo(),
  git_head: gitHead(),
  download: download(a.variant),
  progress_with_loadavg: loadavg,
});
await mkdir(path.dirname(path.resolve(a.out)), { recursive: true });
await writeFile(a.out, JSON.stringify(report, null, 2) + '\n');
process.exit(0);
