// The measurement loop shared by Node (run_node.mjs) and the browser (www/bench_worker.js).
// Each call runs in a fresh WebAssembly instance, so memory_bytes() at the end is the high-water
// mark of that one configuration.

export const PROVE_LIMIT_MS = 120_000; // default: a run slower than this is recorded as infeasible
export const SLOW_MS = 30_000; // default: runs slower than this get MIN_REPS timed runs instead of `reps`
export const MIN_REPS = 3;

// The native binary's flags. The WASM build has the arity-2, 32-byte-digest instance only.
export function proverArgs(k, lir, { ff = 4, pow = 16, profile = 100 } = {}) {
  return `--k ${k} --lir ${lir} --ff ${ff} --arity 2 --digest 32 --pow ${pow} --profile ${profile}`;
}

export function median(xs) {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

// Nearest-rank percentile, as harness/measure_prover.py computes it.
export function percentile(xs, p) {
  const s = [...xs].sort((a, b) => a - b);
  const rank = Math.max(1, Math.ceil(p * s.length - 1e-9));
  return s[Math.min(rank, s.length) - 1];
}

const round = (x, d = 1) => Math.round(x * 10 ** d) / 10 ** d;

// One configuration: set up, one verified warm-up proof, then timed proofs.
// Seeds are fixed (1, 2, ...) so every environment proves the same witnesses.
// limitMs / slowMs override PROVE_LIMIT_MS / SLOW_MS (0 disables).
export function runProve(pkg, { k, lir, reps, ff = 4, pow = 16, profile = 100, limitMs = PROVE_LIMIT_MS, slowMs = SLOW_MS }) {
  const args = proverArgs(k, lir, { ff, pow, profile });
  const out = { k, lir, ff, pow, profile, args, feasible: true };
  let prover;
  const t0 = performance.now();
  try {
    prover = new pkg.Prover(args);
  } catch (e) {
    return { ...out, feasible: false, reason: `configuration: ${e?.message ?? e}` };
  }
  out.setup_ms = round(performance.now() - t0);
  out.label = prover.label();
  out.security_level_requested = prover.security_level();
  out.memory_bytes_after_setup = pkg.memory_bytes();
  let warm;
  try {
    warm = JSON.parse(prover.prove(1, true));
  } catch (e) {
    return { ...out, feasible: false, reason: `warm-up proof failed: ${e?.message ?? e}`, memory_bytes: pkg.memory_bytes() };
  }
  out.warmup = warm;
  if (!warm.verified) throw new Error(`${out.label}: first proof does not verify`);
  if (limitMs && warm.prove_ms > limitMs) {
    return { ...out, feasible: false, reason: `warm-up took ${round(warm.prove_ms / 1000)} s > ${limitMs / 1000} s`, memory_bytes: pkg.memory_bytes() };
  }
  const n = slowMs && warm.prove_ms > slowMs ? Math.min(reps, MIN_REPS) : reps;
  out.reps = n;
  out.reps_reduced = n < reps;
  const runs = [];
  try {
    for (let i = 0; i < n; i++) runs.push(JSON.parse(prover.prove(2 + i, false)));
  } catch (e) {
    return { ...out, feasible: false, reason: `timed proof failed: ${e?.message ?? e}`, runs, memory_bytes: pkg.memory_bytes() };
  }
  const ms = runs.map((r) => r.prove_ms);
  out.prove_ms = ms.map((x) => round(x, 2));
  out.witness_ms = runs.map((r) => round(r.witness_ms, 2));
  out.prove_ms_median = round(median(ms));
  out.prove_ms_p95 = round(percentile(ms, 0.95));
  out.prove_ms_min = round(Math.min(...ms));
  out.memory_bytes = pkg.memory_bytes();
  prover.free();
  return out;
}

// Grinding at `bits`: `reps` independent searches from fixed sponge states (seed, rep).
// The witness is the smallest passing candidate, so a serial search hashed witness + 1 candidates.
// One untimed 20-bit search first, so the JIT has tiered the hashing loop up (as the warm-up
// proof does for proving).
export function runGrind(pkg, { bits, reps, seed = 12345 }) {
  const warm = JSON.parse(pkg.grind(20, seed + 1, 0));
  const runs = [];
  for (let r = 0; r < reps; r++) runs.push(JSON.parse(pkg.grind(bits, seed, r)));
  const ms = runs.map((x) => x.grind_ms);
  const hashes = runs.reduce((a, x) => a + x.witness + 1, 0);
  const total = ms.reduce((a, b) => a + b, 0);
  return {
    bits,
    reps,
    seed,
    warmup_ms: round(warm.grind_ms, 3),
    grind_ms: ms.map((x) => round(x, 3)),
    witnesses: runs.map((x) => x.witness),
    grind_ms_median: round(median(ms), 3),
    grind_ms_mean: round(total / reps, 3),
    candidates_hashed: hashes,
    hashes_per_s: Math.round(hashes / (total / 1000)),
    expected_ms_per_instance: round(2 ** bits / (hashes / total), 3),
  };
}
