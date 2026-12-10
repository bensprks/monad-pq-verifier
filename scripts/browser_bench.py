#!/usr/bin/env python3
"""Prove in headless Chromium (WebAssembly, Web Workers, SIMD) and report time and peak memory.

Builds the wasm prover (prover/web, threaded and single-thread), serves prover/web/www with the
cross-origin-isolation headers WebAssembly threads need, opens the page in a headless Chromium,
and collects what the page reports: per job, the proving time, the peak size of the wasm linear
memory (it only grows, and each job runs in a fresh instance) and the proof's Keccak-256 digest.
With --check-native the same jobs are proved natively and every browser proof must match its
native proof byte for byte (by digest).

    python3 -I scripts/browser_bench.py --jobs smoke --check-native        # CI
    python3 -I scripts/browser_bench.py --jobs dkim --reps 3 --out results.json

Needs: Rust 1.96.0 with the wasm32-unknown-unknown target and rust-src (prover/rust-toolchain.toml),
wasm-bindgen-cli at the version prover/web/Cargo.lock pins, and Chromium or Chrome (--browser, or
$CHROME; otherwise the usual install locations are tried). Desktop figures only: nothing here
supports a claim about mobile browsers.
"""

import argparse
import http.server
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "prover", "web")
WWW = os.path.join(WEB, "www")
MAX_REPORT = 16 << 20

# DKIM-shaped synthetic statement: 2^14 rows, 217 main columns, 7 aux extension columns, 8 quotient
# chunks (examples/dkim-email/profile.json on the DKIM branch), at its two 100-bit FRI profiles.
DKIM = {"log_height": 14, "width": 217, "aux_width": 7, "degree": 3}
PROFILES = {
    "lb7": {"log_blowup": 7, "queries": 22, "query_pow": 26, "side_pow": 24, "commit_pow": 20},
    "lb6": {"log_blowup": 6, "queries": 27, "query_pow": 20, "side_pow": 20, "commit_pow": 20},
}


def jobs_for(name: str) -> list:
    if name == "smoke":
        shape = {"log_height": 10, "width": 32, "aux_width": 2, "degree": 3}
        fri = {"log_blowup": 4, "queries": 16, "query_pow": 8, "side_pow": 8, "commit_pow": 4}
        return [{"name": "smoke", "prover": p, **shape, **fri} for p in ("stream", "stock")]
    if name == "dkim":
        return [
            {"name": f"dkim-{lb}", "prover": p, **DKIM, **fri}
            for lb, fri in PROFILES.items()
            for p in ("stream", "stock")
        ]
    with open(name) as f:
        return json.load(f)


def run(cmd, **kw):
    print("+", " ".join(cmd), file=sys.stderr, flush=True)
    subprocess.run(cmd, check=True, **kw)


def build() -> None:
    target = os.path.join(WEB, "target")
    threaded = dict(
        os.environ,
        RUSTC_BOOTSTRAP="1",
        CARGO_TARGET_DIR=os.path.join(target, "mt"),
        RUSTFLAGS=" ".join(
            [
                "-C target-feature=+atomics,+bulk-memory,+mutable-globals,+simd128",
                "-C link-arg=--shared-memory -C link-arg=--import-memory",
                "-C link-arg=--max-memory=4294967296",
                "-C link-arg=--export=__wasm_init_tls -C link-arg=--export=__tls_size",
                "-C link-arg=--export=__tls_align -C link-arg=--export=__tls_base",
            ]
        ),
    )
    single = dict(os.environ, CARGO_TARGET_DIR=os.path.join(target, "st"), RUSTFLAGS="-C target-feature=+simd128")
    for env, features, extra, pkg in (
        (threaded, "threads", ["-Z", "build-std=panic_abort,std"], "mt"),
        (single, "", [], "st"),
    ):
        cmd = ["cargo", "build", "--locked", "--release", "--target", "wasm32-unknown-unknown", *extra]
        if features:
            cmd += ["--features", features]
        run(cmd, cwd=WEB, env=env)
        wasm = os.path.join(env["CARGO_TARGET_DIR"], "wasm32-unknown-unknown", "release", "monad_pq_web.wasm")
        out = os.path.join(WWW, "pkg", pkg)
        shutil.rmtree(out, ignore_errors=True)
        run(["wasm-bindgen", "--target", "web", "--no-typescript", "--out-dir", out, wasm])


def native(jobs: list) -> dict:
    """Digest of each job's proof from the native prover (prover/examples/prove_bench.rs)."""
    run(["cargo", "build", "--locked", "--release", "--example", "prove_bench"], cwd=os.path.join(ROOT, "prover"))
    exe = os.path.join(ROOT, "prover", "target", "release", "examples", "prove_bench")
    out = {}
    for job in jobs:
        res = subprocess.run([exe, json.dumps(job)], check=True, capture_output=True, text=True)
        out[(job["name"], job["prover"])] = json.loads(res.stdout.strip().splitlines()[-1])
    return out


def find_browser(arg):
    for c in (
        arg,
        os.environ.get("CHROME"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
    ):
        if c and os.path.exists(c):
            return c
    sys.exit("no Chromium or Chrome found: pass --browser or set $CHROME")


class Handler(http.server.SimpleHTTPRequestHandler):
    report = None
    done = threading.Event()
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".wasm": "application/wasm", ".js": "text/javascript"}

    def __init__(self, *a, **kw):
        super().__init__(*a, directory=WWW, **kw)

    def end_headers(self):
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        if self.path != "/report" or not 0 < n <= MAX_REPORT:
            self.send_error(400)
            return
        Handler.report = json.loads(self.rfile.read(n))
        self.send_response(204)
        self.end_headers()
        Handler.done.set()

    def log_message(self, *a):
        pass


def browse(browser: str, threads: int, reps: int, timeout: int) -> dict:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://localhost:{server.server_address[1]}/?threads={threads}&reps={reps}&report=1"
    with tempfile.TemporaryDirectory() as profile:
        proc = subprocess.Popen(
            [browser, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
             "--no-first-run", "--no-default-browser-check", f"--user-data-dir={profile}", url],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            if not Handler.done.wait(timeout):
                sys.exit(f"no report after {timeout} s")
        finally:
            proc.terminate()
            proc.wait()
            server.shutdown()
    return Handler.report


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--jobs", default="smoke", help="smoke, dkim, or a JSON file of jobs")
    ap.add_argument("--threads", type=int, default=os.cpu_count())
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--browser")
    ap.add_argument("--skip-build", action="store_true")
    ap.add_argument("--check-native", action="store_true", help="browser proofs must equal native proofs")
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--out", help="write the page's full report here")
    a = ap.parse_args()

    jobs = jobs_for(a.jobs)
    if not a.skip_build:
        build()
    os.makedirs(os.path.join(WWW, "pkg"), exist_ok=True)
    with open(os.path.join(WWW, "pkg", "jobs.json"), "w") as f:
        json.dump(jobs, f)
    report = browse(find_browser(a.browser), a.threads, a.reps, a.timeout)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(report, f, indent=1)

    failed = [r for r in report.get("results", []) if not (r.get("ok") and r["result"].get("verified"))]
    for r in failed:
        err = (r.get("error") or "did not verify").strip()
        hint = " (allocation past the wasm32 address space)" if "capacity_overflow" in err else ""
        print(f"FAIL {r['job']['name']} {r['job']['prover']}: {err.splitlines()[0]}{hint}", file=sys.stderr)
    if report.get("error") or not report.get("results"):
        sys.exit(f"page failed: {report.get('error')}")
    if not report.get("crossOriginIsolated"):
        print("warning: page was not cross-origin isolated; ran on one thread", file=sys.stderr)

    groups = {}
    for r in report["results"]:
        if r not in failed:
            groups.setdefault((r["job"]["name"], r["job"]["prover"]), []).append(r)
    digests = {k: {r["result"]["digest"] for r in v} for k, v in groups.items()}
    bad = [k for k, d in digests.items() if len(d) != 1]
    expected = native(jobs) if a.check_native else {}
    for k, n in expected.items():
        if k in digests and digests[k] != {n["digest"]}:
            bad.append(k)
    by_name = {}
    for (name, _), d in digests.items():
        by_name.setdefault(name, set()).update(d)
    bad += [(name, "stock/stream") for name, d in by_name.items() if len(d) != 1]

    print(f"{report.get('userAgent')}; {report.get('threads')} threads; measured")
    print(f"{'job':<12} {'prover':<7} {'threads':>7} {'runs':>4} {'prove s (median)':>17} {'peak wasm MiB (max)':>20} {'proof B':>8}  digest")
    for (name, prover), v in groups.items():
        t = statistics.median(r["result"]["prove_ms"] for r in v) / 1000
        m = max(r["memoryBytes"] for r in v) / 2**20
        print(f"{name:<12} {prover:<7} {v[0]['threads']:>7} {len(v):>4} {t:>17.2f} {m:>20.0f} {v[0]['result']['proof_bytes']:>8}  {v[0]['result']['digest'][:18]}")
    if failed or bad:
        sys.exit(f"{len(failed)} failed jobs; digest mismatches: {bad}")
    print("all proofs identical across runs, provers" + (" and the native prover" if expected else ""))


if __name__ == "__main__":
    main()
