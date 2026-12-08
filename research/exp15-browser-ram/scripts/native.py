#!/usr/bin/env python3
"""Run benchmark jobs natively, one process per job (so each job's peak RSS is its own).

    python3 -I scripts/native.py --exe target/release/exp15 --jobs jobs.jsonl --out out.jsonl [--reps 3]

`jobs.jsonl` holds one job per line (`exp15::run::Job`, optionally with `"kind": "grind"` for
a grinding job). Each outcome is appended to `out.jsonl` as it finishes, with `rep`.
"""

import argparse
import json
import subprocess
import sys
import time


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--jobs", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--timeout", type=int, default=3600)
    a = ap.parse_args()
    jobs = [json.loads(line) for line in open(a.jobs) if line.strip()]
    with open(a.out, "a") as out:
        for i, job in enumerate(jobs):
            kind = job.pop("kind", "prove")
            for rep in range(a.reps):
                t0 = time.time()
                cmd = [a.exe, "grind" if kind == "grind" else "run", json.dumps(job)]
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=a.timeout)
                line = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""
                if p.returncode != 0 or not line.startswith("{"):
                    rec = {"job": job, "kind": kind, "rep": rep, "ok": False, "error": p.stderr[-2000:]}
                else:
                    rec = {**json.loads(line), "kind": kind, "rep": rep, "ok": True}
                rec["wall_s"] = time.time() - t0
                out.write(json.dumps(rec) + "\n")
                out.flush()
                name = job.get("name") or job.get("bits")
                msg = f"{rec.get('prove_ms', rec.get('hashes_per_s', 0)):.0f}" if rec["ok"] else "FAILED"
                print(f"[{i + 1}/{len(jobs)} rep {rep}] {name} {job.get('prover', '')}: {msg}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
