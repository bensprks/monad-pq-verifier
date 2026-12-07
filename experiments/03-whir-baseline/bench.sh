#!/usr/bin/env bash
# Experiment 03's timing benchmark: grinding, proving and the cost of zero knowledge, natively and in
# WebAssembly (Node and headless Chromium, single- and multi-threaded). Run it on an otherwise idle
# machine; it records `uptime` before and after, and the machine in every file's provenance.
#
#   ./bench.sh                                   everything
#   ./bench.sh --reps 1 --warmup 0 --quick --out DIR --summary FILE    one unit of each kind (a smoke test)
#   ./bench.sh --only "grind base"               some parts: grind base confirm pow zk
#   ./bench.sh --envs "native-1t wasm-chromium-8t"
#   --out DIR       each unit's raw output (default results/raw/timing/, which git ignores)
#   --summary FILE  one record per unit, for the README's tables (default results/timing.json)
#   --sweep FILE    the sweep's results (default results/sweep.json)
#   --resume        keep every unit already in --out (its UNIT.json exists) and run only the rest
#
# It uses prebuilt artifacts and never compiles: prover/target/release/whir-open
# (cargo build --release --manifest-path prover/Cargo.toml) and wasm/pkg/{st,mt} (wasm/build.sh).
#
# Parts:
#   grind    One grinding instance (Keccak-256, one hash per attempt) of 16, 20, 24 and 28 bits,
#            many times over. The WASM runners count every hash, so their rate is exact; natively a
#            b-bit instance costs 2^b hashes on average, and the rate comes from 200 20-bit instances.
#   base     The prover for every witness size and rate at a 16-bit grinding budget (100-bit
#            profile, folding factor 4, binary trees, 32-byte digests). Grinding is the only cost
#            the budget moves, so a configuration's client time is derived from its base time plus
#            its own grinding at the measured rate.
#   confirm  The prover end to end, grinding included, for each configuration that could decide the
#            frontier: per witness size, profile and browser environment, the cheapest configuration
#            whose derived time is within half the 5 s stretch goal, and every cheaper one whose
#            derived time is under the 10 s target (scripts/report.py confirm).
#   pow      The proofs the base and confirm parts time, proved again natively (not timed) for their
#            proof-of-work witnesses: how many candidates each proof hashed. A proof's time less its
#            own grinding is the deterministic part of the prover; the frontier adds the
#            configuration's grinding distribution to it.
#   zk       Plonky3's hiding WHIR against plain WHIR with the same parameters (native only).
#
# Every unit is one process: it warms up (in WASM, one proof that is also verified), then times
# --reps repetitions inside the process, excluding witness generation, and writes them to
# UNIT.times.json. harness/measure_prover.py wraps the process once and writes UNIT.json with its
# wall time, peak RSS (WASM: the Node or browser driver; the module's own memory is in
# UNIT.times.json), the client download and provenance. At the end, scripts/timing.py condenses
# them into the summary.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
reps=5
warmup=1
quick=0
resume=0
only="grind base confirm pow zk"
cores="$(getconf _NPROCESSORS_ONLN)"
envs="native-1t native-${cores}t wasm-node-1t wasm-node-8t wasm-chromium-1t wasm-chromium-8t"
out="$here/results/raw/timing"
summary="$here/results/timing.json"
sweep="$here/results/sweep.json"
while [ $# -gt 0 ]; do
  case "$1" in
    --reps) reps="$2"; shift 2 ;;
    --warmup) warmup="$2"; shift 2 ;;
    --quick) quick=1; shift ;;
    --resume) resume=1; shift ;;
    --only) only="$2"; shift 2 ;;
    --envs) envs="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --summary) summary="$2"; shift 2 ;;
    --sweep) sweep="$2"; shift 2 ;;
    -h|--help) sed -n '2,41p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

BIN="$here/prover/target/release/whir-open"
[ -x "$BIN" ] || { echo "missing $BIN; build it first: cargo build --release --manifest-path prover/Cargo.toml" >&2; exit 1; }
for v in st mt; do
  ls "$here/wasm/pkg/$v/"*.wasm >/dev/null 2>&1 || { echo "missing wasm/pkg/$v; build it first: wasm/build.sh" >&2; exit 1; }
done
mkdir -p "$out"/{grind,base,confirm,pow,zk}
MP=(python3 -I "$root/harness/measure_prover.py")
has() { [[ " $2 " == *" $1 "* ]]; }

# One unit. Native: whir-open runs warm-up + reps proofs and prints its own times. WASM: the runner
# in wasm/ does the same in Node or Chromium. Either way measure_prover.py wraps the process once.
unit() {
  local env="$1" name="$2"; shift 2
  local base="$out/$name" t="${env##*-}"; t="${t%t}"
  if [ "$resume" = 1 ] && [ -s "$base.json" ]; then echo "  $env  $name (kept)"; return; fi
  echo "  $env  $name"
  case "$env" in
    native-*)
      RAYON_NUM_THREADS="$t" "${MP[@]}" --reps 1 --warmup 0 --env "$env" --out "$base.json" -- \
        sh -c 'out="$1"; shift; exec "$@" > "$out"' sh "$base.times.json" "$BIN" "$@" ;;
    wasm-*)
      local runtime="${env#wasm-}"; runtime="${runtime%-*}"
      local variant=st threads=()
      [ "$t" = 1 ] || { variant=mt; threads=(--threads "$t"); }
      local dl=() f
      for f in "$here/wasm/pkg/$variant/"*.wasm "$here/wasm/pkg/$variant/"*.js; do dl+=(--download "$f"); done
      "${MP[@]}" --reps 1 --warmup 0 --env "$env" "${dl[@]}" --out "$base.json" -- \
        node "$here/wasm/run_$runtime.mjs" --variant "$variant" ${threads[@]+"${threads[@]}"} --env "$env" --out "$base.times.json" "$@" ;;
  esac
}

# Instances per grinding size: many small ones fix the rate; a few large ones check it scales.
grind_reps() {
  if [ "$quick" = 1 ]; then echo "$reps"; return; fi
  case "$1" in 16) echo 200 ;; 20) echo 200 ;; 24) echo 10 ;; *) echo 3 ;; esac
}
grind_bits="16 20 24 28"; ks="16 18 20 22"; lirs="2 3 4 5"
if [ "$quick" = 1 ]; then grind_bits="16"; ks="16"; lirs="2"; fi
native_reps=$(( warmup + reps ))   # whir-open bench has no warm-up of its own; report.py drops the first $warmup
# Seeds 1, 2, ... as in the WASM runners (warm-up seed 1), so every environment proves the same witnesses.

# k16_lir2_ff4_a2_d32_pow20_p100 -> k lir ff pow profile
fields() {
  [[ "$1" =~ ^k([0-9]+)_lir([0-9]+)_ff([0-9]+)_a2_d32_pow([0-9]+)_p([0-9]+)$ ]] || { echo "not a benchmarkable configuration: $1" >&2; exit 2; }
  echo "${BASH_REMATCH[1]} ${BASH_REMATCH[2]} ${BASH_REMATCH[3]} ${BASH_REMATCH[4]} ${BASH_REMATCH[5]}"
}

# The run's settings, and the machine's load before and after, next to the results. A resumed run
# keeps the original settings and start, and adds when it resumed and with which parts and envs.
run_json() {
  python3 -I - "$out/run.json" "$1" "$reps" "$warmup" "$quick" "$only" "$envs" "$(uptime)" "$resume" <<'PY'
import datetime, json, os, sys
path, phase, reps, warmup, quick, only, envs, up, resume = sys.argv[1:]
keep = os.path.exists(path) and (phase == "end" or resume == "1")
run = json.load(open(path)) if keep else {}
stamp = {"date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "uptime": up.strip()}
if phase == "start" and "start" in run:
    run.setdefault("resumed", []).append({**stamp, "parts": only.split(), "envs": envs.split()})
else:
    if phase == "start":
        run.update({"reps": int(reps), "warmup": int(warmup), "quick": quick == "1", "parts": only.split(), "envs": envs.split()})
    run[phase] = stamp
json.dump(run, open(path, "w"), indent=1)
PY
}
run_json start
echo "bench: reps=$reps warmup=$warmup quick=$quick parts=[$only] envs=[$envs] out=$out"

if has grind "$only"; then
  echo "grind"
  for b in $grind_bits; do for env in $envs; do
    n=$(grind_reps "$b")
    case "$env" in
      native-*) unit "$env" "grind/${env}_${b}" grind --pow "$b" --reps "$n" ;;
      wasm-*) unit "$env" "grind/${env}_${b}" --no-prove --grind "$b:$n" ;;
    esac
  done; done
fi

if has base "$only"; then
  echo "base"
  for k in $ks; do for lir in $lirs; do for env in $envs; do
    case "$env" in
      native-*) unit "$env" "base/${env}_k${k}_lir${lir}" bench --k "$k" --lir "$lir" --ff 4 --arity 2 --digest 32 --pow 16 --profile 100 --seed 1 --reps "$native_reps" ;;
      wasm-*) unit "$env" "base/${env}_k${k}_lir${lir}" --no-grind --ks "$k" --lirs "$lir" --ff 4 --pow 16 --profile 100 --reps "$reps" ;;
    esac
  done; done; done
fi

if has confirm "$only"; then
  echo "confirm"
  python3 -I "$here/scripts/report.py" confirm "$sweep" "$out" > "$out/confirm.txt"
  configs=(); while IFS= read -r c; do [ -n "$c" ] && configs+=("$c"); done < "$out/confirm.txt"
  [ "$quick" = 1 ] && [ ${#configs[@]} -gt 0 ] && configs=("${configs[@]:0:1}")
  for c in ${configs[@]+"${configs[@]}"}; do
    read -r k lir ff pow prof <<< "$(fields "$c")"
    for env in $envs; do
      case "$env" in
        native-*) unit "$env" "confirm/${env}_$c" bench --k "$k" --lir "$lir" --ff "$ff" --arity 2 --digest 32 --pow "$pow" --profile "$prof" --seed 1 --reps "$native_reps" ;;
        wasm-*) unit "$env" "confirm/${env}_$c" --no-grind --ks "$k" --lirs "$lir" --ff "$ff" --pow "$pow" --profile "$prof" --reps "$reps" ;;
      esac
    done
  done
fi

if has pow "$only"; then
  echo "pow"
  configs=(); [ -s "$out/confirm.txt" ] && while IFS= read -r c; do [ -n "$c" ] && configs+=("$c"); done < "$out/confirm.txt"
  [ "$quick" = 1 ] && [ ${#configs[@]} -gt 0 ] && configs=("${configs[@]:0:1}")
  for k in $ks; do for lir in $lirs; do configs+=("k${k}_lir${lir}_ff4_a2_d32_pow16_p100"); done; done
  for c in ${configs[@]+"${configs[@]}"}; do
    read -r k lir ff pow prof <<< "$(fields "$c")"
    d="$out/pow/$c"
    if [ "$resume" = 1 ] && [ -s "$d/proof_$(printf %03d $(( reps - 1 ))).json" ]; then echo "  $c (kept)"; continue; fi
    echo "  $c"
    rm -rf "$d"; mkdir -p "$d"
    # The timed proofs are seeds 1 + warmup, 2 + warmup, ...; prove.log records each proof's seed.
    "$BIN" prove --k "$k" --lir "$lir" --ff "$ff" --arity 2 --digest 32 --pow "$pow" --profile "$prof" \
      --seed $(( 1 + warmup )) --n "$reps" --out "$d" 2> "$d/prove.log"
    rm -f "$d"/trace_*.json
  done
fi

if has zk "$only"; then
  echo "zk"
  zk_ks="16 18 20 22"; zk_lirs="2 4"; octic_ks="16 20"
  [ "$quick" = 1 ] && { zk_ks="16"; zk_lirs="2"; octic_ks=""; }
  env="native-${cores}t"
  for k in $zk_ks; do for lir in $zk_lirs; do
    unit "$env" "zk/k${k}_lir${lir}" zk --k "$k" --lir "$lir" --ff 4 --arity 2 --digest 32 --pow 20 --reps "$reps"
  done; done
  for k in $octic_ks; do
    unit "$env" "zk/octic_k${k}_lir2" zk --octic --k "$k" --lir 2 --ff 4 --arity 2 --digest 32 --pow 20 --reps "$reps"
  done
fi

run_json end
python3 -I "$here/scripts/timing.py" summarize "$out" "$summary"
echo "bench: done; raw output in $out, summary in $summary"
