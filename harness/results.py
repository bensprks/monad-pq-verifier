"""Result records: the one summary format every experiment writes.

A record describes one candidate design proving one workload at one security
profile. Experiments list the measurement files it summarises in `sources`;
raw per-transaction output lives in results/raw/, which run.sh regenerates.
docs/metrics.md defines each field; schema/result.v1.json mirrors this
validator for other tools.
"""

from __future__ import annotations

import glob
import json
import os

SCHEMA_ID = "monad-pq-verifier/result/v1"
KINDS = {"candidate", "calibration"}
STATUSES = {"measured", "partial", "projected"}
ZK = {"zk", "none", "n/a"}
PROFILES = {"100", "128", None}
MONAD_TX_GAS_CAP = 30_000_000
MONAD_CODE_LIMIT = 128 * 1024  # bytes of deployed code (MAX_CODE_SIZE_MONAD_TWO)
QUALIFYING_BITS = 100
MIN_PROOFS = 20  # charter decision 5


def _check(cond: bool, errors: list, msg: str) -> None:
    if not cond:
        errors.append(msg)


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _ratio(v):
    """'12/12' -> (12, 12); anything else -> None."""
    if not isinstance(v, str) or v.count("/") != 1:
        return None
    a, b = v.split("/")
    return (int(a), int(b)) if a.isdigit() and b.isdigit() and int(a) <= int(b) else None


def validate(rec: dict) -> list:
    """Return a list of problems; empty means the record is well formed."""
    e: list = []
    _check(rec.get("schema") == SCHEMA_ID, e, f"schema must be {SCHEMA_ID!r}")
    _check(rec.get("kind") in KINDS, e, f"kind must be one of {sorted(KINDS)}")
    for key in ("experiment", "candidate", "workload"):
        _check(isinstance(rec.get(key), str) and rec.get(key), e, f"{key} must be a non-empty string")
    _check(rec.get("status") in STATUSES, e, f"status must be one of {sorted(STATUSES)}")
    _check(rec.get("zk") in ZK, e, f"zk must be one of {sorted(ZK)}")

    sec = rec.get("security")
    if not isinstance(sec, dict):
        e.append("security must be an object")
    else:
        _check(sec.get("profile") in PROFILES, e, "security.profile must be '100', '128' or null")
        for key in ("classical_bits_proven", "quantum_bits"):
            v = sec.get(key)
            _check(v is None or isinstance(v, (int, float)), e, f"security.{key} must be a number or null")
        for key in ("conjectures", "assumptions"):
            _check(isinstance(sec.get(key), list), e, f"security.{key} must be a list (empty if none)")
        if sec.get("quantum_bits") is not None:
            _check(bool(sec.get("quantum_model")), e, "security.quantum_model must say how quantum_bits was derived")

    monad = rec.get("monad")
    if monad is not None:
        for key in ("calldata_bytes", "gas_used", "charged_gas"):
            _check(_is_int(monad.get(key)), e, f"monad.{key} must be an integer")
        for key in ("proof_bytes", "execution_gas", "runtime_bytes", "deploy_gas", "gas_spread", "proofs_measured"):
            _check(monad.get(key) is None or _is_int(monad.get(key)), e, f"monad.{key} must be an integer or null")
        for key in ("mutations", "noncanonical"):
            v = monad.get(key)
            _check(v is None or _ratio(v) is not None, e, f"monad.{key} must be 'rejected/tried' or null")

    provers = rec.get("prover", [])
    _check(isinstance(provers, list), e, "prover must be a list (empty if not measured)")
    for i, pr in enumerate(provers if isinstance(provers, list) else []):
        _check(isinstance(pr.get("env"), str) and pr.get("env"), e, f"prover[{i}].env must name the environment")
        for key in ("time_ms_median", "peak_rss_bytes"):
            v = pr.get(key)
            _check(v is None or isinstance(v, (int, float)), e, f"prover[{i}].{key} must be a number or null")

    _check(isinstance(rec.get("sources", []), list), e, "sources must be a list of paths")
    return e


def qualification(rec: dict) -> tuple:
    """(qualifies, reasons it does not) under the charter's bar."""
    reasons = []
    sec = rec.get("security") or {}
    bits = sec.get("classical_bits_proven")
    if rec.get("kind") != "candidate":
        reasons.append("not a candidate")
    if rec.get("status") != "measured":
        reasons.append(f"status is {rec.get('status')}")
    if bits is None or bits < QUALIFYING_BITS:
        reasons.append(f"proven soundness {bits} < {QUALIFYING_BITS} bits")
    if sec.get("conjectures"):
        reasons.append("relies on a conjecture")
    if sec.get("quantum_bits") is None:
        reasons.append("quantum soundness not stated")
    if rec.get("zk") != "zk":
        reasons.append("not zero-knowledge")
    monad = rec.get("monad")
    if not monad:
        reasons.append("not measured on Monad")
    else:
        if monad.get("charged_gas", 0) > MONAD_TX_GAS_CAP:
            reasons.append("exceeds Monad's 30M transaction gas cap")
        runtime = monad.get("runtime_bytes")
        if runtime is None:
            reasons.append("runtime size not measured")
        elif runtime > MONAD_CODE_LIMIT:
            reasons.append("runtime exceeds Monad's 128 KiB code limit")
        proofs = monad.get("proofs_measured")
        if proofs is None or proofs < MIN_PROOFS:
            reasons.append(f"fewer than {MIN_PROOFS} proofs measured")
        for key, check, accepts in (
            ("mutations", "mutation check", "accepts a mutated proof"),
            ("noncanonical", "non-canonical check", "accepts a non-canonical field element"),
        ):
            r = _ratio(monad.get(key))
            if r is None or r[1] == 0:
                reasons.append(f"{check} not run")
            elif r[0] < r[1]:
                reasons.append(accepts)
    return (not reasons, reasons)


def load_all(root: str) -> list:
    """Every *.result.json under experiments/, with its path, sorted."""
    paths = sorted(glob.glob(os.path.join(root, "experiments", "*", "results", "**", "*.result.json"), recursive=True))
    records = []
    for path in paths:
        with open(path) as f:
            rec = json.load(f)
        rec["_path"] = os.path.relpath(path, root)
        records.append(rec)
    return records
