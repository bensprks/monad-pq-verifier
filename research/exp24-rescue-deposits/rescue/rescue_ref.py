#!/usr/bin/env python3
"""Rescue-Prime over KoalaBear, exactly the Athena Consortium instance (report v1.0.1, §3.2).

- p = 2^31 - 2^24 + 1, alpha = 3, beta = alpha^-1 mod (p - 1) = 1420470955, N = 8 rounds.
- A step is S-box layer, then MDS, then round constants (Rescue-Prime [SAD20]); round r applies
  the x^alpha step with c(2r), then the x^beta step with c(2r+1).
- MDS: Rescue-Prime's construction. The systematic generator matrix of the Vandermonde code
  [g^(i*j)] (m x 2m, g = 3 the smallest primitive element) is put in reduced echelon form; the MDS
  matrix is the transpose of its right half.
- Round constants: SHAKE256 of the ASCII seed "RESCUE(p,t,8)", read as consecutive 5-byte
  little-endian integers reduced mod p (3MI-Labs reference code). The seed names the width t:
  the printed tables and test vectors use RESCUE(p,16,8) for t = 16 and RESCUE(p,24,8) for t = 24
  (the report's §3.2.2 prose names RESCUE(p,24,8) for both; its tables and vectors do not).

`python3 -I rescue_ref.py` checks both KoalaBear test vectors of the report. With
`--report-text athena.txt` (pdf text of the report) it also compares every printed MDS entry and
round constant. `--emit-rust out.rs` / `--emit-json out.json` write the constants for the AIR and
the Solidity generators.
"""

import argparse
import hashlib
import json
import re

P = 2**31 - 2**24 + 1
ALPHA = 3
BETA = pow(ALPHA, -1, P - 1)
ROUNDS = 8
CAPACITY = 8
assert BETA == 1420470955

# Report v1.0.1, §3.2.3.1: permutation applied to (0, 1, ..., t-1).
TEST_VECTORS = {
    16: [0x262a543d, 0x60ed769a, 0x6d62d192, 0x65b68ca8, 0x19025015, 0x4854b8b1, 0x6dea5cbb, 0x52782d86,
         0x2b2fbbfa, 0x3b1f1b77, 0x24299dd5, 0x4a292c86, 0x6a04e72f, 0x091227db, 0x5e5ed86e, 0x351ecf28],
    24: [0x4af68973, 0x0933bcfc, 0x65773171, 0x005a6d33, 0x0d4a90ab, 0x41f6d9b2, 0x5f726b39, 0x7b775845,
         0x378f7d7f, 0x0176ea5e, 0x6cc0c5f0, 0x0032fe4e, 0x3785ac44, 0x077e14b4, 0x76ec5c3d, 0x7995f9bd,
         0x2cae139f, 0x2a749a81, 0x7002af64, 0x70ae1a80, 0x79a9b79b, 0x0e5f86fa, 0x22612824, 0x0974e491],
}


def round_constants(t):
    seed = f"RESCUE({P},{t},{CAPACITY})".encode("ascii")
    bpi = (P.bit_length() + 7) // 8 + 1  # 5 bytes for KoalaBear
    n = 2 * ROUNDS * t
    stream = hashlib.shake_256(seed).digest(bpi * n)
    flat = [int.from_bytes(stream[i * bpi:(i + 1) * bpi], "little") % P for i in range(n)]
    return [flat[k * t:(k + 1) * t] for k in range(2 * ROUNDS)]


def _primitive_element():
    g = 2
    while any(pow(g, (P - 1) // q, P) == 1 for q in (2, 127)):  # p - 1 = 2^24 * 127
        g += 1
    return g


def mds(t):
    g = _primitive_element()
    v = [[pow(g, i * j, P) for j in range(2 * t)] for i in range(t)]
    r = 0
    for c in range(2 * t):
        piv = next((i for i in range(r, t) if v[i][c]), None)
        if piv is None:
            continue
        v[r], v[piv] = v[piv], v[r]
        inv = pow(v[r][c], P - 2, P)
        v[r] = [x * inv % P for x in v[r]]
        for i in range(t):
            if i != r and v[i][c]:
                f = v[i][c]
                v[i] = [(x - f * y) % P for x, y in zip(v[i], v[r])]
        r += 1
        if r == t:
            break
    right = [row[t:] for row in v]
    return [[right[j][i] for j in range(t)] for i in range(t)]


def mat_inv(m):
    t = len(m)
    a = [row[:] + [int(i == j) for j in range(t)] for i, row in enumerate(m)]
    for c in range(t):
        piv = next(i for i in range(c, t) if a[i][c])
        a[c], a[piv] = a[piv], a[c]
        inv = pow(a[c][c], P - 2, P)
        a[c] = [x * inv % P for x in a[c]]
        for i in range(t):
            if i != c and a[i][c]:
                f = a[i][c]
                a[i] = [(x - f * y) % P for x, y in zip(a[i], a[c])]
    return [row[t:] for row in a]


def matvec(m, x):
    return [sum(a * b for a, b in zip(row, x)) % P for row in m]


class Rescue:
    def __init__(self, t=16):
        self.t = t
        self.m = mds(t)
        self.m_inv = mat_inv(self.m)
        self.rc = round_constants(t)

    def round(self, x, r):
        """One round (two steps) of the permutation."""
        x = matvec(self.m, [pow(v, ALPHA, P) for v in x])
        x = [(a + b) % P for a, b in zip(x, self.rc[2 * r])]
        x = matvec(self.m, [pow(v, BETA, P) for v in x])
        return [(a + b) % P for a, b in zip(x, self.rc[2 * r + 1])]

    def states(self, x):
        """The input and the state after each round: ROUNDS + 1 vectors."""
        out = [list(x)]
        for r in range(ROUNDS):
            out.append(self.round(out[-1], r))
        return out

    def permute(self, x):
        return self.states(x)[-1]

    def round_inv(self, y, r):
        """Inverse of one round (two steps) of the permutation."""
        z = matvec(self.m_inv, [(a - b) % P for a, b in zip(y, self.rc[2 * r + 1])])
        u = [pow(v, ALPHA, P) for v in z]
        w = matvec(self.m_inv, [(a - b) % P for a, b in zip(u, self.rc[2 * r])])
        return [pow(v, BETA, P) for v in w]

    def permute_inv(self, y):
        x = list(y)
        for r in range(ROUNDS - 1, -1, -1):
            x = self.round_inv(x, r)
        return x

    def compress(self, left, right):
        """2-to-1 truncated feed-forward compression: (perm(left || right)[0..8] + left) mod P."""
        assert len(left) + len(right) == self.t
        out = self.permute(list(left) + list(right))[: self.t // 2]
        return [(o + l) % P for o, l in zip(out, left)]

    def round_holds(self, x, y, r):
        """The meet-in-the-middle round relation the AIR checks (degree 3 both sides)."""
        lhs = [(a + b) % P for a, b in zip(matvec(self.m, [pow(v, ALPHA, P) for v in x]), self.rc[2 * r])]
        z = matvec(self.m_inv, [(a - b) % P for a, b in zip(y, self.rc[2 * r + 1])])
        return lhs == [pow(v, ALPHA, P) for v in z]


def check_vectors():
    for t, want in TEST_VECTORS.items():
        r = Rescue(t)
        got = r.permute(list(range(t)))
        assert got == want, f"t={t}: test vector mismatch"
        s = r.states(list(range(t)))
        assert all(r.round_holds(s[i], s[i + 1], i) for i in range(ROUNDS))
        assert all(sum(r.m[i][k] * r.m_inv[k][j] for k in range(t)) % P == int(i == j)
                   for i in range(t) for j in range(t))


def check_report_tables(path):
    """Compares the matrices and constants printed in the report (pdf text) with ours."""
    lines = open(path, encoding="utf-8", errors="replace").read().split("\n")
    def find(prefix, start=0):
        return next(i for i in range(start, len(lines)) if lines[i].startswith(prefix))
    def hexes(a, b):
        out = []
        for ln in lines[a:b]:
            if "=====" in ln or "CHAPTER" in ln or ln.startswith("3.2. RESCUE"):
                continue
            out += [int(x, 16) for x in re.findall(r"\b[0-9a-f]{8}\b", ln)]
        return out
    kb = find("3.2.3.1 KoalaBear")
    m24, m16 = find("MDS matrix for t = 24", kb), find("MDS matrix for t = 16", kb)
    c24, c16 = find("Round constants for t = 24", kb), find("Round constants for t = 16", kb)
    v16 = find("Test vector for t = 16", kb)
    for t, a, b in ((24, m24 + 1, m16), (16, m16 + 1, c24)):
        assert hexes(a, b) == [x for row in mds(t) for x in row], f"MDS t={t} differs from the report"
    for t, a, b in ((24, c24 + 1, c16), (16, c16 + 1, v16)):
        assert hexes(a, b) == [x for row in round_constants(t) for x in row], f"constants t={t} differ"
    return "report tables match (MDS t=16/24, round constants t=16/24)"


def emit_rust(path, t=16):
    r = Rescue(t)
    def arr2(name, m):
        rows = ",\n".join("    [" + ", ".join(f"0x{v:08x}" for v in row) + "]" for row in m)
        return f"pub const {name}: [[u32; {len(m[0])}]; {len(m)}] = [\n{rows},\n];\n"
    src = (
        "// Generated by research/exp23-encouraged-hashes/rescue/rescue_ref.py: Rescue-Prime-KoalaBear\n"
        f"// (Athena report v1.0.1, t = {t}). MDS, its inverse, and 2 * 8 round-constant vectors.\n"
        f"pub const RESCUE_T: usize = {t};\npub const RESCUE_ROUNDS: usize = {ROUNDS};\n"
        f"pub const RESCUE_BETA: u64 = {BETA};\n"
        + arr2("RESCUE_MDS", r.m) + arr2("RESCUE_MDS_INV", r.m_inv) + arr2("RESCUE_RC", r.rc)
        + "pub const RESCUE_TEST_VECTOR: [u32; %d] = [%s];\n"
        % (t, ", ".join(f"0x{v:08x}" for v in TEST_VECTORS[t]))
    )
    open(path, "w").write(src)


def emit_json(path, t=16):
    r = Rescue(t)
    json.dump({"p": P, "t": t, "alpha": ALPHA, "beta": BETA, "rounds": ROUNDS, "mds": r.m,
               "mds_inv": r.m_inv, "rc": r.rc, "test_vector": TEST_VECTORS[t]}, open(path, "w"))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--report-text")
    ap.add_argument("--emit-rust")
    ap.add_argument("--emit-json")
    a = ap.parse_args()
    check_vectors()
    print("test vectors t=16, t=24: ok")
    if a.report_text:
        print(check_report_tables(a.report_text))
    if a.emit_rust:
        emit_rust(a.emit_rust)
    if a.emit_json:
        emit_json(a.emit_json)
