#!/usr/bin/env python3
"""Reference verifier, calldata encoder and transcript checker for Plonky3 WHIR openings.

This mirrors the Solidity verifier step for step, so it serves three purposes:

  1. It defines the calldata format. `encode` replays a proof exported by the Rust prover
     (`proof_NNN.json`), writes the calldata the EVM verifier reads, and records where every
     field element sits and in which section of the proof (`layout.json`, for the harness's
     non-canonical check).
  2. It recovers the transcript's constant bytes. Plonky3 absorbs a domain-separator seed at the
     start of every sub-protocol. Those bytes are per-configuration constants, so `encode` learns
     them from Plonky3's own sponge trace (`trace_NNN.json`) and checks that every other proof's
     trace agrees byte for byte, every sample included.
  3. It verifies calldata on its own (`verify`), which catches format errors before Solidity.

Usage:
  whir.py encode DIR     # proof_*.json + trace_*.json + config.json -> proof_*.hex, layout.json, seeds.json
  whir.py verify DIR     # re-verify every proof_*.hex from calldata alone

Field elements are 4-byte big-endian in calldata, in Plonky3's Montgomery form (x * 2^32 mod p,
the form Plonky3 hashes and absorbs); an extension element is its 5 coefficients c0..c4 in turn.
Digests are raw bytes.
"""

from __future__ import annotations

import glob
import json
import os
import sys

# ---------------------------------------------------------------------------------------------
# Keccak-256 (pure Python; the system Python has no keccak).

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_M64 = (1 << 64) - 1


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _M64 if n else x


def _keccak_f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data) + b"\x01"
    while len(msg) % rate:
        msg.append(0)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = _keccak_f(a)
    out = b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"

# ---------------------------------------------------------------------------------------------
# KoalaBear and its quintic extension F[X]/(X^5 + X^2 - 1).

P = 2130706433
DEG = 5
ZERO = (0,) * DEG
ONE = (1,) + (0,) * (DEG - 1)


def ef_add(a, b):
    return tuple((x + y) % P for x, y in zip(a, b))


def ef_sub(a, b):
    return tuple((x - y) % P for x, y in zip(a, b))


def ef_mul(a, b):
    c = [0] * 9
    for i in range(5):
        for j in range(5):
            c[i + j] += a[i] * b[j]
    for k in range(8, 4, -1):  # X^k = X^(k-5) - X^(k-3)
        c[k - 5] += c[k]
        c[k - 3] -= c[k]
    return tuple(x % P for x in c[:5])


def ef_scale(s, a):
    return tuple(s * x % P for x in a)


def ef_base(x):
    return (x % P,) + (0,) * (DEG - 1)


def ef_pow(a, e):
    r = ONE
    while e:
        if e & 1:
            r = ef_mul(r, a)
        a = ef_mul(a, a)
        e >>= 1
    return r


def expand_from_univariate(y, n):
    """Plonky3's Point::expand_from_univariate: [y^(2^(n-1)), ..., y^2, y]."""
    out = [None] * n
    cur = y
    for i in reversed(range(n)):
        out[i] = cur
        cur = ef_mul(cur, cur)
    return out


def eval_mle(evals, point):
    """Multilinear evaluation; point[0] binds the most significant index bit."""
    cur = list(evals)
    for c in reversed(point):
        cur = [ef_add(cur[2 * i], ef_mul(c, ef_sub(cur[2 * i + 1], cur[2 * i]))) for i in range(len(cur) // 2)]
    assert len(cur) == 1
    return cur[0]


def eval_eq(p, q):
    acc = ONE
    for l, r in zip(p, q):
        # l*r + (1-l)*(1-r) = 2lr - l - r + 1
        t = ef_add(ef_sub(ef_sub(ef_scale(2, ef_mul(l, r)), l), r), ONE)
        acc = ef_mul(acc, t)
    return acc


def eval_select(var, point):
    """Plonky3's Point::eval_select: prod over point reversed of r*(var^(2^i) - 1) + 1."""
    acc = ONE
    v = var
    for r in reversed(point):
        acc = ef_mul(acc, ef_add(ef_scale((v - 1) % P, r), ONE))
        v = v * v % P
    return acc


def horner(coeffs, x):
    acc = ZERO
    for c in reversed(coeffs):
        acc = ef_add(ef_scale(x, acc), c)
    return acc


# Plonky3 stores KoalaBear in Montgomery form and hashes and absorbs that form (to_unique_u32).
# Calldata carries it too: every field element is the 4-byte big-endian Montgomery value
# m = x * 2^32 mod p, which must be canonical (m < p).
R = (1 << 32) % P
R_INV = pow(R, P - 2, P)


def mont(x):
    return x * R % P


def unmont(m):
    return m * R_INV % P


def le(x):
    """The bytes Plonky3 hashes and absorbs for a field element: its Montgomery form, little-endian."""
    return mont(x).to_bytes(4, "little")


def ef_le(a):
    return b"".join(le(c) for c in a)


class Reject(Exception):
    pass


def require(cond, why):
    if not cond:
        raise Reject(why)


# ---------------------------------------------------------------------------------------------
# The Fiat-Shamir sponge: SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256, 32>>.


class Sponge:
    """Byte-level emulation of Plonky3's HashChallenger, optionally checked against a trace.

    Seeds: `seed(name)` marks a constant domain-separator absorption. Consecutive seeds with no
    other absorption or draw between them are one constant (they are absorbed back to back), so
    they are keyed by the tuple of their names. With `learn=True` the bytes are read off the
    trace; otherwise they come from `seeds`.
    """

    def __init__(self, seeds=None, trace=None, learn=False):
        self.inp = bytearray()
        self.out = b""
        self.rem = 0
        self.seeds = {} if seeds is None else seeds
        self.learn = learn
        self.pending = []
        self.events = None
        if trace is not None:
            self.events = [(e["op"], bytes.fromhex(e["hex"])) for e in trace]
            self.ei = 0
            self.eo = 0
        self.hashes = 0

    # -- trace bookkeeping
    def _trace_take(self, op, n, expect=None):
        """Consume n bytes of kind op from the trace; return them."""
        out = bytearray()
        while n:
            require(self.ei < len(self.events), "trace ended early")
            kind, data = self.events[self.ei]
            require(kind == op, f"trace has {kind} where the verifier does {op} (event {self.ei})")
            take = min(n, len(data) - self.eo)
            out += data[self.eo:self.eo + take]
            self.eo += take
            n -= take
            if self.eo == len(data):
                self.ei += 1
                self.eo = 0
        if expect is not None and bytes(out) != bytes(expect):
            raise Reject(f"trace mismatch on {op}: trace {bytes(out).hex()[:80]} verifier {bytes(expect).hex()[:80]}")
        return bytes(out)

    def _flush_seeds(self, next_bytes=None):
        if not self.pending:
            return
        key = "+".join(self.pending)
        self.pending = []
        if self.learn:
            kind, data = self.events[self.ei]
            require(kind == "observe", "a seed must be an absorption")
            rest = data[self.eo:]
            if next_bytes is None:
                seed = rest
            else:
                pos = rest.find(next_bytes)
                require(pos >= 0, "cannot locate the data after a seed")
                seed = rest[:pos]
            prev = self.seeds.get(key)
            require(prev is None or prev == seed, f"seed {key} differs")
            self.seeds[key] = seed
        require(key in self.seeds, f"no seed for {key}")
        self._absorb(self.seeds[key])

    def _absorb(self, data):
        if self.events is not None and data:
            self._trace_take("observe", len(data), data)
        if data:
            self.rem = 0
            self.inp += data

    # -- the challenger's interface
    def seed(self, name):
        self.pending.append(name)

    def observe(self, data: bytes):
        self._flush_seeds(data)
        self._absorb(data)

    def sample_byte(self):
        self._flush_seeds()
        if self.rem == 0:
            h = keccak256(bytes(self.inp))
            self.hashes += 1
            self.inp = bytearray(h)
            self.out = h
            self.rem = 32
        self.rem -= 1
        b = self.out[self.rem]
        if self.events is not None:
            self._trace_take("sample", 1, bytes([b]))
        return b

    def sample_u32(self):
        bs = [self.sample_byte() for _ in range(4)]
        return int.from_bytes(bytes(bs), "little")

    def sample_base(self):
        while True:
            v = self.sample_u32() & 0x7FFFFFFF
            if v < P:
                return v
            self.rejections = getattr(self, "rejections", 0) + 1

    def sample_ef(self):
        return tuple(self.sample_base() for _ in range(DEG))

    def sample_bits(self, bits):
        return self.sample_u32() & ((1 << bits) - 1)

    def check_pow(self, bits, witness):
        if bits == 0:
            require(witness == 0, "nonzero witness at zero difficulty")
            return
        self.sample_byte()  # squeeze
        self.observe(le(witness))
        require(self.sample_bits(bits) == 0, "proof-of-work witness rejected")

    def finish(self):
        if self.events is not None:
            # the prover's harness draws one base element after verifying, to pin the end state
            self.sample_base()
            require(self.ei == len(self.events), "trace has unread events")


# ---------------------------------------------------------------------------------------------
# Proof sources: calldata bytes, or a Plonky3 proof as JSON (encoding as it goes).


class CalldataReader:
    def __init__(self, data: bytes, digest: int):
        self.data = data
        self.pos = 0
        self.digest = digest
        self.layout = []  # the offset of every field element read

    def _take(self, n):
        require(self.pos + n <= len(self.data), "calldata too short")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def _u32(self):
        self.layout.append(self.pos)
        m = int.from_bytes(self._take(4), "big")
        require(m < P, "non-canonical field element")
        return unmont(m)

    def _ef(self):
        return tuple(self._u32() for _ in range(DEG))

    def root(self, site):
        return self._take(self.digest)

    def ood(self, site, i):
        return self._ef()

    def opening_eval(self):
        return self._ef()

    def sumcheck_pair(self, site, i):
        return self._ef(), self._ef()

    def sumcheck_pow(self, site, i):
        return self._u32()

    def pow_witness(self, site):
        return self._u32()

    def rows(self, site, unique, queries, width, kind):
        if kind == "base":
            return [[self._u32() for _ in range(width)] for _ in unique]
        return [[self._ef() for _ in range(width)] for _ in unique]

    def sibling(self, site):
        return self._take(self.digest)

    def final_poly(self, n):
        return [self._ef() for _ in range(n)]

    def done(self):
        require(self.pos == len(self.data), "trailing calldata")


class JsonWriter:
    """Serves a proof exported by the Rust prover and writes the matching calldata."""

    def __init__(self, proof: dict, digest: int):
        self.p = proof
        self.digest = digest
        self.out = bytearray()
        self.layout = []  # offsets of 4-byte field elements
        self.labels = []  # each one's section, with its round where there is one, e.g. "rows/2"
        self.sections = []  # (name, start, end)
        self.sib = {}

    def _section(self, name, start, site=None):
        self.sections.append((name, start, len(self.out)))
        label = name if site is None else f"{name}/{site}"
        self.labels += [label] * (len(self.layout) - len(self.labels))

    def _u32(self, v):
        assert 0 <= v < P
        self.layout.append(len(self.out))
        self.out += mont(v).to_bytes(4, "big")
        return v

    def _ef(self, a):
        return tuple(self._u32(c) for c in a)

    def _digest(self, h):
        b = bytes.fromhex(h)
        assert len(b) == self.digest
        self.out += b
        return b

    def _round(self, site):
        return self.p["rounds"][site] if site >= 0 else None

    def root(self, site):
        s = len(self.out)
        r = self._digest(self.p["root"] if site < 0 else self.p["rounds"][site]["root"])
        self._section("root", s)
        return r

    def ood(self, site, i):
        s = len(self.out)
        a = self.p["initial_ood_answers"][i] if site < 0 else self.p["rounds"][site]["ood_answers"][i]
        r = self._ef(a)
        self._section("ood", s, site if site >= 0 else "initial")
        return r

    def opening_eval(self):
        s = len(self.out)
        evals = self.p["evals"]
        assert len(evals) == 1 and len(evals[0]) == 1
        r = self._ef(evals[0][0])
        self._section("opening_eval", s)
        return r

    def _sumcheck(self, site):
        if site == "init":
            return self.p["initial_sumcheck"]
        if site == "final":
            return self.p["final_sumcheck"]
        return self.p["rounds"][site]["sumcheck"]

    def sumcheck_pair(self, site, i):
        s = len(self.out)
        a, b = self._sumcheck(site)["rounds"][i]
        r = (self._ef(a), self._ef(b))
        self._section("sumcheck", s, site)
        return r

    def sumcheck_pow(self, site, i):
        s = len(self.out)
        r = self._u32(self._sumcheck(site)["pow_witnesses"][i])
        self._section("sumcheck_pow", s, site)
        return r

    def pow_witness(self, site):
        s = len(self.out)
        w = self.p["final_pow_witness"] if site == len(self.p["rounds"]) else self.p["rounds"][site]["pow_witness"]
        r = self._u32(w)
        self._section("pow_witness", s, site)
        return r

    def _openings(self, site):
        return self.p["final_openings"] if site == len(self.p["rounds"]) else self.p["rounds"][site]["openings"]

    def rows(self, site, unique, queries, width, kind):
        o = self._openings(site)
        assert o["kind"] == kind and len(o["rows"]) == len(queries)
        by_index = {}
        for q, row in zip(queries, o["rows"]):
            assert by_index.get(q, row) == row, "duplicate query with different rows"
            by_index[q] = row
        s = len(self.out)
        out = []
        for idx in unique:
            row = by_index[idx]
            assert len(row) == width
            out.append([self._u32(v) for v in row] if kind == "base" else [self._ef(v) for v in row])
        self._section("rows", s, site)
        self.sib[site] = 0
        return out

    def sibling(self, site):
        s = len(self.out)
        sibs = self._openings(site)["siblings"]
        j = self.sib[site]
        self.sib[site] = j + 1
        r = self._digest(sibs[j])
        self._section("siblings", s)
        return r

    def final_poly(self, n):
        s = len(self.out)
        assert len(self.p["final_poly"]) == n
        r = [self._ef(a) for a in self.p["final_poly"]]
        self._section("final_poly", s)
        return r

    def done(self):
        for site, n in self.sib.items():
            assert n == len(self._openings(site)["siblings"]), f"unused siblings at site {site}"


# ---------------------------------------------------------------------------------------------
# The verifier.


class Stats:
    def __init__(self):
        self.unique = []
        self.siblings = []


def compress(children, digest):
    return keccak256(b"".join(children))[:digest]


def merkle_verify(src, site, root, unique, leaves, schedule, arity, digest, stats):
    nodes = list(zip(unique, leaves))
    nsib = 0
    for step in schedule:
        parents = []
        i = 0
        while i < len(nodes):
            group = nodes[i][0] // step
            start = group * step
            children = []
            for k in range(step):
                if i < len(nodes) and nodes[i][0] == start + k:
                    children.append(nodes[i][1])
                    i += 1
                else:
                    children.append(src.sibling(site))
                    nsib += 1
            children += [b"\x00" * digest] * (arity - step)
            parents.append((group, compress(children, digest)))
        nodes = parents
    stats.siblings.append(nsib)
    require(len(nodes) == 1 and nodes[0][0] == 0 and nodes[0][1] == root, "Merkle root mismatch")


def leaf_hash(row, kind, digest):
    if kind == "base":
        data = b"".join(le(v) for v in row)
    else:
        data = b"".join(ef_le(a) for a in row)
    return keccak256(data)[:digest]


def verify(cfg, src, sp: Sponge, stats=None):
    """Replay Plonky3's WhirProver::verify (MultilinearPcs) on one opening of one column."""
    stats = stats or Stats()
    sch = cfg["schedule"]
    mk = cfg["merkle"]
    gens = cfg["field"]["two_adic_generators"]
    arity, digest = mk["arity"], mk["digest_bytes"]
    k = sch["num_variables"]
    ff = sch["folding_schedule"]
    rounds = sch["rounds"]
    n_rounds = len(rounds)

    # Commitment.
    sp.seed("commitment")
    root = src.root(-1)
    sp.observe(root)

    # Layout claims: the commitment's OOD samples, then the opening at a drawn point.
    ood_pts, ood_ys = [], []
    for i in range(sch["commitment_ood_samples"]):
        sp.seed("virtual")
        z = sp.sample_ef()
        y = src.ood(-1, i)
        sp.observe(ef_le(y))
        ood_pts.append(expand_from_univariate(z, k))
        ood_ys.append(y)
    sp.seed("opening")
    z_open = expand_from_univariate(sp.sample_ef(), k)
    y_open = src.opening_eval()
    sp.observe(ef_le(y_open))

    sp.seed("whir")
    constraints = []
    sp.seed("batching")
    alpha = sp.sample_ef()
    constraints.append({"n": k, "ch": alpha, "p0": 0, "st": [("eq", [z_open]), ("eq", ood_pts)]})
    claimed = y_open
    apow = alpha
    for y in ood_ys:
        claimed = ef_add(claimed, ef_mul(apow, y))
        apow = ef_mul(apow, alpha)

    def sumcheck(site, nrounds, pow_bits, claimed):
        rand = []
        if nrounds == 0:
            return rand, claimed
        sp.seed(f"sumcheck[{site}]")
        for i in range(nrounds):
            c0, cinf = src.sumcheck_pair(site, i)
            sp.observe(ef_le(c0) + ef_le(cinf))
            if pow_bits:
                sp.check_pow(pow_bits, src.sumcheck_pow(site, i))
            r = sp.sample_ef()
            # h(r) through h(0) = c0, h(1) = claimed - c0, leading coefficient cinf
            c1 = ef_sub(claimed, c0)
            one_minus_r = ef_sub(ONE, r)
            claimed = ef_add(ef_add(ef_mul(c0, one_minus_r), ef_mul(c1, r)), ef_mul(cinf, ef_mul(r, ef_sub(r, ONE))))
            rand.append(r)
        return rand, claimed

    fold_rand = []
    r0, claimed = sumcheck("init", ff[0], sch["starting_folding_pow_bits"], claimed)
    fold_rand.append(r0)

    def stir(site, prm, root, rand, kind):
        sp.check_pow(prm["pow_bits"], src.pow_witness(site) if prm["pow_bits"] else 0)
        width_bits = prm["log_folded_domain_size"]
        if prm["num_queries"] >= (1 << width_bits):
            queries = list(range(1 << width_bits))
        else:
            queries = [sp.sample_bits(width_bits) for _ in range(prm["num_queries"])]
        unique = sorted(set(queries))
        stats.unique.append(len(unique))
        width = 1 << prm["folding_factor"]
        rows = src.rows(site, unique, queries, width, kind)
        leaves = [leaf_hash(r, kind, digest) for r in rows]
        merkle_verify(src, site, root, unique, leaves, mk["sites"][site]["arity_schedule"], arity, digest, stats)
        point = list(reversed(rand))
        fold = {}
        for idx, row in zip(unique, rows):
            evals = [ef_base(v) for v in row] if kind == "base" else row
            fold[idx] = eval_mle(evals, point)
        g = gens[width_bits]
        return [(pow(g, q, P), fold[q]) for q in queries]

    prev_root = root
    for r, prm in enumerate(rounds):
        new_root = src.root(r)
        sp.observe(new_root)
        pts, ys = [], []
        for i in range(prm["ood_samples"]):
            z = sp.sample_ef()
            y = src.ood(r, i)
            sp.observe(ef_le(y))
            pts.append(expand_from_univariate(z, prm["num_variables"]))
            ys.append(y)
        sel = stir(r, prm, prev_root, fold_rand[-1], "base" if r == 0 else "ext")
        gamma = sp.sample_ef()
        constraints.append({"n": prm["num_variables"], "ch": gamma, "p0": 1,
                            "st": [("eq", pts), ("sel", [v for v, _ in sel])]})
        gp = gamma
        for y in ys + [f for _, f in sel]:
            claimed = ef_add(claimed, ef_mul(gp, y))
            gp = ef_mul(gp, gamma)
        rr, claimed = sumcheck(r, ff[r + 1], prm["folding_pow_bits"], claimed)
        fold_rand.append(rr)
        prev_root = new_root

    fin = dict(sch["final"])
    fin["folding_factor"] = ff[n_rounds]
    n_final = 1 << fin["num_variables"]
    final_poly = src.final_poly(n_final)
    sp.observe(b"".join(ef_le(a) for a in final_poly))
    sel = stir(n_rounds, fin, prev_root, fold_rand[-1], "base" if n_rounds == 0 else "ext")
    for var, f in sel:
        require(horner(final_poly, var) == f, "final polynomial disagrees with a query")

    rf, claimed = sumcheck("final", sch["final_sumcheck_rounds"], sch["final_folding_pow_bits"], claimed)
    fold_rand.append(rf)

    full = [x for rr in fold_rand for x in rr]
    rev = list(reversed(full))
    weights = ZERO
    for c in constraints:
        local = rev[:c["n"]]
        cp = ef_pow(c["ch"], c["p0"])
        for kind, items in c["st"]:
            for it in items:
                w = eval_eq(it, local) if kind == "eq" else eval_select(it, local)
                weights = ef_add(weights, ef_mul(cp, w))
                cp = ef_mul(cp, c["ch"])
    final_value = eval_mle(final_poly, list(reversed(rf)))
    require(claimed == ef_mul(weights, final_value), "final sumcheck claim mismatch")
    src.done()
    return stats


# ---------------------------------------------------------------------------------------------


def _load(path):
    with open(path) as f:
        return json.load(f)


def cmd_encode(d):
    cfg = _load(os.path.join(d, "config.json"))
    digest = cfg["merkle"]["digest_bytes"]
    proofs = sorted(glob.glob(os.path.join(d, "proof_*.json")))
    seeds = {}
    summary = []
    for n, path in enumerate(proofs):
        stem = path[:-len(".json")]
        trace_path = stem.replace("proof_", "trace_") + ".json"
        trace = _load(trace_path) if os.path.exists(trace_path) else None
        w = JsonWriter(_load(path), digest)
        sp = Sponge(seeds=seeds, trace=trace, learn=(n == 0))
        stats = verify(cfg, w, sp)
        if trace is not None:
            sp.finish()
        with open(stem + ".hex", "w") as f:
            f.write(bytes(w.out).hex())
        if n == 0:
            assert len(w.labels) == len(w.layout)
            with open(os.path.join(d, "layout.json"), "w") as f:
                json.dump([{"offset": o, "size": 4, "modulus": P, "section": label}
                           for o, label in zip(w.layout, w.labels)], f)
            sec = {}
            for name, s, e in w.sections:
                sec[name] = sec.get(name, 0) + (e - s)
            with open(os.path.join(d, "sections.json"), "w") as f:
                json.dump(sec, f, indent=1)
        summary.append({"proof": os.path.basename(stem), "calldata": len(w.out), "unique": stats.unique,
                        "siblings": stats.siblings, "traced": trace is not None})
    with open(os.path.join(d, "seeds.json"), "w") as f:
        json.dump({k: v.hex() for k, v in seeds.items()}, f, indent=1)
    print(json.dumps(summary))


def cmd_verify(d):
    cfg = _load(os.path.join(d, "config.json"))
    seeds = {k: bytes.fromhex(v) for k, v in _load(os.path.join(d, "seeds.json")).items()}
    for path in sorted(glob.glob(os.path.join(d, "proof_*.hex"))):
        data = bytes.fromhex(open(path).read().strip())
        src = CalldataReader(data, cfg["merkle"]["digest_bytes"])
        sp = Sponge(seeds=seeds)
        verify(cfg, src, sp)
        print(f"{os.path.basename(path)}: accepted ({len(data)} B, {sp.hashes} sponge hashes)")


if __name__ == "__main__":
    {"encode": cmd_encode, "verify": cmd_verify}[sys.argv[1]](sys.argv[2])
