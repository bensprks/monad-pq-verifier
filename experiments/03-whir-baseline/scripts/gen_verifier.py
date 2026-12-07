#!/usr/bin/env python3
"""Generate the EVM verifier (a Yul object) for one WHIR configuration.

The verifier is the step-for-step port of `whir.py`'s `verify`, which is itself checked byte for
byte against Plonky3's own verifier (`whir.py encode`). Everything that is fixed by the
configuration is inlined: the round schedule, the Merkle arity schedule of every queried tree, the
two-adic generators and the transcript's constant domain-separator seeds (from `seeds.json`).

Usage:
  gen_verifier.py DIR            # reads DIR/config.json and DIR/seeds.json, writes DIR/verifier.yul
  gen_verifier.py DIR --build    # also compiles it with solc and writes DIR/verifier.initcode.hex

The contract has no selector: the whole calldata is the proof, and the call succeeds (returns
nothing) if and only if the proof verifies. Calldata layout (see whir.py): field elements are 4-byte
big-endian Montgomery values, extension elements five of them, digests raw bytes.

Every field element is range-checked (m < p) before use, including proof-of-work witnesses and
Merkle-opened rows, and the calldata length must match exactly.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

P = 2130706433
R = (1 << 32) % P
R_INV = pow(R, P - 2, P)

SOLC = os.environ.get("SOLC", os.path.expanduser("~/Library/Application Support/svm/0.8.28/solc-0.8.28"))
EVM_VERSION = "prague"
OPT_RUNS = os.environ.get("OPT_RUNS", "1000000")


def h(x: int) -> str:
    return hex(x)


def lanes(width, value, count):
    return sum(value << (width * i) for i in range(count))


C = {
    "P": P,
    "RINV": R_INV,
    "M32": 0xFFFFFFFF,
    "M48": (1 << 48) - 1,
    "M80": (1 << 80) - 1,
    "MASK240": (1 << 240) - 1,
    "ADJ48": lanes(48, (1 << 32) - P, 5),
    "LSB48": lanes(48, 1, 5),
    "PL48": lanes(48, P, 5),
    "BIAS": P << 40,
    "EM32": sum(0xFFFFFFFF << (32 * j) for j in (0, 2, 4, 6)),
    "CE32": sum(((1 << 32) - P) << (32 * j) for j in (0, 2, 4, 6)),
    "CM32": sum(1 << (32 * (j + 1)) for j in (0, 2, 4, 6)),
    "BS8": int("00ff" * 16, 16),
    "BS16": int("0000ffff" * 8, 16),
}

FUNCS = r"""
            function fail() { revert(0, 0) }

            // ---------------- packed quintic extension: lane i (coefficient of X^i) at bit 48*i.
            // Values are kept canonical (every lane < p).
            function efReduce(s) -> r {
                // lanes < 2p: subtract p from each lane that is >= p
                r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
            }
            function efAdd(a, b) -> r { r := efReduce(add(a, b)) }
            function efSub(a, b) -> r { r := efReduce(add(a, sub(PL48, b))) }
            function efMul(a, b) -> r {
                let a0 := and(a, M48)
                let a1 := and(shr(48, a), M48)
                let a2 := and(shr(96, a), M48)
                let a3 := and(shr(144, a), M48)
                let a4 := shr(192, a)
                let b0 := and(b, M48)
                let b1 := and(shr(48, b), M48)
                let b2 := and(shr(96, b), M48)
                let b3 := and(shr(144, b), M48)
                let b4 := shr(192, b)
                // X^5 = 1 - X^2: r0 = c0 + c5 - c8, r1 = c1 + c6, r2 = c2 - c5 + c7 + c8,
                // r3 = c3 - c6 + c8, r4 = c4 - c7
                let c8 := mul(a4, b4)
                let c5 := add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, b2), mul(a4, b1)))
                r := mod(add(add(mul(a0, b0), c5), sub(BIAS, c8)), P)
                let c7 := add(mul(a3, b4), mul(a4, b3))
                r := or(r, shl(96, mod(add(add(add(mul(a0, b2), mul(a1, b1)), add(mul(a2, b0), c7)), add(c8, sub(BIAS, c5))), P)))
                let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a4, b2))
                r := or(r, shl(48, mod(add(add(mul(a0, b1), mul(a1, b0)), c6), P)))
                r := or(r, shl(144, mod(add(add(add(mul(a0, b3), mul(a1, b2)), add(mul(a2, b1), mul(a3, b0))), add(c8, sub(BIAS, c6))), P)))
                r := or(r, shl(192, mod(add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, b2), mul(a3, b1))), add(mul(a4, b0), sub(BIAS, c7))), P)))
            }
            function efMulBase(a, s) -> r {
                r := mulmod(and(a, M48), s, P)
                r := or(r, shl(48, mulmod(and(shr(48, a), M48), s, P)))
                r := or(r, shl(96, mulmod(and(shr(96, a), M48), s, P)))
                r := or(r, shl(144, mulmod(and(shr(144, a), M48), s, P)))
                r := or(r, shl(192, mulmod(shr(192, a), s, P)))
            }
            // X * f for f = (f0..f4): (f4, f0, f1 - f4, f2, f3)
            function efMulX(f) -> r {
                let f4 := shr(192, f)
                r := efReduce(add(add(and(shl(48, f), MASK240), f4), shl(96, sub(P, f4))))
            }
            // An extension element from calldata: five big-endian Montgomery values, checked
            // canonical and converted to canonical form.
            function readEF(o) -> e {
                let w := calldataload(o)
                let x := shr(224, w)
                if iszero(lt(x, P)) { fail() }
                e := mulmod(x, RINV, P)
                x := and(shr(192, w), M32)
                if iszero(lt(x, P)) { fail() }
                e := or(e, shl(48, mulmod(x, RINV, P)))
                x := and(shr(160, w), M32)
                if iszero(lt(x, P)) { fail() }
                e := or(e, shl(96, mulmod(x, RINV, P)))
                x := and(shr(128, w), M32)
                if iszero(lt(x, P)) { fail() }
                e := or(e, shl(144, mulmod(x, RINV, P)))
                x := and(shr(96, w), M32)
                if iszero(lt(x, P)) { fail() }
                e := or(e, shl(192, mulmod(x, RINV, P)))
            }
            // Every 4-byte element in calldata[o, o+n) must be < p (eight at a time).
            function checkFields(o, n) {
                let bad := 0
                for { let i := 0 } lt(i, n) { i := add(i, 32) } {
                    let w := calldataload(add(o, i))
                    let left := sub(n, i)
                    if lt(left, 32) { w := and(w, not(shr(shl(3, left), not(0)))) }
                    bad := or(bad, or(add(and(w, EM32), CE32), add(and(shr(32, w), EM32), CE32)))
                }
                if and(bad, CM32) { fail() }
            }
            // Reverse the bytes of each 4-byte lane of the words covering memory [m, m+n).
            function bswapLanes(m, n) {
                for { let i := 0 } lt(i, n) { i := add(i, 32) } {
                    let p := add(m, i)
                    let x := mload(p)
                    x := or(shl(8, and(x, BS8)), and(shr(8, x), BS8))
                    x := or(shl(16, and(x, BS16)), and(shr(16, x), BS16))
                    mstore(p, x)
                }
            }

            // ---------------- the Fiat-Shamir sponge (Plonky3 HashChallenger<u8, Keccak256, 32>)
            function spAbsorbCalldata(o, n) {
                let len := mload(SP_LEN)
                calldatacopy(add(SPBUF, len), o, n)
                mstore(SP_LEN, add(len, n))
                mstore(SP_REM, 0)
            }
            // Field elements: Plonky3 absorbs the little-endian bytes of the Montgomery form.
            function spAbsorbFields(o, n) {
                let len := mload(SP_LEN)
                calldatacopy(add(SPBUF, len), o, n)
                bswapLanes(add(SPBUF, len), n)
                mstore(SP_LEN, add(len, n))
                mstore(SP_REM, 0)
            }
            function spAbsorbSeed(off, n) {
                let len := mload(SP_LEN)
                datacopy(add(SPBUF, len), add(dataoffset("seeds"), off), n)
                mstore(SP_LEN, add(len, n))
                mstore(SP_REM, 0)
            }
            function spFlush() {
                let hh := keccak256(SPBUF, mload(SP_LEN))
                mstore(SPBUF, hh)
                mstore(SP_LEN, 32)
                mstore(SP_OUT, hh)
                mstore(SP_REM, 32)
            }
            function spByte() -> b {
                if iszero(mload(SP_REM)) { spFlush() }
                let rem := sub(mload(SP_REM), 1)
                mstore(SP_REM, rem)
                b := byte(rem, mload(SP_OUT))
            }
            // Four bytes popped from the end of the output, as Plonky3's u32::from_le_bytes.
            function spU32() -> v {
                let rem := mload(SP_REM)
                if iszero(rem) {
                    spFlush()
                    rem := 32
                }
                if and(rem, 3) { fail() }
                v := and(shr(shl(3, sub(32, rem)), mload(SP_OUT)), M32)
                mstore(SP_REM, sub(rem, 4))
            }
            function spBase() -> v {
                for {} 1 {} {
                    v := and(spU32(), 0x7fffffff)
                    if lt(v, P) { break }
                }
            }
            function spEF() -> e {
                e := spBase()
                e := or(e, shl(48, spBase()))
                e := or(e, shl(96, spBase()))
                e := or(e, shl(144, spBase()))
                e := or(e, shl(192, spBase()))
            }
            function spBits(bits) -> v { v := and(spU32(), sub(shl(bits, 1), 1)) }
            // Proof of work: squeeze one byte, absorb the witness, the next `bits` bits must be 0.
            function checkPow(bits) {
                let cd := mload(CD)
                if iszero(lt(shr(224, calldataload(cd)), P)) { fail() }
                pop(spByte())
                spAbsorbFields(cd, 4)
                mstore(CD, add(cd, 4))
                if spBits(bits) { fail() }
            }
            // A Merkle root (D bytes), absorbed; returned left-aligned in a word.
            function readRoot() -> root {
                let cd := mload(CD)
                root := and(calldataload(cd), DMASK)
                spAbsorbCalldata(cd, DIGEST)
                mstore(CD, add(cd, DIGEST))
            }
            // An extension element from calldata, absorbed into the sponge.
            function readAbsorbEF() -> e {
                let cd := mload(CD)
                e := readEF(cd)
                spAbsorbFields(cd, 20)
                mstore(CD, add(cd, 20))
            }

            // ---------------- sumcheck (Basis::Evaluation, messages [h(0), h(inf)])
            function sumcheck(seedOff, seedLen, nr, powBits, rp) {
                spAbsorbSeed(seedOff, seedLen)
                let claimed := mload(CLAIMED)
                for { let i := 0 } lt(i, nr) { i := add(i, 1) } {
                    let cd := mload(CD)
                    let c0 := readEF(cd)
                    let ci := readEF(add(cd, 20))
                    spAbsorbFields(cd, 40)
                    mstore(CD, add(cd, 40))
                    if powBits { checkPow(powBits) }
                    let r := spEF()
                    mstore(add(rp, shl(5, i)), r)
                    // h(r) = c0 (1-r) + (claimed - c0) r + ci r (r-1) = c0 + r (claimed - 2 c0 + ci (r-1))
                    claimed := efAdd(c0, efMul(r, efAdd(efSub(claimed, efAdd(c0, c0)), efMul(ci, efSub(r, 1)))))
                }
                mstore(CLAIMED, claimed)
            }

            // ---------------- equality tables
            // T[b] = scale * prod_i (r_i if bit i of b else 1 - r_i), r_i = RAND[rp + i]; stored
            // split for lazy dot products: word 0 = c0 | c2 << 80 | c4 << 160, word 1 = c1 | c3 << 80.
            function eqTableSplit(rp, n, scale, dst) {
                mstore(EQTMP, scale)
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    let r := mload(add(rp, shl(5, i)))
                    let half := shl(i, 1)
                    for { let b := 0 } lt(b, half) { b := add(b, 1) } {
                        let pb := add(EQTMP, shl(5, b))
                        let e := mload(pb)
                        let er := efMul(e, r)
                        mstore(add(pb, shl(5, half)), er)
                        mstore(pb, efSub(e, er))
                    }
                }
                let cnt := shl(n, 1)
                for { let b := 0 } lt(b, cnt) { b := add(b, 1) } {
                    let e := mload(add(EQTMP, shl(5, b)))
                    let d := add(dst, shl(6, b))
                    mstore(d, or(or(and(e, M48), shl(80, and(shr(96, e), M48))), shl(160, shr(192, e))))
                    mstore(add(d, 32), or(and(shr(48, e), M48), shl(80, and(shr(144, e), M48))))
                }
            }
            function splitReduce(ev, od) -> e {
                e := mod(and(ev, M80), P)
                e := or(e, shl(48, mod(and(od, M80), P)))
                e := or(e, shl(96, mod(and(shr(80, ev), M80), P)))
                e := or(e, shl(144, mod(shr(80, od), P)))
                e := or(e, shl(192, mod(shr(160, ev), P)))
            }
            function powmod(b, e) -> acc {
                acc := 1
                for {} e {} {
                    if and(e, 1) { acc := mulmod(acc, b, P) }
                    b := mulmod(b, b, P)
                    e := shr(1, e)
                }
            }

            // ---------------- Merkle multiproof (Plonky3 PrunedMerklePaths: siblings level by level,
            // groups ascending, missing children ascending). Nodes: UIDX (index), UDIG (digest).
            function merkleLevel(n, lstep) -> m {
                let step := shl(lstep, 1)
                let cd := mload(CD)
                let i := 0
                for {} lt(i, n) {} {
                    let group := shr(lstep, mload(add(UIDX, shl(5, i))))
                    let start := shl(lstep, group)
                    for { let k := 0 } lt(k, step) { k := add(k, 1) } {
                        let dst := add(HASHBUF, mul(k, DIGEST))
                        switch and(lt(i, n), eq(mload(add(UIDX, shl(5, i))), add(start, k)))
                        case 1 {
                            mstore(dst, mload(add(UDIG, shl(5, i))))
                            i := add(i, 1)
                        }
                        default {
                            mstore(dst, calldataload(cd))
                            cd := add(cd, DIGEST)
                        }
                    }
                    for { let k := step } lt(k, ARITY) { k := add(k, 1) } { mstore(add(HASHBUF, mul(k, DIGEST)), 0) }
                    mstore(add(UIDX, shl(5, m)), group)
                    mstore(add(UDIG, shl(5, m)), and(keccak256(HASHBUF, mul(ARITY, DIGEST)), DMASK))
                    m := add(m, 1)
                }
                mstore(CD, cd)
            }

            // Binary step: children (2i, 2i+1); zero digests pad the node to ARITY children.
            function merkleLevel2(n) -> m {
                let cd := mload(CD)
                let i := 0
                for {} lt(i, n) {} {
                    let idx := mload(add(UIDX, shl(5, i)))
                    switch and(idx, 1)
                    case 0 {
                        mstore(HASHBUF, mload(add(UDIG, shl(5, i))))
                        i := add(i, 1)
                        switch and(lt(i, n), eq(mload(add(UIDX, shl(5, i))), add(idx, 1)))
                        case 1 {
                            mstore(add(HASHBUF, DIGEST), mload(add(UDIG, shl(5, i))))
                            i := add(i, 1)
                        }
                        default {
                            mstore(add(HASHBUF, DIGEST), calldataload(cd))
                            cd := add(cd, DIGEST)
                        }
                    }
                    default {
                        mstore(HASHBUF, calldataload(cd))
                        cd := add(cd, DIGEST)
                        mstore(add(HASHBUF, DIGEST), mload(add(UDIG, shl(5, i))))
                        i := add(i, 1)
                    }
                    PAD2
                    mstore(add(UIDX, shl(5, m)), shr(1, idx))
                    mstore(add(UDIG, shl(5, m)), and(keccak256(HASHBUF, mul(ARITY, DIGEST)), DMASK))
                    m := add(m, 1)
                }
                mstore(CD, cd)
            }

            // ---------------- one STIR query phase
            // Draw the queries (QRAW, original order), open the unique rows against `root`, fold
            // each row at the round's randomness; FOLDQ[j] = fold of query j's row. Returns the
            // number of queries.
            function stir(powBits, w, nq, bb, lff, isExt, rp, root, sched, nlev) -> m {
                if powBits { checkPow(powBits) }
                m := nq
                switch nq
                case 0 {
                    m := shl(w, 1)
                    for { let j := 0 } lt(j, m) { j := add(j, 1) } {
                        mstore(add(QRAW, shl(5, j)), j)
                        mstore(add(KEYS, shl(5, j)), or(shl(16, j), j))
                    }
                }
                default {
                    // counting sort on the top `bb` bits, then an insertion pass (nearly sorted)
                    let sh := sub(w, bb)
                    let nb := shl(bb, 1)
                    for { let b := 0 } lt(b, nb) { b := add(b, 1) } { mstore(add(CNT, shl(5, b)), 0) }
                    for { let j := 0 } lt(j, m) { j := add(j, 1) } {
                        let q := spBits(w)
                        mstore(add(QRAW, shl(5, j)), q)
                        let c := add(CNT, shl(5, shr(sh, q)))
                        mstore(c, add(mload(c), 1))
                    }
                    let run := 0
                    for { let b := 0 } lt(b, nb) { b := add(b, 1) } {
                        let c := add(CNT, shl(5, b))
                        let t := mload(c)
                        mstore(c, run)
                        run := add(run, t)
                    }
                    for { let j := 0 } lt(j, m) { j := add(j, 1) } {
                        let q := mload(add(QRAW, shl(5, j)))
                        let c := add(CNT, shl(5, shr(sh, q)))
                        let pos := mload(c)
                        mstore(c, add(pos, 1))
                        mstore(add(KEYS, shl(5, pos)), or(shl(16, q), j))
                    }
                    for { let j := 1 } lt(j, m) { j := add(j, 1) } {
                        let key := mload(add(KEYS, shl(5, j)))
                        let pos := j
                        for {} pos {} {
                            let prev := mload(add(KEYS, shl(5, sub(pos, 1))))
                            if lt(prev, key) { break }
                            mstore(add(KEYS, shl(5, pos)), prev)
                            pos := sub(pos, 1)
                        }
                        mstore(add(KEYS, shl(5, pos)), key)
                    }
                }
                PLOG
                // unique indices, and each query's slot among them
                let u := 0
                let last := not(0)
                for { let j := 0 } lt(j, m) { j := add(j, 1) } {
                    let key := mload(add(KEYS, shl(5, j)))
                    let q := shr(16, key)
                    if iszero(eq(q, last)) {
                        mstore(add(UIDX, shl(5, u)), q)
                        u := add(u, 1)
                        last := q
                    }
                    mstore(add(SLOT, shl(5, and(key, 0xffff))), sub(u, 1))
                }
                // rows, in ascending index order: range check, leaf hash, fold
                let width := shl(lff, 1)
                let rowBytes := shl(2, width)
                if isExt { rowBytes := mul(width, 20) }
                eqTableSplit(rp, lff, RINV, EQT)
                let cd := mload(CD)
                for { let s := 0 } lt(s, u) { s := add(s, 1) } {
                    checkFields(cd, rowBytes)
                    calldatacopy(HASHBUF, cd, rowBytes)
                    bswapLanes(HASHBUF, rowBytes)
                    mstore(add(UDIG, shl(5, s)), and(keccak256(HASHBUF, rowBytes), DMASK))
                    mstore(add(UFOLD, shl(5, s)), foldRow(cd, lff, isExt))
                    cd := add(cd, rowBytes)
                }
                mstore(CD, cd)
                PLOG
                let n := u
                for { let l := 0 } lt(l, nlev) { l := add(l, 1) } {
                    let lstep := and(shr(shl(2, l), sched), 0xf)
                    switch eq(lstep, 1)
                    case 1 { n := merkleLevel2(n) }
                    default { n := merkleLevel(n, lstep) }
                }
                if iszero(and(eq(n, 1), and(iszero(mload(UIDX)), eq(mload(UDIG), root)))) { fail() }
                PLOG
                for { let j := 0 } lt(j, m) { j := add(j, 1) } {
                    mstore(add(FOLDQ, shl(5, j)), mload(add(UFOLD, shl(5, mload(add(SLOT, shl(5, j)))))))
                }
            }

            // ---------------- weights of the batched constraints at the final randomness
            // eq(expand(z, n), local) = prod_m eqterm(z^(2^m), RAND[K - n + m])
            function eqWeight(z, n) -> acc {
                acc := 1
                let rp := add(RAND, shl(5, sub(K, n)))
                for { let m := 0 } lt(m, n) { m := add(m, 1) } {
                    let q := mload(add(rp, shl(5, m)))
                    let lq := efMul(z, q)
                    // l q + (1 - l)(1 - q) = 2 l q - l - q + 1
                    acc := efMul(acc, efAdd(efSub(efSub(efAdd(lq, lq), z), q), 1))
                    z := efMul(z, z)
                }
            }
"""


def unrolled_dot_calldata(width: int, stride: int) -> str:
    """sum_b x_b EQT[b] over the base values x_b = calldata[o + b*stride] (lazy, split form)."""
    lines = [f"            function dotCd_{width}_{stride}(o) -> e {{", "                let ev := 0", "                let od := 0"]
    for b in range(width):
        lines.append(f"                {{ let x := shr(224, calldataload(add(o, {b * stride}))) "
                     f"ev := add(ev, mul(x, mload(add(EQT, {64 * b})))) od := add(od, mul(x, mload(add(EQT, {64 * b + 32})))) }}")
    lines += ["                e := splitReduce(ev, od)", "            }"]
    return "\n".join(lines)


def unrolled_dot_powers(cnt: int) -> str:
    """sum_t T[t] v^t for a base value v and a split-form table T of cnt entries."""
    lines = [f"            function dotPow_{cnt}(v, t) -> e {{",
             "                let ev := mload(t)",
             "                let od := mload(add(t, 32))",
             "                let vt := v"]
    for b in range(1, cnt):
        lines.append(f"                ev := add(ev, mul(vt, mload(add(t, {64 * b})))) od := add(od, mul(vt, mload(add(t, {64 * b + 32}))))")
        if b + 1 < cnt:
            lines.append("                vt := mulmod(vt, v, P)")
    lines += ["                e := splitReduce(ev, od)", "            }"]
    return "\n".join(lines)


def chunks(n: int, size: int = 4):
    out = []
    s = 0
    while s < n:
        c = min(size, n - s)
        out.append((s, c))
        s += c
    return out


def generate(cfg: dict, seeds: dict) -> str:
    sch = cfg["schedule"]
    mk = cfg["merkle"]
    gens = cfg["field"]["two_adic_generators"]
    assert cfg["field"]["modulus"] == P and cfg["field"]["extension_degree"] == 5
    k = sch["num_variables"]
    ff = sch["folding_schedule"]
    rounds = sch["rounds"]
    nr = len(rounds)
    arity, digest = mk["arity"], mk["digest_bytes"]
    fin = sch["final"]
    fv = fin["num_variables"]
    assert sum(ff) + sch["final_sumcheck_rounds"] == k
    assert sch["final_sumcheck_rounds"] == fv
    assert max(ff) <= 4, "the unrolled folds assume rows of at most 16 elements"

    # seeds: one data blob, one (offset, length) per key
    blob = bytearray()
    seed_at = {}
    for key, hexv in seeds.items():
        b = bytes.fromhex(hexv)
        seed_at[key] = (len(blob), len(b))
        blob += b

    def seed(key):
        off, n = seed_at[key]
        return f"spAbsorbSeed({off}, {n})"

    # STIR sites: rounds, then the final one
    sites = []
    for r, prm in enumerate(rounds + [dict(fin, folding_factor=ff[nr])]):
        w = prm["log_folded_domain_size"]
        nq = prm["num_queries"]
        draws = 0 if nq >= (1 << w) else nq
        sched = mk["sites"][r]["arity_schedule"]
        assert prm["folding_factor"] == ff[r] and mk["sites"][r]["width"] == 1 << ff[r]
        packed = 0
        for l, step in enumerate(sched):
            assert step in (2, 4) and step <= arity
            packed |= (step.bit_length() - 1) << (4 * l)
        assert len(sched) <= 64
        m = nq if draws else (1 << w)
        bb = min(w, max(1, (m - 1).bit_length()))
        # g^q from tables over chunks of at most 8 bits of q
        nch = (w + 7) // 8
        csz = (w + nch - 1) // nch
        sites.append({"pow": prm["pow_bits"], "w": w, "draws": draws, "nq": m, "bb": bb,
                      "lff": ff[r], "ext": 1 if r > 0 else 0, "g": gens[w], "sched": packed, "nlev": len(sched),
                      "gchunks": [(i * csz, min(csz, w - i * csz)) for i in range(nch)]})
    qmax = max(s["nq"] for s in sites)
    assert qmax < (1 << 16)
    tab = max(1 << max(ff), 1 << fv, 16)
    bbmax = max(s["bb"] for s in sites)
    gtab = max(sum(1 << c for _, c in s["gchunks"]) for s in sites)
    sel_chunks = [chunks(prm["num_variables"]) for prm in rounds]
    nselt = max([len(c) for c in sel_chunks] + [1])

    # memory map (bytes)
    mem = {}
    top = 0x80
    n_ood0 = sch["commitment_ood_samples"]
    n_rz = sum(r["ood_samples"] for r in rounds)
    n_vars = sum(s["nq"] for s in sites[:nr])
    for name, size in [("SP_LEN", 32), ("SP_OUT", 32), ("SP_REM", 32), ("CD", 32), ("CLAIMED", 32),
                       ("ROOT", 32), ("ZOPEN", 32),
                       ("ZOOD0", 32 * max(n_ood0, 1)), ("GAMMA", 32 * max(nr, 1)), ("RZ", 32 * max(1, n_rz)),
                       ("RAND", 32 * k), ("EQTMP", 32 * tab), ("EQT", 64 * tab),
                       ("FPOLY", 32 * (1 << fv)), ("FPS", 64 * (1 << fv)),
                       ("SELT", 64 * 16 * nselt), ("GT", 32 * gtab), ("CNT", 32 * (1 << bbmax)),
                       ("HASHBUF", 32 * (((1 << max(ff)) * 20 + 31) // 32 + 1) + 32 * 4),
                       ("KEYS", 32 * qmax), ("QRAW", 32 * qmax), ("UIDX", 32 * qmax), ("UDIG", 32 * qmax),
                       ("UFOLD", 32 * qmax), ("SLOT", 32 * qmax), ("FOLDQ", 32 * qmax),
                       ("VARS", 32 * max(1, n_vars)),
                       ("SPBUF", 4096)]:
        mem[name] = top
        top += size

    consts = dict(C)
    consts["DIGEST"] = digest
    consts["ARITY"] = arity
    consts["K"] = k
    consts["DMASK"] = ((1 << (8 * digest)) - 1) << (8 * (32 - digest))

    # generated helper functions
    gen_funcs = []
    dots = set()
    for st in sites:
        dots.add((1 << st["lff"], 20 if st["ext"] else 4))
    for width, stride in sorted(dots):
        gen_funcs.append(unrolled_dot_calldata(width, stride))
    pows = {1 << fv} | {1 << c for ch in sel_chunks for _, c in ch}
    for cnt in sorted(pows):
        if cnt > 1:
            gen_funcs.append(unrolled_dot_powers(cnt))
    fold = ["            function foldRow(cd, lff, isExt) -> f {", "                switch add(shl(1, lff), isExt)"]
    for width, stride in sorted(dots):
        lff = width.bit_length() - 1
        if stride == 4:
            fold.append(f"                case {2 * lff} {{ f := dotCd_{width}_4(cd) }}")
        else:
            fold.append(f"                case {2 * lff + 1} {{")
            fold.append(f"                    f := dotCd_{width}_20(add(cd, 16))")
            for c in (12, 8, 4, 0):
                fold.append(f"                    f := efAdd(efMulX(f), dotCd_{width}_20(add(cd, {c})))")
            fold.append("                }")
    fold += ["                default { fail() }", "            }"]
    gen_funcs.append("\n".join(fold))
    # g^q tables for one site: GT holds, per chunk of bits of q, g^(j * 2^start) for j < 2^size
    def gtables(st):
        out = []
        base = 0
        for start, size in st["gchunks"]:
            gs = pow(st["g"], 1 << start, P)
            out.append(f"{{ let acc := 1 for {{ let j := 0 }} lt(j, {1 << size}) {{ j := add(j, 1) }} "
                       f"{{ mstore(add(GT, shl(5, add(j, {base}))), acc) acc := mulmod(acc, {gs}, P) }} }}")
            base += 1 << size
        return out

    def gpow(st, q):
        expr = None
        base = 0
        for start, size in st["gchunks"]:
            term = f"mload(add(GT, shl(5, add(and(shr({start}, {q}), {(1 << size) - 1}), {base}))))"
            expr = term if expr is None else f"mulmod({expr}, {term}, P)"
            base += 1 << size
        return expr

    def stir_call(st, rp):
        return (f"stir({st['pow']}, {st['w']}, {st['draws']}, {st['bb']}, {st['lff']}, {st['ext']}, "
                f"add(RAND, {32 * rp}), mload(ROOT), {h(st['sched'])}, {st['nlev']})")

    body = []
    emit = body.append
    emit("mstore(CD, 0)")
    emit("mstore(SP_LEN, 0)")
    emit("mstore(SP_REM, 0)")
    emit("// ---- commitment, then the layout's claims: OOD samples and the opening at a drawn point")
    emit(seed("commitment"))
    emit("mstore(ROOT, readRoot())")
    for i in range(n_ood0):
        emit(seed("virtual"))
        emit(f"mstore(add(ZOOD0, {32 * i}), spEF())")
        emit(f"let yood{i} := readAbsorbEF()")
    emit(seed("opening"))
    emit("mstore(ZOPEN, spEF())")
    emit("let claimed := readAbsorbEF()")
    emit(seed("whir+batching"))
    emit("let alpha := spEF()")
    emit("{")
    emit("  let ap := alpha")
    for i in range(n_ood0):
        emit(f"  claimed := efAdd(claimed, efMul(ap, yood{i}))")
        emit("  ap := efMul(ap, alpha)")
    emit("}")
    emit("mstore(CLAIMED, claimed)")
    so, sl = seed_at["sumcheck[init]"]
    emit(f"sumcheck({so}, {sl}, {ff[0]}, {sch['starting_folding_pow_bits']}, RAND)")
    rand_ofs = [0]
    off_rand = ff[0]
    rz = 0
    vars_off = 0
    site_vars = []
    for r, prm in enumerate(rounds):
        st = sites[r]
        emit(f"// ---- round {r + 1}")
        emit("{")
        emit("  let newRoot := readRoot()")
        for i in range(prm["ood_samples"]):
            emit(f"  mstore(add(RZ, {32 * (rz + i)}), spEF())")
            emit(f"  let y{i} := readAbsorbEF()")
        emit(f"  let m := {stir_call(st, rand_ofs[-1])}")
        for line in gtables(st):
            emit("  " + line)
        emit(f"  for {{ let j := 0 }} lt(j, m) {{ j := add(j, 1) }} {{ let q := mload(add(QRAW, shl(5, j))) "
             f"mstore(add(VARS, shl(5, add(j, {vars_off}))), {gpow(st, 'q')}) }}")
        emit("  // ---- vars done")
        emit("  let gamma := spEF()")
        emit(f"  mstore(add(GAMMA, {32 * r}), gamma)")
        emit("  // claimed += sum_i gamma^(1+i) y_i + gamma^(1+n_ood) sum_j gamma^j fold_j")
        emit("  let acc := mload(add(FOLDQ, shl(5, sub(m, 1))))")
        emit("  for { let j := sub(m, 1) } j {} { j := sub(j, 1) acc := efAdd(efMul(acc, gamma), mload(add(FOLDQ, shl(5, j)))) }")
        emit("  let c := mload(CLAIMED)")
        emit("  let gp := gamma")
        for i in range(prm["ood_samples"]):
            emit(f"  c := efAdd(c, efMul(gp, y{i}))")
            emit("  gp := efMul(gp, gamma)")
        emit("  mstore(CLAIMED, efAdd(c, efMul(gp, acc)))")
        emit("  // ---- claimed done")
        so, sl = seed_at[f"sumcheck[{r}]"]
        emit(f"  sumcheck({so}, {sl}, {ff[r + 1]}, {prm['folding_pow_bits']}, add(RAND, {32 * off_rand}))")
        emit("  mstore(ROOT, newRoot)")
        emit("}")
        site_vars.append((vars_off, st["nq"]))
        vars_off += st["nq"]
        rand_ofs.append(off_rand)
        off_rand += ff[r + 1]
        rz += prm["ood_samples"]
    nfp = 1 << fv
    st = sites[nr]
    emit("// ---- final polynomial, final queries")
    emit("{")
    emit("  let cd := mload(CD)")
    emit(f"  for {{ let t := 0 }} lt(t, {nfp}) {{ t := add(t, 1) }} {{")
    emit("    let e := readEF(add(cd, mul(t, 20)))")
    emit("    mstore(add(FPOLY, shl(5, t)), e)")
    emit("    let d := add(FPS, shl(6, t))")
    emit("    mstore(d, or(or(and(e, M48), shl(80, and(shr(96, e), M48))), shl(160, shr(192, e))))")
    emit("    mstore(add(d, 32), or(and(shr(48, e), M48), shl(80, and(shr(144, e), M48))))")
    emit("  }")
    emit(f"  spAbsorbFields(cd, {20 * nfp})")
    emit(f"  mstore(CD, add(cd, {20 * nfp}))")
    emit(f"  let m := {stir_call(st, rand_ofs[-1])}")
    for line in gtables(st):
        emit("  " + line)
    emit("  for { let j := 0 } lt(j, m) { j := add(j, 1) } {")
    emit("    let q := mload(add(QRAW, shl(5, j)))")
    if nfp > 1:
        emit(f"    if iszero(eq(dotPow_{nfp}({gpow(st, 'q')}, FPS), mload(add(FOLDQ, shl(5, j))))) {{ fail() }}")
    else:
        emit("    if iszero(eq(mload(FPOLY), mload(add(FOLDQ, shl(5, j))))) { fail() }")
    emit("  }")
    emit("}")
    if sch["final_sumcheck_rounds"]:
        so, sl = seed_at["sumcheck[final]"]
        emit(f"sumcheck({so}, {sl}, {sch['final_sumcheck_rounds']}, {sch['final_folding_pow_bits']}, add(RAND, {32 * off_rand}))")
    off_rand += sch["final_sumcheck_rounds"]
    assert off_rand == k
    emit("if iszero(eq(mload(CD), calldatasize())) { fail() }")
    emit("// ---- the batched constraints' weights at the full randomness")
    emit("{")
    emit(f"  let wsum := eqWeight(mload(ZOPEN), {k})")
    emit("  let ap := alpha")
    for i in range(n_ood0):
        emit(f"  wsum := efAdd(wsum, efMul(ap, eqWeight(mload(add(ZOOD0, {32 * i})), {k})))")
        emit("  ap := efMul(ap, alpha)")
    rz = 0
    for r, prm in enumerate(rounds):
        n = prm["num_variables"]
        vo, cnt = site_vars[r]
        emit("  {")
        emit(f"    let gamma := mload(add(GAMMA, {32 * r}))")
        emit("    let gp := gamma")
        for i in range(prm["ood_samples"]):
            emit(f"    wsum := efAdd(wsum, efMul(gp, eqWeight(mload(add(RZ, {32 * (rz + i)})), {n})))")
            emit("    gp := efMul(gp, gamma)")
        # select(v, local) = prod over chunks of sum_b T_chunk[b] (v^(2^start))^b, where T_chunk is
        # the equality table of RAND[K - n + start ..][..size]
        for t, (start, size) in enumerate(sel_chunks[r]):
            emit(f"    eqTableSplit(add(RAND, {32 * (k - n + start)}), {size}, 1, add(SELT, {1024 * t}))")
        emit("    // ---- select tables")
        emit("    let acc := 0")
        emit(f"    for {{ let j := {cnt} }} j {{}} {{")
        emit("      j := sub(j, 1)")
        emit(f"      let v := mload(add(VARS, shl(5, add(j, {vo}))))")
        expr = None
        for t, (start, size) in enumerate(sel_chunks[r]):
            if t > 0:
                prev_size = sel_chunks[r][t - 1][1]
                for _ in range(prev_size):
                    emit("      v := mulmod(v, v, P)")
            term = f"dotPow_{1 << size}(v, add(SELT, {1024 * t}))" if size > 0 else "1"
            emit(f"      let w{t} := {term}")
            expr = f"w{t}" if expr is None else f"efMul({expr}, w{t})"
        emit(f"      acc := efAdd(efMul(acc, gamma), {expr})")
        emit("    }")
        emit("    wsum := efAdd(wsum, efMul(gp, acc))")
        emit("    // ---- selects")
        emit("  }")
        rz += prm["ood_samples"]
    emit(f"  eqTableSplit(add(RAND, {32 * (k - fv)}), {fv}, 1, EQT)")
    emit("  let fval := 0")
    emit(f"  for {{ let t := 0 }} lt(t, {nfp}) {{ t := add(t, 1) }} {{ fval := efAdd(fval, efMul(mload(add(FPOLY, shl(5, t))), mload(add(EQTMP, shl(5, t))))) }}")
    emit("  if iszero(eq(mload(CLAIMED), efMul(wsum, fval))) { fail() }")
    emit("}")
    emit("stop()")

    funcs = FUNCS
    pad2 = "" if arity == 2 else "mstore(add(HASHBUF, mul(2, DIGEST)), 0) mstore(add(HASHBUF, mul(3, DIGEST)), 0)"
    funcs = funcs.replace("PAD2", pad2)
    # Profiling only (scripts/profile_gas.py): log the remaining gas after each step of the query
    # loop (ids 0x1000-0x1002) and at the start of each section of the body (ids 1, 2, ...).
    for i in range(3):
        funcs = funcs.replace("PLOG", f"log2(0, 0, gas(), {0x1000 + i})" if os.environ.get("PROFILE_LOG") else "", 1)
    funcs = funcs.rstrip("\n") + "\n\n" + "\n".join(gen_funcs) + "\n"
    import re

    def subst(text):
        def rep(mo):
            w = mo.group(0)
            if w in consts:
                return h(consts[w]) if consts[w] > 9 else str(consts[w])
            if w in mem:
                return h(mem[w])
            return w
        return re.sub(r"\b[A-Z][A-Z0-9_]*\b", rep, text)

    if os.environ.get("PROFILE_LOG"):
        out, section = [], 0
        for b in body:
            if b.lstrip().startswith("// ----") or b == "stop()":
                section += 1
                b = f"log2(0, 0, gas(), {section}) {b}"
            out.append(b)
        body = out
    lines = [
        "/// Generated by experiments/03-whir-baseline/scripts/gen_verifier.py. Do not edit.",
        f"/// WHIR opening verifier (Plonky3 p3-whir, KoalaBear quintic): {cfg['label']}",
        f"/// Schedule: k={k}, folding {ff}, queries {[s['nq'] for s in sites]}, "
        f"Merkle arity {arity}, digest {digest} bytes, security {cfg['security']['union_bound_bits']:.2f} bits (union bound).",
        "object \"WhirVerifier\" {",
        "    code {",
        "        datacopy(0, dataoffset(\"runtime\"), datasize(\"runtime\"))",
        "        return(0, datasize(\"runtime\"))",
        "    }",
        "    object \"runtime\" {",
        "        code {",
        "            if callvalue() { revert(0, 0) }",
        "            {",
    ]
    for b in body:
        lines.append("                " + subst(b))
    lines.append("            }")
    lines.append(subst(funcs.rstrip("\n")))
    lines += [
        "        }",
        f"        data \"seeds\" hex\"{blob.hex()}\"",
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def build(yul_path: str) -> bytes:
    out = subprocess.run([SOLC, "--strict-assembly", "--optimize", "--optimize-runs", OPT_RUNS, "--evm-version", EVM_VERSION, "--bin", yul_path],
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(out.stderr)
    text = out.stdout
    marker = "Binary representation:"
    hexcode = text[text.index(marker) + len(marker):].split()[0]
    return bytes.fromhex(hexcode)


def main(argv):
    d = argv[1]
    with open(os.path.join(d, "config.json")) as f:
        cfg = json.load(f)
    with open(os.path.join(d, "seeds.json")) as f:
        seeds = json.load(f)
    yul = generate(cfg, seeds)
    path = os.path.join(d, "verifier.yul")
    with open(path, "w") as f:
        f.write(yul)
    if "--build" in argv:
        code = build(path)
        with open(os.path.join(d, "verifier.initcode.hex"), "w") as f:
            f.write(code.hex())
        print(f"{path}: initcode {len(code)} B")


if __name__ == "__main__":
    main(sys.argv)
