// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice Verifier kernels a lattice-PCS verifier (plus a sumcheck-based Keccak PIOP) would run on
///         the EVM. Every kernel loops `n` times over the same work and returns a value derived from
///         all of it, so the optimizer cannot drop it. Per-operation gas is measured as
///         `(gas(n) - gas(0)) / n` with identical calldata, so it includes loop and stack overhead
///         but not calldata gas. Inputs are not range-checked unless the kernel says so.
contract LatticeKernels {
    // ------------------------------------------------------------------------------------------
    // Prime-field and ring-modulus arithmetic
    // ------------------------------------------------------------------------------------------

    /// @notice `n` dependent modular multiplications `r = r * b mod q` (any q < 2^256).
    function zqMulChain(uint256 q, uint256 a, uint256 b, uint256 n) external pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := a
            for { let i := 0 } lt(i, n) { i := add(i, 1) } { r := mulmod(r, b, q) }
        }
    }

    /// @notice `n` dependent modular additions.
    function zqAddChain(uint256 q, uint256 a, uint256 b, uint256 n) external pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := a
            for { let i := 0 } lt(i, n) { i := add(i, 1) } { r := addmod(r, b, q) }
        }
    }

    /// @notice Inner product of two length-`n` vectors over Z_q (q < 2^64) held in memory, with lazy
    ///         reduction: 128-bit products accumulate in 256 bits and are reduced once at the end.
    ///         This is the cost per term of a public-matrix row times a response vector in the NTT
    ///         domain, or of a public weight vector times opened values.
    function zqDotLazy(uint256 q, uint256 seed, uint256 n) external pure returns (uint256 acc) {
        assembly ("memory-safe") {
            let x := mload(0x40)
            let y := add(x, shl(5, n))
            let s := seed
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                s := mulmod(add(s, 0x9e3779b97f4a7c15), 0xbf58476d1ce4e5b9, q)
                mstore(add(x, shl(5, i)), s)
                mstore(add(y, shl(5, i)), xor(s, 0x5555))
            }
            // measured part starts here; the fill above is identical for the n=0 baseline only in
            // shape, so the test subtracts a fill-only call (zqFillOnly) as well.
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let o := shl(5, i)
                acc := add(acc, mul(mload(add(x, o)), mload(add(y, o))))
            }
            acc := mod(acc, q)
        }
    }

    /// @notice The vector fill of `zqDotLazy` alone (subtracted to isolate the dot product).
    function zqFillOnly(uint256 q, uint256 seed, uint256 n) external pure returns (uint256 acc) {
        assembly ("memory-safe") {
            let x := mload(0x40)
            let y := add(x, shl(5, n))
            let s := seed
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                s := mulmod(add(s, 0x9e3779b97f4a7c15), 0xbf58476d1ce4e5b9, q)
                mstore(add(x, shl(5, i)), s)
                mstore(add(y, shl(5, i)), xor(s, 0x5555))
            }
            acc := mod(add(mload(x), mload(y)), q)
        }
    }

    /// @notice `n` dependent multiplications in F_{q^4} = F_q[X]/(X^4 - w), q < 2^32, w small.
    ///         Element packed as four 64-bit lanes (coefficient i in bits [64i, 64i + 31]).
    function ext4Mul32Chain(uint256 q, uint256 w, uint256 a, uint256 b, uint256 n) external pure returns (uint256 r) {
        assembly ("memory-safe") {
            let m := 0xffffffffffffffff
            let b0 := and(b, m)
            let b1 := and(shr(64, b), m)
            let b2 := and(shr(128, b), m)
            let b3 := shr(192, b)
            r := a
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let a0 := and(r, m)
                let a1 := and(shr(64, r), m)
                let a2 := and(shr(128, r), m)
                let a3 := shr(192, r)
                // X^4 = w
                let c0 := add(mul(a0, b0), mul(w, add(add(mul(a1, b3), mul(a2, b2)), mul(a3, b1))))
                let c1 := add(add(mul(a0, b1), mul(a1, b0)), mul(w, add(mul(a2, b3), mul(a3, b2))))
                let c2 := add(add(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0)), mul(w, mul(a3, b3)))
                let c3 := add(add(mul(a0, b3), mul(a1, b2)), add(mul(a2, b1), mul(a3, b0)))
                r := or(or(mod(c0, q), shl(64, mod(c1, q))), or(shl(128, mod(c2, q)), shl(192, mod(c3, q))))
            }
        }
    }

    /// @notice `n` dependent multiplications in F_{q^2} = F_q[X]/(X^2 - w), q < 2^64, w small.
    ///         Element packed as two 128-bit lanes.
    function ext2Mul64Chain(uint256 q, uint256 w, uint256 a, uint256 b, uint256 n) external pure returns (uint256 r) {
        assembly ("memory-safe") {
            let m := 0xffffffffffffffffffffffffffffffff
            let b0 := and(b, m)
            let b1 := shr(128, b)
            r := a
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let a0 := and(r, m)
                let a1 := shr(128, r)
                // products < 2^128; w * a1b1 < 2^136; sum < 2^137
                let c0 := addmod(mul(a0, b0), mul(w, mul(a1, b1)), q)
                let c1 := addmod(mul(a0, b1), mul(a1, b0), q)
                r := or(c0, shl(128, c1))
            }
        }
    }

    /// @notice `n` dependent multiplications in F_{q^3} = F_q[X]/(X^3 - w), q < 2^64, w small.
    ///         Element packed as three 64-bit lanes. (Goldilocks cubic: 192-bit field.)
    function ext3Mul64Chain(uint256 q, uint256 w, uint256 a, uint256 b, uint256 n) external pure returns (uint256 r) {
        assembly ("memory-safe") {
            let m := 0xffffffffffffffff
            let b0 := and(b, m)
            let b1 := and(shr(64, b), m)
            let b2 := and(shr(128, b), m)
            r := a
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let a0 := and(r, m)
                let a1 := and(shr(64, r), m)
                let a2 := and(shr(128, r), m)
                let c0 := addmod(mul(a0, b0), mul(w, add(mul(a1, b2), mul(a2, b1))), q)
                let c1 := addmod(add(mul(a0, b1), mul(a1, b0)), mul(w, mul(a2, b2)), q)
                let c2 := addmod(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0), q)
                r := or(or(c0, shl(64, c1)), shl(128, c2))
            }
        }
    }

    /// @notice 16 dependent MULMODs per loop iteration (n iterations): the straight-line cost of a
    ///         multiplication in a prime field below 2^256, with the loop overhead amortized.
    function zqMulUnrolled16(uint256 q, uint256 a, uint256 b, uint256 n) external pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := a
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
                r := mulmod(r, b, q)
            }
        }
    }

    /// @notice 16 dependent ADDMODs per loop iteration (n iterations).
    function zqAddUnrolled16(uint256 q, uint256 a, uint256 b, uint256 n) external pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := a
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
                r := addmod(r, b, q)
            }
        }
    }

    /// @notice `n` dependent additions in F_{q^4}, q < 2^32, lanes in 64-bit slots, SWAR: one ADD
    ///         and a branchless lane-wise conditional subtraction of q (lanes < 2q < 2^33).
    function ext4AddChain(uint256 q, uint256 a, uint256 b, uint256 n) external pure returns (uint256 r) {
        assembly ("memory-safe") {
            let one := 0x0000000000000001000000000000000100000000000000010000000000000001
            let qq := mul(one, q)
            let top := shl(63, one)
            // lane + (2^63 - q) has bit 63 set iff lane >= q
            let adj := mul(one, sub(shl(63, 1), q))
            r := a
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let s := add(r, b)
                let ge := shr(63, and(add(s, adj), top)) // 1 in each lane that is >= q
                r := sub(s, mul(ge, q))
            }
        }
    }

    /// @notice `n` dependent multiplications of an F_{q^4} element by a base-field constant
    ///         (q < 2^32): four lane products and four reductions.
    function ext4MulBaseChain(uint256 q, uint256 a, uint256 c, uint256 n) external pure returns (uint256 r) {
        assembly ("memory-safe") {
            let m := 0xffffffffffffffff
            r := a
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let x := mul(r, c) // lanes < 2^64 each: no carry between 64-bit slots
                r := or(
                    or(mod(and(x, m), q), shl(64, mod(and(shr(64, x), m), q))),
                    or(shl(128, mod(and(shr(128, x), m), q)), shl(192, mod(shr(192, x), q)))
                )
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // Sumcheck rounds with a Keccak-256 transcript
    // ------------------------------------------------------------------------------------------

    /// @notice `rounds` sumcheck rounds of degree `d` over a prime field F_p with p < 2^128.
    ///         Round message: `d` coefficients c0, c2..cd as 16-byte big-endian words in calldata
    ///         (c1 is implied by g(0) + g(1) = claim). Each round: canonical check `< p`, absorb the
    ///         message into a running Keccak-256 state, sample r = digest mod p (bias < 2^-128),
    ///         claim = g(r) by Horner.
    function sumcheckFp128(bytes calldata proof, uint256 p, uint256 rounds, uint256 d, uint256 claim)
        external
        pure
        returns (uint256)
    {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            let cs := add(buf, 0x400) // coefficient scratch
            mstore(buf, 0)
            let off := proof.offset
            let mlen := shl(4, d) // 16 * d bytes
            for { let k := 0 } lt(k, rounds) { k := add(k, 1) } {
                calldatacopy(add(buf, 32), off, mlen)
                let rest := 0
                for { let i := 0 } lt(i, d) { i := add(i, 1) } {
                    let c := shr(128, calldataload(add(off, shl(4, i))))
                    if iszero(lt(c, p)) { revert(0, 0) }
                    mstore(add(cs, shl(5, i)), c)
                    rest := add(rest, c)
                }
                // c1 = claim - 2*c0 - (c2 + ... + cd)
                let c0 := mload(cs)
                let c1 := addmod(claim, sub(mul(p, 4), mod(add(rest, c0), p)), p)
                let h := keccak256(buf, add(32, mlen))
                mstore(buf, h)
                let r := mod(h, p)
                // Horner over [c0, c1, c2..cd] stored as cs[0]=c0, cs[1..d-1]=c2..cd
                let acc := mload(add(cs, shl(5, sub(d, 1))))
                for { let i := sub(d, 1) } gt(i, 1) { i := sub(i, 1) } {
                    acc := addmod(mulmod(acc, r, p), mload(add(cs, shl(5, sub(i, 1)))), p)
                }
                // acc now holds g's coefficients from c2 up; finish with c1 and c0
                acc := addmod(mulmod(acc, r, p), c1, p)
                acc := addmod(mulmod(acc, r, p), c0, p)
                claim := acc
                off := add(off, mlen)
                if eq(off, add(proof.offset, proof.length)) { off := proof.offset }
            }
            mstore(0, claim)
            return(0, 32)
        }
    }

    /// @notice Same round structure over F_{q^4}, q < 2^32 (coefficients 16 bytes: four 4-byte
    ///         big-endian limbs, each checked `< q`), challenge = four 32-bit limbs of the digest
    ///         reduced mod q (bias q/2^32 per limb; a real verifier would rejection-sample).
    function sumcheckExt4q32(bytes calldata proof, uint256 q, uint256 w, uint256 rounds, uint256 d, uint256 claim)
        external
        pure
        returns (uint256)
    {
        assembly ("memory-safe") {
            function e4mul(a, b, qq, ww) -> r {
                let m := 0xffffffffffffffff
                let a0 := and(a, m)
                let a1 := and(shr(64, a), m)
                let a2 := and(shr(128, a), m)
                let a3 := shr(192, a)
                let b0 := and(b, m)
                let b1 := and(shr(64, b), m)
                let b2 := and(shr(128, b), m)
                let b3 := shr(192, b)
                let c0 := add(mul(a0, b0), mul(ww, add(add(mul(a1, b3), mul(a2, b2)), mul(a3, b1))))
                let c1 := add(add(mul(a0, b1), mul(a1, b0)), mul(ww, add(mul(a2, b3), mul(a3, b2))))
                let c2 := add(add(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0)), mul(ww, mul(a3, b3)))
                let c3 := add(add(mul(a0, b3), mul(a1, b2)), add(mul(a2, b1), mul(a3, b0)))
                r := or(or(mod(c0, qq), shl(64, mod(c1, qq))), or(shl(128, mod(c2, qq)), shl(192, mod(c3, qq))))
            }
            // lane-wise a + b mod q (lanes < q < 2^32 in 64-bit lanes: sums < 2^33, no carry out)
            function e4add(a, b, qq) -> r {
                let s := add(a, b)
                let m := 0xffffffffffffffff
                r := or(
                    or(mod(and(s, m), qq), shl(64, mod(and(shr(64, s), m), qq))),
                    or(shl(128, mod(and(shr(128, s), m), qq)), shl(192, mod(shr(192, s), qq)))
                )
            }
            // lane-wise a - b mod q
            function e4sub(a, b, qq) -> r {
                let qq4 := or(or(qq, shl(64, qq)), or(shl(128, qq), shl(192, qq)))
                r := e4add(a, sub(qq4, b), qq)
            }
            function load4(o, qq) -> e {
                let wd := shr(128, calldataload(o))
                let l0 := and(shr(96, wd), 0xffffffff)
                let l1 := and(shr(64, wd), 0xffffffff)
                let l2 := and(shr(32, wd), 0xffffffff)
                let l3 := and(wd, 0xffffffff)
                if iszero(and(and(lt(l0, qq), lt(l1, qq)), and(lt(l2, qq), lt(l3, qq)))) { revert(0, 0) }
                e := or(or(l0, shl(64, l1)), or(shl(128, l2), shl(192, l3)))
            }
            let buf := mload(0x40)
            let cs := add(buf, 0x400)
            mstore(buf, 0)
            let off := proof.offset
            let mlen := shl(4, d)
            for { let k := 0 } lt(k, rounds) { k := add(k, 1) } {
                calldatacopy(add(buf, 32), off, mlen)
                let rest := 0
                for { let i := 0 } lt(i, d) { i := add(i, 1) } {
                    let c := load4(add(off, shl(4, i)), q)
                    mstore(add(cs, shl(5, i)), c)
                    rest := e4add(rest, c, q)
                }
                let c0 := mload(cs)
                let c1 := e4sub(claim, e4add(rest, c0, q), q)
                let h := keccak256(buf, add(32, mlen))
                mstore(buf, h)
                let r :=
                    or(
                        or(mod(and(h, 0xffffffff), q), shl(64, mod(and(shr(32, h), 0xffffffff), q))),
                        or(shl(128, mod(and(shr(64, h), 0xffffffff), q)), shl(192, mod(and(shr(96, h), 0xffffffff), q)))
                    )
                let acc := mload(add(cs, shl(5, sub(d, 1))))
                for { let i := sub(d, 1) } gt(i, 1) { i := sub(i, 1) } {
                    acc := e4add(e4mul(acc, r, q, w), mload(add(cs, shl(5, sub(i, 1)))), q)
                }
                acc := e4add(e4mul(acc, r, q, w), c1, q)
                acc := e4add(e4mul(acc, r, q, w), c0, q)
                claim := acc
                off := add(off, mlen)
                if eq(off, add(proof.offset, proof.length)) { off := proof.offset }
            }
            mstore(0, claim)
            return(0, 32)
        }
    }

    // ------------------------------------------------------------------------------------------
    // Norm and range checks on short vectors sent in calldata
    // ------------------------------------------------------------------------------------------

    /// @notice Exact squared l2 norm of `n` signed integers packed big-endian as `wb`-byte two's
    ///         complement words in calldata (wb in 1..4). Reverts if the norm exceeds `bound2`.
    function l2Packed(bytes calldata data, uint256 wb, uint256 n, uint256 reps, uint256 bound2)
        external
        pure
        returns (uint256 acc)
    {
        assembly ("memory-safe") {
            let off := data.offset
            let bits := shl(3, wb)
            let sh := sub(256, bits)
            let sx := sub(wb, 1)
            for { let rep := 0 } lt(rep, reps) { rep := add(rep, 1) } {
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    let x := signextend(sx, shr(sh, calldataload(add(off, mul(i, wb)))))
                    acc := add(acc, mul(x, x))
                }
            }
            if gt(acc, bound2) { revert(0, 0) }
        }
    }

    /// @notice Same as `l2Packed` for 2-byte lanes, but one CALLDATALOAD per 16 lanes, unrolled.
    function l2Packed16Word(bytes calldata data, uint256 nWords, uint256 reps, uint256 bound2)
        external
        pure
        returns (uint256 acc)
    {
        assembly ("memory-safe") {
            let off := data.offset
            let total := mul(nWords, reps)
            for { let i := 0 } lt(i, total) { i := add(i, 1) } {
                let wd := calldataload(add(off, shl(5, mod(i, nWords))))
                let x
                x := signextend(1, shr(240, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(224, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(208, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(192, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(176, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(160, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(144, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(128, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(112, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(96, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(80, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(64, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(48, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(32, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, shr(16, wd))
                acc := add(acc, mul(x, x))
                x := signextend(1, wd)
                acc := add(acc, mul(x, x))
            }
            if gt(acc, bound2) { revert(0, 0) }
        }
    }

    /// @notice SWAR l2 norm for offset-binary 8-bit lanes: 32 lanes u_i = x_i + 128 per word.
    ///         Sum of squares via one MUL per 4 lanes: lanes are spread to 64-bit slots and squared
    ///         by multiplying the spread word with its lane-reversed copy. Returns sum(x_i^2).
    function l2Swar8(bytes calldata data, uint256 nWords, uint256 reps, uint256 bound2)
        external
        pure
        returns (uint256 acc)
    {
        assembly ("memory-safe") {
            let off := data.offset
            let sumU := 0
            let sumU2 := 0
            let total := mul(nWords, reps)
            for { let i := 0 } lt(i, total) { i := add(i, 1) } {
                let wd := calldataload(add(off, shl(5, mod(i, nWords))))
                // 8 groups of 4 bytes; for each group spread 4 lanes into 4 x 48-bit slots (X) and
                // reversed (Y); coefficient at slot 3 of X*Y is sum of u^2 over the group.
                for { let g := 0 } lt(g, 8) { g := add(g, 1) } {
                    let v := and(shr(shl(5, g), wd), 0xffffffff)
                    let u0 := and(v, 0xff)
                    let u1 := and(shr(8, v), 0xff)
                    let u2 := and(shr(16, v), 0xff)
                    let u3 := shr(24, v)
                    let x := or(or(u0, shl(48, u1)), or(shl(96, u2), shl(144, u3)))
                    let y := or(or(u3, shl(48, u2)), or(shl(96, u1), shl(144, u0)))
                    sumU2 := add(sumU2, and(shr(144, mul(x, y)), 0xffffffffffff))
                    sumU := add(sumU, add(add(u0, u1), add(u2, u3)))
                }
            }
            // sum (u - 128)^2 = sum u^2 - 256 sum u + 128^2 * count
            acc := sub(add(sumU2, mul(16384, shl(5, total))), mul(256, sumU))
            if gt(acc, bound2) { revert(0, 0) }
        }
    }

    /// @notice SWAR digit range check: every `laneBits`-bit lane of `nWords` 32-byte words (lanes in
    ///         offset-binary) must be `< bound` (bound <= 2^(laneBits-1)). One ADD + AND per word:
    ///         adding (2^(laneBits-1) - bound) to every lane sets a lane's top bit iff lane >= bound,
    ///         given every lane's top bit is zero on input (checked by the same AND).
    function rangeSwar(bytes calldata data, uint256 laneBits, uint256 bound, uint256 nWords, uint256 reps)
        external
        pure
        returns (uint256 ok)
    {
        assembly ("memory-safe") {
            let lanes := div(256, laneBits)
            let one := 0
            for { let j := 0 } lt(j, lanes) { j := add(j, 1) } { one := or(one, shl(mul(j, laneBits), 1)) }
            let top := mul(one, shl(sub(laneBits, 1), 1))
            let adj := mul(one, sub(shl(sub(laneBits, 1), 1), bound))
            let off := data.offset
            let bad := 0
            for { let rep := 0 } lt(rep, reps) { rep := add(rep, 1) } {
                for { let i := 0 } lt(i, nWords) { i := add(i, 1) } {
                    let wd := calldataload(add(off, shl(5, i)))
                    bad := or(bad, and(or(wd, add(wd, adj)), top))
                }
            }
            if bad { revert(0, 0) }
            ok := 1
        }
    }

    // ------------------------------------------------------------------------------------------
    // Ring arithmetic: NTT over Z_q, negacyclic schoolbook product
    // ------------------------------------------------------------------------------------------

    /// @notice One forward radix-2 (Cooley-Tukey, decimation in frequency) cyclic NTT of length
    ///         `d` (power of two) over Z_q (q < 2^64) in memory, twiddles from `root` (a primitive
    ///         d-th root of unity). Returns a digest. Operation-count kernel: output order and
    ///         the negacyclic pre-twist (d more mulmods) are left out.
    function ntt(uint256 q, uint256 root, uint256 d, uint256 seed) external pure returns (uint256 s) {
        assembly ("memory-safe") {
            let x := mload(0x40)
            let tw := add(x, shl(5, d))
            let v := seed
            for { let i := 0 } lt(i, d) { i := add(i, 1) } {
                v := mulmod(add(v, 7), 0x9e3779b97f4a7c15, q)
                mstore(add(x, shl(5, i)), v)
            }
            let t := 1
            let half := shr(1, d)
            for { let i := 0 } lt(i, half) { i := add(i, 1) } {
                mstore(add(tw, shl(5, i)), t)
                t := mulmod(t, root, q)
            }
            for { let h := half } gt(h, 0) { h := shr(1, h) } {
                let step := div(half, h)
                for { let j := 0 } lt(j, d) { j := add(j, shl(1, h)) } {
                    for { let k := 0 } lt(k, h) { k := add(k, 1) } {
                        let pu := add(x, shl(5, add(j, k)))
                        let pv := add(pu, shl(5, h))
                        let u := mload(pu)
                        let w := mload(pv)
                        mstore(pu, addmod(u, w, q))
                        mstore(pv, mulmod(add(u, sub(q, w)), mload(add(tw, shl(5, mul(k, step)))), q))
                    }
                }
            }
            s := mload(add(x, 32))
        }
    }

    /// @notice Fill + twiddle setup of `ntt` alone (baseline).
    function nttSetupOnly(uint256 q, uint256 root, uint256 d, uint256 seed) external pure returns (uint256 s) {
        assembly ("memory-safe") {
            let x := mload(0x40)
            let tw := add(x, shl(5, d))
            let v := seed
            for { let i := 0 } lt(i, d) { i := add(i, 1) } {
                v := mulmod(add(v, 7), 0x9e3779b97f4a7c15, q)
                mstore(add(x, shl(5, i)), v)
            }
            let t := 1
            let half := shr(1, d)
            for { let i := 0 } lt(i, half) { i := add(i, 1) } {
                mstore(add(tw, shl(5, i)), t)
                t := mulmod(t, root, q)
            }
            s := mload(add(x, 32))
        }
    }

    // ------------------------------------------------------------------------------------------
    // Public-matrix expansion from a seed (SHAKE/Keccak-style XOF on the EVM's KECCAK256)
    // ------------------------------------------------------------------------------------------

    /// @notice Expands `n` uniform coefficients mod q from `seed` by rejection sampling `kbits`-bit
    ///         chunks (kbits = ceil(log2 q), kbits <= 64) of keccak256(seed || counter) digests.
    ///         Returns the sum of accepted coefficients mod q.
    function expandUniform(bytes32 seed, uint256 q, uint256 kbits, uint256 n) external pure returns (uint256 s) {
        assembly ("memory-safe") {
            mstore(0, seed)
            let mask := sub(shl(kbits, 1), 1)
            let per := div(256, kbits)
            let got := 0
            let ctr := 0
            for {} lt(got, n) {} {
                mstore(32, ctr)
                ctr := add(ctr, 1)
                let h := keccak256(0, 64)
                for { let j := 0 } lt(j, per) { j := add(j, 1) } {
                    let c := and(shr(mul(j, kbits), h), mask)
                    if lt(c, q) {
                        s := add(s, c)
                        got := add(got, 1)
                    }
                }
            }
            s := mod(s, q)
        }
    }

    /// @notice Direct setup scan, fp32 profile: S = sum_b w(b) * sum_j c_{b,j} * pi_j over `nRings` rings of
    /// `d` coefficients (d a multiple of 8). c is expanded from a Keccak-256 counter-mode seed, eight 32-bit
    /// lanes per hash, with a branch-free SWAR test that every lane is < q (needs 2^32 - 2^31 < q < 2^32);
    /// a word with a rejected lane takes a counted slow path. pi_j in F_{q^4} is two words of 2 x 128-bit
    /// lanes, accumulated lazily (each product < 2^64). Per ring: 4 lane reductions and one F_{q^4}
    /// product by w(b) modulo X^4 - w.
    function scanFp32(bytes32 seed, uint256 q, uint256 w, uint256 nRings, uint256 d)
        external
        pure
        returns (uint256 sLo, uint256 sHi, uint256 slow)
    {
        assembly ("memory-safe") {
            let pi := mload(0x40)
            for { let j := 0 } lt(j, d) { j := add(j, 1) } {
                let o := add(pi, shl(6, j))
                mstore(o, or(shl(128, mod(add(mul(j, 0x9e3779b9), 1), q)), mod(add(mul(j, 0x85ebca6b), 2), q)))
                mstore(add(o, 32), or(shl(128, mod(add(mul(j, 0xc2b2ae35), 3), q)), mod(add(mul(j, 0x27d4eb2f), 4), q)))
            }
            mstore(0x40, add(pi, shl(6, d)))
            mstore(0, seed)
            let ones := 0x0000000100000001000000010000000100000001000000010000000100000001
            let addc := mul(sub(0x100000000, q), ones)
            let bmask := shl(32, ones)
            let m32 := 0xffffffff
            let ctr := 0
            for { let b := 0 } lt(b, nRings) { b := add(b, 1) } {
                let lo := 0
                let hi := 0
                for { let p := pi } lt(p, add(pi, shl(6, d))) { p := add(p, 512) } {
                    mstore(32, ctr)
                    ctr := add(ctr, 1)
                    let h := keccak256(0, 64)
                    if or(and(xor(xor(h, addc), add(h, addc)), bmask), iszero(lt(shr(224, h), q))) {
                        slow := add(slow, 1)
                    }
                    let c := and(h, m32)
                    lo := add(lo, mul(c, mload(p)))
                    hi := add(hi, mul(c, mload(add(p, 32))))
                    c := and(shr(32, h), m32)
                    lo := add(lo, mul(c, mload(add(p, 64))))
                    hi := add(hi, mul(c, mload(add(p, 96))))
                    c := and(shr(64, h), m32)
                    lo := add(lo, mul(c, mload(add(p, 128))))
                    hi := add(hi, mul(c, mload(add(p, 160))))
                    c := and(shr(96, h), m32)
                    lo := add(lo, mul(c, mload(add(p, 192))))
                    hi := add(hi, mul(c, mload(add(p, 224))))
                    c := and(shr(128, h), m32)
                    lo := add(lo, mul(c, mload(add(p, 256))))
                    hi := add(hi, mul(c, mload(add(p, 288))))
                    c := and(shr(160, h), m32)
                    lo := add(lo, mul(c, mload(add(p, 320))))
                    hi := add(hi, mul(c, mload(add(p, 352))))
                    c := and(shr(192, h), m32)
                    lo := add(lo, mul(c, mload(add(p, 384))))
                    hi := add(hi, mul(c, mload(add(p, 416))))
                    c := shr(224, h)
                    lo := add(lo, mul(c, mload(add(p, 448))))
                    hi := add(hi, mul(c, mload(add(p, 480))))
                }
                let m128 := sub(shl(128, 1), 1)
                let a0 := mod(shr(128, lo), q)
                let a1 := mod(and(lo, m128), q)
                let a2 := mod(shr(128, hi), q)
                let a3 := mod(and(hi, m128), q)
                let w0 := add(b, 1)
                let w1 := add(b, 2)
                let w2 := add(b, 3)
                let w3 := add(b, 4)
                let r0 := mod(add(mul(a0, w0), mul(w, add(add(mul(a1, w3), mul(a2, w2)), mul(a3, w1)))), q)
                let r1 := mod(add(add(mul(a0, w1), mul(a1, w0)), mul(w, add(mul(a2, w3), mul(a3, w2)))), q)
                let r2 := mod(add(add(add(mul(a0, w2), mul(a1, w1)), mul(a2, w0)), mul(w, mul(a3, w3))), q)
                let r3 := mod(add(add(mul(a0, w3), mul(a1, w2)), add(mul(a2, w1), mul(a3, w0))), q)
                sLo := add(sLo, or(shl(128, r0), r1))
                sHi := add(sHi, or(shl(128, r2), r3))
            }
        }
    }

    /// @notice Direct setup scan, fp128 profile (E = F = Z_q): S = sum_b w(b) * sum_j c_{b,j} * pi_j over
    /// `nRings` rings of `d` coefficients (d a multiple of 8). Two 128-bit lanes per Keccak-256 hash, each
    /// tested < q; MULMOD products accumulated lazily with ADD (each < 2^128). Per ring: one reduction and
    /// one MULMOD by w(b).
    function scanFp128(bytes32 seed, uint256 q, uint256 nRings, uint256 d)
        external
        pure
        returns (uint256 s, uint256 slow)
    {
        assembly ("memory-safe") {
            let pi := mload(0x40)
            for { let j := 0 } lt(j, d) { j := add(j, 1) } {
                mstore(add(pi, shl(5, j)), mod(add(mul(j, 0x9e3779b97f4a7c15f39cc0605cedc835), 1), q))
            }
            mstore(0x40, add(pi, shl(5, d)))
            mstore(0, seed)
            let m128 := sub(shl(128, 1), 1)
            let ctr := 0
            for { let b := 0 } lt(b, nRings) { b := add(b, 1) } {
                let acc := 0
                for { let p := pi } lt(p, add(pi, shl(5, d))) { p := add(p, 256) } {
                    mstore(32, ctr)
                    let h := keccak256(0, 64)
                    let c0 := and(h, m128)
                    let c1 := shr(128, h)
                    if iszero(and(lt(c0, q), lt(c1, q))) { slow := add(slow, 1) }
                    acc := add(acc, add(mulmod(c0, mload(p), q), mulmod(c1, mload(add(p, 32)), q)))
                    mstore(32, add(ctr, 1))
                    h := keccak256(0, 64)
                    c0 := and(h, m128)
                    c1 := shr(128, h)
                    if iszero(and(lt(c0, q), lt(c1, q))) { slow := add(slow, 1) }
                    acc := add(acc, add(mulmod(c0, mload(add(p, 64)), q), mulmod(c1, mload(add(p, 96)), q)))
                    mstore(32, add(ctr, 2))
                    h := keccak256(0, 64)
                    c0 := and(h, m128)
                    c1 := shr(128, h)
                    if iszero(and(lt(c0, q), lt(c1, q))) { slow := add(slow, 1) }
                    acc := add(acc, add(mulmod(c0, mload(add(p, 128)), q), mulmod(c1, mload(add(p, 160)), q)))
                    mstore(32, add(ctr, 3))
                    h := keccak256(0, 64)
                    c0 := and(h, m128)
                    c1 := shr(128, h)
                    if iszero(and(lt(c0, q), lt(c1, q))) { slow := add(slow, 1) }
                    acc := add(acc, add(mulmod(c0, mload(add(p, 192)), q), mulmod(c1, mload(add(p, 224)), q)))
                    ctr := add(ctr, 4)
                }
                s := addmod(s, mulmod(mod(acc, q), add(b, 1), q), q)
            }
        }
    }

    /// @notice Empty call (baseline).
    function noop() external pure returns (uint256) {
        return 0;
    }
}
