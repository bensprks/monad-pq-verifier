// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice EVM levers for lattice verifiers on Monad (Experiment 17). Every kernel does real work
///         over its inputs and returns a value derived from all of it. Gas is measured per
///         transaction on `anvil --network monad`; per-unit costs are slopes between two sizes with
///         calldata of equal length.
contract Exp17Kernels {
    // ------------------------------------------------------------------------------------------
    // Static ROM: public matrices stored as the code of data contracts
    // ------------------------------------------------------------------------------------------

    /// @notice EXTCODECOPY `len` bytes (from code offset 1, after a 0x00 guard byte) of each ROM
    ///         contract into consecutive memory, then hash the first and last word.
    function romLoad(address[] calldata roms, uint256 len) external view returns (bytes32 h) {
        assembly ("memory-safe") {
            let base := mload(0x40)
            let p := base
            for { let i := 0 } lt(i, roms.length) { i := add(i, 1) } {
                extcodecopy(calldataload(add(roms.offset, shl(5, i))), p, 1, len)
                p := add(p, len)
            }
            h := xor(mload(base), mload(sub(p, 0x20)))
        }
    }

    /// @notice Same, then a Kronecker random-prime fingerprint of the copied bytes: the big-endian
    ///         integer in memory reduced mod `P`, one MULMOD and one ADDMOD per 32-byte word.
    function romFingerprint(address[] calldata roms, uint256 len, uint256 P) external view returns (uint256 acc) {
        assembly ("memory-safe") {
            let base := mload(0x40)
            let p := base
            for { let i := 0 } lt(i, roms.length) { i := add(i, 1) } {
                extcodecopy(calldataload(add(roms.offset, shl(5, i))), p, 1, len)
                p := add(p, len)
            }
            let R := addmod(sub(0, P), 0, P) // 2^256 mod P
            for {} lt(base, p) { base := add(base, 0x100) } {
                acc := addmod(mulmod(acc, R, P), mload(base), P)
                acc := addmod(mulmod(acc, R, P), mload(add(base, 0x20)), P)
                acc := addmod(mulmod(acc, R, P), mload(add(base, 0x40)), P)
                acc := addmod(mulmod(acc, R, P), mload(add(base, 0x60)), P)
                acc := addmod(mulmod(acc, R, P), mload(add(base, 0x80)), P)
                acc := addmod(mulmod(acc, R, P), mload(add(base, 0xa0)), P)
                acc := addmod(mulmod(acc, R, P), mload(add(base, 0xc0)), P)
                acc := addmod(mulmod(acc, R, P), mload(add(base, 0xe0)), P)
            }
        }
    }

    /// @notice Fingerprints of consecutive `stride`-byte polynomials (e.g. 512 B = one degree-64 ring
    ///         element in 64-bit slots) of the copied ROM, folded as sum_j fp(a_j) * w_j mod P with
    ///         w_j = w^j: the cost of sum_j fp(a_ij) fp(z_j) for a public matrix row.
    function romRowCheck(address[] calldata roms, uint256 len, uint256 stride, uint256 P, uint256 w)
        external
        view
        returns (uint256 out)
    {
        assembly ("memory-safe") {
            let base := mload(0x40)
            let p := base
            for { let i := 0 } lt(i, roms.length) { i := add(i, 1) } {
                extcodecopy(calldataload(add(roms.offset, shl(5, i))), p, 1, len)
                p := add(p, len)
            }
            let R := addmod(sub(0, P), 0, P)
            let wj := 1
            for {} lt(base, p) {} {
                let e := add(base, stride)
                let acc := 0
                for {} lt(base, e) { base := add(base, 0x80) } {
                    acc := addmod(mulmod(acc, R, P), mload(base), P)
                    acc := addmod(mulmod(acc, R, P), mload(add(base, 0x20)), P)
                    acc := addmod(mulmod(acc, R, P), mload(add(base, 0x40)), P)
                    acc := addmod(mulmod(acc, R, P), mload(add(base, 0x60)), P)
                }
                out := addmod(out, mulmod(acc, wj, P), P)
                wj := mulmod(wj, w, P)
            }
        }
    }

    /// @notice Two independent primes over the same copied words (one MLOAD, two Horner chains).
    function romFingerprint2(address[] calldata roms, uint256 len, uint256 P1, uint256 P2)
        external
        view
        returns (uint256 a1, uint256 a2)
    {
        assembly ("memory-safe") {
            let base := mload(0x40)
            let p := base
            for { let i := 0 } lt(i, roms.length) { i := add(i, 1) } {
                extcodecopy(calldataload(add(roms.offset, shl(5, i))), p, 1, len)
                p := add(p, len)
            }
            let R1 := addmod(sub(0, P1), 0, P1)
            let R2 := addmod(sub(0, P2), 0, P2)
            for {} lt(base, p) { base := add(base, 0x80) } {
                let x := mload(base)
                a1 := addmod(mulmod(a1, R1, P1), x, P1)
                a2 := addmod(mulmod(a2, R2, P2), x, P2)
                x := mload(add(base, 0x20))
                a1 := addmod(mulmod(a1, R1, P1), x, P1)
                a2 := addmod(mulmod(a2, R2, P2), x, P2)
                x := mload(add(base, 0x40))
                a1 := addmod(mulmod(a1, R1, P1), x, P1)
                a2 := addmod(mulmod(a2, R2, P2), x, P2)
                x := mload(add(base, 0x60))
                a1 := addmod(mulmod(a1, R1, P1), x, P1)
                a2 := addmod(mulmod(a2, R2, P2), x, P2)
            }
        }
    }

    /// @notice Public matrix regenerated from a seed instead of stored: word i = keccak256(seed, i),
    ///         then fingerprinted (the seed-expansion alternative to the ROM).
    function seedFingerprint(bytes32 seed, uint256 nWords, uint256 P) external pure returns (uint256 acc) {
        assembly ("memory-safe") {
            let R := addmod(sub(0, P), 0, P)
            mstore(0x00, seed)
            for { let i := 0 } lt(i, nWords) { i := add(i, 4) } {
                mstore(0x20, i)
                acc := addmod(mulmod(acc, R, P), keccak256(0x00, 0x40), P)
                mstore(0x20, add(i, 1))
                acc := addmod(mulmod(acc, R, P), keccak256(0x00, 0x40), P)
                mstore(0x20, add(i, 2))
                acc := addmod(mulmod(acc, R, P), keccak256(0x00, 0x40), P)
                mstore(0x20, add(i, 3))
                acc := addmod(mulmod(acc, R, P), keccak256(0x00, 0x40), P)
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // Prover vectors in calldata: offset-encoded lanes, fingerprint at rho = 2^k mod P
    // ------------------------------------------------------------------------------------------

    /// @notice Fingerprint of a vector sent as `nWords` words of 16-bit offset-encoded lanes
    ///         (lane = z_i + 2^15, so every lane value is a valid coefficient: the l_inf check is
    ///         structural). Coefficient 0 is the lowest lane of the LAST word. Returns
    ///         sum_i z_i rho^i mod P with rho = 2^k mod P, via spreading 16-bit lanes into 64-bit
    ///         slots (k = 64) and Horner over 32-byte words, minus 2^15 * sum_i rho^i.
    function lanesFingerprint16(bytes calldata data, uint256 P, uint256 reps) external pure returns (uint256 acc) {
        assembly ("memory-safe") {
            let R := addmod(sub(0, P), 0, P)
            let n := shr(5, data.length)
            for { let rep := 0 } lt(rep, reps) { rep := add(rep, 1) } {
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    let w := calldataload(add(data.offset, shl(5, i)))
                    // four 64-bit groups, most significant first
                    for { let s := 192 } 1 { s := sub(s, 64) } {
                        let x := and(shr(s, w), 0xffffffffffffffff)
                        let y :=
                            or(
                                or(and(x, 0xffff), shl(48, and(x, 0xffff0000))),
                                or(shl(96, and(x, 0xffff00000000)), shl(144, and(x, 0xffff000000000000)))
                            )
                        acc := addmod(mulmod(acc, R, P), y, P)
                        if iszero(s) { break }
                    }
                }
            }
            // subtract the offset 2^15 * S(L), S(L) = sum_{i < L} rho^i, rho = 2^64 mod P, L = 16 n,
            // by binary doubling: S(2m) = S(m)(1 + rho^m), S(2m+1) = S(2m) + rho^(2m)
            let rho := shl(64, 1)
            let L := shl(4, n)
            let ones := 0
            let rm := 1
            for { let bit := 31 } 1 { bit := sub(bit, 1) } {
                if shr(bit, L) {
                    ones := mulmod(ones, addmod(1, rm, P), P)
                    rm := mulmod(rm, rm, P)
                    if and(shr(bit, L), 1) {
                        ones := addmod(ones, rm, P)
                        rm := mulmod(rm, rho, P)
                    }
                }
                if iszero(bit) { break }
            }
            acc := addmod(acc, sub(P, mulmod(ones, 0x8000, P)), P)
        }
    }

    /// @notice Per-coefficient Horner over 16-bit offset-encoded lanes at rho (any rho), for comparison.
    function lanesHorner16(bytes calldata data, uint256 P, uint256 rho, uint256 reps)
        external
        pure
        returns (uint256 acc)
    {
        assembly ("memory-safe") {
            let n := shr(5, data.length)
            for { let rep := 0 } lt(rep, reps) { rep := add(rep, 1) } {
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    let w := calldataload(add(data.offset, shl(5, i)))
                    for { let s := 240 } 1 { s := sub(s, 16) } {
                        acc := addmod(mulmod(acc, rho, P), and(shr(s, w), 0xffff), P)
                        if iszero(s) { break }
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // Norms
    // ------------------------------------------------------------------------------------------

    /// @notice Exact squared l2 norm of 16-bit offset-encoded lanes (z_i = lane - 2^15), unrolled per
    ///         word; reverts if above `bound2`.
    function l2Lanes16(bytes calldata data, uint256 bound2, uint256 reps) external pure returns (uint256 s) {
        assembly ("memory-safe") {
            let n := shr(5, data.length)
            for { let rep := 0 } lt(rep, reps) { rep := add(rep, 1) } {
                s := 0
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    let w := calldataload(add(data.offset, shl(5, i)))
                    // sum (lane - 2^15)^2 = sum lane^2 - 2^16 sum lane + 16 * 2^30 per word
                    let sq := 0
                    let ls := 0
                    for { let k := 0 } lt(k, 256) { k := add(k, 64) } {
                        let x := shr(k, w)
                        let a := and(x, 0xffff)
                        let b := and(shr(16, x), 0xffff)
                        let c := and(shr(32, x), 0xffff)
                        let d := and(shr(48, x), 0xffff)
                        sq := add(sq, add(add(mul(a, a), mul(b, b)), add(mul(c, c), mul(d, d))))
                        ls := add(ls, add(add(a, b), add(c, d)))
                    }
                    s := add(s, sub(add(sq, 0x400000000), shl(16, ls)))
                }
                if gt(s, bound2) { revert(0, 0) }
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // MODEXP (0x05) and Proth primes
    // ------------------------------------------------------------------------------------------

    /// @notice `reps` MODEXP calls with base length `bl`, exponent 2 (1 byte) and modulus length `ml`
    ///         (base 0x55.., modulus 0xff..; the price depends only on the lengths and the exponent).
    function modexpSquare(uint256 bl, uint256 ml, uint256 reps) external view returns (uint256 r) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, bl)
            mstore(add(p, 0x20), 1)
            mstore(add(p, 0x40), ml)
            for { let i := 0 } lt(i, bl) { i := add(i, 0x20) } {
                mstore(add(add(p, 0x60), i), 0x5555555555555555555555555555555555555555555555555555555555555555)
            }
            mstore8(add(add(p, 0x60), bl), 2)
            for { let i := 0 } lt(i, ml) { i := add(i, 0x20) } { mstore(add(add(p, 0x61), add(bl, i)), not(0)) }
            let inLen := add(add(0x61, bl), ml)
            let out := add(p, add(inLen, 0x20))
            for { let i := 0 } lt(i, reps) { i := add(i, 1) } {
                if iszero(staticcall(gas(), 0x05, p, inLen, out, ml)) { revert(0, 0) }
                r := xor(r, mload(add(out, sub(ml, 0x20))))
            }
        }
    }

    /// @notice Kronecker ring product by MODEXP, end to end: 4ab = (a+b)^2 - (a-b)^2 for packed
    ///         non-negative a > b of `bl` bytes each (generated in memory), two MODEXP squarings with a
    ///         `ml`-byte all-ones modulus, big-integer add, sub and final subtraction. `reps` times.
    function kroneckerMul(uint256 bl, uint256 ml, uint256 reps) external view returns (uint256 r) {
        assembly ("memory-safe") {
            let a := mload(0x40)
            let b := add(a, bl)
            let nw := shr(5, bl)
            for { let i := 0 } lt(i, nw) { i := add(i, 1) } {
                mstore(add(a, shl(5, i)), or(shl(255, 1), keccak256(0, add(i, 32))))
                mstore(add(b, shl(5, i)), shr(1, keccak256(0x20, add(i, 32))))
            }
            let in1 := add(b, bl)
            let inLen := add(add(0x61, bl), ml)
            let in2 := add(in1, inLen)
            let out1 := add(in2, inLen)
            let out2 := add(out1, ml)
            for { let rep := 0 } lt(rep, reps) { rep := add(rep, 1) } {
                mstore(in1, bl)
                mstore(add(in1, 0x20), 1)
                mstore(add(in1, 0x40), ml)
                mstore(in2, bl)
                mstore(add(in2, 0x20), 1)
                mstore(add(in2, 0x40), ml)
                let carry := 0
                let borrow := 0
                for { let i := nw } gt(i, 0) {} {
                    i := sub(i, 1)
                    let o := shl(5, i)
                    let x := mload(add(a, o))
                    let y := mload(add(b, o))
                    let s := add(x, y)
                    let c1 := lt(s, x)
                    let s2 := add(s, carry)
                    carry := or(c1, lt(s2, s))
                    mstore(add(add(in1, 0x60), o), s2)
                    let d := sub(x, y)
                    let b1 := lt(x, y)
                    let d2 := sub(d, borrow)
                    borrow := or(b1, lt(d, borrow))
                    mstore(add(add(in2, 0x60), o), d2)
                }
                mstore8(add(add(in1, 0x60), bl), 2)
                mstore8(add(add(in2, 0x60), bl), 2)
                for { let i := 0 } lt(i, ml) { i := add(i, 0x20) } {
                    mstore(add(add(in1, 0x61), add(bl, i)), not(0))
                    mstore(add(add(in2, 0x61), add(bl, i)), not(0))
                }
                if iszero(staticcall(gas(), 0x05, in1, inLen, out1, ml)) { revert(0, 0) }
                if iszero(staticcall(gas(), 0x05, in2, inLen, out2, ml)) { revert(0, 0) }
                borrow := 0
                for { let i := shr(5, ml) } gt(i, 0) {} {
                    i := sub(i, 1)
                    let o := shl(5, i)
                    let x := mload(add(out1, o))
                    let y := mload(add(out2, o))
                    let d := sub(x, y)
                    let b1 := lt(x, y)
                    let d2 := sub(d, borrow)
                    borrow := or(b1, lt(d, borrow))
                    r := xor(r, d2)
                }
            }
        }
    }

    /// @notice Proth prime from a transcript hash `h`: P = k 2^128 + 1, k = 2^127 | (h >> 139) << 10
    ///         | (2 off + 1). Accepts iff a^((P-1)/2) = -1 mod P (Proth's theorem), one MODEXP with
    ///         32-byte operands. Returns P (0 on failure).
    function prothPrime(uint256 h, uint256 off, uint256 a) external view returns (uint256 P) {
        assembly ("memory-safe") {
            if iszero(lt(off, 512)) { revert(0, 0) }
            let k := or(or(shl(127, 1), shl(10, shr(139, h))), add(shl(1, off), 1))
            P := add(shl(128, k), 1)
            let p := mload(0x40)
            mstore(p, 0x20)
            mstore(add(p, 0x20), 0x20)
            mstore(add(p, 0x40), 0x20)
            mstore(add(p, 0x60), a)
            mstore(add(p, 0x80), shr(1, sub(P, 1)))
            mstore(add(p, 0xa0), P)
            if iszero(staticcall(gas(), 0x05, p, 0xc0, p, 0x20)) { revert(0, 0) }
            if iszero(eq(mload(p), sub(P, 1))) { P := 0 }
        }
    }

    // ------------------------------------------------------------------------------------------
    // Exact ring arithmetic for comparison: negacyclic NTT over a 32-bit prime
    // ------------------------------------------------------------------------------------------

    /// @notice Forward negacyclic NTT (Cooley-Tukey, merged twist) of a length-`d` vector over
    ///         q < 2^32, twiddles precomputed in memory from `psi` (a primitive 2d-th root of unity);
    ///         the twiddle setup is excluded by the n=0 baseline call (`nttReps = 0`).
    function nttNegacyclic(uint256 q, uint256 psi, uint256 d, uint256 nttReps, uint256 seed)
        external
        pure
        returns (uint256 s)
    {
        assembly ("memory-safe") {
            let tw := mload(0x40)
            let x := add(tw, shl(5, d))
            // twiddles in bit-reversed order: tw[m + i] = psi^(bitrev(m + i)) for the Cooley-Tukey layers
            let logd := 0
            for { let t := d } gt(t, 1) { t := shr(1, t) } { logd := add(logd, 1) }
            for { let i := 0 } lt(i, d) { i := add(i, 1) } {
                let r := 0
                let v := i
                for { let j := 0 } lt(j, logd) { j := add(j, 1) } {
                    r := or(shl(1, r), and(v, 1))
                    v := shr(1, v)
                }
                // psi^r by square-and-multiply
                let e := 1
                let b := psi
                for { let rr := r } rr { rr := shr(1, rr) } {
                    if and(rr, 1) { e := mulmod(e, b, q) }
                    b := mulmod(b, b, q)
                }
                mstore(add(tw, shl(5, i)), e)
                mstore(add(x, shl(5, i)), mod(add(mul(seed, add(i, 7)), 3), q))
            }
            for { let rep := 0 } lt(rep, nttReps) { rep := add(rep, 1) } {
                let t := d
                for { let m := 1 } lt(m, d) { m := shl(1, m) } {
                    t := shr(1, t)
                    for { let i := 0 } lt(i, m) { i := add(i, 1) } {
                        let z := mload(add(tw, shl(5, add(m, i))))
                        let j1 := shl(5, mul(shl(1, i), t))
                        let j2 := add(j1, shl(5, t))
                        for { let j := j1 } lt(j, j2) { j := add(j, 0x20) } {
                            let pu := add(x, j)
                            let pv := add(pu, shl(5, t))
                            let u := mload(pu)
                            let v := mulmod(mload(pv), z, q)
                            mstore(pu, addmod(u, v, q))
                            mstore(pv, addmod(u, sub(q, v), q))
                        }
                    }
                }
            }
            s := xor(mload(x), mload(add(x, shl(5, sub(d, 1)))))
        }
    }

    /// @notice Schoolbook negacyclic product of two length-`d` vectors over q < 2^32 with lazy
    ///         reduction (products < 2^64 accumulate in 256 bits).
    function schoolbookNegacyclic(uint256 q, uint256 d, uint256 reps, uint256 seed) external pure returns (uint256 s) {
        assembly ("memory-safe") {
            let a := mload(0x40)
            let b := add(a, shl(5, d))
            let c := add(b, shl(5, d))
            for { let i := 0 } lt(i, d) { i := add(i, 1) } {
                mstore(add(a, shl(5, i)), mod(add(mul(seed, add(i, 3)), 1), q))
                mstore(add(b, shl(5, i)), mod(add(mul(seed, add(i, 11)), 5), q))
            }
            let qq := mul(q, shl(64, 1)) // offset to keep the negacyclic sums non-negative
            for { let rep := 0 } lt(rep, reps) { rep := add(rep, 1) } {
                for { let i := 0 } lt(i, d) { i := add(i, 1) } {
                    let acc := qq
                    for { let j := 0 } lt(j, add(i, 1)) { j := add(j, 1) } {
                        acc := add(acc, mul(mload(add(a, shl(5, j))), mload(add(b, shl(5, sub(i, j))))))
                    }
                    for { let j := add(i, 1) } lt(j, d) { j := add(j, 1) } {
                        acc := sub(acc, mul(mload(add(a, shl(5, j))), mload(add(b, shl(5, sub(add(i, d), j))))))
                    }
                    mstore(add(c, shl(5, i)), mod(acc, q))
                }
            }
            s := xor(mload(c), mload(add(c, shl(5, sub(d, 1)))))
        }
    }

    function noop() external pure returns (uint256) {
        return 1;
    }
}
