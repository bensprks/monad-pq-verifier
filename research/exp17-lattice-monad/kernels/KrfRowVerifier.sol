// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice Research prototype: end-to-end KRF check of one lifted ring relation
///             sum_{j<m} a_j z_j = t + q g + (X^64 + 1) h      over Z[X],
///         i.e. sum_j a_j z_j = t in Z_q[X]/(X^64 + 1), with the public a_j read from a code-only ROM.
/// @dev Every ring element is 64 slots of 64 bits, big-endian, coefficient i in slot i counted from
///      the least significant end, so the 512 bytes are the integer p(2^64).
///      ROM: one 0x00 guard byte, then a_0 .. a_{m-1} (canonical, < q).
///      Proof (exactly (m + 3) * 512 + 64 bytes):
///        z_0 .. z_{m-1}   lane = z + 2^15 < 2^16
///        t                lane = t < q (canonical)
///        g                lane = g + 2^23 < 2^24
///        h                lane = h + 2^55 < 2^56
///        off, w           Proth offset (< 512) and witness
///      The lane bounds are structural (SWAR masks), so |D_i| < 2^60 < 2^63 for m <= 64 and the
///      Kronecker map at 2^64 is injective on D (KRF.md, Lemma 1).
///      Transcript H = keccak256("exp17-krf-row" || rom || m || z || t || g || h); the prime is
///      P = (2^127 | (H >> 139) << 10 | (2 off + 1)) * 2^128 + 1, certified by w^((P-1)/2) = -1 mod P.
contract KrfRowVerifier {
    uint256 internal constant Q = 4294967197; // 2^32 - 99
    uint256 internal constant ONE4 = 0x0000000000000001000000000000000100000000000000010000000000000001;
    uint256 internal constant MASK_Z = 0xffffffffffff0000ffffffffffff0000ffffffffffff0000ffffffffffff0000;
    uint256 internal constant MASK_T = 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000;
    uint256 internal constant MASK_G = 0xffffffffff000000ffffffffff000000ffffffffff000000ffffffffff000000;
    uint256 internal constant MASK_H = 0xff00000000000000ff00000000000000ff00000000000000ff00000000000000;

    /// @notice Runs the full check `reps` times (reps > 1 only for gas slopes); reverts on malformed
    ///         input, returns false when the fingerprint identity fails.
    function verifyRow(address rom, uint256 m, uint256 reps, bytes calldata proof) external view returns (bool ok) {
        assembly ("memory-safe") {
            // Horner over the 16 words (512 bytes, one ring element) at ptr: p(2^64) mod P
            function fpCd(ptr, R, P) -> f {
                for { let e := add(ptr, 512) } lt(ptr, e) { ptr := add(ptr, 0x80) } {
                    f := addmod(mulmod(f, R, P), calldataload(ptr), P)
                    f := addmod(mulmod(f, R, P), calldataload(add(ptr, 0x20)), P)
                    f := addmod(mulmod(f, R, P), calldataload(add(ptr, 0x40)), P)
                    f := addmod(mulmod(f, R, P), calldataload(add(ptr, 0x60)), P)
                }
            }
            function fpMem(ptr, R, P) -> f {
                for { let e := add(ptr, 512) } lt(ptr, e) { ptr := add(ptr, 0x80) } {
                    f := addmod(mulmod(f, R, P), mload(ptr), P)
                    f := addmod(mulmod(f, R, P), mload(add(ptr, 0x20)), P)
                    f := addmod(mulmod(f, R, P), mload(add(ptr, 0x40)), P)
                    f := addmod(mulmod(f, R, P), mload(add(ptr, 0x60)), P)
                }
            }
            if or(iszero(m), gt(m, 64)) { revert(0, 0) }
            let blen := shl(9, add(m, 3))
            if iszero(eq(proof.length, add(blen, 64))) { revert(0, 0) }
            let base := mload(0x40)
            let romBuf := add(base, add(0x60, blen))
            let zEnd := add(proof.offset, shl(9, m))
            for { let rep := 0 } lt(rep, reps) { rep := add(rep, 1) } {
                // 1. structural lane bounds
                let bad := 0
                for { let p := proof.offset } lt(p, zEnd) { p := add(p, 0x20) } {
                    bad := or(bad, and(calldataload(p), MASK_Z))
                }
                for { let p := zEnd } lt(p, add(zEnd, 512)) { p := add(p, 0x20) } {
                    let x := calldataload(p)
                    bad := or(bad, or(and(x, MASK_T), and(add(x, mul(99, ONE4)), MASK_T)))
                }
                for { let p := add(zEnd, 512) } lt(p, add(zEnd, 1024)) { p := add(p, 0x20) } {
                    bad := or(bad, and(calldataload(p), MASK_G))
                }
                for { let p := add(zEnd, 1024) } lt(p, add(zEnd, 1536)) { p := add(p, 0x20) } {
                    bad := or(bad, and(calldataload(p), MASK_H))
                }
                if bad { revert(0, 0) }

                // 2. transcript and Proth prime
                mstore(base, "exp17-krf-row")
                mstore(add(base, 0x20), rom)
                mstore(add(base, 0x40), m)
                calldatacopy(add(base, 0x60), proof.offset, blen)
                let hsh := keccak256(base, add(0x60, blen))
                let off := calldataload(add(proof.offset, blen))
                if iszero(lt(off, 512)) { revert(0, 0) }
                let P := add(shl(128, or(or(shl(127, 1), shl(10, shr(139, hsh))), add(shl(1, off), 1))), 1)
                mstore(romBuf, 0x20)
                mstore(add(romBuf, 0x20), 0x20)
                mstore(add(romBuf, 0x40), 0x20)
                mstore(add(romBuf, 0x60), calldataload(add(proof.offset, add(blen, 0x20))))
                mstore(add(romBuf, 0x80), shr(1, sub(P, 1)))
                mstore(add(romBuf, 0xa0), P)
                if iszero(staticcall(gas(), 0x05, romBuf, 0xc0, romBuf, 0x20)) { revert(0, 0) }
                if iszero(eq(mload(romBuf), sub(P, 1))) { revert(0, 0) }

                // 3. fingerprints at X = 2^64 mod P
                let R := addmod(sub(0, P), 0, P) // 2^256 mod P
                let S := 0 // sum_{i<64} 2^(64 i) mod P
                for { let i := 0 } lt(i, 16) { i := add(i, 1) } { S := addmod(mulmod(S, R, P), ONE4, P) }
                extcodecopy(rom, romBuf, 1, shl(9, m))
                let offZ := sub(P, mulmod(shl(15, 1), S, P))
                let lhs := 0
                for { let j := 0 } lt(j, m) { j := add(j, 1) } {
                    let fa := fpMem(add(romBuf, shl(9, j)), R, P)
                    let fz := fpCd(add(proof.offset, shl(9, j)), R, P)
                    lhs := addmod(lhs, mulmod(fa, addmod(fz, offZ, P), P), P)
                }
                let ft := fpCd(zEnd, R, P)
                let fg := fpCd(add(zEnd, 512), R, P)
                let fh := fpCd(add(zEnd, 1024), R, P)
                fg := addmod(fg, sub(P, mulmod(shl(23, 1), S, P)), P)
                fh := addmod(fh, sub(P, mulmod(shl(55, 1), S, P)), P)
                let x16 := mulmod(R, R, P)
                x16 := mulmod(x16, x16, P)
                x16 := mulmod(x16, x16, P)
                x16 := mulmod(x16, x16, P) // 2^(64*64) mod P
                let rhs := addmod(ft, mulmod(Q, fg, P), P)
                rhs := addmod(rhs, mulmod(addmod(x16, 1, P), fh, P), P)
                ok := eq(lhs, rhs)
            }
        }
    }
}
