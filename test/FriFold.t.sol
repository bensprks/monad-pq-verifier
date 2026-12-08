// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5, KoalaBear5} from "../src/fields/KoalaBear5.sol";
import {FriFold} from "../src/pcs/FriFold.sol";

/// @title FriFoldTest
/// @notice Differential fuzz test of the lazy-reduction `FriFold.foldRow` against the pre-optimization
///         `fold_row` (inverse FFT, then Horner at `beta * s` with fully reduced extension arithmetic), for
///         arities 2, 4 and 8, random and all-`(P - 1)` rows.
contract FriFoldTest is Test {
    using KoalaBear5 for EF5;

    uint256 private constant P = KoalaBear5.P;
    uint256 private constant INV2 = 0x3f800001;
    uint256 private constant INV4 = 0x5f400001;
    uint256 private constant INV8 = 0x6f200001;
    uint256 private constant FOURTH_ROOT_INV = 0x00feffff;
    uint256 private constant NEG_G3_CUBE = 0x67b1c9b1;
    uint256 private constant NEG_G3 = 0x16cd01b7;
    EF5 private constant MAX =
        EF5.wrap(uint256(P - 1) | ((P - 1) << 48) | ((P - 1) << 96) | ((P - 1) << 144) | ((P - 1) << 192));

    function _ef(uint256 seed) private pure returns (EF5) {
        uint256[5] memory c;
        for (uint256 i = 0; i < 5; ++i) {
            c[i] = uint256(keccak256(abi.encode(seed, i))) % P;
        }
        return KoalaBear5.pack(c[0], c[1], c[2], c[3], c[4]);
    }

    /// @dev Pre-optimization `fold_row` (`HidingFriVerifier._foldRow` before the lazy kernel).
    function _refFold(uint256 rowPtr, uint256 logArity, EF5 beta, uint256 s) private pure returns (EF5) {
        EF5 y0 = KoalaBear5.readMemMontLE(rowPtr);
        EF5 y1 = KoalaBear5.readMemMontLE(rowPtr + 20);
        if (logArity == 1) {
            EF5 sum = y0.add(y1).mulBase(INV2);
            EF5 diff = y0.sub(y1).mul(beta).mulBase(mulmod(INV2, s, P));
            return sum.add(diff);
        }
        EF5 y2 = KoalaBear5.readMemMontLE(rowPtr + 40);
        EF5 y3 = KoalaBear5.readMemMontLE(rowPtr + 60);
        EF5 x = beta.mulBase(s);
        if (logArity == 2) {
            (EF5 c0, EF5 c1, EF5 c2, EF5 c3) = _ifft4(y0, y1, y2, y3);
            EF5 acc = c3.mul(x).add(c2).mul(x).add(c1).mul(x).add(c0);
            return acc.mulBase(INV4);
        }
        (EF5 b0, EF5 b1, EF5 b2, EF5 b3) = _ifft4(y0, y1, y2, y3);
        (EF5 b4, EF5 b5, EF5 b6, EF5 b7) = _ifft4(
            KoalaBear5.readMemMontLE(rowPtr + 80),
            KoalaBear5.readMemMontLE(rowPtr + 100),
            KoalaBear5.readMemMontLE(rowPtr + 120),
            KoalaBear5.readMemMontLE(rowPtr + 140)
        );
        EF5 t1 = b5.mulBase(NEG_G3_CUBE);
        EF5 t2 = b6.mulBase(FOURTH_ROOT_INV);
        EF5 t3 = b7.mulBase(NEG_G3);
        EF5 acc8 = b3.sub(t3);
        acc8 = acc8.mul(x).add(b2.sub(t2));
        acc8 = acc8.mul(x).add(b1.sub(t1));
        acc8 = acc8.mul(x).add(b0.sub(b4));
        acc8 = acc8.mul(x).add(b3.add(t3));
        acc8 = acc8.mul(x).add(b2.add(t2));
        acc8 = acc8.mul(x).add(b1.add(t1));
        acc8 = acc8.mul(x).add(b0.add(b4));
        return acc8.mulBase(INV8);
    }

    function _ifft4(EF5 y0, EF5 y2, EF5 y1, EF5 y3) private pure returns (EF5 c0, EF5 c1, EF5 c2, EF5 c3) {
        EF5 a0 = y0.add(y2);
        EF5 a1 = y0.sub(y2);
        EF5 a2 = y1.add(y3);
        EF5 a3 = y1.sub(y3).mulBase(FOURTH_ROOT_INV);
        c0 = a0.add(a2);
        c1 = a1.add(a3);
        c2 = a0.sub(a2);
        c3 = a1.sub(a3);
    }

    function _alloc(uint256 bytes_) private pure returns (uint256 p) {
        assembly ("memory-safe") {
            p := mload(0x40)
            mstore(0x40, add(p, bytes_))
        }
    }

    /// @param mode 0: random row, 1: all lanes `P - 1`, 2: alternating `0` / `P - 1`,
    ///             3: first half `0`, second half `P - 1` (worst-case arity-8 subtraction underflow).
    function testFuzz_FoldMatchesReference(uint256 seed, uint256 logArity, uint256 sRaw, uint8 mode) public pure {
        seed = bound(seed, 0, type(uint128).max);
        logArity = bound(logArity, 1, 3);
        mode = uint8(bound(mode, 0, 3));
        uint256 arity = 1 << logArity;
        uint256 row = _alloc(0x100);
        for (uint256 i = 0; i < arity; ++i) {
            EF5 v = mode == 0
                ? _ef(seed + i)
                : mode == 1
                    ? MAX
                    : mode == 2 ? (i % 2 == 0 ? KoalaBear5.ZERO : MAX) : (i < arity / 2 ? KoalaBear5.ZERO : MAX);
            KoalaBear5.writeMemMontLE(row + 20 * i, v);
        }
        EF5 beta = mode == 1 ? MAX : _ef(~seed);
        uint256 s = mode == 1 ? P - 1 : 1 + sRaw % (P - 1);
        uint256 mats = _alloc(0x8c0);
        uint256 cb = _alloc(0x100);
        FriFold.storeMats(mats, beta, arity);
        assertEq(EF5.unwrap(FriFold.foldRow(row, logArity, mats, s, cb)), EF5.unwrap(_refFold(row, logArity, beta, s)));
    }
}
