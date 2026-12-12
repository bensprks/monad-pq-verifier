// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {KoalaBear5} from "../src/fields/KoalaBear5.sol";
import {Rescue24HintedSwar} from "../src/hash/Rescue24HintedSwar.sol";
import {PublicInputs} from "../src/stark/PublicInputs.sol";

/// @title Rescue24SymbolicTest
/// @notice Halmos symbolic checks (`check_*`) for `Rescue24HintedSwar`, `PublicInputs`, and `Rescue24WithdrawAir`.
/// @dev Run with `halmos --contract Rescue24SymbolicTest`.
contract Rescue24SymbolicTest is Test {
    uint256 private constant P = Rescue24HintedSwar.P;
    uint256 private constant M85 = (uint256(1) << 85) - 1;
    uint256 private constant M170 = (uint256(1) << 170) - 1;
    uint256 private constant LIMB_MOD = uint256(1) << 30;

    function _laneOk(uint256 word, uint256 i) private pure returns (bool) {
        return ((word >> (32 * i)) & 0xffffffff) < P;
    }

    /// @notice Inductive packed addition for unrelated products, including the initial constant.
    function check_independentAccumulation(uint72 a, uint72 b, uint72 c, uint64 x, uint64 y, uint64 z) public pure {
        uint256 bound = (P - 1) + 23 * (P - 1) * (P - 1);
        vm.assume(a <= bound && b <= bound && c <= bound);
        vm.assume(x <= (P - 1) * (P - 1) && y <= (P - 1) * (P - 1) && z <= (P - 1) * (P - 1));
        uint256 acc = uint256(a) | (uint256(b) << 85) | (uint256(c) << 170);
        acc += uint256(x) | (uint256(y) << 85) | (uint256(z) << 170);
        assert((acc & M85) == uint256(a) + x);
        assert(((acc >> 85) & M85) == uint256(b) + y);
        assert((acc >> 170) == uint256(c) + z);
    }

    /// @notice Proves 24 identical accumulated 3-lane 85-bit SWAR products plus round constants never bleed
    ///         between lanes and match exact scalar arithmetic mod `P` on all canonical inputs.
    function check_rescue24_swar85_matvec_exact(
        uint32 v,
        uint32 m0,
        uint32 m1,
        uint32 m2,
        uint32 rc0,
        uint32 rc1,
        uint32 rc2
    ) public pure {
        vm.assume(v < P && m0 < P && m1 < P && m2 < P);
        vm.assume(rc0 < P && rc1 < P && rc2 < P);

        uint256 rcWord = uint256(rc0) | (uint256(rc1) << 85) | (uint256(rc2) << 170);
        uint256 mWord = uint256(m0) | (uint256(m1) << 85) | (uint256(m2) << 170);

        // Worst-case 24-term column-major accumulation: `rcWord + 24 * (v * mWord)`.
        uint256 prod = uint256(v) * mWord;
        uint256 acc = rcWord + 24 * prod;

        uint256 l0 = acc & M85;
        uint256 l1 = (acc >> 85) & M85;
        uint256 l2 = acc >> 170;

        uint256 e0 = uint256(rc0) + 24 * uint256(v) * uint256(m0);
        uint256 e1 = uint256(rc1) + 24 * uint256(v) * uint256(m1);
        uint256 e2 = uint256(rc2) + 24 * uint256(v) * uint256(m2);

        assert(l0 == e0 && l1 == e1 && l2 == e2);
        assert(l0 % P == e0 % P && l1 % P == e1 % P && l2 % P == e2 % P);
    }

    /// @notice Proves `_matvecHint8Rc`'s `m170` mask isolates lanes 6 and 7 (dropping lane 8)
    ///         without overflow or contamination from lane 8 across all 24 terms.
    function check_rescue24_hint8_mask_exact(
        uint32 v,
        uint32 m0,
        uint32 m1,
        uint32 m2,
        uint32 rc0,
        uint32 rc1,
        uint32 rc2
    ) public pure {
        vm.assume(v < P && m0 < P && m1 < P && m2 < P);
        vm.assume(rc0 < P && rc1 < P && rc2 < P);

        uint256 rcWord = uint256(rc0) | (uint256(rc1) << 85) | (uint256(rc2) << 170);
        uint256 mWord = uint256(m0) | (uint256(m1) << 85) | (uint256(m2) << 170);

        uint256 acc = (rcWord & M170) + 24 * (uint256(v) * (mWord & M170));

        assert((acc & M85) == uint256(rc0) + 24 * uint256(v) * uint256(m0));
        assert(((acc >> 85) & M85) == uint256(rc1) + 24 * uint256(v) * uint256(m1));
        assert((acc >> 170) == 0);
    }

    /// @notice Proves `Rescue24WithdrawAir`'s bit-carry constraint
    ///         `vBit - cBit - wBit - carryOut + 2 * carryIn == 0 (mod P)` over boolean bits has
    ///         zero modular wraparound and is equivalent to exact integer subtraction.
    function check_rescue24_bitCarry_step_noWrap(bool vBit, bool cBit, bool wBit, bool carryIn, bool carryOut)
        public
        pure
    {
        uint256 v = vBit ? 1 : 0;
        uint256 c = cBit ? 1 : 0;
        uint256 w = wBit ? 1 : 0;
        uint256 cin = carryIn ? 1 : 0;
        uint256 cout = carryOut ? 1 : 0;

        // Evaluate `v - c - w - cout + 2*cin (mod P)` without underflow.
        uint256 modVal = (v + 2 * cin + 3 * P - c - w - cout) % P;
        bool intEq = (v + 2 * cin) == (c + w + cout);
        assert((modVal == 0) == intEq);
    }

    /// @notice Proves the inductive telescoping step for `Rescue24WithdrawAir`'s 30-bit accumulators
    ///         and bit-carry chain: if `2^k * cStart + accV == accC + accW + carryIn` holds over Z
    ///         and the AIR's mod-P bit constraint holds on boolean bits `(vBit, cBit, wBit, carryIn, carryOut)`,
    ///         then `2^(k+1) * cStart + (2*accV + vBit) == (2*accC + cBit) + (2*accW + wBit) + carryOut`
    ///         holds over Z with zero wraparound.
    function check_rescue24_bitCarry_telescope_step(
        uint32 accV,
        uint32 accC,
        uint32 accW,
        uint32 pow2k,
        bool cStart,
        bool vBit,
        bool cBit,
        bool wBit,
        bool carryIn,
        bool carryOut
    ) public pure {
        vm.assume(accV < LIMB_MOD && accC < LIMB_MOD && accW < LIMB_MOD);
        vm.assume(pow2k <= LIMB_MOD);

        uint256 cs = cStart ? 1 : 0;
        uint256 v = vBit ? 1 : 0;
        uint256 c = cBit ? 1 : 0;
        uint256 w = wBit ? 1 : 0;
        uint256 cin = carryIn ? 1 : 0;
        uint256 cout = carryOut ? 1 : 0;

        // Inductive hypothesis at step k:
        vm.assume(uint256(pow2k) * cs + uint256(accV) == uint256(accC) + uint256(accW) + cin);
        // AIR mod-P transition constraint:
        vm.assume((v + 2 * cin + 3 * P - c - w - cout) % P == 0);

        uint256 nextAccV = 2 * uint256(accV) + v;
        uint256 nextAccC = 2 * uint256(accC) + c;
        uint256 nextAccW = 2 * uint256(accW) + w;
        assert(2 * uint256(pow2k) * cs + nextAccV == nextAccC + nextAccW + cout);
    }

    /// @notice Proves that the telescoped integer limb equations from `Rescue24WithdrawAir`'s
    ///         bit-carry chain (high limb rows 0..29 with `carry[0] = 0, carry[30] = brw`;
    ///         low limb rows 30..59 with `carry[30] = brw, carry[60] = 0`) imply exact 60-bit
    ///         integer conservation `V == C + W` (`V >= W`) and match the AIR's mod-P `vp_lo`/`vp_hi`.
    function check_rescue24_60bit_conservation_exact(
        uint32 vLo,
        uint32 vHi,
        uint32 cLo,
        uint32 cHi,
        uint32 wLo,
        uint32 wHi,
        bool borrow
    ) public pure {
        vm.assume(vLo < LIMB_MOD && vHi < LIMB_MOD);
        vm.assume(cLo < LIMB_MOD && cHi < LIMB_MOD);
        vm.assume(wLo < LIMB_MOD && wHi < LIMB_MOD);

        uint256 brw = borrow ? 1 : 0;
        // Exact integer limb equations established by telescoping the bit-carry chain:
        vm.assume(uint256(vHi) == uint256(cHi) + uint256(wHi) + brw);
        vm.assume(brw * LIMB_MOD + uint256(vLo) == uint256(cLo) + uint256(wLo));

        uint256 v = (uint256(vHi) << 30) | uint256(vLo);
        uint256 c = (uint256(cHi) << 30) | uint256(cLo);
        uint256 w = (uint256(wHi) << 30) | uint256(wLo);

        assert(v == c + w);
        assert(v >= w);
        assert(uint256(cLo) == (uint256(vLo) + brw * LIMB_MOD + P - uint256(wLo)) % P);
        assert(uint256(cHi) == (uint256(vHi) + 2 * P - uint256(wHi) - brw) % P);
    }

    /// @notice Proves `_matvecHintRc`/`_matvecHint8Rc` SWAR canonicality matches lane-by-lane `< P`.
    function check_rescue24_hintCanonical_exact(uint256 word) public pure {
        uint256 bad;
        assembly ("memory-safe") {
            let m80 := 0x8000000080000000800000008000000080000000800000008000000080000000
            let mBias := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff
            bad := and(or(word, add(word, mBias)), m80)
        }
        bool ok = _laneOk(word, 0) && _laneOk(word, 1) && _laneOk(word, 2) && _laneOk(word, 3) && _laneOk(word, 4)
            && _laneOk(word, 5) && _laneOk(word, 6) && _laneOk(word, 7);
        assert((bad == 0) == ok);
    }

    /// @notice Proves `PublicInputs.reduce` is canonical, lane-wise `% P`, and idempotent.
    function check_publicInputs_reduce_canonical(uint256 word) public pure {
        bytes32 red = PublicInputs.reduce(bytes32(word));
        uint256 r = uint256(red);
        assert(KoalaBear5.isCanonicalWord(r));
        assert((r & 0xffffffff) == (word & 0xffffffff) % P);
        assert(((r >> 32) & 0xffffffff) == ((word >> 32) & 0xffffffff) % P);
        assert(((r >> 64) & 0xffffffff) == ((word >> 64) & 0xffffffff) % P);
        assert(((r >> 96) & 0xffffffff) == ((word >> 96) & 0xffffffff) % P);
        assert(((r >> 128) & 0xffffffff) == ((word >> 128) & 0xffffffff) % P);
        assert(((r >> 160) & 0xffffffff) == ((word >> 160) & 0xffffffff) % P);
        assert(((r >> 192) & 0xffffffff) == ((word >> 192) & 0xffffffff) % P);
        assert((r >> 224) == (word >> 224) % P);
        assert(PublicInputs.reduce(red) == red);
    }

    /// @notice Proves 2x30-bit `PublicInputs.writeLimbs` is canonical (`< P`) and injective on 60-bit values.
    function check_publicInputs_limbs_injective(uint64 a, uint64 b) public pure {
        vm.assume(a < (uint256(1) << 60) && b < (uint256(1) << 60));
        uint32[] memory la = new uint32[](2);
        uint32[] memory lb = new uint32[](2);
        PublicInputs.writeLimbs(la, 0, a, 30, 2);
        PublicInputs.writeLimbs(lb, 0, b, 30, 2);
        assert(la[0] < P && la[1] < P && lb[0] < P && lb[1] < P);
        assert(((uint256(la[1]) << 30) | la[0]) == a && ((uint256(lb[1]) << 30) | lb[0]) == b);
        if (la[0] == lb[0] && la[1] == lb[1]) assert(a == b);
    }
}
