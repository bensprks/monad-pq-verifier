// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EF5, KoalaBear5} from "../../../src/fields/KoalaBear5.sol";
import {Rescue24AirEval} from "../../../src/hash/Rescue24AirEval.sol";
import {Rescue24PublicInputs} from "./Rescue24PublicInputs.sol";
import {UniStarkVerifier} from "../../../src/stark/UniStarkVerifier.sol";

/// @title Rescue24WithdrawVerifier
/// @notice Abstract `UniStarkVerifier` base pinning the constraint evaluator for `Rescue24WithdrawAir`
///         under Athena Consortium's unmodified `RESCUE(p, 24, 8)` true capacity-8 sponge
///         (`k = 1` round/row, `2^9 = 512` rows, `73` columns, `164` degree-<=3 constraints,
///         `32` public values: `root[8] || nullifier[8] || changeNote[8] || withdrawValueLo ||
///         withdrawValueHi || recipientLimbs[6]`).
/// @dev Concrete deployable verifiers inherit this contract and supply their pinned `StarkParams`,
///      `FriParams`, and `_starkSeed()` exported directly by `monad-pq-stark --air rescue24`.
///      `recipientLimbs[6]` (6 x 27-bit limbs of `address recipient`, `< P`) are absorbed into the
///      Fiat-Shamir transcript by `UniStarkVerifier` before `alpha` is sampled, binding the
///      recipient without adding AIR constraints.
abstract contract Rescue24WithdrawVerifier is UniStarkVerifier {
    using KoalaBear5 for EF5;

    uint256 internal constant RESCUE24_LOG_TRACE_HEIGHT = 9;
    uint256 internal constant RESCUE24_TRACE_WIDTH = 73;
    uint256 internal constant RESCUE24_NUM_PUBLIC_VALUES = 32;
    uint256 internal constant RESCUE24_LOG_NUM_QUOTIENT_CHUNKS = 3;
    bytes32 internal constant RESCUE24_AIR_DIGEST = 0x0df308841fab6b33c110224e44c80a1221f638bbe8b76f7e67c461f7791f5dae;

    constructor(StarkParams memory sp, FriParams memory fp) UniStarkVerifier(sp, fp) {
        if (
            sp.logTraceHeight != RESCUE24_LOG_TRACE_HEIGHT || sp.traceWidth != RESCUE24_TRACE_WIDTH
                || sp.numPublicValues != RESCUE24_NUM_PUBLIC_VALUES
                || sp.logNumQuotientChunks != RESCUE24_LOG_NUM_QUOTIENT_CHUNKS || !sp.opensNextRow
                || sp.airDigest != RESCUE24_AIR_DIGEST
        ) revert InvalidStarkConfig();
    }

    /// @notice Encodes a 160-bit EVM `recipient` address into the 6 x 27-bit little-endian canonical
    ///         KoalaBear limbs expected in `publicInputs[26..32]`.
    function encodeRecipient(address recipient) internal pure returns (uint32[6] memory) {
        return Rescue24PublicInputs.encodeRecipient(recipient);
    }

    /// @dev Packed-constant wide-layout constraint fold for `Rescue24WithdrawAir` (`k = 1`, `2^9` rows).
    function _evalConstraints(ConstraintInputs memory io) internal pure override returns (EF5 acc) {
        uint256 m;
        assembly ("memory-safe") {
            m := mload(0x40)
            mstore(0x40, add(m, 5536))
        }
        _setup(io, m);
        acc = _rounds(io, m);
        acc = _links(io, m, acc);
        acc = _misc(io, m, acc);
        acc = _specials(io, m, acc);
    }

    function _ld(uint256 p) private pure returns (EF5 v) {
        assembly ("memory-safe") {
            v := mload(p)
        }
    }

    function _st(uint256 p, EF5 v) private pure {
        assembly ("memory-safe") {
            mstore(p, v)
        }
    }

    function _l(ConstraintInputs memory io, uint256 c) private pure returns (EF5) {
        return KoalaBear5.readCalldataCanonicalLE(io.mainLocal + 20 * c);
    }

    function _n(ConstraintInputs memory io, uint256 c) private pure returns (EF5) {
        return KoalaBear5.readCalldataCanonicalLE(io.mainNext + 20 * c);
    }

    function _setup(ConstraintInputs memory io, uint256 m) private pure {
        (EF5 isSlotEnd, EF5 isSlotStart) = Rescue24AirEval.storeYPowers(m, io.zetaPow2[6]);
        _st(m + 5056, isSlotEnd);
        _st(m + 5088, isSlotStart);
        EF5 zeta = io.zetaPow2[0];
        EF5 zh = io.zetaPow2[9].subBase(1);
        EF5[] memory dn = new EF5[](6);
        dn[0] = zeta.subBase(0x69af7ef4);
        dn[1] = zeta.subBase(0x3bbe793a);
        dn[2] = zeta.subBase(0x0347a0c8);
        dn[3] = zeta.subBase(0x27e695fb);
        dn[4] = zeta.subBase(0x1b9bf819);
        dn[5] = zeta.subBase(0x5e6f3dfa);
        KoalaBear5.batchInv(dn);
        _st(m + 5120, dn[0].mul(zh).mulBase(0x42aed7c0));
        _st(m + 5152, dn[1].mul(zh).mulBase(0x313adf3d));
        _st(m + 5184, dn[2].mul(zh).mulBase(0x4d65a3d1));
        _st(m + 5216, dn[3].mul(zh).mulBase(0x0151734b));
        _st(m + 5248, dn[4].mul(zh).mulBase(0x78da4dfd));
        EF5 a1 = io.alpha;
        EF5 a2 = a1.mul(a1);
        EF5 a4 = a2.mul(a2);
        EF5 a8 = a4.mul(a4);
        EF5 a16 = a8.mul(a8);
        EF5 a17 = a16.mul(a1);
        _st(m + 5280, a2);
        _st(m + 5312, a4.mul(a2).mul(a1));
        _st(m + 5344, a8);
        _st(m + 5376, a8.mul(a2));
        _st(m + 5408, a16);
        _st(m + 5440, a17);
        _st(m + 5472, a17.mul(a4));
        _st(m + 5504, dn[5].mul(zh).mulBase(0x01ac379f));
    }

    function _rounds(ConstraintInputs memory io, uint256 m) private pure returns (EF5) {
        return Rescue24AirEval.evalRounds(m, io.mainLocal, io.mainLocal + 480, io.alpha, KoalaBear5.ZERO);
    }

    function _links(ConstraintInputs memory io, uint256 m, EF5 acc) private pure returns (EF5) {
        EF5 alpha = io.alpha;
        EF5 last = _ld(m + 5056);
        EF5 chain = last.sub(_ld(m + 5120)).sub(_ld(m + 5152));
        EF5 hd = KoalaBear5.ZERO;
        EF5 he = KoalaBear5.ZERO;
        for (uint256 j = 0; j < 8; ++j) {
            EF5 nj = _n(io, j);
            hd = hd.mul(alpha).add(nj.sub(_l(io, 24 + j)));
            he = he.mul(alpha).add(_n(io, 8 + j).sub(nj));
        }
        acc = acc.mul(_ld(m + 5344))
            .add(io.isTransition.mul(KoalaBear5.ONE.sub(last).add(chain).mul(hd).add(chain.mul(_n(io, 48)).mul(he))));
        EF5 notLast = KoalaBear5.ONE.sub(last);
        EF5 h2 = KoalaBear5.ZERO;
        for (uint256 j = 8; j < 24; ++j) {
            h2 = h2.mul(alpha).add(_n(io, j).sub(_l(io, 24 + j)));
        }
        acc = acc.mul(_ld(m + 5408)).add(notLast.mul(h2));
        EF5 hcap = KoalaBear5.ZERO;
        for (uint256 j = 17; j < 24; ++j) {
            hcap = hcap.mul(alpha).add(_l(io, j));
        }
        acc = acc.mul(_ld(m + 5312)).add(_ld(m + 5088).mul(hcap));
        EF5 pathPrev = chain.sub(_ld(m + 5184));
        acc = acc.mul(alpha).add(io.isTransition.mul(pathPrev.mul(_n(io, 16).subBase(2))));
        return acc;
    }

    function _misc(ConstraintInputs memory io, uint256 m, EF5 acc) private pure returns (EF5) {
        EF5 alpha = io.alpha;
        {
            EF5 v = _l(io, 48);
            acc = acc.mul(alpha).add(v.mul(v.subBase(1)));
        }
        {
            EF5 v = _l(io, 65);
            acc = acc.mul(alpha).add(v.mul(v.subBase(1)));
        }
        for (uint256 c = 66; c <= 72; c += 2) {
            EF5 v = _l(io, c);
            acc = acc.mul(alpha).add(v.mul(v.subBase(1)));
        }
        for (uint256 c = 49; c < 65; ++c) {
            acc = acc.mul(alpha).add(_n(io, c).sub(_l(io, c)));
        }
        acc = acc.mul(alpha).add(_n(io, 65).sub(_l(io, 65)));
        EF5 h = KoalaBear5.ZERO;
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_l(io, j).sub(_l(io, 49 + j)));
        }
        h = h.mul(alpha).add(_l(io, 8).subBase(1));
        for (uint256 j = 9; j < 16; ++j) {
            h = h.mul(alpha).add(_l(io, j));
        }
        h = h.mul(alpha).add(_l(io, 16).subBase(3));
        for (uint256 c = 66; c <= 70; c += 2) {
            h = h.mul(alpha).add(_l(io, c + 1).sub(_l(io, c)));
        }
        h = h.mul(alpha).add(_l(io, 72));
        acc = acc.mul(_ld(m + 5472)).add(io.isFirstRow.mul(h));

        // Reset the three amount accumulators after the high limb (row 29).
        EF5 keep = KoalaBear5.ONE.sub(_ld(m + 5216));
        h = KoalaBear5.ZERO;
        for (uint256 c = 66; c <= 70; c += 2) {
            EF5 v = _l(io, c + 1);
            h = h.mul(alpha).add(_n(io, c + 1).sub(keep.mul(v.add(v))).sub(_n(io, c)));
        }
        EF5 carry = _l(io, 72);
        EF5 sum = _l(io, 66).sub(_l(io, 68)).sub(_l(io, 70)).sub(_n(io, 72)).add(carry.add(carry));
        h = h.mul(alpha).add(sum);
        EF5 a2 = _ld(m + 5280);
        return acc.mul(a2.mul(a2)).add(io.isTransition.mul(h));
    }

    function _specials(ConstraintInputs memory io, uint256 m, EF5 acc) private pure returns (EF5) {
        EF5 alpha = io.alpha;
        uint256[] memory pv = io.publicValues;
        EF5 brw = _l(io, 65);
        EF5 vplo = _l(io, 57).subBase(pv[24]).add(brw.mulBase(0x40000000));
        EF5 vphi = _l(io, 58).subBase(pv[25]).sub(brw);
        EF5 h = KoalaBear5.ZERO;
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_l(io, 24 + j).subBase(pv[8 + j]));
        }
        h = h.mul(alpha).add(_n(io, 8).sub(vplo));
        h = h.mul(alpha).add(_n(io, 9).sub(vphi));
        for (uint256 j = 0; j < 6; ++j) {
            h = h.mul(alpha).add(_n(io, 10 + j).sub(_l(io, 59 + j)));
        }
        h = h.mul(alpha).add(_n(io, 16).subBase(1));
        acc = acc.mul(_ld(m + 5440)).add(_ld(m + 5120).mul(h));
        h = KoalaBear5.ZERO;
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_l(io, 24 + j).subBase(pv[16 + j]));
        }
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_n(io, j).sub(_l(io, 49 + j)));
        }
        h = h.mul(alpha).add(_n(io, 16).subBase(4));
        acc = acc.mul(_ld(m + 5440)).add(_ld(m + 5152).mul(h));
        h = _n(io, 48);
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_n(io, 8 + j).sub(_l(io, 57 + j)));
        }
        h = h.mul(alpha).add(_n(io, 16).subBase(1));
        acc = acc.mul(_ld(m + 5376)).add(_ld(m + 5184).mul(h));
        // Both limb boundaries bind the 30-bit accumulators to the amounts and the carry.
        EF5 a2 = _ld(m + 5280);
        EF5 a4 = a2.mul(a2);
        EF5 nextCarry = _n(io, 72);
        h = _l(io, 67).sub(_l(io, 58));
        h = h.mul(alpha).add(_l(io, 69).sub(vphi));
        h = h.mul(alpha).add(_l(io, 71).subBase(pv[25]));
        h = h.mul(alpha).add(nextCarry.sub(brw));
        acc = acc.mul(a4).add(_ld(m + 5216).mul(h));
        h = _l(io, 67).sub(_l(io, 57));
        h = h.mul(alpha).add(_l(io, 69).sub(vplo));
        h = h.mul(alpha).add(_l(io, 71).subBase(pv[24]));
        h = h.mul(alpha).add(nextCarry);
        acc = acc.mul(a4).add(_ld(m + 5504).mul(h));
        h = KoalaBear5.ZERO;
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_l(io, 24 + j).subBase(pv[j]));
        }
        return acc.mul(_ld(m + 5344)).add(_ld(m + 5248).mul(h));
    }
}
