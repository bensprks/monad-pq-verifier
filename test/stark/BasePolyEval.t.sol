// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5, KoalaBear5} from "../../src/fields/KoalaBear5.sol";
import {BasePolyEval} from "../../src/stark/BasePolyEval.sol";

contract BasePolyEvalHarness {
    function powers(EF5 y, uint256 m) external pure returns (uint256) {
        return BasePolyEval.powers(y, m).m;
    }

    function horner(EF5 y, bytes memory coeffs) external pure returns (EF5) {
        return BasePolyEval.horner(y, coeffs);
    }

    function eval(EF5 y, uint256 m, bytes memory coeffs) external pure returns (EF5) {
        return BasePolyEval.eval(BasePolyEval.powers(y, m), coeffs);
    }

    function sparse(EF5[] memory inv, bytes memory terms) external pure returns (EF5) {
        return BasePolyEval.sparse(inv, terms);
    }

    function evalWords(EF5 y, uint256 m, uint256[] memory a, uint256 from, uint256 n) external pure returns (EF5) {
        return BasePolyEval.evalWords(BasePolyEval.powers(y, m), a, from, n);
    }
}

/// @notice `BasePolyEval` against schoolbook evaluation with `KoalaBear5` (`sum c_i * y^i`, powers by repeated
///         multiplication), over block sizes that do and do not divide the degree and extreme coefficients.
contract BasePolyEvalTest is Test {
    using KoalaBear5 for EF5;

    uint256 private constant P = 0x7f000001;

    BasePolyEvalHarness private h;

    function setUp() public {
        h = new BasePolyEvalHarness();
    }

    function _ef(uint256 seed, uint256 i) private pure returns (EF5) {
        uint256 r = uint256(keccak256(abi.encode(seed, i)));
        return KoalaBear5.pack(r % P, (r >> 48) % P, (r >> 96) % P, (r >> 144) % P, (r >> 192) % P);
    }

    function _coeffs(uint256 seed, uint256 n, bool extreme) private pure returns (uint256[] memory c) {
        c = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            c[i] = extreme ? P - 1 : uint256(keccak256(abi.encode(seed, i, "c"))) % P;
        }
    }

    function _packed(uint256[] memory c) private pure returns (bytes memory b) {
        for (uint256 i = 0; i < c.length; ++i) {
            b = bytes.concat(b, bytes4(uint32(c[i])));
        }
    }

    function _naive(EF5 y, uint256[] memory c, uint256 from, uint256 n) private pure returns (EF5 r) {
        EF5 pw = EF5.wrap(1);
        for (uint256 i = 0; i < n; ++i) {
            r = r.add(pw.mulBase(c[from + i]));
            pw = pw.mul(y);
        }
    }

    function testFuzz_EvalMatchesSchoolbook(uint256 seed, uint8 n8, uint8 m8, bool extreme) public pure {
        uint256 n = 1 + uint256(n8) % 300;
        uint256 m = 1 + uint256(m8) % 40;
        EF5 y = extreme ? KoalaBear5.pack(P - 1, P - 1, P - 1, P - 1, P - 1) : _ef(seed, 0);
        uint256[] memory c = _coeffs(seed, n, extreme);
        BasePolyEval.Powers memory t = BasePolyEval.powers(y, m);
        EF5 want = _naive(y, c, 0, n);
        assertEq(EF5.unwrap(BasePolyEval.eval(t, _packed(c))), EF5.unwrap(want), "eval");
        assertEq(EF5.unwrap(BasePolyEval.evalWords(t, c, 0, n)), EF5.unwrap(want), "evalWords");
        assertEq(EF5.unwrap(BasePolyEval.horner(y, _packed(c))), EF5.unwrap(want), "horner");
    }

    function testFuzz_EvalWordsReadsItsRange(uint256 seed, uint8 from8, uint8 n8, uint8 m8) public pure {
        uint256 from = uint256(from8) % 20;
        uint256 n = 1 + uint256(n8) % 50;
        EF5 y = _ef(seed, 1);
        uint256[] memory c = _coeffs(seed, from + n + 3, false);
        BasePolyEval.Powers memory t = BasePolyEval.powers(y, 1 + uint256(m8) % 17);
        assertEq(EF5.unwrap(BasePolyEval.evalWords(t, c, from, n)), EF5.unwrap(_naive(y, c, from, n)));
    }

    function testFuzz_PowMatchesRepeatedMultiplication(uint256 seed, uint8 k8, uint8 m8) public pure {
        EF5 y = _ef(seed, 2);
        uint256 k = uint256(k8);
        BasePolyEval.Powers memory t = BasePolyEval.powers(y, 1 + uint256(m8) % 33);
        EF5 want = EF5.wrap(1);
        for (uint256 i = 0; i < k; ++i) {
            want = want.mul(y);
        }
        assertEq(EF5.unwrap(BasePolyEval.pow(t, k)), EF5.unwrap(want));
    }

    function testFuzz_SparseMatchesSum(uint256 seed, uint8 n8) public pure {
        uint256 n = uint256(n8) % 40;
        EF5[] memory inv = new EF5[](7);
        for (uint256 i = 0; i < 7; ++i) {
            inv[i] = _ef(seed, 10 + i);
        }
        bytes memory terms;
        EF5 want;
        for (uint256 j = 0; j < n; ++j) {
            uint256 r = uint256(keccak256(abi.encode(seed, j, "t")));
            uint16 pos = uint16(r % 7);
            uint32 e = uint32((r >> 16) % P);
            terms = bytes.concat(terms, abi.encodePacked(pos, e));
            want = want.add(inv[pos].mulBase(e));
        }
        assertEq(EF5.unwrap(BasePolyEval.sparse(inv, terms)), EF5.unwrap(want));
    }

    function test_RejectsBlockSizes() public {
        EF5 y = _ef(3, 0);
        assertEq(h.powers(y, 64), 64);
        vm.expectRevert(BasePolyEval.InvalidBlockSize.selector);
        h.powers(y, 0);
        vm.expectRevert(BasePolyEval.InvalidBlockSize.selector);
        h.powers(y, (1 << 20) + 1);
    }

    function test_EvalWordsRejectsNonCanonicalAndOutOfRange() public {
        EF5 y = _ef(4, 0);
        uint256[] memory c = _coeffs(4, 20, false);
        h.evalWords(y, 4, c, 3, 17);
        vm.expectRevert(BasePolyEval.NonCanonicalCoefficient.selector);
        h.evalWords(y, 4, c, 4, 17);
        for (uint256 i = 0; i < 20; i += 7) {
            uint256[] memory bad = _coeffs(4, 20, false);
            bad[i] = P;
            vm.expectRevert(BasePolyEval.NonCanonicalCoefficient.selector);
            h.evalWords(y, 4, bad, 0, 20);
        }
    }

    /// @dev Coefficient bytes must be whole words (and at least one for Horner); an empty `horner` input used to
    ///      loop until out of gas.
    function test_RejectsMalformedCoefficientBytes() public {
        EF5 y = _ef(1, 0);
        vm.expectRevert(BasePolyEval.InvalidCoefficientBytes.selector);
        h.horner{gas: 1_000_000}(y, "");
        for (uint256 n = 1; n < 4; ++n) {
            vm.expectRevert(BasePolyEval.InvalidCoefficientBytes.selector);
            h.horner(y, new bytes(4 + n));
            vm.expectRevert(BasePolyEval.InvalidCoefficientBytes.selector);
            h.eval(y, 4, new bytes(4 + n));
        }
        vm.expectRevert(BasePolyEval.InvalidCoefficientBytes.selector);
        h.sparse(new EF5[](1), new bytes(7));
        // Well-formed inputs still evaluate; an empty `eval` or `sparse` is the zero polynomial.
        assertEq(EF5.unwrap(h.horner(y, hex"00000007")), 7);
        assertEq(EF5.unwrap(h.eval(y, 4, "")), 0);
        assertEq(EF5.unwrap(h.sparse(new EF5[](1), "")), 0);
    }
}
