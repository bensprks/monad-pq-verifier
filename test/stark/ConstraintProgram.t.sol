// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5, KoalaBear5} from "../../src/fields/KoalaBear5.sol";
import {UniStarkVerifier} from "../../src/stark/UniStarkVerifier.sol";
import {ConstraintProgram} from "../../src/stark/ConstraintProgram.sol";

/// @dev Runs a program on leaves supplied by the test; the trace rows are Montgomery little-endian calldata.
contract ConstraintProgramHarness {
    struct Leaves {
        EF5 alpha;
        EF5[3] flags;
        uint256[] publicValues;
        EF5[] periodic;
        EF5[] auxLocal;
        EF5[] auxNext;
        EF5[] challenges;
        EF5[] challengeValues;
    }

    /// @dev `rows` holds the local row, then the next row from byte `nextAt` (0: not opened).
    function run(bytes memory prog, uint256 width, bytes calldata rows, uint256 nextAt, Leaves memory l)
        external
        pure
        returns (EF5)
    {
        UniStarkVerifier.ConstraintInputs memory io;
        uint256 rowsAt;
        assembly ("memory-safe") {
            rowsAt := rows.offset
        }
        io.mainLocal = rowsAt;
        io.mainNext = nextAt == 0 ? 0 : rowsAt + nextAt;
        io.publicValues = l.publicValues;
        io.alpha = l.alpha;
        io.isFirstRow = l.flags[0];
        io.isLastRow = l.flags[1];
        io.isTransition = l.flags[2];
        io.auxLocal = l.auxLocal;
        io.auxNext = l.auxNext;
        io.challenges = l.challenges;
        io.challengeValues = l.challengeValues;
        return ConstraintProgram.run(prog, io, l.periodic, width);
    }
}

/// @notice Differential tests of every `ConstraintProgram` opcode against `KoalaBear5`, the lazy-reduction bounds
///         of `LIN` at its largest groups, and header validation. The encoder side is checked against the DAG
///         fold in `monad_pq_prover::codegen::program`, and whole programs by the generated program verifiers'
///         acceptance and mutation tests.
contract ConstraintProgramTest is Test {
    using KoalaBear5 for EF5;

    uint256 private constant P = 0x7f000001;
    uint16 private constant FOLD = 0xffff;
    uint16 private constant NONE = 0xffff;

    ConstraintProgramHarness private h;

    // Leaf registers of `_leaves` (width 2, next row opened, 2 public values, 1 periodic, aux width 1,
    // 1 challenge, 1 challenge value): 0..2 flags, 3..4 local, 5..6 next, 7..8 public, 9 periodic,
    // 10 aux local, 11 aux next, 12 challenge, 13 challenge value; temporaries from 14.
    uint16 private constant T = 14;

    function setUp() public {
        h = new ConstraintProgramHarness();
    }

    /// @dev Runs `prog` with the local and next rows laid out as `UniStarkVerifier` does, one after the other.
    function _run(bytes memory prog, bytes memory local, bytes memory next, ConstraintProgramHarness.Leaves memory l)
        private
        view
        returns (EF5)
    {
        return h.run(prog, local.length / 20, bytes.concat(local, next), next.length == 0 ? 0 : local.length, l);
    }

    // ---------------------------------------------------------------- inputs

    function _ef(uint256 seed, uint256 i) private pure returns (EF5) {
        uint256 r = uint256(keccak256(abi.encode(seed, i)));
        return KoalaBear5.pack(r % P, (r >> 48) % P, (r >> 96) % P, (r >> 144) % P, (r >> 192) % P);
    }

    function _base(uint256 seed, uint256 i) private pure returns (uint256) {
        return uint256(keccak256(abi.encode(seed, i, "base"))) % P;
    }

    /// @dev 20 Montgomery little-endian bytes of canonical `v` (`m = v * 2^32 mod P`).
    function _mont(EF5 v) private pure returns (bytes memory b) {
        uint256 x = EF5.unwrap(v);
        for (uint256 i = 0; i < 5; ++i) {
            uint256 m = mulmod((x >> (48 * i)) & 0xffffffffffff, 1 << 32, P);
            b = bytes.concat(b, bytes4(_bswap32(uint32(m))));
        }
    }

    function _bswap32(uint32 x) private pure returns (uint32) {
        return (x >> 24) | ((x >> 8) & 0xff00) | ((x << 8) & 0xff0000) | (x << 24);
    }

    function _leaves(uint256 seed)
        private
        pure
        returns (ConstraintProgramHarness.Leaves memory l, bytes memory local, bytes memory next, EF5[14] memory reg)
    {
        l.alpha = _ef(seed, 100);
        for (uint256 i = 0; i < 3; ++i) {
            l.flags[i] = _ef(seed, i);
            reg[i] = l.flags[i];
        }
        for (uint256 i = 0; i < 2; ++i) {
            reg[3 + i] = _ef(seed, 3 + i);
            reg[5 + i] = _ef(seed, 5 + i);
            local = bytes.concat(local, _mont(reg[3 + i]));
            next = bytes.concat(next, _mont(reg[5 + i]));
        }
        l.publicValues = new uint256[](2);
        for (uint256 i = 0; i < 2; ++i) {
            l.publicValues[i] = _base(seed, 7 + i);
            reg[7 + i] = EF5.wrap(l.publicValues[i]);
        }
        l.periodic = new EF5[](1);
        l.auxLocal = new EF5[](1);
        l.auxNext = new EF5[](1);
        l.challenges = new EF5[](1);
        l.challengeValues = new EF5[](1);
        l.periodic[0] = reg[9] = _ef(seed, 9);
        l.auxLocal[0] = reg[10] = _ef(seed, 10);
        l.auxNext[0] = reg[11] = _ef(seed, 11);
        l.challenges[0] = reg[12] = _ef(seed, 12);
        l.challengeValues[0] = reg[13] = _ef(seed, 13);
    }

    // ---------------------------------------------------------------- encoding

    function _header(uint16 slots) private pure returns (bytes memory) {
        return bytes.concat(
            abi.encodePacked(uint8(2), uint16(2), uint16(2), uint16(2), uint16(1), uint16(1), uint16(1)),
            abi.encodePacked(uint16(1), slots)
        );
    }

    function _mul(uint16 dst, uint16 a, uint16 b) private pure returns (bytes memory) {
        return abi.encodePacked(uint8(1), dst, a, b);
    }

    function _mulBase(uint16 dst, uint16 a, uint16 b) private pure returns (bytes memory) {
        return abi.encodePacked(uint8(2), dst, a, b);
    }

    function _mov(uint16 dst, uint16 a) private pure returns (bytes memory) {
        return abi.encodePacked(uint8(5), dst, a);
    }

    function _extConst(uint16 dst, EF5 c) private pure returns (bytes memory) {
        uint256 x = EF5.unwrap(c);
        return bytes.concat(
            abi.encodePacked(uint8(4), dst, uint32(x), uint32(x >> 48), uint32(x >> 96)),
            abi.encodePacked(uint32(x >> 144), uint32(x >> 192))
        );
    }

    /// @dev One `LIN` group layout, kept in memory to stay below the stack limit.
    struct Lin {
        uint16 dst;
        uint16 mult;
        uint32 c;
        uint16[] plus;
        uint16[] minus;
        uint32[] scaledC;
        uint16[] scaledX;
        uint16[2][] prodPlus;
        uint16[2][] prodMinus;
        uint32[] prodC;
        uint16[2][] prodScaled;
    }

    function _lin(Lin memory l) private pure returns (bytes memory b) {
        b = abi.encodePacked(uint8(3), l.dst, l.mult, uint8(l.plus.length), uint8(l.minus.length));
        b = bytes.concat(b, abi.encodePacked(uint8(l.scaledX.length), uint8(l.prodPlus.length)));
        b = bytes.concat(b, abi.encodePacked(uint8(l.prodMinus.length), uint8(l.prodScaled.length), l.c));
        for (uint256 i = 0; i < l.plus.length; ++i) {
            b = bytes.concat(b, abi.encodePacked(l.plus[i]));
        }
        for (uint256 i = 0; i < l.minus.length; ++i) {
            b = bytes.concat(b, abi.encodePacked(l.minus[i]));
        }
        for (uint256 i = 0; i < l.scaledX.length; ++i) {
            b = bytes.concat(b, abi.encodePacked(l.scaledC[i], l.scaledX[i]));
        }
        for (uint256 i = 0; i < l.prodPlus.length; ++i) {
            b = bytes.concat(b, abi.encodePacked(l.prodPlus[i][0], l.prodPlus[i][1]));
        }
        for (uint256 i = 0; i < l.prodMinus.length; ++i) {
            b = bytes.concat(b, abi.encodePacked(l.prodMinus[i][0], l.prodMinus[i][1]));
        }
        for (uint256 i = 0; i < l.prodScaled.length; ++i) {
            b = bytes.concat(b, abi.encodePacked(l.prodC[i], l.prodScaled[i][0], l.prodScaled[i][1]));
        }
    }

    /// @dev `KoalaBear5` evaluation of `l` over the registers `reg`.
    function _linRef(Lin memory l, EF5[] memory reg) private pure returns (EF5 r) {
        r = EF5.wrap(l.c);
        for (uint256 i = 0; i < l.plus.length; ++i) {
            r = r.add(reg[l.plus[i]]);
        }
        for (uint256 i = 0; i < l.minus.length; ++i) {
            r = r.sub(reg[l.minus[i]]);
        }
        for (uint256 i = 0; i < l.scaledX.length; ++i) {
            r = r.add(reg[l.scaledX[i]].mulBase(l.scaledC[i]));
        }
        for (uint256 i = 0; i < l.prodPlus.length; ++i) {
            r = r.add(reg[l.prodPlus[i][0]].mul(reg[l.prodPlus[i][1]]));
        }
        for (uint256 i = 0; i < l.prodMinus.length; ++i) {
            r = r.sub(reg[l.prodMinus[i][0]].mul(reg[l.prodMinus[i][1]]));
        }
        for (uint256 i = 0; i < l.prodScaled.length; ++i) {
            r = r.add(reg[l.prodScaled[i][0]].mul(reg[l.prodScaled[i][1]]).mulBase(l.prodC[i]));
        }
        if (l.mult != NONE) r = reg[l.mult].mul(r);
    }

    function _newLin(uint256 n1, uint256 n2, uint256 n3, uint256 n4, uint256 n5, uint256 n6)
        private
        pure
        returns (Lin memory l)
    {
        l.plus = new uint16[](n1);
        l.minus = new uint16[](n2);
        l.scaledC = new uint32[](n3);
        l.scaledX = new uint16[](n3);
        l.prodPlus = new uint16[2][](n4);
        l.prodMinus = new uint16[2][](n5);
        l.prodC = new uint32[](n6);
        l.prodScaled = new uint16[2][](n6);
    }

    function _copy(EF5[14] memory leaves, uint256 extra) private pure returns (EF5[] memory reg) {
        reg = new EF5[](14 + extra);
        for (uint256 i = 0; i < 14; ++i) {
            reg[i] = leaves[i];
        }
    }

    // ---------------------------------------------------------------- opcodes

    /// @notice Every opcode and every leaf class, folded in order: `acc = ((v0 alpha + v1) alpha + ..)`.
    function testFuzz_OpcodesMatchKoalaBear5(uint256 seed) public view {
        (ConstraintProgramHarness.Leaves memory l, bytes memory local, bytes memory next, EF5[14] memory leaves) =
            _leaves(seed);
        EF5[] memory reg = _copy(leaves, 4);
        EF5 k = _ef(seed, 200);

        Lin memory lin = _newLin(2, 1, 2, 1, 1, 1);
        lin.dst = FOLD;
        lin.mult = 12;
        lin.c = uint32(_base(seed, 201));
        lin.plus[0] = 3;
        lin.plus[1] = 11;
        lin.minus[0] = 6;
        lin.scaledC[0] = uint32(_base(seed, 202));
        lin.scaledX[0] = 9;
        lin.scaledC[1] = uint32(P - 1);
        lin.scaledX[1] = 13;
        lin.prodPlus[0] = [uint16(T), 10];
        lin.prodMinus[0] = [uint16(0), 1];
        lin.prodC[0] = uint32(_base(seed, 203));
        lin.prodScaled[0] = [uint16(2), 8];

        bytes memory prog = bytes.concat(
            _header(T + 4),
            _mul(T, 3, 5),
            _mulBase(T + 1, 4, 7),
            _extConst(T + 2, k),
            _mov(FOLD, T),
            _mov(FOLD, T + 1),
            _mov(T + 3, T + 2)
        );
        prog = bytes.concat(prog, _mov(FOLD, T + 3), _mul(FOLD, T + 1, 9), _lin(lin), hex"00");

        reg[T] = reg[3].mul(reg[5]);
        reg[T + 1] = reg[4].mulBase(EF5.unwrap(reg[7]));
        reg[T + 2] = k;
        EF5[5] memory v = [reg[T], reg[T + 1], k, reg[T + 1].mul(reg[9]), _linRef(lin, reg)];
        EF5 want;
        for (uint256 i = 0; i < 5; ++i) {
            want = want.mul(l.alpha).add(v[i]);
        }
        assertEq(EF5.unwrap(_run(prog, local, next, l)), EF5.unwrap(want));
    }

    /// @notice `LIN` at its largest groups (255 each) over extreme and random registers stays exact: the lazy
    ///         lanes' bounds hold at 1020 unit and 510 scaled terms.
    function testFuzz_LinLargestGroupsAreExact(uint256 seed, bool extreme) public view {
        (ConstraintProgramHarness.Leaves memory l, bytes memory local, bytes memory next, EF5[14] memory leaves) =
            _leaves(seed);
        if (extreme) {
            EF5 top = KoalaBear5.pack(P - 1, P - 1, P - 1, P - 1, P - 1);
            l.periodic[0] = l.auxLocal[0] = l.auxNext[0] = l.challenges[0] = top;
            leaves[9] = leaves[10] = leaves[11] = leaves[12] = top;
        }
        EF5[] memory reg = _copy(leaves, 0);
        Lin memory lin = _newLin(255, 255, 255, 255, 255, 255);
        lin.dst = FOLD;
        lin.mult = NONE;
        lin.c = uint32(P - 1);
        for (uint256 i = 0; i < 255; ++i) {
            uint32 c = extreme ? uint32(P - 1) : uint32(_base(seed, 300 + i));
            uint16 x = uint16(9 + i % 5);
            lin.plus[i] = x;
            lin.minus[i] = uint16(3 + i % 11);
            lin.scaledC[i] = c;
            lin.scaledX[i] = x;
            lin.prodPlus[i] = [x, uint16(9 + (i + 1) % 4)];
            lin.prodMinus[i] = [uint16(i % 14), x];
            lin.prodC[i] = c;
            lin.prodScaled[i] = [x, x];
        }
        bytes memory prog = bytes.concat(_header(T), _lin(lin), hex"00");
        assertEq(EF5.unwrap(_run(prog, local, next, l)), EF5.unwrap(_linRef(lin, reg)));
    }

    /// @notice A stored `LIN` with a multiplier, read back by a later instruction.
    function testFuzz_StoredLinWithMultiplier(uint256 seed) public view {
        (ConstraintProgramHarness.Leaves memory l, bytes memory local, bytes memory next, EF5[14] memory leaves) =
            _leaves(seed);
        EF5[] memory reg = _copy(leaves, 1);
        Lin memory lin = _newLin(1, 0, 1, 1, 0, 0);
        lin.dst = T;
        lin.mult = 10;
        lin.plus[0] = 4;
        lin.scaledC[0] = 7;
        lin.scaledX[0] = 8;
        lin.prodPlus[0] = [uint16(9), 13];
        bytes memory prog = bytes.concat(_header(T + 1), _lin(lin), _mul(FOLD, T, 1), hex"00");
        assertEq(EF5.unwrap(_run(prog, local, next, l)), EF5.unwrap(_linRef(lin, reg).mul(reg[1])));
    }

    /// @notice Each `LIN` group on its own.
    function testFuzz_SingleGroupLins(uint256 seed) public view {
        (ConstraintProgramHarness.Leaves memory l, bytes memory local, bytes memory next, EF5[14] memory leaves) =
            _leaves(seed);
        EF5[] memory reg = _copy(leaves, 0);
        for (uint256 g = 0; g < 6; ++g) {
            Lin memory lin =
                _newLin(g == 0 ? 2 : 0, g == 1 ? 2 : 0, g == 2 ? 2 : 0, g == 3 ? 2 : 0, g == 4 ? 2 : 0, g == 5 ? 2 : 0);
            lin.dst = FOLD;
            lin.mult = NONE;
            lin.c = uint32(_base(seed, 400 + g));
            for (uint256 i = 0; i < 2; ++i) {
                uint16 x = uint16(3 + (seed >> (8 * i + 16 * g)) % 11);
                uint32 c = uint32(_base(seed, 410 + 2 * g + i));
                if (g == 0) lin.plus[i] = x;
                if (g == 1) lin.minus[i] = x;
                if (g == 2) (lin.scaledC[i], lin.scaledX[i]) = (c, x);
                if (g == 3) lin.prodPlus[i] = [x, uint16(12)];
                if (g == 4) lin.prodMinus[i] = [uint16(13), x];
                if (g == 5) (lin.prodC[i], lin.prodScaled[i]) = (c, [x, uint16(9)]);
            }
            bytes memory prog = bytes.concat(_header(T), _lin(lin), hex"00");
            assertEq(EF5.unwrap(_run(prog, local, next, l)), EF5.unwrap(_linRef(lin, reg)));
        }
    }

    // ---------------------------------------------------------------- header

    function _expectInvalid(
        bytes memory prog,
        ConstraintProgramHarness.Leaves memory l,
        bytes memory local,
        bytes memory next
    ) private {
        vm.expectRevert(ConstraintProgram.InvalidProgram.selector);
        _run(prog, local, next, l);
    }

    function test_RejectsMalformedHeaders() public {
        (ConstraintProgramHarness.Leaves memory l, bytes memory local, bytes memory next,) = _leaves(1);
        bytes memory body = bytes.concat(_mov(FOLD, 0), hex"00");
        bytes memory good = bytes.concat(_header(T), body);
        assertEq(EF5.unwrap(_run(good, local, next, l)), EF5.unwrap(l.flags[0]));

        // Version.
        bytes memory bad = bytes.concat(good);
        bad[0] = 0x01;
        _expectInvalid(bad, l, local, next);
        // Next-row width neither 0 nor the trace width.
        bad = bytes.concat(good);
        bad[4] = 0x01;
        _expectInvalid(bad, l, local, next);
        // Next row declared but not opened.
        _expectInvalid(good, l, local, "");
        // Counts that differ from the inputs: public values, periodic, aux, challenges, challenge values.
        for (uint256 pos = 6; pos <= 14; pos += 2) {
            bad = bytes.concat(good);
            bad[pos] = bytes1(uint8(bad[pos]) + 1);
            _expectInvalid(bad, l, local, next);
        }
        // Fewer registers than leaves.
        _expectInvalid(bytes.concat(_header(T - 1), body), l, local, next);
        // Header only.
        _expectInvalid(_header(T), l, local, next);
        // Unknown opcode.
        _expectInvalid(bytes.concat(_header(T), hex"06"), l, local, next);
        // Aux rows of different widths.
        l.auxNext = new EF5[](2);
        _expectInvalid(good, l, local, next);
    }

    /// @dev The header's trace width must be the verifier's, and the next row must follow the local row, so a
    ///      program cannot read other openings as trace columns.
    function test_RejectsTraceLayoutMismatches() public {
        (ConstraintProgramHarness.Leaves memory l, bytes memory local, bytes memory next,) = _leaves(1);
        bytes memory good = bytes.concat(_header(T), _mov(FOLD, 0), hex"00");
        bytes memory rows = bytes.concat(local, next);
        assertEq(EF5.unwrap(h.run(good, 2, rows, 40, l)), EF5.unwrap(l.flags[0]));
        // A verifier with narrower or wider rows than the program's.
        for (uint256 w = 0; w < 5; ++w) {
            if (w == 2) continue;
            vm.expectRevert(ConstraintProgram.InvalidProgram.selector);
            h.run(good, w, rows, 40, l);
        }
        // The next row anywhere but right after the local row.
        bytes memory gap = bytes.concat(local, new bytes(20), next);
        vm.expectRevert(ConstraintProgram.InvalidProgram.selector);
        h.run(good, 2, gap, 60, l);
        vm.expectRevert(ConstraintProgram.InvalidProgram.selector);
        h.run(good, 2, rows, 20, l);
    }
}
