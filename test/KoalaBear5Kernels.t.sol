// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {EF5, KoalaBear5} from "../src/fields/KoalaBear5.sol";
import {KoalaBear5Ref} from "./reference/KoalaBear5Ref.sol";

/// @notice Calldata entry points for the `KoalaBear5` kernels that read calldata directly.
contract KernelHarness {
    function checkLE(bytes calldata data) external pure {
        uint256 off;
        assembly ("memory-safe") {
            off := data.offset
        }
        KoalaBear5.checkCalldataFieldsLE(off, data.length);
    }

    function checkLEPrefix(bytes calldata data, uint256 len) external pure {
        uint256 off;
        assembly ("memory-safe") {
            off := data.offset
        }
        KoalaBear5.checkCalldataFieldsLE(off, len);
    }

    function batchInvBaseCall(uint256[] memory v) external pure returns (uint256[] memory) {
        KoalaBear5.batchInvBase(v);
        return v;
    }

    function checkLERef(bytes calldata data) external pure {
        uint256 off;
        assembly ("memory-safe") {
            off := data.offset
        }
        KoalaBear5Ref.checkCalldataFieldsLE(off, data.length);
    }

    /// @dev `sum_i a_i * v_i` for the 4-byte little-endian scalars `v_i` in `data`.
    function dotWide(bytes calldata data, EF5[] calldata a) external pure returns (EF5) {
        uint256 wide = _wide(a);
        uint256 off;
        assembly ("memory-safe") {
            off := data.offset
        }
        return KoalaBear5.dotWideCalldataLE(wide, off, a.length);
    }

    function horner(bytes calldata data, EF5 a, EF5 acc, uint256 n) external pure returns (EF5) {
        uint256 mat;
        assembly ("memory-safe") {
            mat := mload(0x40)
            mstore(0x40, add(mat, 0x140))
        }
        KoalaBear5.storeMat(mat, a);
        uint256 off;
        assembly ("memory-safe") {
            off := data.offset
        }
        return KoalaBear5.hornerMatCalldataLE(mat, off, n, acc);
    }

    /// @dev `storeWideCalldataLE` followed by `fromWide` on every element.
    function wideRoundTrip(bytes calldata data, uint256 n) external pure returns (EF5[] memory out) {
        uint256 wide;
        assembly ("memory-safe") {
            wide := mload(0x40)
            mstore(0x40, add(wide, shl(6, n)))
        }
        uint256 off;
        assembly ("memory-safe") {
            off := data.offset
        }
        KoalaBear5.storeWideCalldataLE(wide, off, n);
        out = new EF5[](n);
        for (uint256 i = 0; i < n; ++i) {
            uint256 w0;
            uint256 w1;
            assembly ("memory-safe") {
                w0 := mload(add(wide, shl(6, i)))
                w1 := mload(add(add(wide, shl(6, i)), 0x20))
            }
            out[i] = KoalaBear5.fromWide(w0, w1);
        }
    }

    function readMontLE(bytes calldata data, uint256 i) external pure returns (EF5) {
        uint256 off;
        assembly ("memory-safe") {
            off := data.offset
        }
        return KoalaBear5.readMontLE(off + 20 * i);
    }

    function loadMontLE(bytes calldata data, uint256 i) external pure returns (EF5) {
        uint256 off;
        assembly ("memory-safe") {
            off := data.offset
        }
        return KoalaBear5.loadCalldataMontLE(off + 20 * i);
    }

    function _wide(EF5[] calldata a) private pure returns (uint256 wide) {
        uint256 n = a.length;
        assembly ("memory-safe") {
            wide := mload(0x40)
            mstore(0x40, add(wide, shl(6, n)))
        }
        for (uint256 i = 0; i < n; ++i) {
            KoalaBear5.storeWide(wide + 64 * i, a[i]);
        }
    }
}

/// @title KoalaBear5KernelsTest
/// @notice Fuzz tests of the lazy-reduction kernels against plain `KoalaBear5` arithmetic, including
///         all-`(P - 1)` inputs at the documented size bounds, and of the little-endian canonical check
///         against the pre-optimization implementation.
contract KoalaBear5KernelsTest is Test {
    using KoalaBear5 for EF5;

    uint256 private constant P = KoalaBear5.P;
    EF5 private constant X = EF5.wrap(uint256(1) << 48);
    EF5 private constant MAX =
        EF5.wrap(uint256(P - 1) | ((P - 1) << 48) | ((P - 1) << 96) | ((P - 1) << 144) | ((P - 1) << 192));

    KernelHarness private h;

    function setUp() public {
        h = new KernelHarness();
    }

    function _ef(uint256[5] memory c) private pure returns (EF5) {
        return KoalaBear5.pack(c[0] % P, c[1] % P, c[2] % P, c[3] % P, c[4] % P);
    }

    function _ef(uint256 seed) private pure returns (EF5) {
        uint256[5] memory c;
        for (uint256 i = 0; i < 5; ++i) {
            c[i] = uint256(keccak256(abi.encode(seed, i))) % P;
        }
        return _ef(c);
    }

    /// @dev 20 little-endian bytes of the raw lanes of `a` (no Montgomery conversion).
    function _le(EF5 a) private pure returns (bytes memory b) {
        b = new bytes(20);
        for (uint256 k = 0; k < 5; ++k) {
            uint256 v = (EF5.unwrap(a) >> (48 * k)) & 0xffffffffffff;
            for (uint256 t = 0; t < 4; ++t) {
                b[4 * k + t] = bytes1(uint8(v >> (8 * t)));
            }
        }
    }

    function _scalarLE(uint32 v) private pure returns (bytes memory b) {
        b = new bytes(4);
        for (uint256 t = 0; t < 4; ++t) {
            b[t] = bytes1(uint8(v >> (8 * t)));
        }
    }

    function testFuzz_MulX(uint256[5] memory a) public pure {
        EF5 x = _ef(a);
        assertEq(EF5.unwrap(x.mulX()), EF5.unwrap(x.mul(X)));
    }

    function testFuzz_MulMatMatchesMul(uint256[5] memory a, uint256[5] memory b) public pure {
        EF5 x = _ef(a);
        EF5 y = _ef(b);
        uint256 mat;
        assembly ("memory-safe") {
            mat := mload(0x40)
            mstore(0x40, add(mat, 0x140))
        }
        KoalaBear5.storeMat(mat, x);
        assertEq(EF5.unwrap(KoalaBear5.mulMat(mat, y)), EF5.unwrap(x.mul(y)));
        // Edge: all lanes P - 1.
        KoalaBear5.storeMat(mat, MAX);
        assertEq(EF5.unwrap(KoalaBear5.mulMat(mat, MAX)), EF5.unwrap(MAX.mul(MAX)));
    }

    /// @notice `mulMat` accepts unreduced lanes `< 2^48` (as documented).
    function testFuzz_MulMatUnreducedLanes(uint256[5] memory a, uint256[5] memory b) public pure {
        EF5 x = _ef(a);
        uint256 raw;
        uint256 red;
        for (uint256 k = 0; k < 5; ++k) {
            uint256 v = b[k] & 0xffffffffffff;
            raw |= v << (48 * k);
            red |= (v % P) << (48 * k);
        }
        uint256 mat;
        assembly ("memory-safe") {
            mat := mload(0x40)
            mstore(0x40, add(mat, 0x140))
        }
        KoalaBear5.storeMat(mat, MAX);
        assertEq(EF5.unwrap(KoalaBear5.mulMat(mat, EF5.wrap(raw))), EF5.unwrap(MAX.mul(EF5.wrap(red))));
        KoalaBear5.storeMat(mat, x);
        assertEq(EF5.unwrap(KoalaBear5.mulMat(mat, EF5.wrap(raw))), EF5.unwrap(x.mul(EF5.wrap(red))));
    }

    function testFuzz_StorePowersWide(uint256[5] memory a, uint256 n) public pure {
        n = bound(n, 0, 40);
        EF5 x = _ef(a);
        uint256 mat;
        uint256 wide;
        assembly ("memory-safe") {
            mat := mload(0x40)
            wide := add(mat, 0x140)
            mstore(0x40, add(wide, shl(6, n)))
        }
        KoalaBear5.storeMat(mat, x);
        EF5 last = KoalaBear5.storePowersWide(mat, wide, n);
        EF5 cur = KoalaBear5.ONE;
        for (uint256 i = 0; i < n; ++i) {
            uint256 w0;
            uint256 w1;
            assembly ("memory-safe") {
                w0 := mload(add(wide, shl(6, i)))
                w1 := mload(add(add(wide, shl(6, i)), 0x20))
            }
            assertEq(EF5.unwrap(KoalaBear5.fromWide(w0, w1)), EF5.unwrap(cur));
            cur = cur.mul(x);
        }
        assertEq(EF5.unwrap(last), EF5.unwrap(cur));
    }

    function testFuzz_HornerMatMatchesNaive(uint256 seed, uint256 n) public view {
        seed = bound(seed, 0, type(uint128).max);
        n = bound(n, 0, 40);
        EF5 a = _ef(seed);
        EF5 acc0 = _ef(seed ^ 1);
        bytes memory data;
        EF5 expected = acc0;
        EF5 apow = KoalaBear5.ONE;
        for (uint256 i = 0; i < n; ++i) {
            apow = apow.mul(a);
        }
        expected = expected.mul(apow); // acc * a^n
        apow = KoalaBear5.ONE;
        for (uint256 i = 0; i < n; ++i) {
            EF5 v = seed % 3 == 0 ? MAX : _ef(seed + 2 + i);
            data = bytes.concat(data, _le(v));
            expected = expected.add(v.mul(apow));
            apow = apow.mul(a);
        }
        assertEq(EF5.unwrap(h.horner(data, a, acc0, n)), EF5.unwrap(expected));
    }

    function testFuzz_DotWideMatchesNaive(uint256 seed, uint256 n, bool extreme) public view {
        seed = bound(seed, 0, type(uint128).max);
        n = bound(n, 0, 70);
        EF5[] memory a = new EF5[](n);
        bytes memory data;
        EF5 expected = KoalaBear5.ZERO;
        for (uint256 i = 0; i < n; ++i) {
            a[i] = extreme ? MAX : _ef(seed + i);
            uint32 v = extreme ? type(uint32).max : uint32(uint256(keccak256(abi.encode(seed, i, "v"))));
            data = bytes.concat(data, _scalarLE(v));
            expected = expected.add(a[i].mulBase(uint256(v) % P));
        }
        assertEq(EF5.unwrap(h.dotWide(data, a)), EF5.unwrap(expected));
    }

    function testFuzz_EvalWideAtBaseMatchesHorner(uint256 seed, uint256 n, uint256 x, bool extreme) public pure {
        seed = bound(seed, 0, type(uint128).max);
        n = bound(n, 0, 40);
        x = extreme ? P - 1 : x % P;
        uint256 wide;
        assembly ("memory-safe") {
            wide := mload(0x40)
            mstore(0x40, add(wide, shl(6, n)))
        }
        EF5 expected = KoalaBear5.ZERO;
        uint256 xp = 1;
        for (uint256 i = 0; i < n; ++i) {
            EF5 c = extreme ? MAX : _ef(seed + i);
            KoalaBear5.storeWide(wide + 64 * i, c);
            expected = expected.add(c.mulBase(xp));
            xp = mulmod(xp, x, P);
        }
        assertEq(EF5.unwrap(KoalaBear5.evalWideAtBase(wide, n, x)), EF5.unwrap(expected));
    }

    function testFuzz_WideRoundTripAndReadMontLE(uint256 seed, uint256 n) public view {
        seed = bound(seed, 0, type(uint128).max);
        n = bound(n, 1, 12);
        bytes memory data;
        EF5[] memory vals = new EF5[](n);
        for (uint256 i = 0; i < n; ++i) {
            vals[i] = seed % 2 == 0 ? _ef(seed + i) : MAX;
            data = bytes.concat(data, _le(vals[i]));
        }
        EF5[] memory back = h.wideRoundTrip(data, n);
        for (uint256 i = 0; i < n; ++i) {
            assertEq(EF5.unwrap(back[i]), EF5.unwrap(vals[i]));
            assertEq(EF5.unwrap(h.readMontLE(data, i)), EF5.unwrap(vals[i]));
            // readMontLE keeps the raw Montgomery word: raw = R * canonical.
            assertEq(EF5.unwrap(h.loadMontLE(data, i).mulBase(KoalaBear5.R)), EF5.unwrap(vals[i]));
        }
    }

    function testFuzz_MemMontLERoundTrip(uint256[5] memory a) public pure {
        EF5 x = _ef(a);
        uint256 ptr;
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, 0x40))
        }
        KoalaBear5.writeMemMontLE(ptr, x);
        assertEq(EF5.unwrap(KoalaBear5.readMemMontLE(ptr)), EF5.unwrap(x));
        bytes memory b = _le(x);
        for (uint256 i = 0; i < 20; ++i) {
            uint8 got;
            assembly ("memory-safe") {
                got := byte(0, mload(add(ptr, i)))
            }
            assertEq(got, uint8(b[i]));
        }
    }

    function testFuzz_FromWide(uint256 w0, uint256 w1) public pure {
        w0 &= (uint256(1) << 255) - 1;
        uint256 m85 = (uint256(1) << 85) - 1;
        uint256 m128 = (uint256(1) << 128) - 1;
        EF5 expected =
            KoalaBear5.pack((w0 & m85) % P, ((w0 >> 85) & m85) % P, (w0 >> 170) % P, (w1 & m128) % P, (w1 >> 128) % P);
        assertEq(EF5.unwrap(KoalaBear5.fromWide(w0, w1)), EF5.unwrap(expected));
    }

    function testFuzz_LinearInverseCoeffs(uint256[5] memory zc, uint256 x, bool baseZ) public pure {
        EF5 z = _ef(zc);
        if (baseZ) z = EF5.wrap(EF5.unwrap(z) & 0xffffffffffff); // z in F_p
        x %= P;
        (EF5 q0, EF5 q1, EF5 q2, EF5 q3, uint256 d) = KoalaBear5.linearInverseCoeffs(z);
        uint256[5] memory dk;
        for (uint256 k = 0; k < 5; ++k) {
            dk[k] = (d >> (48 * k)) & 0xffffffffffff;
            assertLt(dk[k], P);
        }
        // D(x) = x^5 + sum d_k x^k and Q(x) = x^4 + q3 x^3 + ... + q0.
        uint256 dx = 1;
        for (uint256 k = 5; k > 0; --k) {
            dx = addmod(mulmod(dx, x, P), dk[k - 1], P);
        }
        EF5 qx = KoalaBear5.ONE;
        qx = qx.mulBase(x).add(q3);
        qx = qx.mulBase(x).add(q2);
        qx = qx.mulBase(x).add(q1);
        qx = qx.mulBase(x).add(q0);
        EF5 zmx = z.subBase(x);
        if (EF5.unwrap(zmx) == 0) {
            assertEq(dx, 0);
            return;
        }
        assertTrue(dx != 0);
        // 1 / (z - x) = -Q(x) / D(x)
        assertEq(EF5.unwrap(qx.neg().mulBase(KoalaBear5.invBase(dx))), EF5.unwrap(zmx.inv()));
    }

    function testFuzz_BatchInvBase(uint256 seed, uint256 n) public pure {
        n = bound(n, 1, 20);
        uint256[] memory v = new uint256[](n);
        uint256[] memory w = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            v[i] = 1 + uint256(keccak256(abi.encode(seed, i))) % (P - 1);
            w[i] = v[i];
        }
        KoalaBear5.batchInvBase(v);
        for (uint256 i = 0; i < n; ++i) {
            assertEq(v[i], KoalaBear5.invBase(w[i]));
        }
    }

    function testFuzz_ReverseBits(uint256 x, uint256 bits) public pure {
        bits = bound(bits, 1, 32);
        x &= (uint256(1) << bits) - 1;
        uint256 expected = 0;
        for (uint256 i = 0; i < bits; ++i) {
            expected |= ((x >> i) & 1) << (bits - 1 - i);
        }
        assertEq(KoalaBear5.reverseBits(x, bits), expected);
    }

    /// @notice The rotate-based little-endian check accepts exactly what the pre-optimization byte-swap
    ///         check accepts, for every length (including non-multiples of 4 and partial tail words).
    function testFuzz_CheckCalldataFieldsLEMatchesReference(uint256 seed, uint256 len, uint256 hot) public view {
        len = bound(len, 0, 200);
        bytes memory data = new bytes(len);
        bool canonical = true;
        for (uint256 i = 0; i + 4 <= len; i += 4) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            uint32 v;
            uint256 mode = (r >> 200) % 6;
            if (mode == 0) v = uint32(P - 1);
            else if (mode == 1) v = uint32(P);
            else if (mode == 2) v = uint32(P + (r % 16));
            else if (mode == 3) v = uint32(r);
            else v = uint32(r % P);
            if (i / 4 == hot % (len / 4 + 1)) v = uint32(P - 1 + (r & 1));
            if (v >= P) canonical = false;
            for (uint256 t = 0; t < 4; ++t) {
                data[i + t] = bytes1(uint8(v >> (8 * t)));
            }
        }
        if (len % 4 != 0) canonical = false;
        (bool okNew,) = address(h).staticcall(abi.encodeCall(KernelHarness.checkLE, (data)));
        (bool okRef,) = address(h).staticcall(abi.encodeCall(KernelHarness.checkLERef, (data)));
        assertEq(okNew, okRef);
        assertEq(okNew, canonical);
    }

    /// @notice Explicitly tests `x == z` (including `z = x = 0`), where `D(x)` must vanish.
    function test_LinearInverseCoeffs_ZeroDenominator() public pure {
        uint256[3] memory xs = [uint256(0), uint256(1), P - 1];
        for (uint256 i = 0; i < xs.length; ++i) {
            uint256 x = xs[i];
            (,,,, uint256 d) = KoalaBear5.linearInverseCoeffs(EF5.wrap(x));
            uint256 dx = 1;
            for (uint256 k = 5; k > 0; --k) {
                dx = addmod(mulmod(dx, x, P), (d >> (48 * (k - 1))) & 0xffffffffffff, P);
            }
            assertEq(dx, 0);
        }
    }

    /// @notice Tests `batchInvBase` with `n == 0` and verifies `0` / `P` revert with `DivisionByZero`.
    function test_BatchInvBase_EdgeCases() public {
        uint256[] memory empty = h.batchInvBaseCall(new uint256[](0));
        assertEq(empty.length, 0);

        uint256[] memory withZero = new uint256[](3);
        withZero[0] = 5;
        withZero[1] = 0;
        withZero[2] = 7;
        vm.expectRevert(KoalaBear5.DivisionByZero.selector);
        h.batchInvBaseCall(withZero);

        withZero[1] = P;
        vm.expectRevert(KoalaBear5.DivisionByZero.selector);
        h.batchInvBaseCall(withZero);
    }

    /// @notice Tests tail-masking in `checkCalldataFieldsLE` when non-canonical `0xff` sentinel bytes
    ///         immediately follow the checked slice in calldata (unlike standalone ABI-padded `bytes`).
    function test_CheckCalldataFieldsLE_NonZeroTrailingBytes() public {
        bytes memory sentinels = new bytes(32);
        for (uint256 i = 0; i < 32; ++i) {
            sentinels[i] = 0xff;
        }
        // Lengths 0..68 in steps of 4: canonical prefix followed by 0xff sentinels must pass.
        for (uint256 len = 0; len <= 68; len += 4) {
            bytes memory prefix = new bytes(len);
            for (uint256 i = 0; i < len; i += 4) {
                // Encode P - 1 = 0x7f000000 in little-endian: 00 00 00 7f
                prefix[i + 3] = 0x7f;
            }
            bytes memory payload = bytes.concat(prefix, sentinels);
            h.checkLEPrefix(payload, len);

            // Flip last checked 4-byte lane to P = 0x7f000001 (LE: 01 00 00 7f): must revert.
            if (len >= 4) {
                payload[len - 4] = 0x01;
                vm.expectRevert(KoalaBear5.NonCanonicalFieldElement.selector);
                h.checkLEPrefix(payload, len);
            }
        }
    }
}
