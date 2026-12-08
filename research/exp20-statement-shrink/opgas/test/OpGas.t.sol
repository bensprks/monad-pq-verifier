// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EF5, KoalaBear5} from "repo/fields/KoalaBear5.sol";

contract OpGasTest {
    using KoalaBear5 for EF5;

    event log_named_uint(string key, uint256 val);

    uint256 constant N = 256;

    function _seed(uint256 s) internal pure returns (EF5) {
        uint256 p = KoalaBear5.P;
        uint256 x = uint256(keccak256(abi.encode(s)));
        return EF5.wrap((x % p) | ((x >> 40) % p) << 48 | ((x >> 80) % p) << 96 | ((x >> 120) % p) << 144 | ((x >> 160) % p) << 192);
    }

    function test_ops() public {
        EF5 a = _seed(1);
        EF5 b = _seed(2);
        uint256 s = 12345;
        uint256 g0;
        uint256 g1;
        EF5 acc = a;
        // empty loop baseline
        g0 = gasleft();
        for (uint256 i = 0; i < N; ++i) {
            acc = EF5.wrap(EF5.unwrap(acc) ^ i);
        }
        g1 = gasleft();
        uint256 base = g0 - g1;
        emit log_named_uint("loop_base_per_iter", base / N);

        acc = a;
        g0 = gasleft();
        for (uint256 i = 0; i < N; ++i) {
            acc = acc.mul(b);
        }
        g1 = gasleft();
        emit log_named_uint("mul", (g0 - g1 - base) / N);

        g0 = gasleft();
        for (uint256 i = 0; i < N; ++i) {
            acc = acc.add(b);
        }
        g1 = gasleft();
        emit log_named_uint("add", (g0 - g1 - base) / N);

        g0 = gasleft();
        for (uint256 i = 0; i < N; ++i) {
            acc = acc.sub(b);
        }
        g1 = gasleft();
        emit log_named_uint("sub", (g0 - g1 - base) / N);

        g0 = gasleft();
        for (uint256 i = 0; i < N; ++i) {
            acc = acc.mulBase(s);
        }
        g1 = gasleft();
        emit log_named_uint("mulBase", (g0 - g1 - base) / N);

        g0 = gasleft();
        for (uint256 i = 0; i < N; ++i) {
            acc = acc.mul(acc);
        }
        g1 = gasleft();
        emit log_named_uint("square_via_mul", (g0 - g1 - base) / N);

        g0 = gasleft();
        for (uint256 i = 0; i < 8; ++i) {
            acc = acc.add(b).inv();
        }
        g1 = gasleft();
        emit log_named_uint("inv", (g0 - g1) / 8);
        emit log_named_uint("sink", EF5.unwrap(acc) & 1);
    }
}
