// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {EF5, KoalaBear5} from "../../src/fields/KoalaBear5.sol";
import {KeccakSponge} from "../../src/crypto/KeccakSponge.sol";

/// @notice Verifier kernels a GKR-Keccak verifier over KoalaBear^5 would run, built on this repo's
///         `KoalaBear5` and `KeccakSponge`. Each returns a value derived from all its work so the
///         optimizer cannot drop it. Measured per operation in `GkrKernelsTest`.
contract GkrKernels {
    uint256 private constant P = KoalaBear5.P;

    function mulChain(EF5 a, EF5 b, uint256 n) external pure returns (EF5 r) {
        r = a;
        for (uint256 i; i < n; ++i) {
            r = KoalaBear5.mul(r, b);
        }
    }

    function mulBaseChain(EF5 a, uint256 s, uint256 n) external pure returns (EF5 r) {
        r = a;
        for (uint256 i; i < n; ++i) {
            r = KoalaBear5.mulBase(r, s);
        }
    }

    function addChain(EF5 a, EF5 b, uint256 n) external pure returns (EF5 r) {
        r = a;
        for (uint256 i; i < n; ++i) {
            r = KoalaBear5.add(r, b);
        }
    }

    /// @notice `rounds` sumcheck rounds of degree `d`. Each round sends `d` KoalaBear^5 coefficients
    ///         `c0, c2, ..., cd` (20 bytes each, Plonky3 little-endian Montgomery); the verifier
    ///         derives `c1` from `g(0) + g(1) = claim`, observes the round, samples `r` and sets
    ///         `claim = g(r)` by Horner. Returns the final claim (no revert: kernels are measured on
    ///         arbitrary canonical data).
    function sumcheck(bytes calldata proof, uint256 rounds, uint256 d, EF5 claim) external pure returns (EF5) {
        uint256 off;
        assembly ("memory-safe") {
            off := proof.offset
        }
        KeccakSponge.State memory sponge = KeccakSponge.init(bytes32(0), 32 + 20 * d + 32);
        EF5[] memory c = new EF5[](d + 1);
        for (uint256 k; k < rounds; ++k) {
            KeccakSponge.observeCalldata(sponge, off, 20 * d);
            c[0] = KoalaBear5.loadCalldataMontLE(off);
            EF5 rest = c[0];
            for (uint256 i = 2; i <= d; ++i) {
                c[i] = KoalaBear5.loadCalldataMontLE(off + 20 * (i - 1));
                rest = KoalaBear5.add(rest, c[i]);
            }
            c[1] = KoalaBear5.sub(claim, KoalaBear5.add(rest, c[0]));
            off += 20 * d;
            EF5 r = KeccakSponge.sampleEF5(sponge);
            EF5 acc = c[d];
            for (uint256 i = d; i > 0; --i) {
                acc = KoalaBear5.add(KoalaBear5.mul(acc, r), c[i - 1]);
            }
            claim = acc;
        }
        return claim;
    }

    /// @notice Builds `eq(r, .)` over `k` variables (`2^k - 1` multiplications) and returns its sum.
    function eqTable(EF5[] calldata r) external pure returns (EF5 s) {
        uint256 k = r.length;
        EF5[] memory t = new EF5[](1 << k);
        t[0] = KoalaBear5.ONE;
        for (uint256 i; i < k; ++i) {
            uint256 h = 1 << i;
            EF5 ri = r[i];
            for (uint256 j; j < h; ++j) {
                EF5 x = KoalaBear5.mul(t[j], ri);
                t[j + h] = x;
                t[j] = KoalaBear5.sub(t[j], x);
            }
        }
        for (uint256 j; j < (1 << k); ++j) {
            s = KoalaBear5.add(s, t[j]);
        }
    }

    /// @notice All 64 cyclic cross-correlation lags of two KoalaBear^5 vectors of length 64:
    ///         three radix-2 NTTs over F_p (base-field twiddles) and 64 pointwise products.
    function correlate64(EF5[] calldata a, EF5[] calldata b, uint256 w64) external pure returns (EF5 s) {
        uint256[] memory tw = _twiddles(w64);
        EF5[] memory fa = new EF5[](64);
        EF5[] memory fb = new EF5[](64);
        for (uint256 i; i < 64; ++i) {
            fa[i] = a[i];
            fb[(64 - i) & 63] = b[i];
        }
        _ntt(fa, tw);
        _ntt(fb, tw);
        for (uint256 i; i < 64; ++i) {
            fa[i] = KoalaBear5.mul(fa[i], fb[i]);
        }
        _ntt(fa, tw);
        for (uint256 i; i < 64; ++i) {
            s = KoalaBear5.add(s, fa[i]);
        }
    }

    /// @notice One 64-point NTT, for its share of `correlate64`.
    function ntt64(EF5[] calldata a, uint256 w64) external pure returns (EF5 s) {
        uint256[] memory tw = _twiddles(w64);
        EF5[] memory fa = new EF5[](64);
        for (uint256 i; i < 64; ++i) {
            fa[i] = a[i];
        }
        _ntt(fa, tw);
        s = fa[1];
    }

    function _twiddles(uint256 w64) private pure returns (uint256[] memory tw) {
        tw = new uint256[](32);
        uint256 x = 1;
        for (uint256 i; i < 32; ++i) {
            tw[i] = x;
            x = mulmod(x, w64, P);
        }
    }

    /// @dev In-place radix-2 decimation-in-frequency NTT, output in bit-reversed order. This is an
    ///      operation-count kernel: the index permutation a real correlation needs is free (it is
    ///      fixed) and left out.
    function _ntt(EF5[] memory x, uint256[] memory tw) private pure {
        for (uint256 h = 32; h > 0; h >>= 1) {
            uint256 step = 32 / h;
            for (uint256 j; j < 64; j += 2 * h) {
                for (uint256 k; k < h; ++k) {
                    EF5 u = x[j + k];
                    EF5 v = x[j + k + h];
                    x[j + k] = KoalaBear5.add(u, v);
                    x[j + k + h] = KoalaBear5.mulBase(KoalaBear5.sub(u, v), tw[k * step]);
                }
            }
        }
    }

    /// @notice Empty call, the baseline subtracted from whole-call kernels.
    function noop() external pure returns (uint256) {
        return 0;
    }
}

contract GkrKernelsTest is Test {
    GkrKernels internal k;
    uint256 internal constant P = KoalaBear5.P;

    function setUp() public {
        k = new GkrKernels();
    }

    function _ef(uint256 seed) internal pure returns (EF5) {
        uint256 h = uint256(keccak256(abi.encode(seed)));
        return KoalaBear5.pack(h % P, (h >> 40) % P, (h >> 80) % P, (h >> 120) % P, (h >> 160) % P);
    }

    function _gas(bytes memory data) internal returns (uint256 used) {
        uint256 g = gasleft();
        (bool ok,) = address(k).call(data);
        used = g - gasleft();
        require(ok, "kernel reverted");
    }

    function _perOp(bytes memory base, bytes memory full, uint256 n) internal returns (uint256) {
        uint256 g0 = _gas(base);
        uint256 g1 = _gas(full);
        return (g1 - g0) / n;
    }

    function _proof(uint256 elems) internal pure returns (bytes memory out) {
        out = new bytes(elems * 20);
        for (uint256 i; i < elems * 5; ++i) {
            uint256 v = uint256(keccak256(abi.encode("coef", i))) % P;
            out[4 * i] = bytes1(uint8(v));
            out[4 * i + 1] = bytes1(uint8(v >> 8));
            out[4 * i + 2] = bytes1(uint8(v >> 16));
            out[4 * i + 3] = bytes1(uint8(v >> 24));
        }
    }

    function _vec(uint256 n, uint256 seed) internal pure returns (EF5[] memory v) {
        v = new EF5[](n);
        for (uint256 i; i < n; ++i) {
            v[i] = _ef(seed + i);
        }
    }

    function test_fieldOps() public {
        EF5 a = _ef(1);
        EF5 b = _ef(2);
        uint256 n = 1000;
        uint256 mulGas =
            _perOp(abi.encodeCall(GkrKernels.mulChain, (a, b, 0)), abi.encodeCall(GkrKernels.mulChain, (a, b, n)), n);
        uint256 mulBaseGas = _perOp(
            abi.encodeCall(GkrKernels.mulBaseChain, (a, 12345, 0)),
            abi.encodeCall(GkrKernels.mulBaseChain, (a, 12345, n)),
            n
        );
        uint256 addGas =
            _perOp(abi.encodeCall(GkrKernels.addChain, (a, b, 0)), abi.encodeCall(GkrKernels.addChain, (a, b, n)), n);
        console2.log("ef5_mul_gas", mulGas);
        console2.log("ef5_mul_base_gas", mulBaseGas);
        console2.log("ef5_add_gas", addGas);
    }

    function test_sumcheckRounds() public {
        uint256 rounds = 16;
        uint256[6] memory degrees = [uint256(2), 3, 4, 5, 6, 9];
        for (uint256 i; i < degrees.length; ++i) {
            uint256 d = degrees[i];
            bytes memory proof = _proof(rounds * d);
            uint256 g0 = _gas(abi.encodeCall(GkrKernels.sumcheck, (proof, 0, d, _ef(3))));
            uint256 g1 = _gas(abi.encodeCall(GkrKernels.sumcheck, (proof, rounds, d, _ef(3))));
            console2.log("sumcheck_round_degree", d);
            console2.log("  exec_gas_per_round", (g1 - g0) / rounds);
        }
    }

    function test_eqTables() public {
        for (uint256 kv = 5; kv <= 6; ++kv) {
            uint256 g0 = _gas(abi.encodeCall(GkrKernels.eqTable, (_vec(0, 9))));
            uint256 g1 = _gas(abi.encodeCall(GkrKernels.eqTable, (_vec(kv, 9))));
            console2.log("eq_table_vars", kv);
            console2.log("  exec_gas", g1 - g0);
        }
    }

    function test_correlation() public {
        // A primitive 64th root of unity in KoalaBear: g^((P-1)/64) with g = 3.
        uint256 w64 = KoalaBear5.powBase(3, (P - 1) / 64);
        EF5[] memory a = _vec(64, 100);
        EF5[] memory b = _vec(64, 200);
        uint256 base = _gas(abi.encodeCall(GkrKernels.noop, ()));
        uint256 one = _gas(abi.encodeCall(GkrKernels.ntt64, (a, w64)));
        uint256 corr = _gas(abi.encodeCall(GkrKernels.correlate64, (a, b, w64)));
        console2.log("ntt64_exec_gas", one - base);
        console2.log("correlate64_exec_gas", corr - base);
    }
}
