// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @notice Straight-line Solidity reference signer and verifier mirroring
///         `prover/src/target_sum_xmss.rs`, used as the second implementation in differential and
///         fuzz tests of the Yul verifier in `src/sig/TargetSumXmss.sol`.
library TargetSumXmssRef {
    struct Params {
        uint256 b;
        uint256 v;
        uint256 t;
        uint256 h;
    }

    struct Key {
        Params p;
        bytes32 seed;
        bytes32 skSeed;
        bytes32 prfKey;
        bytes32 root;
        bytes32[][] levels;
    }

    /// @dev `keccak256(a || b || c)` without allocating, so key generation stays linear in memory.
    function h3(bytes32 a, bytes32 b, bytes32 c) internal pure returns (bytes32 r) {
        assembly ("memory-safe") {
            let f := mload(0x40)
            mstore(f, a)
            mstore(add(f, 0x20), b)
            mstore(add(f, 0x40), c)
            r := keccak256(f, 0x60)
        }
    }

    function tweakChain(uint256 ep, uint256 i, uint256 pos) internal pure returns (bytes32) {
        return bytes32((ep << 32) | (i << 16) | pos);
    }

    function tweakTree(uint256 level, uint256 index) internal pure returns (bytes32) {
        return bytes32((uint256(1) << 248) | (level << 32) | index);
    }

    function chain(bytes32 seed, uint256 ep, uint256 i, uint256 start, uint256 steps, bytes32 y)
        internal
        pure
        returns (bytes32)
    {
        for (uint256 pos = start + 1; pos <= start + steps; ++pos) {
            y = h3(seed, tweakChain(ep, i, pos), y);
        }
        return y;
    }

    function encode(Params memory p, bytes32 seed, uint256 ep, bytes32 r, bytes32 message)
        internal
        pure
        returns (uint256[] memory x, bool ok)
    {
        uint256 digest = uint256(keccak256(abi.encodePacked(seed, bytes32((uint256(2) << 248) | ep), r, message)));
        x = new uint256[](p.v);
        uint256 sum;
        for (uint256 i = 0; i < p.v; ++i) {
            x[i] = (digest >> (256 - (i + 1) * p.b)) % (1 << p.b);
            sum += x[i];
        }
        ok = sum == p.t;
    }

    function leaf(bytes32 seed, uint256 ep, bytes32[] memory pk) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, tweakTree(0, ep), pk));
    }

    function word(bytes memory sig, uint256 k) internal pure returns (bytes32 r) {
        for (uint256 j = 0; j < 32; ++j) {
            r |= bytes32(sig[32 * k + j]) >> (8 * j);
        }
    }

    function verify(Params memory p, bytes32 seed, bytes32 root, uint256 ep, bytes32 message, bytes memory sig)
        internal
        pure
        returns (bool)
    {
        (bytes32 computed, bool ok) = computeRoot(p, seed, ep, message, sig);
        return ok && computed == root;
    }

    /// @dev The root `sig` implies for `(seed, ep, message)`, and whether `sig` is well formed and
    ///      its digest meets the target sum.
    function computeRoot(Params memory p, bytes32 seed, uint256 ep, bytes32 message, bytes memory sig)
        internal
        pure
        returns (bytes32 cur, bool ok)
    {
        if (sig.length != 32 * (1 + p.v + p.h) || ep >= 1 << p.h) return (bytes32(0), false);
        uint256[] memory x;
        (x, ok) = encode(p, seed, ep, word(sig, 0), message);
        if (!ok) return (bytes32(0), false);
        bytes32[] memory pk = new bytes32[](p.v);
        for (uint256 i = 0; i < p.v; ++i) {
            pk[i] = chain(seed, ep, i, x[i], (1 << p.b) - 1 - x[i], word(sig, 1 + i));
        }
        cur = leaf(seed, ep, pk);
        for (uint256 l = 0; l < p.h; ++l) {
            bytes32 sib = word(sig, 1 + p.v + l);
            bool right = (ep >> l) & 1 == 1;
            cur = keccak256(
                abi.encodePacked(seed, tweakTree(l + 1, ep >> (l + 1)), right ? sib : cur, right ? cur : sib)
            );
        }
    }

    function derive(string memory label, bytes32 master) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("monad-pq target-sum xmss ", label, master));
    }

    function secret(Key memory key, uint256 ep, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(key.skSeed, uint32(ep), uint32(i)));
    }

    function generate(Params memory p, bytes32 master) internal pure returns (Key memory key) {
        key.p = p;
        key.seed = derive("public parameter", master);
        key.skSeed = derive("chain secrets", master);
        key.prfKey = derive("randomness", master);
        key.levels = new bytes32[][](p.h + 1);
        key.levels[0] = new bytes32[](1 << p.h);
        bytes32[] memory pk = new bytes32[](p.v);
        for (uint256 ep = 0; ep < 1 << p.h; ++ep) {
            // Leaf hashing only needs temporary memory: release it so 2^h leaves stay linear.
            uint256 fmp;
            assembly ("memory-safe") {
                fmp := mload(0x40)
            }
            for (uint256 i = 0; i < p.v; ++i) {
                pk[i] = chain(key.seed, ep, i, 0, (1 << p.b) - 1, secret(key, ep, i));
            }
            key.levels[0][ep] = leaf(key.seed, ep, pk);
            assembly ("memory-safe") {
                mstore(0x40, fmp)
            }
        }
        for (uint256 l = 1; l <= p.h; ++l) {
            bytes32[] memory prev = key.levels[l - 1];
            key.levels[l] = new bytes32[](prev.length / 2);
            for (uint256 j = 0; j < prev.length / 2; ++j) {
                key.levels[l][j] = keccak256(abi.encodePacked(key.seed, tweakTree(l, j), prev[2 * j], prev[2 * j + 1]));
            }
        }
        key.root = key.levels[p.h][0];
    }

    function rho(Key memory key, uint256 ep, uint256 counter, bytes32 message) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(key.prfKey, uint32(ep), uint32(counter), message));
    }

    /// @notice Grinds the counter up to 2^16 attempts, as the Rust signer does.
    function sign(Key memory key, uint256 ep, bytes32 message)
        internal
        pure
        returns (bytes memory sig, uint256 counter)
    {
        Params memory p = key.p;
        uint256[] memory x;
        bool ok;
        bytes32 r;
        for (counter = 0; counter < 1 << 16; ++counter) {
            r = rho(key, ep, counter, message);
            (x, ok) = encode(p, key.seed, ep, r, message);
            if (ok) break;
        }
        require(ok, "no codeword");
        sig = new bytes(32 * (1 + p.v + p.h));
        put(sig, 0, r);
        for (uint256 i = 0; i < p.v; ++i) {
            put(sig, 1 + i, chain(key.seed, ep, i, 0, x[i], secret(key, ep, i)));
        }
        for (uint256 l = 0; l < p.h; ++l) {
            put(sig, 1 + p.v + l, key.levels[l][(ep >> l) ^ 1]);
        }
    }

    function put(bytes memory sig, uint256 k, bytes32 w) internal pure {
        assembly ("memory-safe") {
            mstore(add(add(sig, 0x20), shl(5, k)), w)
        }
    }

    function testMessage(uint256 j) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("message", uint32(j)));
    }

    function testMaster(uint256 seed) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("master", uint64(seed)));
    }
}
