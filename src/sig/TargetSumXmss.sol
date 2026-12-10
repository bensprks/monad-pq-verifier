// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title TargetSumXmss
/// @notice Stateful hash-based signature verifier: generalized XMSS over target-sum Winternitz
///         one-time signatures, Keccak-256 only (Drake, Khovratovich, Kudinov, Wagner,
///         "Hash-Based Multi-Signatures for Post-Quantum Ethereum", IACR CiC 2025 / ePrint 2025/055,
///         Constructions 3 and 6, instantiated as in its Section 7.2).
/// @dev Public key `(publicSeed, root)`. With `b`-bit chunks (`w = 2^b`), `v` chains, target `T` and
///      height `h`, a signature is `rho || y_0 .. y_{v-1} || path_0 .. path_{h-1}` (32 bytes each):
///        x      = first v*b bits of keccak256(P || 2<<248 | ep || rho || M), split into v big-endian
///                 b-bit chunks; reject unless sum(x) == T (the signer grinds rho, no checksum chains)
///        pk_i   = y_i hashed from position x_i to w-1: keccak256(P || ep<<32 | i<<16 | pos || y)
///        leaf   = keccak256(P || 1<<248 | ep || pk_0 .. pk_{v-1})
///        node_l = keccak256(P || 1<<248 | l<<32 | (ep >> l) || left || right), accept iff node_h == root
///      Every valid signature costs exactly v*(w-1) - T chain hashes. The tweak's top byte separates
///      the message, chain and tree domains. Signatures are canonical byte strings of exact length;
///      `leafIndex` must be below 2^h.
///
///      STATEFUL: each leaf is a one-time key. The caller (e.g. a smart account) MUST reject a second
///      signature under any leaf it has already accepted, e.g. by storing the next unused leaf
///      index and requiring `leafIndex >= next` before setting `next = leafIndex + 1`.
///
///      Security (Corollary 2 of the paper, with the Table 1 random-oracle and quantum-random-oracle
///      bounds inverted through its Parameter Requirements 2 and 3, 256-bit hashes, seed and rho,
///      signer attempts K <= 2^16, q_s <= 2^h signatures): W16_H10 ~226-bit classical / ~98-bit
///      quantum, W16_H14 ~222-bit classical / ~94-bit quantum. Fewer chains shorten the v*b-bit message
///      digest, which then bounds both levels (eq. 13): W16_V40_* ~157 / ~75, W16_V32_* ~125 / ~59.
///      Every chain and tree hash stays a full 32-byte Keccak-256 output.
///
///      Encoded form (`verifyEncoded`, `TargetSumXmssVerifier`): public key
///      `keccak256(publicSeed || root)` and signature `publicSeed || root || leafIndex || rho || y || path`,
///      all 32-byte big-endian words, exact length 32 * (4 + v + h).
library TargetSumXmss {
    /// @notice Packed parameter set `b | v << 8 | T << 24 | h << 40`; build it with `params`.
    type Params is uint256;

    error InvalidParameters();

    /// @notice w = 16, 64 chains, T = 512, 2^10 leaves; 2,400-byte signatures. T sits above the mean
    ///         chunk sum 480 (paper Remark 6): 448 verifier chain steps, ~135 signer attempts on average.
    Params internal constant W16_H10 = Params.wrap(4 | (64 << 8) | (512 << 24) | (10 << 40));
    /// @notice w = 16, 64 chains, T = 512, 2^14 leaves; 2,528-byte signatures.
    Params internal constant W16_H14 = Params.wrap(4 | (64 << 8) | (512 << 24) | (14 << 40));
    /// @notice w = 16, 40 chains (160-bit message digest), T = 332, 2^10 leaves; 1,632-byte signatures.
    ///         268 verifier chain steps, ~133 signer attempts. ~157-bit classical / ~75-bit quantum.
    Params internal constant W16_V40_H10 = Params.wrap(4 | (40 << 8) | (332 << 24) | (10 << 40));
    /// @notice w = 16, 40 chains, T = 332, 2^14 leaves; 1,760-byte signatures. Same bit levels as
    ///         W16_V40_H10.
    Params internal constant W16_V40_H14 = Params.wrap(4 | (40 << 8) | (332 << 24) | (14 << 40));
    /// @notice w = 16, 32 chains (128-bit message digest), T = 272, 2^10 leaves; 1,376-byte signatures.
    ///         208 verifier chain steps, ~138 signer attempts. ~125-bit classical / ~59-bit quantum.
    Params internal constant W16_V32_H10 = Params.wrap(4 | (32 << 8) | (272 << 24) | (10 << 40));
    /// @notice w = 16, 32 chains, T = 272, 2^14 leaves; 1,504-byte signatures. Same bit levels as
    ///         W16_V32_H10.
    Params internal constant W16_V32_H14 = Params.wrap(4 | (32 << 8) | (272 << 24) | (14 << 40));

    /// @notice Packs and validates `b`-bit chunks, `v` chains, target `T` and tree height `h`.
    function params(uint256 chunkBits, uint256 chains, uint256 target, uint256 height)
        internal
        pure
        returns (Params p)
    {
        if (chunkBits > 0xff || chains > 0xffff || target > 0xffff || height > 0xff) {
            // Parameter validation, not a proof-verification loop (callers may build sets in loops).
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert InvalidParameters();
        }
        p = Params.wrap(chunkBits | (chains << 8) | (target << 24) | (height << 40));
        unpack(p);
    }

    /// @notice Unpacks `p`, reverting with `InvalidParameters` unless 1 <= b <= 8, 1 <= v,
    ///         v*b <= 256, T <= v*(2^b - 1) and 1 <= h <= 32.
    function unpack(Params p)
        internal
        pure
        returns (uint256 chunkBits, uint256 chains, uint256 target, uint256 height)
    {
        uint256 raw = Params.unwrap(p);
        chunkBits = raw & 0xff;
        chains = (raw >> 8) & 0xffff;
        target = (raw >> 24) & 0xffff;
        height = raw >> 40;
        if (
            chunkBits == 0 || chunkBits > 8 || chains == 0 || chains * chunkBits > 256
                || target > chains * ((1 << chunkBits) - 1) || height == 0 || height > 32
        ) {
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert InvalidParameters();
        }
    }

    /// @notice Exact signature length in bytes: 32 * (1 + v + h).
    function signatureLength(Params p) internal pure returns (uint256) {
        (, uint256 chains,, uint256 height) = unpack(p);
        return (1 + chains + height) << 5;
    }

    /// @notice Exact encoded signature length in bytes: 32 * (4 + v + h).
    function encodedSignatureLength(Params p) internal pure returns (uint256) {
        return signatureLength(p) + 0x60;
    }

    /// @notice The 32-byte public key `keccak256(publicSeed || root)` used by the encoded form.
    function publicKey(bytes32 publicSeed, bytes32 root) internal pure returns (bytes32 key) {
        assembly ("memory-safe") {
            mstore(0x00, publicSeed)
            mstore(0x20, root)
            key := keccak256(0x00, 0x40)
        }
    }

    /// @notice Verifies `encoded = publicSeed || root || leafIndex || signature` against `key`:
    ///         returns `(true, leafIndex)` iff `keccak256(publicSeed || root) == key` and `signature`
    ///         is valid under `leafIndex`, else `(false, 0)`. Never reverts on malformed input.
    function verifyEncoded(Params p, bytes32 key, bytes32 message, bytes calldata encoded)
        internal
        pure
        returns (bool valid, uint256 leafIndex)
    {
        if (encoded.length < 0x60) return (false, 0);
        bytes32 publicSeed;
        bytes32 root;
        assembly ("memory-safe") {
            publicSeed := calldataload(encoded.offset)
            root := calldataload(add(encoded.offset, 0x20))
            leafIndex := calldataload(add(encoded.offset, 0x40))
        }
        if (publicKey(publicSeed, root) == key && verify(p, publicSeed, root, leafIndex, message, encoded[0x60:])) {
            return (true, leafIndex);
        }
        return (false, 0);
    }

    /// @notice Returns true iff `signature` is a valid signature of `message` under leaf `leafIndex`
    ///         of the key `(publicSeed, root)`. Never reverts on malformed signatures.
    function verify(
        Params p,
        bytes32 publicSeed,
        bytes32 root,
        uint256 leafIndex,
        bytes32 message,
        bytes calldata signature
    ) internal pure returns (bool valid) {
        (uint256 b, uint256 v, uint256 target, uint256 h) = unpack(p);
        if (signature.length != (1 + v + h) << 5 || leafIndex >> h != 0) return false;
        assembly ("memory-safe") {
            // [m, m+0x80) = P || tweak || rho || M for the message hash, then [m, m+0x40+32v) =
            // P || leaf tweak || pk_0 .. pk_{v-1}. Chain steps hash P || tweak || y in [0x00, 0x60)
            // at constant addresses; the free memory pointer at 0x40 is restored right after.
            let m := mload(0x40)
            let sig := signature.offset
            mstore(m, publicSeed)
            mstore(add(m, 0x20), or(shl(248, 2), leafIndex))
            mstore(add(m, 0x40), calldataload(sig))
            mstore(add(m, 0x60), message)
            let digest := keccak256(m, 0x80)
            mstore(add(m, 0x20), or(shl(248, 1), leafIndex))

            mstore(0x00, publicSeed)
            let top := sub(shl(b, 1), 1)
            let base := shl(32, leafIndex)
            let ys := add(sig, 0x20)
            let pks := add(m, 0x40)
            let sum := 0
            let shift := 256
            for { let i := 0 } lt(i, v) { i := add(i, 1) } {
                shift := sub(shift, b)
                let x := and(shr(shift, digest), top)
                sum := add(sum, x)
                let tweak := or(or(base, shl(16, i)), x)
                // y_i lives at 0x40; the w-1-x steps run in groups of 1, 2 and 4 so that the loop
                // test is a single stack value.
                mstore(0x40, calldataload(add(ys, shl(5, i))))
                let steps := sub(top, x)
                if and(steps, 1) {
                    tweak := add(tweak, 1)
                    mstore(0x20, tweak)
                    mstore(0x40, keccak256(0x00, 0x60))
                }
                if and(steps, 2) {
                    mstore(0x20, add(tweak, 1))
                    mstore(0x40, keccak256(0x00, 0x60))
                    tweak := add(tweak, 2)
                    mstore(0x20, tweak)
                    mstore(0x40, keccak256(0x00, 0x60))
                }
                for { let quads := shr(2, steps) } quads { quads := sub(quads, 1) } {
                    mstore(0x20, add(tweak, 1))
                    mstore(0x40, keccak256(0x00, 0x60))
                    mstore(0x20, add(tweak, 2))
                    mstore(0x40, keccak256(0x00, 0x60))
                    mstore(0x20, add(tweak, 3))
                    mstore(0x40, keccak256(0x00, 0x60))
                    tweak := add(tweak, 4)
                    mstore(0x20, tweak)
                    mstore(0x40, keccak256(0x00, 0x60))
                }
                mstore(add(pks, shl(5, i)), mload(0x40))
            }
            mstore(0x40, m)

            if eq(sum, target) {
                let node := keccak256(m, add(0x40, shl(5, v)))
                let path := add(ys, shl(5, v))
                let idx := leafIndex
                for { let l := 1 } iszero(gt(l, h)) { l := add(l, 1) } {
                    let odd := shl(5, and(idx, 1))
                    idx := shr(1, idx)
                    mstore(add(m, 0x20), or(shl(248, 1), or(shl(32, l), idx)))
                    mstore(add(m, add(0x40, odd)), node)
                    mstore(add(m, sub(0x60, odd)), calldataload(add(path, shl(5, sub(l, 1)))))
                    node := keccak256(m, 0x80)
                }
                valid := eq(node, root)
            }
        }
    }
}
