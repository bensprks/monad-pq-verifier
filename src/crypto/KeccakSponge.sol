// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// forge-lint: disable-start(require-revert-in-loop)
// Bounded transcript/PoW loops intentionally revert on malformed proofs.
import {EF5, KoalaBear5} from "../fields/KoalaBear5.sol";

/// @title KeccakSponge
/// @notice Exact EVM mirror of Plonky3's `SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256Hash, 32>>`.
/// @dev Stages observed bytes in flat linear memory (cheap on Monad: `words / 2` gas up to 8 MiB)
///      and uses native EVM `KECCAK256` on flush. Enforces explicit `w < P` canonical checks on
///      proof-of-work witnesses and rejects non-zero witnesses when `bits == 0`.
library KeccakSponge {
    error InvalidProofOfWork();
    error UnalignedSqueeze();

    uint256 private constant P = KoalaBear5.P;

    struct State {
        uint256 bufPtr; // Base pointer of flat observation buffer in linear memory
        uint256 bufLen; // Current unread byte count in observation buffer
        bytes32 outWord; // Last KECCAK256 digest
        uint256 outRem; // Remaining unread bytes in `outWord` (0..32)
    }

    /// @notice Allocates a flat memory buffer of `capacity` bytes and seeds it with `initialState`.
    function init(bytes32 initialState, uint256 capacity) internal pure returns (State memory s) {
        uint256 ptr;
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, and(add(capacity, 31), not(31))))
            mstore(ptr, initialState)
        }
        s.bufPtr = ptr;
        s.bufLen = 32;
    }

    /// @notice Allocates an empty flat memory buffer of `capacity` bytes (`bufLen == 0`).
    function initEmpty(uint256 capacity) internal pure returns (State memory s) {
        uint256 ptr;
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, and(add(capacity, 31), not(31))))
        }
        s.bufPtr = ptr;
    }

    /// @notice Appends raw memory bytes into the sponge input buffer (invalidates pending output).
    function observeBytes(State memory s, bytes memory data) internal pure {
        uint256 len = data.length;
        if (len == 0) return;
        uint256 dst = s.bufPtr + s.bufLen;
        assembly ("memory-safe") {
            let src := add(data, 32)
            for { let i := 0 } lt(i, len) { i := add(i, 32) } {
                mstore(add(dst, i), mload(add(src, i)))
            }
        }
        s.bufLen += len;
        s.outRem = 0;
    }

    /// @notice Appends 32 bytes (`bytes32`) into the sponge input buffer.
    function observeBytes32(State memory s, bytes32 word) internal pure {
        uint256 dst = s.bufPtr + s.bufLen;
        assembly ("memory-safe") {
            mstore(dst, word)
        }
        s.bufLen += 32;
        s.outRem = 0;
    }

    /// @notice Copies `len` bytes directly from `calldata[cdOff]` into the sponge buffer.
    function observeCalldata(State memory s, uint256 cdOff, uint256 len) internal pure {
        if (len == 0) return;
        uint256 dst = s.bufPtr + s.bufLen;
        assembly ("memory-safe") {
            calldatacopy(dst, cdOff, len)
        }
        s.bufLen += len;
        s.outRem = 0;
    }

    /// @notice Hashes the pending input buffer into `outWord` and chains it back into `bufPtr[0..32]`.
    function _flush(State memory s) private pure {
        bytes32 digest;
        uint256 ptr = s.bufPtr;
        uint256 len = s.bufLen;
        assembly ("memory-safe") {
            digest := keccak256(ptr, len)
            mstore(ptr, digest)
        }
        s.bufLen = 32;
        s.outWord = digest;
        s.outRem = 32;
    }

    /// @notice Pops one byte from the end of `output_buffer` (matching Plonky3 `HashChallenger::sample`).
    function sampleByte(State memory s) internal pure returns (uint8 b) {
        if (s.outRem == 0) _flush(s);
        uint256 rem = s.outRem - 1;
        s.outRem = rem;
        bytes32 w = s.outWord;
        assembly ("memory-safe") {
            b := byte(rem, w)
        }
    }

    /// @notice Pops 4 bytes from the end of `output_buffer` in reverse and interprets as little-endian u32.
    /// @dev Reversing 4 bytes from `w[rem-4..rem]` and reading LE is identical to reading big-endian `w[rem-4..rem]`.
    function sampleU32(State memory s) internal pure returns (uint256 v) {
        uint256 rem = s.outRem;
        if (rem == 0) {
            _flush(s);
            rem = 32;
        }
        if (rem & 3 != 0) revert UnalignedSqueeze();
        rem -= 4;
        s.outRem = rem;
        bytes32 w = s.outWord;
        assembly ("memory-safe") {
            v := and(shr(shl(3, sub(28, rem)), w), 0xffffffff)
        }
    }

    /// @notice Samples a uniform `bits`-bit integer (`0 <= bits < 31`).
    function sampleBits(State memory s, uint256 bits) internal pure returns (uint256) {
        return sampleU32(s) & ((1 << bits) - 1);
    }

    /// @notice Rejection-samples a canonical base-field KoalaBear element (`< P`).
    function sampleBase(State memory s) internal pure returns (uint256 v) {
        while (true) {
            v = sampleU32(s) & 0x7fffffff;
            if (v < P) return v;
        }
    }

    /// @notice Samples a canonical `KoalaBear^5` extension element.
    function sampleEF5(State memory s) internal pure returns (EF5) {
        return KoalaBear5.pack(sampleBase(s), sampleBase(s), sampleBase(s), sampleBase(s), sampleBase(s));
    }

    /// @notice Verifies a Plonky3 `SerializingChallenger32::check_witness` proof-of-work step.
    /// @dev Reads 4-byte LE Montgomery witness at `calldata[witnessCdOff]`:
    ///      - If `bits == 0`, requires witness == 0 (Plonky3 canonical zero-budget rule) without touching sponge.
    ///      - If `bits > 0`, enforces `witness < P`, squeezes 1 byte, absorbs witness, and checks low `bits` == 0.
    function checkPow(State memory s, uint256 bits, uint256 witnessCdOff) internal pure {
        uint256 raw;
        assembly ("memory-safe") {
            let w := shr(224, calldataload(witnessCdOff))
            w := or(shl(8, and(w, 0x00ff00ff)), and(shr(8, w), 0x00ff00ff))
            raw := or(shl(16, and(w, 0x0000ffff)), shr(16, w))
        }
        if (bits == 0) {
            if (raw != 0) revert InvalidProofOfWork();
            return;
        }
        if (raw >= P) revert KoalaBear5.NonCanonicalFieldElement();
        sampleByte(s);
        observeCalldata(s, witnessCdOff, 4);
        if (sampleBits(s, bits) != 0) revert InvalidProofOfWork();
    }
}
// forge-lint: disable-end(require-revert-in-loop)
