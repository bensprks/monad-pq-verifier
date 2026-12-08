// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Gas-attribution checkpoints for profiling builds only. Buckets live at a fixed high address
// (4 MiB) so they never alias the verifier's own allocations; `profTick(k)` charges the gas
// spent since the previous checkpoint to bucket `k`; `profPhase(p)` sets a bucket offset for
// shared helpers (Merkle). `profReturn()` ends the call and returns the 64 buckets.
function profStart() view {
    assembly ("memory-safe") {
        mstore(0x400800, 0)
        mstore(0x400820, gas())
    }
}

function profPhase(uint256 p) view {
    assembly ("memory-safe") {
        mstore(0x400800, p)
    }
}

function profTick(uint256 k) view {
    assembly ("memory-safe") {
        let g := gas()
        let slot := add(0x400000, shl(5, k))
        mstore(slot, add(mload(slot), sub(mload(0x400820), g)))
        mstore(0x400820, gas())
    }
}

function profTickPhase(uint256 k) view {
    assembly ("memory-safe") {
        let g := gas()
        let slot := add(0x400000, shl(5, add(k, mload(0x400800))))
        mstore(slot, add(mload(slot), sub(mload(0x400820), g)))
        mstore(0x400820, gas())
    }
}

function profReturn() view {
    assembly ("memory-safe") {
        return(0x400000, 0x800)
    }
}
