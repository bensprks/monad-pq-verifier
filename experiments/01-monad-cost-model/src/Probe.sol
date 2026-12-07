// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @notice Measures the gas of single EVM operations from inside the EVM.
/// Each probe reads `gas()` immediately before and after the operation and
/// subtracts `overhead()`, the cost of the same measurement around nothing
/// (the GAS opcode and stack shuffling), so it returns the operation alone.
/// Called with eth_call: nothing here needs to persist.
contract Probe {
    uint256[1 << 16] internal slots; // storage used by the SLOAD/SSTORE probes

    function overhead() public view returns (uint256 used) {
        assembly {
            let g0 := gas()
            let g1 := gas()
            used := sub(g0, g1)
        }
    }

    /// Gas for MSTORE8 at byte `end - 1`, which expands memory to cover `end` bytes.
    function memoryTo(uint256 end) external view returns (uint256 used) {
        uint256 o = overhead();
        assembly {
            let at := sub(end, 1)
            let g0 := gas()
            mstore8(at, 1)
            let g1 := gas()
            used := sub(sub(g0, g1), o)
        }
    }

    /// Gas for KECCAK256 over `len` bytes of already expanded memory.
    function keccak(uint256 len) external view returns (uint256 used) {
        uint256 o = overhead();
        assembly {
            mstore8(add(0x1000, len), 0) // expand memory first
            let g0 := gas()
            let h := keccak256(0x1000, len)
            let g1 := gas()
            used := sub(sub(g0, g1), o)
            if iszero(h) { revert(0, 0) }
        }
    }

    /// Gas for one MULMOD and one ADDMOD against a full-width modulus.
    function modArith(uint256 a, uint256 b, uint256 m) external view returns (uint256 mulmodGas, uint256 addmodGas) {
        uint256 o = overhead();
        assembly {
            let g0 := gas()
            let x := mulmod(a, b, m)
            let g1 := gas()
            let y := addmod(a, b, m)
            let g2 := gas()
            mulmodGas := sub(sub(g0, g1), o)
            addmodGas := sub(sub(g1, g2), o)
            if eq(add(x, y), not(0)) { revert(0, 0) }
        }
    }

    /// Gas for MCOPY and CODECOPY of `len` bytes into already expanded memory.
    function copies(uint256 len) external view returns (uint256 mcopyGas, uint256 codecopyGas) {
        uint256 o = overhead();
        assembly {
            mstore8(add(0x2000, mul(2, len)), 0)
            let g0 := gas()
            mcopy(0x2000, add(0x2000, len), len)
            let g1 := gas()
            codecopy(0x2000, 0, len)
            let g2 := gas()
            mcopyGas := sub(sub(g0, g1), o)
            codecopyGas := sub(sub(g1, g2), o)
        }
    }

    /// Gas for a STATICCALL to `target` with `input`, including the call's own
    /// warm-access cost. Subtract the identity precompile's result for empty
    /// input (whose own charge is 15) to isolate a precompile's charge.
    function callCost(address target, bytes calldata input) external view returns (bool ok, uint256 used) {
        uint256 o = overhead();
        assembly {
            let ptr := 0x1000
            calldatacopy(ptr, input.offset, input.length)
            mstore8(add(ptr, add(input.length, 0x400)), 0) // room for output, expanded up front
            let g0 := gas()
            ok := staticcall(gas(), target, ptr, input.length, add(ptr, input.length), 0x200)
            let g1 := gas()
            used := sub(sub(g0, g1), o)
        }
    }

    /// Gas for EXTCODEHASH of a cold account, then of the same account again.
    function accountAccess(address a) external view returns (uint256 cold, uint256 warm) {
        uint256 o = overhead();
        assembly {
            let g0 := gas()
            let h0 := extcodehash(a)
            let g1 := gas()
            let h1 := extcodehash(a)
            let g2 := gas()
            cold := sub(sub(g0, g1), o)
            warm := sub(sub(g1, g2), o)
            if xor(h0, h1) { revert(0, 0) }
        }
    }

    /// Gas for SLOAD of slot `a`, then slot `b`, then slot `a` again. Slots are
    /// raw storage keys. With MIP-8 pages, `b` in the same 128-slot page as `a`
    /// is warm after `a`.
    function sloads(uint256 a, uint256 b) external view returns (uint256 first, uint256 second, uint256 again) {
        uint256 o = overhead();
        assembly {
            let g0 := gas()
            let x := sload(a)
            let g1 := gas()
            let y := sload(b)
            let g2 := gas()
            let z := sload(a)
            let g3 := gas()
            first := sub(sub(g0, g1), o)
            second := sub(sub(g1, g2), o)
            again := sub(sub(g2, g3), o)
            if eq(add(add(x, y), z), not(0)) { revert(0, 0) }
        }
    }

    /// Gas for SSTORE of a nonzero value into empty slot `a`, then into empty
    /// slot `b` (same page or not), as a fresh nullifier write would be.
    function freshStores(uint256 a, uint256 b) external returns (uint256 first, uint256 second) {
        uint256 o = overhead();
        assembly {
            let g0 := gas()
            sstore(a, 1)
            let g1 := gas()
            sstore(b, 1)
            let g2 := gas()
            first := sub(sub(g0, g1), o)
            second := sub(sub(g1, g2), o)
        }
    }
}
