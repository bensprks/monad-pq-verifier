// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Gas per KoalaBear5 extension-field operation as a constraint evaluator at the out-of-domain
// point would spend it: operands read from memory slots, result written to a memory slot.
// Copy into the repository's test/ directory and run
//     forge test --match-contract EF5OpGas -vv
import {Test, console} from "forge-std/Test.sol";
import {EF5, KoalaBear5} from "../src/fields/KoalaBear5.sol";

contract EF5OpGas is Test {
    using KoalaBear5 for EF5;

    uint256 internal constant N = 4096;

    function _values() internal pure returns (EF5[] memory v) {
        v = new EF5[](N + 2);
        uint256 s = 0x1234567;
        for (uint256 i = 0; i < v.length; ++i) {
            uint256 c0 = (s = uint256(keccak256(abi.encode(s)))) % KoalaBear5.P;
            uint256 c1 = (s = uint256(keccak256(abi.encode(s)))) % KoalaBear5.P;
            uint256 c2 = (s = uint256(keccak256(abi.encode(s)))) % KoalaBear5.P;
            uint256 c3 = (s = uint256(keccak256(abi.encode(s)))) % KoalaBear5.P;
            uint256 c4 = (s = uint256(keccak256(abi.encode(s)))) % KoalaBear5.P;
            v[i] = KoalaBear5.pack(c0, c1, c2, c3, c4);
        }
    }

    function _loop(EF5[] memory v) internal view returns (uint256 g) {
        g = gasleft();
        for (uint256 i = 0; i < N; ++i) {
            v[i + 2] = v[i];
        }
        g -= gasleft();
    }

    function test_opGas() public view {
        EF5[] memory v = _values();
        uint256 base = _loop(v);
        v = _values();
        uint256 g = gasleft();
        for (uint256 i = 0; i < N; ++i) {
            v[i + 2] = v[i].mul(v[i + 1]);
        }
        uint256 mulGas = g - gasleft();
        v = _values();
        g = gasleft();
        for (uint256 i = 0; i < N; ++i) {
            v[i + 2] = v[i].add(v[i + 1]);
        }
        uint256 addGas = g - gasleft();
        v = _values();
        g = gasleft();
        for (uint256 i = 0; i < N; ++i) {
            v[i + 2] = v[i].mulBase(0x3f800001);
        }
        uint256 mulBaseGas = g - gasleft();
        console.log("loop+memory per op", base / N);
        console.log("mul per op (incl. loop+memory)", mulGas / N);
        console.log("add per op (incl. loop+memory)", addGas / N);
        console.log("mulBase per op (incl. loop+memory)", mulBaseGas / N);
    }
}
