// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {RescueHinted} from "./RescueHinted.sol";
import {RescueHintedSwar} from "./RescueHintedSwar.sol";

contract RescueHintedPool32 {
    uint256 internal constant B = 32;
    uint256 internal constant LOG_B = 5;
    uint256 internal constant DEPTH = 32;
    uint256 internal constant H = 8;
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant N_COMP = 90;
    uint256 internal constant HINT_BYTES = 512;
    bytes internal constant ZEROS = hex"000000000000000000000000000000000000000000000000000000000000000036d2957414f51bae1b9150d24f8910e06c768be45e55fd8f25a1004d63dd4c7b7d417b7d5a4d735f67c1df566bf8797a624995c3293a834844811a572571cc1b354f45a4246f5cc015302c4b635b78857b22243b0c56f184599bf83977be80446d3e004b016d66be4ba232985e21451a5908210f3b2eebc67670bbb976b9db3e2ee6468d24553e5c6cafcf84017307766fc077326735dabd3515ec293d61a7ad1daae3a80beaa4a978f218da0a51c1ef567f769056db3fa31dbe9243466476656eb59c6154456c5b1a7c5cf055e435da77564cfc31dc40b316e0c50b0b6ac1e6487759517e98c1e10754bccf7bfe141c559e67280438ac12283522483138d52326cb500b7345473c45e8ceac2982fa6c207c209f32e63f0466577b07538bae7716a34a6f15b02f2b5e7401f91a84fefa690b57d00447eef66d6750ff17f105b20857f58415c6120d43585d5c583c1655246121405130e2c6035681b01f5261a07732de89685eeb142ed3be3d5b5921743a3602186ec0f9935109e584333895f37da34b6c0e8fc21e6161f449370fa004714506a42055340c449a68991c52c3054495488806f8359a4cc83bb022c6662a5d49f3122503b74777a551ca071af49d6c70e09b3e991b3f248b177a55dff2cd3d64047a2b41ea9a5d5a93ad645d54da73e9e08e363b8c2f7d5e9eae02633dc1235b79cc0e3c966261177c5411edaa93100edc226ed8a56704e6076177521cab24e0af1932be32ed67190c080d9f02e340b92f1f6966aed77bd5bb061026bff07e934aa8559e815d4aea957065d2339237a034334ee203f652357c1568733ebd0e75d93f40683f4c0f32db3b4b3a6f9368cf38fe6e61ef7658d9949f2b20b0a749d04f8501d74dee4d62714c2296a4ee3cccbb9c0532dc280577d3782e22177c7bc607e26b114af973a78ecc6f8a145d06dfc3cc674702482c86401e2578e1014f09c6ec1984c65313e8dd975bf124702d776f275b387f2e0a94002d0648868b6e2c624c18aea95471f4b8180ae1963a2bf9511d63c88d5911358e1136270862496a710d2a0e40f20e572385726d59ef15ef0aae52cddc615f9a88617025cfe0087a345e01fb99d75bd4d4dd4cb714de59b87a326885353f70a3cf1c6b9216221266ead049bd41087882c68400c2896f70184edf2e7cec290fee92b754432b622db4424b7ea716856dd255dd57d7495434a77e1e4b74417d7e4cede108e3532415273d5f0072ab050c3bd3bb49ce556663fa3ffe2368ff33499aa10d69faa6da50b0d2e200fce6bc61c08baa14bbea511a8a36ab74fb7dfc532a4a165a2356bf32b65b221a6f25f70fc0c9764a032c99512ff9bd0f37edce19d5a33006da398e649b08a322805ce733a7882d68f14e3b";

    bytes32[B][H] public snap;
    uint256[DEPTH] public filled;
    uint256[32] public roots;
    uint64 public epoch;
    uint64 public count;
    uint64 public compacted;
    uint64 public rootIndex;

    event Deposit(uint256 indexed epoch, uint256 index, uint256 note, uint256 meta);

    constructor(uint256 start) {
        if (start > 0) {
            for (uint256 h = 0; h < H; h++) {
                for (uint256 i = 0; i < B; i++) {
                    snap[h][i] = keccak256(abi.encode(h, i));
                }
            }
            for (uint256 i = 0; i < DEPTH; i++) {
                filled[i] = uint256(keccak256(abi.encode(i))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
                roots[i] = uint256(keccak256(abi.encode(i, 1))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
            }
            epoch = uint64(start);
            compacted = uint64(start);
            rootIndex = 1;
        }
    }

    function _canonical(uint256 x) private pure {
        assembly ("memory-safe") {
            let M80 := 0x8000000080000000800000008000000080000000800000008000000080000000
            let MBIAS := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff
            if and(or(x, add(x, MBIAS)), M80) { revert(0, 0) }
        }
    }

    function deposit(uint256 note, uint256 meta) external {
        _canonical(note);
        _canonical(meta);
        if (meta & ((1 << 192) - 1) != 0) revert();
        uint256 e = epoch;
        uint256 c = count;
        if (c == B) {
            if (e + 1 >= compacted + H) revert();
            e += 1;
            c = 0;
        }
        bytes32 prev = c == 0 ? bytes32(e) : snap[e % H][c - 1];
        snap[e % H][c] = keccak256(abi.encode(prev, note, meta));
        epoch = uint64(e);
        count = uint64(c + 1);
        emit Deposit(e, c, note, meta);
    }

    function _h(uint256 l, uint256 r, uint256 hOff, uint256 rcPtr) private pure returns (uint256) {
        return RescueHinted.compressAt(l, r, hOff, rcPtr);
    }

    function compact(uint256[2][B] calldata entries, bytes calldata hints) external returns (uint256 cur) {
        if (hints.length != N_COMP * HINT_BYTES) revert();
        uint256 e = compacted;
        if (!(e < epoch || count == B)) revert();
        uint256 hOff;
        assembly { hOff := hints.offset }
        uint256 rcPtr = RescueHinted.loadRc();
        bytes32 d = bytes32(e);
        uint256[B] memory lvl;
        for (uint256 i = 0; i < B; i++) {
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
            lvl[i] = _h(entries[i][0], entries[i][1] | 1, hOff, rcPtr);
            hOff += HINT_BYTES;
        }
        if (d != snap[e % H][B - 1]) revert();
        for (uint256 n = B; n > 1; n >>= 1) {
            for (uint256 j = 0; j < n / 2; j++) {
                lvl[j] = _h(lvl[2 * j], lvl[2 * j + 1], hOff, rcPtr);
                hOff += HINT_BYTES;
            }
        }
        cur = lvl[0];
        uint256 idx = e;
        bytes memory z = ZEROS;
        for (uint256 level = LOG_B; level < DEPTH; level++) {
            uint256 l;
            uint256 r;
            if (idx & 1 == 0) {
                filled[level] = cur;
                l = cur;
                assembly ("memory-safe") {
                    r := mload(add(z, add(32, shl(5, level))))
                }
            } else {
                l = filled[level];
                r = cur;
            }
            cur = _h(l, r, hOff, rcPtr);
            hOff += HINT_BYTES;
            idx >>= 1;
        }
        uint256 ri = (rootIndex + 1) % 32;
        roots[ri] = cur;
        rootIndex = uint64(ri);
        compacted = uint64(e + 1);
    }

    function checkSnapshot(uint256 e, uint256[2][] calldata entries) external view returns (bool) {
        uint256 k = entries.length;
        if (k == 0 || k > B || e > epoch || e + H <= epoch) revert();
        if (e == epoch && k > count) revert();
        bytes32 d = bytes32(e);
        for (uint256 i = 0; i < k; i++) {
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
        }
        return d == snap[e % H][k - 1];
    }
}


contract RescueHintedPool64 {
    uint256 internal constant B = 64;
    uint256 internal constant LOG_B = 6;
    uint256 internal constant DEPTH = 32;
    uint256 internal constant H = 8;
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant N_COMP = 153;
    uint256 internal constant HINT_BYTES = 512;
    bytes internal constant ZEROS = hex"000000000000000000000000000000000000000000000000000000000000000036d2957414f51bae1b9150d24f8910e06c768be45e55fd8f25a1004d63dd4c7b7d417b7d5a4d735f67c1df566bf8797a624995c3293a834844811a572571cc1b354f45a4246f5cc015302c4b635b78857b22243b0c56f184599bf83977be80446d3e004b016d66be4ba232985e21451a5908210f3b2eebc67670bbb976b9db3e2ee6468d24553e5c6cafcf84017307766fc077326735dabd3515ec293d61a7ad1daae3a80beaa4a978f218da0a51c1ef567f769056db3fa31dbe9243466476656eb59c6154456c5b1a7c5cf055e435da77564cfc31dc40b316e0c50b0b6ac1e6487759517e98c1e10754bccf7bfe141c559e67280438ac12283522483138d52326cb500b7345473c45e8ceac2982fa6c207c209f32e63f0466577b07538bae7716a34a6f15b02f2b5e7401f91a84fefa690b57d00447eef66d6750ff17f105b20857f58415c6120d43585d5c583c1655246121405130e2c6035681b01f5261a07732de89685eeb142ed3be3d5b5921743a3602186ec0f9935109e584333895f37da34b6c0e8fc21e6161f449370fa004714506a42055340c449a68991c52c3054495488806f8359a4cc83bb022c6662a5d49f3122503b74777a551ca071af49d6c70e09b3e991b3f248b177a55dff2cd3d64047a2b41ea9a5d5a93ad645d54da73e9e08e363b8c2f7d5e9eae02633dc1235b79cc0e3c966261177c5411edaa93100edc226ed8a56704e6076177521cab24e0af1932be32ed67190c080d9f02e340b92f1f6966aed77bd5bb061026bff07e934aa8559e815d4aea957065d2339237a034334ee203f652357c1568733ebd0e75d93f40683f4c0f32db3b4b3a6f9368cf38fe6e61ef7658d9949f2b20b0a749d04f8501d74dee4d62714c2296a4ee3cccbb9c0532dc280577d3782e22177c7bc607e26b114af973a78ecc6f8a145d06dfc3cc674702482c86401e2578e1014f09c6ec1984c65313e8dd975bf124702d776f275b387f2e0a94002d0648868b6e2c624c18aea95471f4b8180ae1963a2bf9511d63c88d5911358e1136270862496a710d2a0e40f20e572385726d59ef15ef0aae52cddc615f9a88617025cfe0087a345e01fb99d75bd4d4dd4cb714de59b87a326885353f70a3cf1c6b9216221266ead049bd41087882c68400c2896f70184edf2e7cec290fee92b754432b622db4424b7ea716856dd255dd57d7495434a77e1e4b74417d7e4cede108e3532415273d5f0072ab050c3bd3bb49ce556663fa3ffe2368ff33499aa10d69faa6da50b0d2e200fce6bc61c08baa14bbea511a8a36ab74fb7dfc532a4a165a2356bf32b65b221a6f25f70fc0c9764a032c99512ff9bd0f37edce19d5a33006da398e649b08a322805ce733a7882d68f14e3b";

    bytes32[B][H] public snap;
    uint256[DEPTH] public filled;
    uint256[32] public roots;
    uint64 public epoch;
    uint64 public count;
    uint64 public compacted;
    uint64 public rootIndex;

    event Deposit(uint256 indexed epoch, uint256 index, uint256 note, uint256 meta);

    constructor(uint256 start) {
        if (start > 0) {
            for (uint256 h = 0; h < H; h++) {
                for (uint256 i = 0; i < B; i++) {
                    snap[h][i] = keccak256(abi.encode(h, i));
                }
            }
            for (uint256 i = 0; i < DEPTH; i++) {
                filled[i] = uint256(keccak256(abi.encode(i))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
                roots[i] = uint256(keccak256(abi.encode(i, 1))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
            }
            epoch = uint64(start);
            compacted = uint64(start);
            rootIndex = 1;
        }
    }

    function _canonical(uint256 x) private pure {
        assembly ("memory-safe") {
            let M80 := 0x8000000080000000800000008000000080000000800000008000000080000000
            let MBIAS := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff
            if and(or(x, add(x, MBIAS)), M80) { revert(0, 0) }
        }
    }

    function deposit(uint256 note, uint256 meta) external {
        _canonical(note);
        _canonical(meta);
        if (meta & ((1 << 192) - 1) != 0) revert();
        uint256 e = epoch;
        uint256 c = count;
        if (c == B) {
            if (e + 1 >= compacted + H) revert();
            e += 1;
            c = 0;
        }
        bytes32 prev = c == 0 ? bytes32(e) : snap[e % H][c - 1];
        snap[e % H][c] = keccak256(abi.encode(prev, note, meta));
        epoch = uint64(e);
        count = uint64(c + 1);
        emit Deposit(e, c, note, meta);
    }

    function _h(uint256 l, uint256 r, uint256 hOff, uint256 rcPtr) private pure returns (uint256) {
        return RescueHinted.compressAt(l, r, hOff, rcPtr);
    }

    function compact(uint256[2][B] calldata entries, bytes calldata hints) external returns (uint256 cur) {
        if (hints.length != N_COMP * HINT_BYTES) revert();
        uint256 e = compacted;
        if (!(e < epoch || count == B)) revert();
        uint256 hOff;
        assembly { hOff := hints.offset }
        uint256 rcPtr = RescueHinted.loadRc();
        bytes32 d = bytes32(e);
        uint256[B] memory lvl;
        for (uint256 i = 0; i < B; i++) {
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
            lvl[i] = _h(entries[i][0], entries[i][1] | 1, hOff, rcPtr);
            hOff += HINT_BYTES;
        }
        if (d != snap[e % H][B - 1]) revert();
        for (uint256 n = B; n > 1; n >>= 1) {
            for (uint256 j = 0; j < n / 2; j++) {
                lvl[j] = _h(lvl[2 * j], lvl[2 * j + 1], hOff, rcPtr);
                hOff += HINT_BYTES;
            }
        }
        cur = lvl[0];
        uint256 idx = e;
        bytes memory z = ZEROS;
        for (uint256 level = LOG_B; level < DEPTH; level++) {
            uint256 l;
            uint256 r;
            if (idx & 1 == 0) {
                filled[level] = cur;
                l = cur;
                assembly ("memory-safe") {
                    r := mload(add(z, add(32, shl(5, level))))
                }
            } else {
                l = filled[level];
                r = cur;
            }
            cur = _h(l, r, hOff, rcPtr);
            hOff += HINT_BYTES;
            idx >>= 1;
        }
        uint256 ri = (rootIndex + 1) % 32;
        roots[ri] = cur;
        rootIndex = uint64(ri);
        compacted = uint64(e + 1);
    }

    function checkSnapshot(uint256 e, uint256[2][] calldata entries) external view returns (bool) {
        uint256 k = entries.length;
        if (k == 0 || k > B || e > epoch || e + H <= epoch) revert();
        if (e == epoch && k > count) revert();
        bytes32 d = bytes32(e);
        for (uint256 i = 0; i < k; i++) {
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
        }
        return d == snap[e % H][k - 1];
    }
}


contract RescueSwarPool32 {
    uint256 internal constant B = 32;
    uint256 internal constant LOG_B = 5;
    uint256 internal constant DEPTH = 32;
    uint256 internal constant H = 8;
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant N_COMP = 90;
    uint256 internal constant HINT_BYTES = 512;
    bytes internal constant ZEROS = hex"000000000000000000000000000000000000000000000000000000000000000036d2957414f51bae1b9150d24f8910e06c768be45e55fd8f25a1004d63dd4c7b7d417b7d5a4d735f67c1df566bf8797a624995c3293a834844811a572571cc1b354f45a4246f5cc015302c4b635b78857b22243b0c56f184599bf83977be80446d3e004b016d66be4ba232985e21451a5908210f3b2eebc67670bbb976b9db3e2ee6468d24553e5c6cafcf84017307766fc077326735dabd3515ec293d61a7ad1daae3a80beaa4a978f218da0a51c1ef567f769056db3fa31dbe9243466476656eb59c6154456c5b1a7c5cf055e435da77564cfc31dc40b316e0c50b0b6ac1e6487759517e98c1e10754bccf7bfe141c559e67280438ac12283522483138d52326cb500b7345473c45e8ceac2982fa6c207c209f32e63f0466577b07538bae7716a34a6f15b02f2b5e7401f91a84fefa690b57d00447eef66d6750ff17f105b20857f58415c6120d43585d5c583c1655246121405130e2c6035681b01f5261a07732de89685eeb142ed3be3d5b5921743a3602186ec0f9935109e584333895f37da34b6c0e8fc21e6161f449370fa004714506a42055340c449a68991c52c3054495488806f8359a4cc83bb022c6662a5d49f3122503b74777a551ca071af49d6c70e09b3e991b3f248b177a55dff2cd3d64047a2b41ea9a5d5a93ad645d54da73e9e08e363b8c2f7d5e9eae02633dc1235b79cc0e3c966261177c5411edaa93100edc226ed8a56704e6076177521cab24e0af1932be32ed67190c080d9f02e340b92f1f6966aed77bd5bb061026bff07e934aa8559e815d4aea957065d2339237a034334ee203f652357c1568733ebd0e75d93f40683f4c0f32db3b4b3a6f9368cf38fe6e61ef7658d9949f2b20b0a749d04f8501d74dee4d62714c2296a4ee3cccbb9c0532dc280577d3782e22177c7bc607e26b114af973a78ecc6f8a145d06dfc3cc674702482c86401e2578e1014f09c6ec1984c65313e8dd975bf124702d776f275b387f2e0a94002d0648868b6e2c624c18aea95471f4b8180ae1963a2bf9511d63c88d5911358e1136270862496a710d2a0e40f20e572385726d59ef15ef0aae52cddc615f9a88617025cfe0087a345e01fb99d75bd4d4dd4cb714de59b87a326885353f70a3cf1c6b9216221266ead049bd41087882c68400c2896f70184edf2e7cec290fee92b754432b622db4424b7ea716856dd255dd57d7495434a77e1e4b74417d7e4cede108e3532415273d5f0072ab050c3bd3bb49ce556663fa3ffe2368ff33499aa10d69faa6da50b0d2e200fce6bc61c08baa14bbea511a8a36ab74fb7dfc532a4a165a2356bf32b65b221a6f25f70fc0c9764a032c99512ff9bd0f37edce19d5a33006da398e649b08a322805ce733a7882d68f14e3b";

    bytes32[B][H] public snap;
    uint256[DEPTH] public filled;
    uint256[32] public roots;
    uint64 public epoch;
    uint64 public count;
    uint64 public compacted;
    uint64 public rootIndex;

    event Deposit(uint256 indexed epoch, uint256 index, uint256 note, uint256 meta);

    constructor(uint256 start) {
        if (start > 0) {
            for (uint256 h = 0; h < H; h++) {
                for (uint256 i = 0; i < B; i++) {
                    snap[h][i] = keccak256(abi.encode(h, i));
                }
            }
            for (uint256 i = 0; i < DEPTH; i++) {
                filled[i] = uint256(keccak256(abi.encode(i))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
                roots[i] = uint256(keccak256(abi.encode(i, 1))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
            }
            epoch = uint64(start);
            compacted = uint64(start);
            rootIndex = 1;
        }
    }

    function _canonical(uint256 x) private pure {
        assembly ("memory-safe") {
            let M80 := 0x8000000080000000800000008000000080000000800000008000000080000000
            let MBIAS := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff
            if and(or(x, add(x, MBIAS)), M80) { revert(0, 0) }
        }
    }

    function deposit(uint256 note, uint256 meta) external {
        _canonical(note);
        _canonical(meta);
        if (meta & ((1 << 192) - 1) != 0) revert();
        uint256 e = epoch;
        uint256 c = count;
        if (c == B) {
            if (e + 1 >= compacted + H) revert();
            e += 1;
            c = 0;
        }
        bytes32 prev = c == 0 ? bytes32(e) : snap[e % H][c - 1];
        snap[e % H][c] = keccak256(abi.encode(prev, note, meta));
        epoch = uint64(e);
        count = uint64(c + 1);
        emit Deposit(e, c, note, meta);
    }

    function _h(uint256 l, uint256 r, uint256 hOff, uint256 rcPtr) private pure returns (uint256) {
        return RescueHintedSwar.compressAt(l, r, hOff, rcPtr);
    }

    function compact(uint256[2][B] calldata entries, bytes calldata hints) external returns (uint256 cur) {
        if (hints.length != N_COMP * HINT_BYTES) revert();
        uint256 e = compacted;
        if (!(e < epoch || count == B)) revert();
        uint256 hOff;
        assembly { hOff := hints.offset }
        uint256 rcPtr = RescueHintedSwar.loadRc();
        bytes32 d = bytes32(e);
        uint256[B] memory lvl;
        for (uint256 i = 0; i < B; i++) {
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
            lvl[i] = _h(entries[i][0], entries[i][1] | 1, hOff, rcPtr);
            hOff += HINT_BYTES;
        }
        if (d != snap[e % H][B - 1]) revert();
        for (uint256 n = B; n > 1; n >>= 1) {
            for (uint256 j = 0; j < n / 2; j++) {
                lvl[j] = _h(lvl[2 * j], lvl[2 * j + 1], hOff, rcPtr);
                hOff += HINT_BYTES;
            }
        }
        cur = lvl[0];
        uint256 idx = e;
        bytes memory z = ZEROS;
        for (uint256 level = LOG_B; level < DEPTH; level++) {
            uint256 l;
            uint256 r;
            if (idx & 1 == 0) {
                filled[level] = cur;
                l = cur;
                assembly ("memory-safe") {
                    r := mload(add(z, add(32, shl(5, level))))
                }
            } else {
                l = filled[level];
                r = cur;
            }
            cur = _h(l, r, hOff, rcPtr);
            hOff += HINT_BYTES;
            idx >>= 1;
        }
        uint256 ri = (rootIndex + 1) % 32;
        roots[ri] = cur;
        rootIndex = uint64(ri);
        compacted = uint64(e + 1);
    }

    function checkSnapshot(uint256 e, uint256[2][] calldata entries) external view returns (bool) {
        uint256 k = entries.length;
        if (k == 0 || k > B || e > epoch || e + H <= epoch) revert();
        if (e == epoch && k > count) revert();
        bytes32 d = bytes32(e);
        for (uint256 i = 0; i < k; i++) {
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
        }
        return d == snap[e % H][k - 1];
    }
}


contract RescueSwarPool64 {
    uint256 internal constant B = 64;
    uint256 internal constant LOG_B = 6;
    uint256 internal constant DEPTH = 32;
    uint256 internal constant H = 8;
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant N_COMP = 153;
    uint256 internal constant HINT_BYTES = 512;
    bytes internal constant ZEROS = hex"000000000000000000000000000000000000000000000000000000000000000036d2957414f51bae1b9150d24f8910e06c768be45e55fd8f25a1004d63dd4c7b7d417b7d5a4d735f67c1df566bf8797a624995c3293a834844811a572571cc1b354f45a4246f5cc015302c4b635b78857b22243b0c56f184599bf83977be80446d3e004b016d66be4ba232985e21451a5908210f3b2eebc67670bbb976b9db3e2ee6468d24553e5c6cafcf84017307766fc077326735dabd3515ec293d61a7ad1daae3a80beaa4a978f218da0a51c1ef567f769056db3fa31dbe9243466476656eb59c6154456c5b1a7c5cf055e435da77564cfc31dc40b316e0c50b0b6ac1e6487759517e98c1e10754bccf7bfe141c559e67280438ac12283522483138d52326cb500b7345473c45e8ceac2982fa6c207c209f32e63f0466577b07538bae7716a34a6f15b02f2b5e7401f91a84fefa690b57d00447eef66d6750ff17f105b20857f58415c6120d43585d5c583c1655246121405130e2c6035681b01f5261a07732de89685eeb142ed3be3d5b5921743a3602186ec0f9935109e584333895f37da34b6c0e8fc21e6161f449370fa004714506a42055340c449a68991c52c3054495488806f8359a4cc83bb022c6662a5d49f3122503b74777a551ca071af49d6c70e09b3e991b3f248b177a55dff2cd3d64047a2b41ea9a5d5a93ad645d54da73e9e08e363b8c2f7d5e9eae02633dc1235b79cc0e3c966261177c5411edaa93100edc226ed8a56704e6076177521cab24e0af1932be32ed67190c080d9f02e340b92f1f6966aed77bd5bb061026bff07e934aa8559e815d4aea957065d2339237a034334ee203f652357c1568733ebd0e75d93f40683f4c0f32db3b4b3a6f9368cf38fe6e61ef7658d9949f2b20b0a749d04f8501d74dee4d62714c2296a4ee3cccbb9c0532dc280577d3782e22177c7bc607e26b114af973a78ecc6f8a145d06dfc3cc674702482c86401e2578e1014f09c6ec1984c65313e8dd975bf124702d776f275b387f2e0a94002d0648868b6e2c624c18aea95471f4b8180ae1963a2bf9511d63c88d5911358e1136270862496a710d2a0e40f20e572385726d59ef15ef0aae52cddc615f9a88617025cfe0087a345e01fb99d75bd4d4dd4cb714de59b87a326885353f70a3cf1c6b9216221266ead049bd41087882c68400c2896f70184edf2e7cec290fee92b754432b622db4424b7ea716856dd255dd57d7495434a77e1e4b74417d7e4cede108e3532415273d5f0072ab050c3bd3bb49ce556663fa3ffe2368ff33499aa10d69faa6da50b0d2e200fce6bc61c08baa14bbea511a8a36ab74fb7dfc532a4a165a2356bf32b65b221a6f25f70fc0c9764a032c99512ff9bd0f37edce19d5a33006da398e649b08a322805ce733a7882d68f14e3b";

    bytes32[B][H] public snap;
    uint256[DEPTH] public filled;
    uint256[32] public roots;
    uint64 public epoch;
    uint64 public count;
    uint64 public compacted;
    uint64 public rootIndex;

    event Deposit(uint256 indexed epoch, uint256 index, uint256 note, uint256 meta);

    constructor(uint256 start) {
        if (start > 0) {
            for (uint256 h = 0; h < H; h++) {
                for (uint256 i = 0; i < B; i++) {
                    snap[h][i] = keccak256(abi.encode(h, i));
                }
            }
            for (uint256 i = 0; i < DEPTH; i++) {
                filled[i] = uint256(keccak256(abi.encode(i))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
                roots[i] = uint256(keccak256(abi.encode(i, 1))) & 0x3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff3fffffff;
            }
            epoch = uint64(start);
            compacted = uint64(start);
            rootIndex = 1;
        }
    }

    function _canonical(uint256 x) private pure {
        assembly ("memory-safe") {
            let M80 := 0x8000000080000000800000008000000080000000800000008000000080000000
            let MBIAS := 0x00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff00ffffff
            if and(or(x, add(x, MBIAS)), M80) { revert(0, 0) }
        }
    }

    function deposit(uint256 note, uint256 meta) external {
        _canonical(note);
        _canonical(meta);
        if (meta & ((1 << 192) - 1) != 0) revert();
        uint256 e = epoch;
        uint256 c = count;
        if (c == B) {
            if (e + 1 >= compacted + H) revert();
            e += 1;
            c = 0;
        }
        bytes32 prev = c == 0 ? bytes32(e) : snap[e % H][c - 1];
        snap[e % H][c] = keccak256(abi.encode(prev, note, meta));
        epoch = uint64(e);
        count = uint64(c + 1);
        emit Deposit(e, c, note, meta);
    }

    function _h(uint256 l, uint256 r, uint256 hOff, uint256 rcPtr) private pure returns (uint256) {
        return RescueHintedSwar.compressAt(l, r, hOff, rcPtr);
    }

    function compact(uint256[2][B] calldata entries, bytes calldata hints) external returns (uint256 cur) {
        if (hints.length != N_COMP * HINT_BYTES) revert();
        uint256 e = compacted;
        if (!(e < epoch || count == B)) revert();
        uint256 hOff;
        assembly { hOff := hints.offset }
        uint256 rcPtr = RescueHintedSwar.loadRc();
        bytes32 d = bytes32(e);
        uint256[B] memory lvl;
        for (uint256 i = 0; i < B; i++) {
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
            lvl[i] = _h(entries[i][0], entries[i][1] | 1, hOff, rcPtr);
            hOff += HINT_BYTES;
        }
        if (d != snap[e % H][B - 1]) revert();
        for (uint256 n = B; n > 1; n >>= 1) {
            for (uint256 j = 0; j < n / 2; j++) {
                lvl[j] = _h(lvl[2 * j], lvl[2 * j + 1], hOff, rcPtr);
                hOff += HINT_BYTES;
            }
        }
        cur = lvl[0];
        uint256 idx = e;
        bytes memory z = ZEROS;
        for (uint256 level = LOG_B; level < DEPTH; level++) {
            uint256 l;
            uint256 r;
            if (idx & 1 == 0) {
                filled[level] = cur;
                l = cur;
                assembly ("memory-safe") {
                    r := mload(add(z, add(32, shl(5, level))))
                }
            } else {
                l = filled[level];
                r = cur;
            }
            cur = _h(l, r, hOff, rcPtr);
            hOff += HINT_BYTES;
            idx >>= 1;
        }
        uint256 ri = (rootIndex + 1) % 32;
        roots[ri] = cur;
        rootIndex = uint64(ri);
        compacted = uint64(e + 1);
    }

    function checkSnapshot(uint256 e, uint256[2][] calldata entries) external view returns (bool) {
        uint256 k = entries.length;
        if (k == 0 || k > B || e > epoch || e + H <= epoch) revert();
        if (e == epoch && k > count) revert();
        bytes32 d = bytes32(e);
        for (uint256 i = 0; i < k; i++) {
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
        }
        return d == snap[e % H][k - 1];
    }
}

