// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Rescue24HintedSwar} from "./Rescue24HintedSwar.sol";

contract Rescue24SwarPool32 {
    uint256 internal constant B = 32;
    uint256 internal constant LOG_B = 5;
    uint256 internal constant DEPTH = 32;
    uint256 internal constant H = 4;
    uint256 internal constant N_COMP = 90;
    uint256 internal constant HINT_BYTES = 768;
    bytes internal constant ZEROS = hex"0000000000000000000000000000000000000000000000000000000000000000779f525a4a0af873308386ab19be1fda293a50bc3b54391a7a047e5277bd2e1f1058336309dc5d2e09e9df9d5638032309e7871f2666cbe2193411f51ba1d8ad5e22c2c027ced73b3d8e47b20811b951163964df0f4a49941c9b9b9f193298123cc56c963779f9aa5c05f43a31b9d595233692e050ec945e4baf912a6cf2ce912d6ed10c2165a9db2ece218544b0cbac7b0091e14f5450b62cccb81a62297f7a44156bff52ff510107b0b09d5323f1556c761a5734239e1f4622bf526d4f07075d4797af6ac1b2967652ab2014e5e9494bba0f8f1ce8ed241d769f646bd13e251861697d0ae0747c2470c9da23784ce462b853365adc33750b50ab193b99d3bc392149447eccbce16fb6b7d85381459073c28dfa075c96d244ced8811574ad2c321ea1f97e4f79411efb07167d4e1f515eb1b1ae5cdaedd11cfad53e7e409802492be45b3cda41106b507daf224ee89c23e9238c3befc8741fc03ece6c27e98d277cfeb038ef491b7671468570d0e76138c6f00b5882e5244002c1871bcc90df2201bc4345360aa47e09609e341a5708613577ef58f5ae9a39d2751709fcae063973dafb16e5035f0d8659442254a8c34045c75f4c3556ff4dab7fbc54af76dd27e45d350ab0888670b026ad4f7534bd599ca0f5028eda323f3d4dee03b5765a6b102cec75d550c21d7f348b6b9cc3140dbf805e672fb59a1c2de27b20dc77175c64f92e7498807e6a1135407598b1607e4077a43cff99cd75fa5b3e24db155e2d7be76c4a1dd8e00dbb929d17197e205809e1ea42274fb477d2c2a630ef457d1daf203b551a28d768a0452b532bcf640ff637b94a5005c17d5dce28567705f52112653c32002bcd69107d4240a1c4b529cabc1855cf059473176188629636d8562b283d6881623845fb3119675005c657f901b3533ecf7b751cb8b72137877b3d25b39e7d477d43538ac06e35eac9d035eed3c63ae8241229f9c76050440c5071a378c47ab211e5643ae38c783cdd0f26b245d815d206bd6cad15f549eec71d026b837816148ae71b512a9830695bd734ad5ec730f575127111f6f414662b4729c3858a49921d3e69f37472293b2d7b704423df0dee04f939c2054656871f952e60bec65d407b7d68629d06692fa7ea1a10f2837d686a496fb3633a50d9767e694895d66fe27bd26767baa85c0acb6c45e907f76161840409a1806a4fcd176227d7c87c0e9d9a096d7548af0dd6a6dc109cea084aeb31485c675a0c6938061666aba5bd1f5555c17e4a1dca65dc9b5d745b07b654b8391b6f748f63014567e66abd76e5603c146b31d1cdf45e472e1c73d6b9963514ea3f5e680cf4500c54bf6a7eb319591267cb55485aef57d8d35b35eae98671b206e3360c148809149277";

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

    function _h(uint256 l, uint256 r, uint256 domainTag, uint256 hOff, uint256 rcPtr) private pure returns (uint256) {
        return Rescue24HintedSwar.compressAt(l, r, domainTag, hOff, rcPtr);
    }

    function compact(uint256[2][B] calldata entries, bytes calldata hints) external returns (uint256 cur) {
        if (hints.length != N_COMP * HINT_BYTES) revert();
        uint256 e = compacted;
        if (!(e < epoch || count == B)) revert();
        uint256 hOff;
        assembly { hOff := hints.offset }
        uint256 rcPtr = Rescue24HintedSwar.loadRc();
        bytes32 d = bytes32(e);
        uint256[B] memory lvl;
        for (uint256 i = 0; i < B; i++) {
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
            lvl[i] = _h(entries[i][0], entries[i][1], Rescue24HintedSwar.DOMAIN_LEAF, hOff, rcPtr);
            hOff += HINT_BYTES;
        }
        if (d != snap[e % H][B - 1]) revert();
        for (uint256 n = B; n > 1; n >>= 1) {
            for (uint256 j = 0; j < n / 2; j++) {
                lvl[j] = _h(lvl[2 * j], lvl[2 * j + 1], Rescue24HintedSwar.DOMAIN_NODE, hOff, rcPtr);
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
            cur = _h(l, r, Rescue24HintedSwar.DOMAIN_NODE, hOff, rcPtr);
            hOff += HINT_BYTES;
            idx >>= 1;
        }
        uint256 ri = (rootIndex + 1) % 32;
        roots[ri] = cur;
        rootIndex = uint64(ri);
        compacted = uint64(e + 1);
    }
}


contract Rescue24SwarPool64 {
    uint256 internal constant B = 64;
    uint256 internal constant LOG_B = 6;
    uint256 internal constant DEPTH = 32;
    uint256 internal constant H = 4;
    uint256 internal constant N_COMP = 153;
    uint256 internal constant HINT_BYTES = 768;
    bytes internal constant ZEROS = hex"0000000000000000000000000000000000000000000000000000000000000000779f525a4a0af873308386ab19be1fda293a50bc3b54391a7a047e5277bd2e1f1058336309dc5d2e09e9df9d5638032309e7871f2666cbe2193411f51ba1d8ad5e22c2c027ced73b3d8e47b20811b951163964df0f4a49941c9b9b9f193298123cc56c963779f9aa5c05f43a31b9d595233692e050ec945e4baf912a6cf2ce912d6ed10c2165a9db2ece218544b0cbac7b0091e14f5450b62cccb81a62297f7a44156bff52ff510107b0b09d5323f1556c761a5734239e1f4622bf526d4f07075d4797af6ac1b2967652ab2014e5e9494bba0f8f1ce8ed241d769f646bd13e251861697d0ae0747c2470c9da23784ce462b853365adc33750b50ab193b99d3bc392149447eccbce16fb6b7d85381459073c28dfa075c96d244ced8811574ad2c321ea1f97e4f79411efb07167d4e1f515eb1b1ae5cdaedd11cfad53e7e409802492be45b3cda41106b507daf224ee89c23e9238c3befc8741fc03ece6c27e98d277cfeb038ef491b7671468570d0e76138c6f00b5882e5244002c1871bcc90df2201bc4345360aa47e09609e341a5708613577ef58f5ae9a39d2751709fcae063973dafb16e5035f0d8659442254a8c34045c75f4c3556ff4dab7fbc54af76dd27e45d350ab0888670b026ad4f7534bd599ca0f5028eda323f3d4dee03b5765a6b102cec75d550c21d7f348b6b9cc3140dbf805e672fb59a1c2de27b20dc77175c64f92e7498807e6a1135407598b1607e4077a43cff99cd75fa5b3e24db155e2d7be76c4a1dd8e00dbb929d17197e205809e1ea42274fb477d2c2a630ef457d1daf203b551a28d768a0452b532bcf640ff637b94a5005c17d5dce28567705f52112653c32002bcd69107d4240a1c4b529cabc1855cf059473176188629636d8562b283d6881623845fb3119675005c657f901b3533ecf7b751cb8b72137877b3d25b39e7d477d43538ac06e35eac9d035eed3c63ae8241229f9c76050440c5071a378c47ab211e5643ae38c783cdd0f26b245d815d206bd6cad15f549eec71d026b837816148ae71b512a9830695bd734ad5ec730f575127111f6f414662b4729c3858a49921d3e69f37472293b2d7b704423df0dee04f939c2054656871f952e60bec65d407b7d68629d06692fa7ea1a10f2837d686a496fb3633a50d9767e694895d66fe27bd26767baa85c0acb6c45e907f76161840409a1806a4fcd176227d7c87c0e9d9a096d7548af0dd6a6dc109cea084aeb31485c675a0c6938061666aba5bd1f5555c17e4a1dca65dc9b5d745b07b654b8391b6f748f63014567e66abd76e5603c146b31d1cdf45e472e1c73d6b9963514ea3f5e680cf4500c54bf6a7eb319591267cb55485aef57d8d35b35eae98671b206e3360c148809149277";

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

    function _h(uint256 l, uint256 r, uint256 domainTag, uint256 hOff, uint256 rcPtr) private pure returns (uint256) {
        return Rescue24HintedSwar.compressAt(l, r, domainTag, hOff, rcPtr);
    }

    function compact(uint256[2][B] calldata entries, bytes calldata hints) external returns (uint256 cur) {
        if (hints.length != N_COMP * HINT_BYTES) revert();
        uint256 e = compacted;
        if (!(e < epoch || count == B)) revert();
        uint256 hOff;
        assembly { hOff := hints.offset }
        uint256 rcPtr = Rescue24HintedSwar.loadRc();
        bytes32 d = bytes32(e);
        uint256[B] memory lvl;
        for (uint256 i = 0; i < B; i++) {
            d = keccak256(abi.encode(d, entries[i][0], entries[i][1]));
            lvl[i] = _h(entries[i][0], entries[i][1], Rescue24HintedSwar.DOMAIN_LEAF, hOff, rcPtr);
            hOff += HINT_BYTES;
        }
        if (d != snap[e % H][B - 1]) revert();
        for (uint256 n = B; n > 1; n >>= 1) {
            for (uint256 j = 0; j < n / 2; j++) {
                lvl[j] = _h(lvl[2 * j], lvl[2 * j + 1], Rescue24HintedSwar.DOMAIN_NODE, hOff, rcPtr);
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
            cur = _h(l, r, Rescue24HintedSwar.DOMAIN_NODE, hOff, rcPtr);
            hOff += HINT_BYTES;
            idx >>= 1;
        }
        uint256 ri = (rootIndex + 1) % 32;
        roots[ri] = cur;
        rootIndex = uint64(ri);
        compacted = uint64(e + 1);
    }
}

