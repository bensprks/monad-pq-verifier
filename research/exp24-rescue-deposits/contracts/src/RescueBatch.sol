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
    bytes internal constant ZEROS = hex"000000000000000000000000000000000000000000000000000000000000000036d2957414f51bae1b9150d24f8910e06c768be45e55fd8f25a1004d63dd4c7b351410f06f428f0d045330273c818a594fc021a6089080d66a221aa40a4f18953177e8c2019ad39a4ad79ce359b91b794df942a96c889ced43587651472567636f49f4fb0f95cf4a32233f6a306864704bd84c58357b60081825227c6d57cfce662fcb9a7b6e547079a665d355dc44e466717eb974446a002a4e41c41fd3266b36b12e136876c52b54f6a96133fdc39d4ae96fbd59bf9ed87212a1ec545b8d4d3ab5e34c59ab1aec5402a5741af571f0672f0a4b019b8e4b394cad9055a802802c6595c74a52dd1f7858fd79096deadf19a8479818343c2268fefb976bcae9440bdfb2cc3f0e6f2f015f4ceb7242f1273aa46bc059badfda5eb7a3fa24c826c6045e8943305682f6795f10d33b2b9041183183b919a3068d7ec7d97801ff04e645386e726f195d366e1e002a2632fe11389de348342644f04d5ae60138f247022d92ec397c707e8465e6d4990fac469c2c1deb020abf878b3a3382083b55a4170974aec90878e543036caef71da5865021fa349c49ca3cb70900bd456a924a154d7a65220a2480a754a12c662c6a824706d35622296e9836633a4928585d8d321c4524c41bc348cf33a9de132471001d67d705cd082e070b0c23974028f0ff416307f3da074485cc54b6d6d65ee19a9e2d7d46b13b06153a4e986e6954edcc080b37e06c38f22039503d35903046b3fb754bc68072cc6ba43be7e973600311c57a94862f5872df5e4af9c6e81d227e9c45da0ad912adba9a4338b0d97d60542069001eaa5edb6bba1a59e14e6900ad846f2a50812c889e3f6088190c30095582694d687636c3df9410eeaba622e714b27136f3941f984cf506b1f2e66b5db6173cef03b62ed02b7a3198133e1351301d3ab1a77542e7f9697333030628f8f6750a040f18426f8a8a3843efe81424fc1e25a6b84d024a9bc6136d211e575ea988234072a80096d0455511bed60d3fa39364d9d0364c755983432566793aafd1b705c08cbd35e8d4656ccc6af9360925e21bb8f7170cc6726d4f2fdb65103c638c5125d5282fa223986aeb61d77e4107d510bd700d04a18f4a632c25ba7a20e5bb5ff1aa023b7aab991ee31cd8456c037453e869cd55b13898235569112214908d3783c7286fd8737f49c73a8f61c58a30751223c939832274360e7e4e3605888a0edc536e3179727f5a26c8a42526dd0749551b0c3c708492588b6cbb21d2a358252293140f02cdc94da2cb2a39194bfa054eceb44000ba834ac0bfea79e8796100ec17db53b3f1291e78462b31a2e8b548d0845672b3e6b76560b1d94e00682765dd43642e59ab371441138834044c82496e2a7c4c691cff35890e3766a5119e";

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
    bytes internal constant ZEROS = hex"000000000000000000000000000000000000000000000000000000000000000036d2957414f51bae1b9150d24f8910e06c768be45e55fd8f25a1004d63dd4c7b351410f06f428f0d045330273c818a594fc021a6089080d66a221aa40a4f18953177e8c2019ad39a4ad79ce359b91b794df942a96c889ced43587651472567636f49f4fb0f95cf4a32233f6a306864704bd84c58357b60081825227c6d57cfce662fcb9a7b6e547079a665d355dc44e466717eb974446a002a4e41c41fd3266b36b12e136876c52b54f6a96133fdc39d4ae96fbd59bf9ed87212a1ec545b8d4d3ab5e34c59ab1aec5402a5741af571f0672f0a4b019b8e4b394cad9055a802802c6595c74a52dd1f7858fd79096deadf19a8479818343c2268fefb976bcae9440bdfb2cc3f0e6f2f015f4ceb7242f1273aa46bc059badfda5eb7a3fa24c826c6045e8943305682f6795f10d33b2b9041183183b919a3068d7ec7d97801ff04e645386e726f195d366e1e002a2632fe11389de348342644f04d5ae60138f247022d92ec397c707e8465e6d4990fac469c2c1deb020abf878b3a3382083b55a4170974aec90878e543036caef71da5865021fa349c49ca3cb70900bd456a924a154d7a65220a2480a754a12c662c6a824706d35622296e9836633a4928585d8d321c4524c41bc348cf33a9de132471001d67d705cd082e070b0c23974028f0ff416307f3da074485cc54b6d6d65ee19a9e2d7d46b13b06153a4e986e6954edcc080b37e06c38f22039503d35903046b3fb754bc68072cc6ba43be7e973600311c57a94862f5872df5e4af9c6e81d227e9c45da0ad912adba9a4338b0d97d60542069001eaa5edb6bba1a59e14e6900ad846f2a50812c889e3f6088190c30095582694d687636c3df9410eeaba622e714b27136f3941f984cf506b1f2e66b5db6173cef03b62ed02b7a3198133e1351301d3ab1a77542e7f9697333030628f8f6750a040f18426f8a8a3843efe81424fc1e25a6b84d024a9bc6136d211e575ea988234072a80096d0455511bed60d3fa39364d9d0364c755983432566793aafd1b705c08cbd35e8d4656ccc6af9360925e21bb8f7170cc6726d4f2fdb65103c638c5125d5282fa223986aeb61d77e4107d510bd700d04a18f4a632c25ba7a20e5bb5ff1aa023b7aab991ee31cd8456c037453e869cd55b13898235569112214908d3783c7286fd8737f49c73a8f61c58a30751223c939832274360e7e4e3605888a0edc536e3179727f5a26c8a42526dd0749551b0c3c708492588b6cbb21d2a358252293140f02cdc94da2cb2a39194bfa054eceb44000ba834ac0bfea79e8796100ec17db53b3f1291e78462b31a2e8b548d0845672b3e6b76560b1d94e00682765dd43642e59ab371441138834044c82496e2a7c4c691cff35890e3766a5119e";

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
    bytes internal constant ZEROS = hex"000000000000000000000000000000000000000000000000000000000000000036d2957414f51bae1b9150d24f8910e06c768be45e55fd8f25a1004d63dd4c7b351410f06f428f0d045330273c818a594fc021a6089080d66a221aa40a4f18953177e8c2019ad39a4ad79ce359b91b794df942a96c889ced43587651472567636f49f4fb0f95cf4a32233f6a306864704bd84c58357b60081825227c6d57cfce662fcb9a7b6e547079a665d355dc44e466717eb974446a002a4e41c41fd3266b36b12e136876c52b54f6a96133fdc39d4ae96fbd59bf9ed87212a1ec545b8d4d3ab5e34c59ab1aec5402a5741af571f0672f0a4b019b8e4b394cad9055a802802c6595c74a52dd1f7858fd79096deadf19a8479818343c2268fefb976bcae9440bdfb2cc3f0e6f2f015f4ceb7242f1273aa46bc059badfda5eb7a3fa24c826c6045e8943305682f6795f10d33b2b9041183183b919a3068d7ec7d97801ff04e645386e726f195d366e1e002a2632fe11389de348342644f04d5ae60138f247022d92ec397c707e8465e6d4990fac469c2c1deb020abf878b3a3382083b55a4170974aec90878e543036caef71da5865021fa349c49ca3cb70900bd456a924a154d7a65220a2480a754a12c662c6a824706d35622296e9836633a4928585d8d321c4524c41bc348cf33a9de132471001d67d705cd082e070b0c23974028f0ff416307f3da074485cc54b6d6d65ee19a9e2d7d46b13b06153a4e986e6954edcc080b37e06c38f22039503d35903046b3fb754bc68072cc6ba43be7e973600311c57a94862f5872df5e4af9c6e81d227e9c45da0ad912adba9a4338b0d97d60542069001eaa5edb6bba1a59e14e6900ad846f2a50812c889e3f6088190c30095582694d687636c3df9410eeaba622e714b27136f3941f984cf506b1f2e66b5db6173cef03b62ed02b7a3198133e1351301d3ab1a77542e7f9697333030628f8f6750a040f18426f8a8a3843efe81424fc1e25a6b84d024a9bc6136d211e575ea988234072a80096d0455511bed60d3fa39364d9d0364c755983432566793aafd1b705c08cbd35e8d4656ccc6af9360925e21bb8f7170cc6726d4f2fdb65103c638c5125d5282fa223986aeb61d77e4107d510bd700d04a18f4a632c25ba7a20e5bb5ff1aa023b7aab991ee31cd8456c037453e869cd55b13898235569112214908d3783c7286fd8737f49c73a8f61c58a30751223c939832274360e7e4e3605888a0edc536e3179727f5a26c8a42526dd0749551b0c3c708492588b6cbb21d2a358252293140f02cdc94da2cb2a39194bfa054eceb44000ba834ac0bfea79e8796100ec17db53b3f1291e78462b31a2e8b548d0845672b3e6b76560b1d94e00682765dd43642e59ab371441138834044c82496e2a7c4c691cff35890e3766a5119e";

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
    bytes internal constant ZEROS = hex"000000000000000000000000000000000000000000000000000000000000000036d2957414f51bae1b9150d24f8910e06c768be45e55fd8f25a1004d63dd4c7b351410f06f428f0d045330273c818a594fc021a6089080d66a221aa40a4f18953177e8c2019ad39a4ad79ce359b91b794df942a96c889ced43587651472567636f49f4fb0f95cf4a32233f6a306864704bd84c58357b60081825227c6d57cfce662fcb9a7b6e547079a665d355dc44e466717eb974446a002a4e41c41fd3266b36b12e136876c52b54f6a96133fdc39d4ae96fbd59bf9ed87212a1ec545b8d4d3ab5e34c59ab1aec5402a5741af571f0672f0a4b019b8e4b394cad9055a802802c6595c74a52dd1f7858fd79096deadf19a8479818343c2268fefb976bcae9440bdfb2cc3f0e6f2f015f4ceb7242f1273aa46bc059badfda5eb7a3fa24c826c6045e8943305682f6795f10d33b2b9041183183b919a3068d7ec7d97801ff04e645386e726f195d366e1e002a2632fe11389de348342644f04d5ae60138f247022d92ec397c707e8465e6d4990fac469c2c1deb020abf878b3a3382083b55a4170974aec90878e543036caef71da5865021fa349c49ca3cb70900bd456a924a154d7a65220a2480a754a12c662c6a824706d35622296e9836633a4928585d8d321c4524c41bc348cf33a9de132471001d67d705cd082e070b0c23974028f0ff416307f3da074485cc54b6d6d65ee19a9e2d7d46b13b06153a4e986e6954edcc080b37e06c38f22039503d35903046b3fb754bc68072cc6ba43be7e973600311c57a94862f5872df5e4af9c6e81d227e9c45da0ad912adba9a4338b0d97d60542069001eaa5edb6bba1a59e14e6900ad846f2a50812c889e3f6088190c30095582694d687636c3df9410eeaba622e714b27136f3941f984cf506b1f2e66b5db6173cef03b62ed02b7a3198133e1351301d3ab1a77542e7f9697333030628f8f6750a040f18426f8a8a3843efe81424fc1e25a6b84d024a9bc6136d211e575ea988234072a80096d0455511bed60d3fa39364d9d0364c755983432566793aafd1b705c08cbd35e8d4656ccc6af9360925e21bb8f7170cc6726d4f2fdb65103c638c5125d5282fa223986aeb61d77e4107d510bd700d04a18f4a632c25ba7a20e5bb5ff1aa023b7aab991ee31cd8456c037453e869cd55b13898235569112214908d3783c7286fd8737f49c73a8f61c58a30751223c939832274360e7e4e3605888a0edc536e3179727f5a26c8a42526dd0749551b0c3c708492588b6cbb21d2a358252293140f02cdc94da2cb2a39194bfa054eceb44000ba834ac0bfea79e8796100ec17db53b3f1291e78462b31a2e8b548d0845672b3e6b76560b1d94e00682765dd43642e59ab371441138834044c82496e2a7c4c691cff35890e3766a5119e";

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

