// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Rescue24HintedSwar} from "../../src/hash/Rescue24HintedSwar.sol";

/// @dev External harness so tests can pass `bytes calldata` hints to `Rescue24HintedSwar`.
contract Rescue24Harness {
    function permute24(uint256[24] memory st, bytes calldata hints) external pure returns (uint256[24] memory) {
        return Rescue24HintedSwar.permute24(st, hints);
    }

    function compress24(uint256 left, uint256 right, uint256 domainTag, bytes calldata hints)
        external
        pure
        returns (uint256)
    {
        return Rescue24HintedSwar.compress24(left, right, domainTag, hints);
    }

    function compressTwoBatch(
        uint256 l0,
        uint256 r0,
        uint256 dom0,
        uint256 l1,
        uint256 r1,
        uint256 dom1,
        bytes calldata hints
    ) external pure returns (uint256 d0, uint256 d1) {
        Rescue24HintedSwar.Compression[] memory batch = new Rescue24HintedSwar.Compression[](2);
        batch[0] = Rescue24HintedSwar.Compression(l0, r0, dom0);
        batch[1] = Rescue24HintedSwar.Compression(l1, r1, dom1);
        uint256[] memory digests = Rescue24HintedSwar.compressBatch(batch, hints);
        return (digests[0], digests[1]);
    }
}

/// @title Rescue24HintedSwarTest
/// @notice Differential and mutation tests for Athena `RESCUE(p, 24, 8)` true capacity-8 sponge.
contract Rescue24HintedSwarTest is Test {
    uint256 private constant P = Rescue24HintedSwar.P;
    Rescue24Harness private harness;

    function setUp() public {
        harness = new Rescue24Harness();
    }

    function test_AthenaT24TestVector() public view {
        uint256[24] memory st;
        for (uint256 i = 0; i < 24; ++i) {
            st[i] = i;
        }
        bytes memory h =
            hex"734dca8462e559d0608bf96d6be2ca3a7d26e343568fdcb20ac938782155b6354714ea0c13034d88799db29a06b09bca020eb498611b11ca749e8c9f6de1892f6bef632e78a4fd92790731366873236651ae548972c88f7d448e314920776c350c1b28d776b7030c6636271636c6e2102069f5eb4f56970a4496b7906db589de45b25f2a73d38bc370673d71482bb0b53301749e002e568c55334a060829b31328f62fc83022cfdd27280a0e748aeb042edb9dfc49949fdf73ac24a81edd153b6a0d2bbb045bd9be36a4516b4d1dfdf11a27a76132e03e5c1851ef615224f35917b7fcc7505e8ccd5a03114c01c662406c7862a9797970f66e4b98837ad4c1a86d9f96c85bdf8ea5542956456cd988a51d411e4b403716463ec4d7e15c1f8d98160972875f66370e389f92941838a32b21e3bb9e20d1fe8a2abe7e3d049617d71b1d6ca314d5916249a6fabc682dfe4b2e4173bd63aa46383f0598e16021df91201edafc7acda9942db687086333d0db11e70bed75839a0603ba69665c02e9fc0ea6feab311df6dd016a4f820cdf5d5908525f1762d7ab0121979f3852a35efe31e1dd48167058a5023844fe6c2e8c140d5c8bb80e7a087e431c20083c693db6084a9c863c7fb37446dc951e1b3a0df671302cb2556157b656a1dad541e8152e434db0555e027c9b62d913a03b9e0df65baef8303b2306c7261a8c8336cb66d4305f750f43a8356c3a0ca76c7c1cc0200003608936a02dcd344d534e6646722e2134699a49c15cc616e10d040674402437755552375beba171e5f05a6f6284072e37ae2a4e9c2ed262bece2055d8ba1367c20b53383846554a5af17a67a63f2e68280fc635c9500424548b8f22c6b7a56fe3bb1f0bdc740922f0e14a3f03b8b1703027366ed3980c2fd292c624b927b55ab6f87e5dbe831965691afd2650ac0e0ab6132e6104ea2f1a99725202dfd7a7436a5bda4e2dc5b072bb7e0c7e6dd89e7bb5e2ab7137f63f15d9465b1082617576b3314940ca59e36e7b09c5613630da599793d546647c755e7c3660372c241a4b62869776472b4939d3c6dd6017738d";
        uint256[24] memory got = harness.permute24(st, h);
        uint256[24] memory want = [
            uint256(0x4af68973),
            0x0933bcfc,
            0x65773171,
            0x005a6d33,
            0x0d4a90ab,
            0x41f6d9b2,
            0x5f726b39,
            0x7b775845,
            0x378f7d7f,
            0x0176ea5e,
            0x6cc0c5f0,
            0x0032fe4e,
            0x3785ac44,
            0x077e14b4,
            0x76ec5c3d,
            0x7995f9bd,
            0x2cae139f,
            0x2a749a81,
            0x7002af64,
            0x70ae1a80,
            0x79a9b79b,
            0x0e5f86fa,
            0x22612824,
            0x0974e491
        ];
        for (uint256 i = 0; i < 24; ++i) {
            assertEq(got[i], want[i], "athena t=24 tv");
        }
    }

    function test_MaxBoundaryPMinus1() public view {
        uint256[24] memory st;
        for (uint256 i = 0; i < 24; ++i) {
            st[i] = P - 1;
        }
        bytes memory h =
            hex"711a45dc2e8daba87d14db8b22d0bc4b57c289385f721c416b36d58f673d00352b6fe7c215f2d47b6f33a2cf501e15dc36dbd7661e63146e337cf5c857a27d1f347f495f4733135a69faf94e741bc61b62fb70ee2cc8afd722685f39481ce13074adbfed0c811baf5700ce8a7c1423573c989e1826fc704c66d6f88a3e2f6ff50239288c56606bc1165adf2426c0effc632f68aa70bfb5986e9195296f65c63f005a09f739a21b1842458f687e0186552293039a663195a5506bd63d407360050e83f9ba43cfb32066042e9d574ddc267999514f4c8560cf51376d2701f7799d6f3ccf5e09dcbaf5268d0ca410c49bab19dc5afb4922a99502bea3ea68b2a5e667b1a2280ec462736fa748874a4e8a501af0b57b1a922cbd67afd8bc6a2f946353b2db1e6775f07c6ecb3d060ff4cab748fd7d8c0373250d2baa568735219aa454affcc726eb010f6e476c647b11705a307cdf381db5fd19761409d65572fd8640162b9c177649716615f45a3732aa434f34c1755df7ed3b7b57322e1e7fd6075855c4e224f935c24a444fd0233abf950b7f38de45edcb8f773ee61a623cd00d4e4d8929677f01764bf933eb1240c3ce6b4b130e02aba3a01fa24bfc484df4cc6e505dc45ad0540477027e6b35ca9150524a774272a8973d4f9058ea254c680a603f0fe25006f8a13b8fc2c00bcee0341f3066b213a31d051e7d79122f9f173b0c4f47ac473f1f4f4acba75418eb78e9357571030539ce8b5a8c179c303d4fdf364aca1d2e41f3c10f08bc55667fc05603483ce66a3aa7006af2e8545dab53d739e8310a7381d9b0293f7a5654a124ba2403143256d3158d5fdd1b595bdbf7102a34a7f840a29a422d8b0f125b0dd13578c3553575dbe0ad75f8ebd17ec5e34231590fd820a3301d7b70b61e3f1e795202873ca460cb4e4736dd3b973fa76aeb6327c8df033abd9d63c404330936ec3666418b30714214d30c2d3bc31f0784883437d32816b0cb8003253d8226efb8d13c0eebc10e7bbf177d514359616765bc0765ff17266acc6d44bea507027b1bdf0e3c8ba533c3ab147e80971f7b26847e";
        uint256[24] memory got = harness.permute24(st, h);
        uint256[24] memory want = [
            uint256(0x65d4f3bc),
            0x6ca452be,
            0x4642eb78,
            0x54973a99,
            0x35afcdba,
            0x71228bea,
            0x4a8c8029,
            0x501ea00d,
            0x59315b8d,
            0x72eac90f,
            0x7b41a029,
            0x09c1251a,
            0x1f4e7ce6,
            0x39ae7349,
            0x1b80d741,
            0x678f8db0,
            0x32d156c1,
            0x2039c53e,
            0x0561f2ba,
            0x38eb7513,
            0x05159ccc,
            0x2db3886f,
            0x342fd37d,
            0x7611e93b
        ];
        for (uint256 i = 0; i < 24; ++i) {
            assertEq(got[i], want[i], "max perm");
        }

        bytes memory hc =
            hex"408921a46ec7123360824887347d8cba3185c8e876e5ad295ceba1a3612ca98a4af8586b10a4f7a413e224ab2c5416103224411a0295356c01ff209903eb26484c3fa9cb21480f5713177cb0469fe25e68197312374f84dc43c21c43726cf5384dcd6d6f464e0a222e29d25059810be82f09f46e6a55150a18d841eb1a530a85467f25bf02e18c164ad4a32e6fac34500355fb0907dc4b36536bcf8d730d056a7eb92722577b87f30170a88a385384d6591f0b13418aef375cf46a3656861d165a88320e1ab6904f6f0ab6545426c32d0770db1c44b113876b08e20a65b25f3c56573cb5535126ee720f522765bd6f54507c0e542da9433c50ac20041be1e0ba6e9b8f9838055d9f560c9f574a456abc1936a5b64bdb6c6451c47d7d3634ead4322a34be391192794b0b367f7051febc65d90c1738879f50394914fc5c2084243842661e053d77a204268bbe1d5987aa3c6686bf2335e5955186b4cf1806dc1c64e2dc76338e82fa5d8c1f3023caa81b6efe167d37d0db82597260b7449c13b15062dd0845ee63936f8ee9e71d64208d2f9ab71467091e5e7d2303997d45173c253edcb211e3f62d191d1b01110826010f978b28486cc0b44603a7d860aa012f6ae5365940e04c5066a3d74f7a55257347e4c27c391978d35f520396737c84085f8e25e408f7cbf530797e7c2eebf7045ed76a981fb7b0413bcd034d108e1d2568509a844cdd90cb35d29397015797714d6ea8da276b3105509929447bb5d06e651aa5d826b84eed569439e97cbb8c543181d2f53050761f5447f67e438838ee470cdff27edde17c111e36d6608f8a8e266d9af35f311d073d8a6b915bbf172b20b736634231e4892f3c659c25aa4f9e3bc816b25288d39106663cb709387aca7da8d24b41b950fd6faad80229a605f2011ae8aa3ecc22ba131cf7be684502a606f72f3f727ad7ae0e5dad4a580c267011b88e7f3e9c8a575dbd0271322766d019de2fbd567978927ef5f5186eafaebe4cd7454b0ae2761075b7730935e04ac54cf015751129b7fb1325a33c3f45e5455f37ac9f26db2065251f88a20c874f84";
        uint256 maxWord = 0x7f0000007f0000007f0000007f0000007f0000007f0000007f0000007f000000;
        assertEq(
            harness.compress24(maxWord, maxWord, P - 1, hc),
            0x6fbb34ae60af431b62c636c75143beea1bec84e62219b62f7be982c3694bc223,
            "max compress"
        );
    }

    function test_NonInvertibilityAndDomainSeparation() public view {
        // (a', b', c') = permute_24^{-1}(D || R):
        // c' != IV_8 = [DOMAIN_NODE, 0..0], so true capacity-8 sponge compression of (a', b') != D.
        uint256 aPrime = 0x424e40867743516d7007442c4825fed517572bfb5bbd500f5de51df452681a4a;
        uint256 bPrime = 0x0b9c50eb62656fe0267a51d91575d093787745d861874c5b7a409f7558d3ef79;
        uint256 targetD = 0x364cbe736e4bc2f347a066ca393448c737c0790466ffd8773f3fd7ee4e407779;
        uint256 wantNode = 0x324a60c43d91c1f8466d504633bba66f6fdddaae5d116a322350ede122ecd719;
        uint256 wantLeaf = 0x440a87ff66bb07ac274464a9322b316141b13dbf224563234cb217605009a543;
        bytes memory hNode =
            hex"64f6bc07012d52cd290815cd6aea89c634192363332783f718fb43a923c0295c34f3d7c86314da016ebbc18b38296085054ce7ee61763f114c0d704c5e6e3f61270f46f01071578112b487995d338ebd1f4dee685c7cf2b426211dfa2eea0a177a4f2ce153d534090adb83e37075e2e521e440c85f4a2d47170d09780cd3ca0c514aff5b1fe00c096c1cfc3524a01e5556334d7740bd4cd06864c0a34a288bd472842adf227d5faf0bfb11e46877a1483e0b1d8068040b58772a07d343fb433c091217e47703cccc54ba063f5bbb94e87b1399532e4ebc3f53cf5f70497784b03443aef94ed5958c4fa770c82e77544b2871c13e707de46645a644a333f2b1154f7ca7521801e80a158ad1dd4ee38c3f052a6fbd26f6ea3e271145d245391aa73fcca99d6d308d65643dc7522b1c47ea53dd8c782ab4b30d3f2687a15ceb33f10587f56855689b50777f0c317e46d6256a73acae3df7fd3d57272fe755d64e2f3a8596397ad218d21db2823f672cb4ac4414d2761df710d5064bfba24848785f3402357a68fa8c04236ff8290ad92d9e4cf2524f27b2a17072e538c373416c3d198e73571ace50331990b0581903b53e0c79ac7c361a27be1a16e07943144e7e6811db093b838a891bef6c626ece064776fa3dbb36a2e25c44dbdd9b493c1e2576524e4564bea6e7485ae0e0397c3b34792548e60dbd59ff3094a2cc36c5712903f4b54f588a1aa80c961120732e99863f6c98cb7eff1d996d3456a62fde1c561f2f1aa84bdb7f10155f4eeb6a31179c570dd3552686c74d10cc9f7707d15e646e975ffc65faa4c4133d9c4b28f11eb1790cacb068a2d41538804ee0277a47de78b5291327bae7ba514bc88f72c2a46844380cd2476b9e8c23f36c754d5db044232db5ac5527625f3f07d53f4f418f495916994050166a39202d533a5a999ac1304c214f4dc4e6b74cedbf13659696e439597509334de5427709afa46ed6c4633ff78a6670adc3ba14a700cf312e469a6affcda40368ac9567cc3aa27dbc4cc41cd4e5c13c9e5c953ee20f4679ee112577bb1d472efb9da216283d9a0ff595aa";
        bytes memory hLeaf =
            hex"3e97d284659c2f930783c6613cc64c522f1e559801d4b88605afa5e37c8c8a4356343dcc5a18dd85633fbad63a607b6621f81b64434889c554752e231fb962070eda7e4346e2c66f0bd2753d38cdf1c77710bffb28baebde71bf4821382b14ba601837691777385a40a6f59f03d4bfea573907ec01c567c060af7145624aa3842926df6b52a4dd870715761826bbe2b6743f9f8a1b2e725d023c91f11fc4256766a176833854dcc93ed972737db88c34564e9f8b266273d54170a9067bfdca532086f70a47d674107a3b05241d18ed2b2aa36cec7908fdfe0c1e30382508504f4b25c0e909897b70118629380d3f93d4797db91d1c555a84525397d4784f993d3f644df244e4c4f9492979540e7160786f206e3367882af07d82dd2d3295aab374ff907850499e0433ade4df087842261e46b22c7eca6b9004151f6c4543d4a86e344e4b1283ada60118ca450079876825812bf6331210ad0e74cb5e379db4d80ebee3d66d2d34d927c4c9ab2535e7745f14161d1df07c7932c912ff4504d148497aafa77355e3d963b09cf548b2a1f73da7db8b413784127e06344868b11661462d7733763902ee2fe7b50553cb698846fd55df0144d14f282605ea7a4773277a0732fb13ca84f710c018950aff854e056496724239b5f11f642d8c3ac7b922465f216003fd6f43418ca68c59f072422bcd06ef691e8f9a1e6f48f3496fbdfc236622143c98900d17bbf7d27a443b555f47211500f68f97771692236ed772ed7d662764097a81a7680166b37dd1467e59cadfd71075341d7c9df82b3f01e63b7dd46bfa0a3877205d45edde0212b4ec1d639636511ec91368042cec26a31bc82da73b9c6965c93d78a7adf03a7d2e6c3bca3aa87be9a1a163998cee7b7304e919a3c01770cfe3e70691cce9726ae53e3738b93363d7c98b04a7c0b85952bba541cd044f492f1d2e3d2e0a0e13ea12416471478c5e90a6085b0231ff0e028e3f035d17a37cadbd2a67a81b39373bfc3f74ef7e3a55e5929c7b2f3e1d10002ea814f1c89f126d9b8e40aed5e071b4a2f9614b670a4de4815306b0341611b16d31";

        uint256 gotNode = harness.compress24(aPrime, bPrime, Rescue24HintedSwar.DOMAIN_NODE, hNode);
        uint256 gotLeaf = harness.compress24(aPrime, bPrime, Rescue24HintedSwar.DOMAIN_LEAF, hLeaf);
        assertEq(gotNode, wantNode);
        assertTrue(gotNode != targetD, "sponge non-invertibility");
        assertEq(gotLeaf, wantLeaf);
        assertTrue(gotLeaf != gotNode, "domain separation");
    }

    function test_StructuredMutationsRevert() public {
        uint256 l = 0x30404cfb625dc4ae76a101766bf907036bf6101501f69a881b65da02772a2775;
        uint256 r = 0x6f9421a6270219db5177941d3c9dfd9c056d1ae86dd45b0a79fafd0b60f1f7d6;
        uint256 dom = Rescue24HintedSwar.DOMAIN_LEAF;
        bytes memory goodH =
            hex"41905c316c3e851621e05c6c0fbf1028694b9d6f5f6ee219173153c2156b1ed10e7d9e48537848d26cd39f6c5c88c7932bcf9c0f7a4fb6c109e6a75209206c777328f0f51b9d7f773d7632b57a36ec5c25552efe5df1a1001bfa64f34d4a6b7030c7e014090b00fb23042cb01760cecc282fcb864fc2dae066cffbf11eb40b3826fea6fb05aac59d048645de388a6440760a818e3530fbf65fac6b4f53b16b2923ee045d3de843c16c81b86f6be6b7ba5acce815276657655341f1267aae159551b1143c6feac87f55e91c0e365542af6dc0f34f4e1a3b5d135348466f867aa72cd88acc0af559e45a5df51c1e7b82f74325c5723585336f1bef0d1a5df809703515c7994b1b85cf6b4b994e34d6ad4603405c7a5abada3049b80d81286b60271cbb68cb24f2f87208e99fc41d454fda29ae76061e36fcf7483639ac68c1095f316abad20183f94d04ce790419f864271734728e4d16505144d14ff80502309c154504141f3f81870ceef28462b3f5a43ab936915c1629623d2551c5573a9fc125f1ee5a5bd8ce1b6744516410fde8f70926ae2c0ff0d4c1662e03c10762716e48da109807d5830a7136a9666cc618613350679c6098e87a4431d392428836f2392174141fd4c66b1da02715356d740d3dabd10e457b9e950aa0a1ad0361fe2150c63d6a1d665a017a025f56240ba0ce0a9b7d324a26f56f5e477a550084248f14cbe62b5f8ceae21e7d87f41895c9605660c562582e838f45d9692d5ffc688601a027e102dc347e15550eb12fe1f578599d1c315bf07858793ddc070496783f5ec4da394cd3dec012a0583b22206ae90303a5d166caf2ab605abcb22bb97ead109bed4c780c4f0854cf920c77c684f156eb410828ec8f345427740776cad23928750afb5c994c5e6ffd895803d4b09c47af2af8359659cc1039e1ef066f81e454820c872096f7cc01b0ebcf0000260a352a65365787dd6c08c5a94e2223c6c20596c7f77d3b74d957f9cc69193f60e8270b081b4872ff382f9185f30823c4da26ce1a2f3ce3c77259a726a84c4748464e5c843e62a6eb82555f71ac745fd0ef";
        assertEq(
            harness.compress24(l, r, dom, goodH), 0x577ab3844b80e98e62ef85a7140f753d66ff87dc1a4faa4a5d204baa0aff47ef
        );

        // 1. Hint LSB flips across rounds and positions.
        for (uint256 k = 0; k < 16; ++k) {
            bytes memory badH = bytes.concat(goodH);
            uint256 pos = (k * 47 + 3) % goodH.length;
            badH[pos] ^= 0x01;
            vm.expectRevert(Rescue24HintedSwar.InvalidHint.selector);
            harness.compress24(l, r, dom, badH);
        }

        // 2. Non-canonical y + P shifts across hint lanes.
        for (uint256 k = 0; k < 8; ++k) {
            bytes memory badH = bytes.concat(goodH);
            uint256 off = (k * 96) + (k % 8) * 4;
            uint32 v = (uint32(uint8(badH[off])) << 24) | (uint32(uint8(badH[off + 1])) << 16)
                | (uint32(uint8(badH[off + 2])) << 8) | uint32(uint8(badH[off + 3]));
            uint32 vp = v + uint32(P);
            badH[off] = bytes1(uint8(vp >> 24));
            badH[off + 1] = bytes1(uint8(vp >> 16));
            badH[off + 2] = bytes1(uint8(vp >> 8));
            badH[off + 3] = bytes1(uint8(vp));
            vm.expectRevert(Rescue24HintedSwar.InvalidHint.selector);
            harness.compress24(l, r, dom, badH);
        }

        // 3. Edge values P and 0xffffffff in hint and input lanes, plus invalid domainTag = P.
        uint32[2] memory edges = [uint32(P), uint32(0xffffffff)];
        for (uint256 e = 0; e < 2; ++e) {
            bytes memory badH = bytes.concat(goodH);
            badH[0] = bytes1(uint8(edges[e] >> 24));
            badH[1] = bytes1(uint8(edges[e] >> 16));
            badH[2] = bytes1(uint8(edges[e] >> 8));
            badH[3] = bytes1(uint8(edges[e]));
            vm.expectRevert(Rescue24HintedSwar.InvalidHint.selector);
            harness.compress24(l, r, dom, badH);

            uint256 badL = (l & ~(uint256(0xffffffff) << 224)) | (uint256(edges[e]) << 224);
            vm.expectRevert(Rescue24HintedSwar.NonCanonicalElement.selector);
            harness.compress24(badL, r, dom, goodH);
        }
        vm.expectRevert(Rescue24HintedSwar.NonCanonicalElement.selector);
        harness.compress24(l, r, P, goodH);

        // Non-canonical input to permute24.
        uint256[24] memory badSt;
        badSt[23] = P;
        vm.expectRevert(Rescue24HintedSwar.NonCanonicalElement.selector);
        harness.permute24(badSt, goodH);

        // 4. Truncated and trailing hint lengths.
        bytes memory shortH = new bytes(767);
        for (uint256 i = 0; i < shortH.length; ++i) {
            shortH[i] = goodH[i];
        }
        vm.expectRevert(Rescue24HintedSwar.InvalidHintLength.selector);
        harness.compress24(l, r, dom, shortH);

        vm.expectRevert(Rescue24HintedSwar.InvalidHintLength.selector);
        harness.compress24(l, r, dom, bytes.concat(goodH, hex"00"));

        vm.expectRevert(Rescue24HintedSwar.InvalidHintLength.selector);
        harness.permute24(badSt, shortH);
    }

    function test_BatchCompressAtReusesLoadedTables() public view {
        uint256 aPrime = 0x424e40867743516d7007442c4825fed517572bfb5bbd500f5de51df452681a4a;
        uint256 bPrime = 0x0b9c50eb62656fe0267a51d91575d093787745d861874c5b7a409f7558d3ef79;
        uint256 maxWord = 0x7f0000007f0000007f0000007f0000007f0000007f0000007f0000007f000000;
        bytes memory hNode =
            hex"64f6bc07012d52cd290815cd6aea89c634192363332783f718fb43a923c0295c34f3d7c86314da016ebbc18b38296085054ce7ee61763f114c0d704c5e6e3f61270f46f01071578112b487995d338ebd1f4dee685c7cf2b426211dfa2eea0a177a4f2ce153d534090adb83e37075e2e521e440c85f4a2d47170d09780cd3ca0c514aff5b1fe00c096c1cfc3524a01e5556334d7740bd4cd06864c0a34a288bd472842adf227d5faf0bfb11e46877a1483e0b1d8068040b58772a07d343fb433c091217e47703cccc54ba063f5bbb94e87b1399532e4ebc3f53cf5f70497784b03443aef94ed5958c4fa770c82e77544b2871c13e707de46645a644a333f2b1154f7ca7521801e80a158ad1dd4ee38c3f052a6fbd26f6ea3e271145d245391aa73fcca99d6d308d65643dc7522b1c47ea53dd8c782ab4b30d3f2687a15ceb33f10587f56855689b50777f0c317e46d6256a73acae3df7fd3d57272fe755d64e2f3a8596397ad218d21db2823f672cb4ac4414d2761df710d5064bfba24848785f3402357a68fa8c04236ff8290ad92d9e4cf2524f27b2a17072e538c373416c3d198e73571ace50331990b0581903b53e0c79ac7c361a27be1a16e07943144e7e6811db093b838a891bef6c626ece064776fa3dbb36a2e25c44dbdd9b493c1e2576524e4564bea6e7485ae0e0397c3b34792548e60dbd59ff3094a2cc36c5712903f4b54f588a1aa80c961120732e99863f6c98cb7eff1d996d3456a62fde1c561f2f1aa84bdb7f10155f4eeb6a31179c570dd3552686c74d10cc9f7707d15e646e975ffc65faa4c4133d9c4b28f11eb1790cacb068a2d41538804ee0277a47de78b5291327bae7ba514bc88f72c2a46844380cd2476b9e8c23f36c754d5db044232db5ac5527625f3f07d53f4f418f495916994050166a39202d533a5a999ac1304c214f4dc4e6b74cedbf13659696e439597509334de5427709afa46ed6c4633ff78a6670adc3ba14a700cf312e469a6affcda40368ac9567cc3aa27dbc4cc41cd4e5c13c9e5c953ee20f4679ee112577bb1d472efb9da216283d9a0ff595aa";
        bytes memory hcMax =
            hex"408921a46ec7123360824887347d8cba3185c8e876e5ad295ceba1a3612ca98a4af8586b10a4f7a413e224ab2c5416103224411a0295356c01ff209903eb26484c3fa9cb21480f5713177cb0469fe25e68197312374f84dc43c21c43726cf5384dcd6d6f464e0a222e29d25059810be82f09f46e6a55150a18d841eb1a530a85467f25bf02e18c164ad4a32e6fac34500355fb0907dc4b36536bcf8d730d056a7eb92722577b87f30170a88a385384d6591f0b13418aef375cf46a3656861d165a88320e1ab6904f6f0ab6545426c32d0770db1c44b113876b08e20a65b25f3c56573cb5535126ee720f522765bd6f54507c0e542da9433c50ac20041be1e0ba6e9b8f9838055d9f560c9f574a456abc1936a5b64bdb6c6451c47d7d3634ead4322a34be391192794b0b367f7051febc65d90c1738879f50394914fc5c2084243842661e053d77a204268bbe1d5987aa3c6686bf2335e5955186b4cf1806dc1c64e2dc76338e82fa5d8c1f3023caa81b6efe167d37d0db82597260b7449c13b15062dd0845ee63936f8ee9e71d64208d2f9ab71467091e5e7d2303997d45173c253edcb211e3f62d191d1b01110826010f978b28486cc0b44603a7d860aa012f6ae5365940e04c5066a3d74f7a55257347e4c27c391978d35f520396737c84085f8e25e408f7cbf530797e7c2eebf7045ed76a981fb7b0413bcd034d108e1d2568509a844cdd90cb35d29397015797714d6ea8da276b3105509929447bb5d06e651aa5d826b84eed569439e97cbb8c543181d2f53050761f5447f67e438838ee470cdff27edde17c111e36d6608f8a8e266d9af35f311d073d8a6b915bbf172b20b736634231e4892f3c659c25aa4f9e3bc816b25288d39106663cb709387aca7da8d24b41b950fd6faad80229a605f2011ae8aa3ecc22ba131cf7be684502a606f72f3f727ad7ae0e5dad4a580c267011b88e7f3e9c8a575dbd0271322766d019de2fbd567978927ef5f5186eafaebe4cd7454b0ae2761075b7730935e04ac54cf015751129b7fb1325a33c3f45e5455f37ac9f26db2065251f88a20c874f84";
        (uint256 d0, uint256 d1) = harness.compressTwoBatch(
            aPrime, bPrime, Rescue24HintedSwar.DOMAIN_NODE, maxWord, maxWord, P - 1, bytes.concat(hNode, hcMax)
        );
        assertEq(d0, 0x324a60c43d91c1f8466d504633bba66f6fdddaae5d116a322350ede122ecd719);
        assertEq(d1, 0x6fbb34ae60af431b62c636c75143beea1bec84e62219b62f7be982c3694bc223);
    }

    function test_BatchRejectsTruncatedAndTrailingFrames() public {
        vm.expectRevert(Rescue24HintedSwar.InvalidHintLength.selector);
        harness.compressTwoBatch(0, 0, 1, 0, 0, 2, new bytes(2 * Rescue24HintedSwar.HINT_BYTES - 1));
        vm.expectRevert(Rescue24HintedSwar.InvalidHintLength.selector);
        harness.compressTwoBatch(0, 0, 1, 0, 0, 2, new bytes(2 * Rescue24HintedSwar.HINT_BYTES + 1));
    }

    function testFuzz_IsCanonicalWord(uint256 word) public pure {
        bool expected = true;
        for (uint256 i = 0; i < 8; ++i) {
            if (((word >> (32 * i)) & 0xffffffff) >= P) expected = false;
        }
        assertEq(Rescue24HintedSwar.isCanonicalWord(word), expected);
    }

    function testFuzz_NonCanonicalInputReverts(uint256 left, uint256 right, uint256 dom) public {
        vm.assume(!Rescue24HintedSwar.isCanonicalWord(left) || !Rescue24HintedSwar.isCanonicalWord(right) || dom >= P);
        bytes memory dummyH = new bytes(Rescue24HintedSwar.HINT_BYTES);
        vm.expectRevert(Rescue24HintedSwar.NonCanonicalElement.selector);
        harness.compress24(left, right, dom, dummyH);
    }

    function testFuzz_CorruptedHintReverts(uint256 idx, uint8 xorMask) public {
        vm.assume(xorMask != 0);
        uint256 l = 0x30404cfb625dc4ae76a101766bf907036bf6101501f69a881b65da02772a2775;
        uint256 r = 0x6f9421a6270219db5177941d3c9dfd9c056d1ae86dd45b0a79fafd0b60f1f7d6;
        bytes memory badH =
            hex"41905c316c3e851621e05c6c0fbf1028694b9d6f5f6ee219173153c2156b1ed10e7d9e48537848d26cd39f6c5c88c7932bcf9c0f7a4fb6c109e6a75209206c777328f0f51b9d7f773d7632b57a36ec5c25552efe5df1a1001bfa64f34d4a6b7030c7e014090b00fb23042cb01760cecc282fcb864fc2dae066cffbf11eb40b3826fea6fb05aac59d048645de388a6440760a818e3530fbf65fac6b4f53b16b2923ee045d3de843c16c81b86f6be6b7ba5acce815276657655341f1267aae159551b1143c6feac87f55e91c0e365542af6dc0f34f4e1a3b5d135348466f867aa72cd88acc0af559e45a5df51c1e7b82f74325c5723585336f1bef0d1a5df809703515c7994b1b85cf6b4b994e34d6ad4603405c7a5abada3049b80d81286b60271cbb68cb24f2f87208e99fc41d454fda29ae76061e36fcf7483639ac68c1095f316abad20183f94d04ce790419f864271734728e4d16505144d14ff80502309c154504141f3f81870ceef28462b3f5a43ab936915c1629623d2551c5573a9fc125f1ee5a5bd8ce1b6744516410fde8f70926ae2c0ff0d4c1662e03c10762716e48da109807d5830a7136a9666cc618613350679c6098e87a4431d392428836f2392174141fd4c66b1da02715356d740d3dabd10e457b9e950aa0a1ad0361fe2150c63d6a1d665a017a025f56240ba0ce0a9b7d324a26f56f5e477a550084248f14cbe62b5f8ceae21e7d87f41895c9605660c562582e838f45d9692d5ffc688601a027e102dc347e15550eb12fe1f578599d1c315bf07858793ddc070496783f5ec4da394cd3dec012a0583b22206ae90303a5d166caf2ab605abcb22bb97ead109bed4c780c4f0854cf920c77c684f156eb410828ec8f345427740776cad23928750afb5c994c5e6ffd895803d4b09c47af2af8359659cc1039e1ef066f81e454820c872096f7cc01b0ebcf0000260a352a65365787dd6c08c5a94e2223c6c20596c7f77d3b74d957f9cc69193f60e8270b081b4872ff382f9185f30823c4da26ce1a2f3ce3c77259a726a84c4748464e5c843e62a6eb82555f71ac745fd0ef";
        badH[idx % Rescue24HintedSwar.HINT_BYTES] ^= bytes1(xorMask);
        vm.expectRevert(Rescue24HintedSwar.InvalidHint.selector);
        harness.compress24(l, r, Rescue24HintedSwar.DOMAIN_LEAF, badH);
    }
}
