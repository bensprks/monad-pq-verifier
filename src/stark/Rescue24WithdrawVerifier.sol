// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EF5, KoalaBear5} from "../fields/KoalaBear5.sol";
import {UniStarkVerifier} from "./UniStarkVerifier.sol";

/// @title Rescue24WithdrawVerifier
/// @notice Abstract `UniStarkVerifier` base pinning the constraint evaluator for `Rescue24WithdrawAir`
///         under Athena Consortium's unmodified `RESCUE(p, 24, 8)` true capacity-8 sponge
///         (`k = 1` round/row, `2^9 = 512` rows, `73` columns, `164` degree-<=3 constraints,
///         `32` public values: `root[8] || nullifier[8] || changeNote[8] || withdrawValueLo ||
///         withdrawValueHi || recipientLimbs[6]`).
/// @dev Concrete deployable verifiers inherit this contract and supply their pinned `StarkParams`,
///      `FriParams`, and `_starkSeed()` exported directly by `monad-pq-stark --air rescue24`.
///      `recipientLimbs[6]` (6 x 27-bit limbs of `address recipient`, `< P`) are absorbed into the
///      Fiat-Shamir transcript by `UniStarkVerifier` before `alpha` is sampled, binding the
///      recipient without adding AIR constraints.
abstract contract Rescue24WithdrawVerifier is UniStarkVerifier {
    using KoalaBear5 for EF5;

    uint256 internal constant RESCUE24_LOG_TRACE_HEIGHT = 9;
    uint256 internal constant RESCUE24_TRACE_WIDTH = 73;
    uint256 internal constant RESCUE24_NUM_PUBLIC_VALUES = 32;
    uint256 internal constant RESCUE24_LOG_NUM_QUOTIENT_CHUNKS = 3;
    bytes32 internal constant RESCUE24_AIR_DIGEST = 0x0df308841fab6b33c110224e44c80a1221f638bbe8b76f7e67c461f7791f5dae;

    bytes private constant _MDS_M =
        hex"2df608da3dbda32e3fcec33b40e7e2c275ef9e934902724e11c7e19e45ca732e69481fdf2c7668f23fb3a18c045b6a343fe2be511cb6d20e62254be87d858b23476fb91207048f9c1e5fb10302038e095d8fdc547068ed8c7b209e98230e5c2e73a021232027059079aafffe3fa8b4f16b6f58f43a91062806bd4d6734cd648e7556a985393c09dd23de518b40ef82ef1d4a490a38107498364a71720668fb5c415f44197d75ae775a9b1aba0cfe235547cfd8cd62697f62209757d72eac806919ea7d3c4a36521f42c3665c62a57e567aa68279472a4b7726fab2b9179f6f9b2674c6a713a18d081056127e0eccf3a4690987e85f27efd1251ec74643049899529bf5953647e9cb301122ba496363a25236f2503a5f74710df6630f4497fac62fb2cfc53cbadff6731f680e77edde7f5bd7f89c2dbe3c723dae962a347ae5f12433cfb543408bd3637f570856128d076e4cede533516ebf3af6d7eb4221ffd42931f9c56d9b0a2525850a4362be532f70d53f604836c11c7ca206fe0a497bce49accfdb6ed0f5a50391334e56bb31a31b4d919a360f7e914099ff5c21652ed70fe48eab5e508dc05f2de1f4798f6f880ee4dfc01a0143df3801d2fd0016cafc454d426b31c7f7a6610d161c6b06e5ea58bddece7d37b9061b0838f951c160db138f04881a07e2bf1e4fb4bf2472924b0a1653341d10c15e045482a259bc5ff32364d3895e5dbc67491a53624f9b320446d75da74a21c7567119f65537023a0c5da64491352616c243baf8d664d815462fd108f173c4a2147aed35fa50ff25732ea378c804c69fa91a344f0b7d1983086337c5cb49d6c2321181e4d51e3b3b3d1bb9b1427673990f6b3c09d401892c3874e8d8f448f59fcb5c5b45d42202bec513509f4e6f5e892b3555f1c3068945d3625071d3640bf2610638f87b0729b30646470650061102f12efb29501e9a1fd7387c2f723092d62a1b94cb35113813cb06fbc9222a2163203c7283595fb7fa0b734ad9e55eb0f7e42d8789b20b4ca6ff3de33a7e796cbd2e67263a511d0f7d182924450121f3dd35041a290a63672292653aba8c0c4920ed15b5f98d1098fff241281c6a394cb9d25b2fbc9e3038867863e773034304c4ac728022512332f40e3de56b9f409d05931c9181d970019eda40eccb5668d5ae7d77f10eb77415e72418ef2f547be0a4f16c67515f759a9c800cfdbda61dfc1638550a74b86c6f01cf6f41f6365d592772754eb42613a4c038475c452e2c771ab06881bcc6242c0825621cba332c24019c7631f0811df23fb962526981531004b70a399b1a15d225d2712b76b1484764c4423ffd093cf70b2f4fd2d4c52090589c07a12250566124587775446f5bd4258c16a64844354e39a34de019ae01c1ee062ee278db3cef06de487687d6096d35a41dfac6cf15349e4e6b7c2bca0d7a0f92028d01b44bb2952b45d55e8228c2079f07a1e6580b66d7674f2852e767f42143267ef47202d6916913f2e0665bf6c9397616f63736e64119267da4984d15af1531c47304572fbc3247895756186edd894bcee937023d498e6f585fc15c74ad30071bb80947ac6d5450b07146793e019c4595a8472201ed1b49b018447ddfc0d45ca549b5314223f86ce8cc4b17c84b4e52c5f8b118907e3406b0f0507e2cd1175e138af574c41c25668064445da615a82143b4db693a6739634c76140181dddf074cfb305e78fa652b18b3c5631e575e3720fe43763ad95d4c7c7c7870d834732670f0be4fa0a6ef593ca5ee1664aea635e2a3db166724a5484b2e8a6219cf8e46c8af797508d05876568f3263695db46fbc12ea1ccb649644440c87177f5e611db7fb6077274196756d620d38a4f6cc3e36dea85944d8b51505caa71511cf8964943bfa36a090632dfdf5f768cfab7b5c8cf91e645e78c15d850d082b96d0fc6cd270821cc69e641689e301405df572717716977e9e26cf2581e646382a660b43f47b05380c9ce9425107300c3803eb7c59583657b8bbdd77cdd4f35e58f8a70181ad5d2a01c0d67d83d6f91b3bb9280473c5f07050449d0d7978963ea058ff774a834653aeaa873da1831d090814a244f8605153d7716465d958ab109fe7a2204090830eda90f939ef1d6e686686194e6dfdd057edbd9c6b761abb3fad2b5d5eec18c121e30be37888b0d3050eb76750915aa7561f0db83659f9a40b5d745b23dc885003875c8a7e1e34995f327f2158a112e46a91497225c2f8d025372d930b5e78f30537d1007d2bbb39260878fa75d6076e258cb5d8207ac7571abe1cd90290f7a175cdd38a28b42026387c24eb515ff3f14a578c920d55c58612a83a0535e01f937e3b1dbc50cfa9031a0df2271130dd4b68b567313a6819513462419a22c4a41a661e3ee02ea7586568fbc5794868299a33eae940570aab87483717f133f7f73e4bb7a6706730ec7769cd094716f48b182655cea71d2d72da127b2275668679104424053d3d0e989467c1e63e4067da6e24e44e584c55077c2efa8d1a75bd8922455595130826418c761b241064162103489c5acd06b2a2f344ffd34879e4f6b3607cd0847d7f9bda501fd5c5674bc4b404b2040859fe2a9829f0ce3d490305310e4313023b74441f356afaf65b92271014d29971538c0b3d0985b5c3594cb17215daad2878b05a514bbad3ad0b3608623bfb21a852a2ea74031fca186f90c94241db3ea3409b97887ad557b117e5733478241e20290e6d1243806b8605d3eac17d9e9e5c68d7359d18ac30fb79cb3e5f7c2d953f43e83dd33fb0e5a17ebbdebb69d0926601d5d784385833345d75962a340ff1af3073eb1927466b1b238e87e30c4fed050f354d7c5b8736623bd6520e79ce550b7c5b1aea69bfe3d9727782ff6c8f37b70a578550029c976d6bfca45e56a98185408c2fae097bca6020782a157a9417454424752e6e503b9860602b4d3e60f66702abe825257b7fef30da7f0b299ff0c12a4cba19116c08b35a45100601f1609c525d555832c1299f4d7893e511a959ce10aaa51e09e4f9c91f5a3e737ee42e1e531ddc00686f741e2149b23615c5bbe94fb9fd680bea298e385c146538c3830231f6b21e31194219156c41c40776ee705ce700fb2797ae8b4ad7258508a2f105249f42d24c74867f60fe3b852831790607f765942e69f06730e153325c26e239003ffc442754d2482e78f60219f3facd41cef4484380657e7212c6d679032c57";
    bytes private constant _MDS_MI =
        hex"10423c28043a9cec6363c02b4d7ec7cf7bc8199e74164e846ddcadaa2f05d1cd145e64b60b3485ec732cb19e4753b118429a76d871d92a344ab65b491c3fd13f0cf80aea605f5d092769ffc2661a4732313377e41aa4d5bd3956cebd6b58d134634a841a35a032556ff6744f7771975005797d9847b2dea5562aa48f4bd6fc30365c072728b4481138dc959c0ea3e9d1129a9b691bc544e4752fcb707a5d444674d7612f7cd506dc66ae5a6a0f7c6c9215fe4390678f466a52ec4aad45b17ead0520793c0baed3ae163832f677c9efce7356f4d018406fac2c4e2ef6272c9c854eacdbf01cf3c5cf187246fe4578d893567c7554207590a60de1d536633b3c943b32811b389d512720071601731bd92f1ee1af1671ede328642fcdc4099065dd010d94110a71356e7295833e071a315e0a042bd169ece032395ac09c082349524a8568794513c0840fb6615b432f7a1c570d76ec54e5befa0ab68048434bdbb94e70e7294103bb604475be56370b6d89246e70650277de816fe307107c2fb1455183c17b670fe7540497c2305804014f39fdd99e59a28d637169e52178c1fc35649b104624f2c8843599c1e80011417b17496009080dcc62710df8131f9794d10ad1a13848bdb62d750b18aa274e1dce6d16afee0dbce40f346b6eca12a825463ddd731b0c121c682a292bc3368cdc373e9956d172a4acff63f963f61d5a622946f68da0636e9d1531ee88735d6e74396a586c82439af8480d0e13994135862707353f31652a85cf2bff441a11277f6c44dde07a40796d751d3db7a354b4ea9c08a4ed5872bedc103372048c73da2f214036981364b819b333e88f7f446b069878030f96498bd87e6d82213a4a5ed1fb43e8261909725bbd4a612b453f805cc669772c772f4314302220e2be18fa2df41cdf15503566e8ee281153175436334265b3d67356ceb07305149eb80c4964770a06c2760ba8423741bc765d1b79747c779722851402d45952550c9c735041664677729451cce0ce620af4522dadc2e17a9a5b9e1d81012965b05f637ee770d621a39ca77b3daf2d43d33f501b977ed83c8c7fc000be4223504a982f25ab7ed52c992ac1147ef1a007af74a71036a7a16fad895f603bdefb46d3136f5775eb420b32806652208be843266ff07e934e0861219e21109ffdfa078980b43d77a2d05bf2f3563b3eed7411ba33413bd3e97f4724010e7cf985881393c01136092a45767923e726be13f93ada5a712cfcd91e0534b1254a73c6971ac3281927a4a2ba4cd495764716970e1bb3363317c0b0cd1aa06e08005f8356055e86b4250b496d788708643ea4d785470d0f9b06261c982c2f6e61356cac205dc3060919b720535ac3a11a1a789df96ab0ef211f1abe9b484d3d414dc260a4407973794529e5e03404a8a42f0aef7052388f4d7953dd33418b1ed75bdbc70a458678b07b40e1f7587fa20b28261d9258f584ec57ca517e4b23eaeb74c575da4968d3571fda1442644b5c031a369175769e1c8c2ad4c6c163df00e207013b6667b85603181721c12cbbc80d5ca9214709a2885a56d268e33fb209400878448e7155cec536ecd7eb1560e2ec021171873b3540b25341cea830cdcd53361a5bfe6db584e308c2e96727b6ca8853d24a453765b48226160d3d0e6933f62f52abdb70ab26f56b84a55b5cb891f24077efeb49c84e4351d54d3a02cd82f459420b53328e5b2238ed478e689ef7f36f3e379142f7f14f478176a056d34d5d35f5d4e7741f7ee9285f4dc95c49c6875820c4ec5e59403257e76bb665f2b69604b39f052bbc5e1358817a5708cd9a0930b185c04269d7522f58054a58d099b06e81a4a32f110e6b71a5fff91b0bea9374f37cce3d001f0e4edfdc2c3d3f77966860a6cb620a3e690f87bf8f78a31e91658a96b513f657ce30da76ef3e8eb02b5aad932b04cbb420464e921064e98adc3c1a71f64c79a9022478045a4ae78c97278b936e11d27c01235403604cc88b8f245ce56762c9375c07fbe4430c20caca306e82777a34658703d0cd2e353027212bf783c1699732be713e44b974240ca5317e1f2746d459bf3404b0a8028d5dfd7bc2df1a3bc46a5473c525a635b1d020748321391945c0136af343360dafbcdb410251d3627035d70e8a21525c33e7941aa27c244353915235dbc56f7dc00fec72650c6d6e36075258179592299c9d482ff5bf385507f02140555fb30887b8f56c72e5cf4851a06c7cf9b11113f014ca4bf53e496c1f045a325762050f008a5027845a4a79be14af33b43d073a680432347a8f2b6050b26b6dae5bf9238a90f11d2c8bce6979b5fb021f60305097e1ee07e928643ade626d6aa0206529d38f211abc258e5cb947b80aa19bfa1db3c51b341cc440457f2b89519227433abf2d206825c61b68f2476d2c2bef0c696d9e0d27e4489808276e7a16e54e2c6fa124d530140ec35a8872f179f2f6027218e583484dd699058282434d85f59c6c515bab6eddcd317c2e84f65a1a2ca511d3790758c048b348cb6ac77e13ea8d6c94411b4bdb2b296571fd907d3630e5156a704e6e7e231c7efd3c9f4407bc213fb53bb530b8c18941fab815041f3cce5baead833ce8044d030198f531de8d6b3a22f14145e292577ca2b35f0d5b7afb531be42d03d1ec336139fd262a84dd43108d2aeb4baf48bb7570c3ec2ab715434e7ecffe768cda4b14560a383a20e9831a2aa61b48ed344e2181c92d25d26fe56c9ccbf63351a3053ad2dfb92d597ffc013d40e17890b11a06b4d43f58cd31842b9e8097193d04af4950388008907fad0ed273cd02c4fe4540799e1a2dda3a7d342fab3874f165df08f1ff1051b4aa8b7da82c9c1252145f57c4bdbd6f6de4597b25a5e3433b542b6ed97b09163accab421803bc7ea707764d1a01b56aec1b737dd1fc0411b1550721a7c5594a2a79b6177a762b7282742b489c92534be2eb6c12e948b66cb361ec075865e651693e3d10aa15d06fd9e1b5139d696f6dd0ce57621252536482baf71dd6afa14e3586560eecfb8f093f2446013be2385f0f0dbd25263b00371945b8440d8c541747e4d2595c9005313b17d625785a3c47f33afa532a25f441c297b94fb42ad9438c4a714f0fc14b35a090aa71113397668a51fd478018495b0116100a5557f91d10421a1d732cdd0f12c7666c7b6fec0447de3970b53454483e00291d4a9a61791b367f696a7d3911db15a1078ad47e752e7e03";
    bytes private constant _PC_C0 =
        hex"7aa286327276f3fd4657ead3217ea2292cd96e7a008b642c6b133c004eb1bcdc6ba8a2a2051e341f354187d25830ac3f2e48d14329f6593a2b75be085930241f61c01dfa6cefaf5d6971d12c6aed337c0153183e2eac30c3149fd69f0166466556a4ab337c11225d788f390d3d437bfd71c82a75520698ae1a17ccf53e1691666d5c069a233eb23723b80762665173bd3e329d7511eedc9d5e6c7d1d299bae1d25c75f3b0749aa20551446203242a30764ba7833671eac6d697a0f2920e43d5173dd669c71b9428a11b0680c548041c70658003828879beb2260407029c2a31e3bc9eb8f047336881fc70bb9435d54b777e4143543a4d3084051247c4808c26f4dc33d78039df268567939986429aea669f2c88971760a1e11b768585436a817766289fd7a23bcc6639d6fb25867fdee4e5d020a22d130d749af26cc60b87b002e9fd1522ec355da163f793901dc054c34cb4f6056d7ef08550ac4af286dec234bf88db310f991e16232dd2d2fb5cba5090eb03e20cb805455706be4384397ae6a4ba4453652c82563152fef1750979214c19e59426c68cf5290963e45c6d87c49ed7d5c5479f6b70e6021e624a8640157a29a34348398483778c38d051ff6782c1f41c44c8272677d00e6656fe362ca05a8d9fd3e54b744041e1c9f34f00fe458a7ac46353d85a53fb6d82f3106d59a65753fd55d5eaf86736e91d11b8b015624bca1c8391ee6e00b1cbb555d97f6eb33a324fb1f8a1be7437c65a83b7a67fd55a0925d255e36b6507ef4633617bf5f6a06b204441508f30a0256747d1a58ea7c04d20f6bf7986e34f572856511f85c463b2dc676c3792d75ceb7130a1824ec4d888aac187db7ee312c0259361691a8510b488174c56f2f791ea8cb074c3b910ec552433c96ca1608960869212b30a072c464276b0b1e4e2128ab8232a5207d71653e9f1d9a201919c238ea6747ec221aeaad4f43a39e8a3d1c7b810e2d22224303116124fd0d48790e8f3c5c84b1ae0339dc1853afc14734ef6a012cc117a841a78a035c1a0c28140875c7757ce9222330a5604f37ce60243ec6954f2e6aa8";
    bytes private constant _PC_D0 =
        hex"0216cfd21195026e178d6e325913369a24d1f0b0074220027efa3ccf643d9d2d787adecf4b74fb2a019d55bb0c6eebe23e5486072089d4fb42aa8fec6e7185006c339f8f500e41ac1cfc57446726ea775cbcf2f84c761b9411154c102a286cea143ee10b139fde6356b651a82ba1f34c361e16951b8f76900be12ea75113e561730b5362430b4938148a37de2561405102ae0e7e0a3f56ca1d112a5a61bd3a151835353128237594055f4ab90f6c8fae2bdf8b2468c58b2e62fdfcea770318056eb7da5514a25717496e03236ed98c05377891d36edb48532bef3c522b43df782d8a21b275ee2a8c1da599ea275923924b1be5100573c9e458c1d1ac09b6ef7670f1a25a1fad25b5267536c205fcadd11757cbd459f534f8047f9abe4dfb513652ebbfa95b2975a8512425fc600f83535d2ab77e1f0203687ec1d9fe22a8f9e0749e2b3013803bb05fa7b38b1fcd5d980b631d6c5d5054dd7981668e511f26176c4a244e53cbe0c75fb4b89a71cfa15c58a674b576e9305c7376880b38744ef71e26259b730f990632790bba4e74028f2c99c7797a83c1bd0ed8bc736877e2c0782785f8049687035030c612106e86df2f8dfe760669679759061be92d02b3ef4e6debb968dbd478583d38a17360d3916d25c2d14d45d25714a231275207dfd212c2f1fd03e607b40ecc9013445fd1b2641a80a626eb4b9b3c8b85b907c56be752eccbe175fa9c0a657d282a7b7500fd248ac37c4c0ddc232538046a22328be91d62e7801aedb378620f4f1a7774a0c87d1fa739351111a72e7309814e283eee3173eb5651b09b5a7d9e547919a4fb7d1b00473f7cbc52661f9d3da60cdffe9964038ea764a3e83128cd98b12bb2461a7c5f830b5727c8401daab89f37018f4965a230a4289d5513435513761050a05b285e3ec974868d310a77213e026964571fb376f70f6abd3c0c0c3abb6e8517f72fd73d1f7b845aff58a1b2da375a8a307c12e09f5ce9b7d82e5474232b4ae5d373181ced4727818c61581778096dc666581649951b68184f0d73f8507a451d525d8e756c7313e13f762aa26f6726ebdd";

    constructor(StarkParams memory sp, FriParams memory fp) UniStarkVerifier(sp, fp) {
        if (
            sp.logTraceHeight != RESCUE24_LOG_TRACE_HEIGHT || sp.traceWidth != RESCUE24_TRACE_WIDTH
                || sp.numPublicValues != RESCUE24_NUM_PUBLIC_VALUES
                || sp.logNumQuotientChunks != RESCUE24_LOG_NUM_QUOTIENT_CHUNKS || !sp.opensNextRow
                || sp.airDigest != RESCUE24_AIR_DIGEST
        ) revert InvalidStarkConfig();
    }

    /// @notice Encodes a 160-bit EVM `recipient` address into the 6 x 27-bit little-endian canonical
    ///         KoalaBear limbs expected in `publicInputs[26..32]`.
    function encodeRecipient(address recipient) internal pure returns (uint32[6] memory limbs) {
        uint256 r = uint256(uint160(recipient));
        uint256 mask = (1 << 27) - 1;
        for (uint256 i = 0; i < 6;) {
            // Each limb is masked to 27 bits (< 2^27 < P < 2^32), so narrowing to `uint32` cannot truncate.
            // forge-lint: disable-next-line(unsafe-typecast)
            limbs[i] = uint32(r & mask);
            r >>= 27;
            unchecked {
                ++i;
            }
        }
    }

    /// @dev Packed-constant wide-layout constraint fold for `Rescue24WithdrawAir` (`k = 1`, `2^9` rows).
    function _evalConstraints(ConstraintInputs memory io) internal pure override returns (EF5 acc) {
        uint256 m;
        assembly ("memory-safe") {
            m := mload(0x40)
            mstore(0x40, add(m, 5536))
        }
        _setup(io, m);
        acc = _rounds(io, m);
        acc = _links(io, m, acc);
        acc = _misc(io, m, acc);
        acc = _specials(io, m, acc);
    }

    function _ld(uint256 p) private pure returns (EF5 v) {
        assembly ("memory-safe") {
            v := mload(p)
        }
    }

    function _st(uint256 p, EF5 v) private pure {
        assembly ("memory-safe") {
            mstore(p, v)
        }
    }

    function _l(ConstraintInputs memory io, uint256 c) private pure returns (EF5) {
        return KoalaBear5.readCalldataCanonicalLE(io.mainLocal + 20 * c);
    }

    function _n(ConstraintInputs memory io, uint256 c) private pure returns (EF5) {
        return KoalaBear5.readCalldataCanonicalLE(io.mainNext + 20 * c);
    }

    function _setup(ConstraintInputs memory io, uint256 m) private pure {
        EF5 y1 = io.zetaPow2[6];
        EF5 y2 = y1.mul(y1);
        EF5 y3 = y2.mul(y1);
        EF5 y4 = y3.mul(y1);
        EF5 y5 = y4.mul(y1);
        EF5 y6 = y5.mul(y1);
        EF5 y7 = y6.mul(y1);
        KoalaBear5.storeWide(m + 1536, y1);
        KoalaBear5.storeWide(m + 1600, y2);
        KoalaBear5.storeWide(m + 1664, y3);
        KoalaBear5.storeWide(m + 1728, y4);
        KoalaBear5.storeWide(m + 1792, y5);
        KoalaBear5.storeWide(m + 1856, y6);
        KoalaBear5.storeWide(m + 1920, y7);
        _st(
            m + 5056,
            EF5.wrap(0x6f200001)
                .add(y1.mulBase(0x6c465fca))
                .add(y2.mulBase(0x6f002001))
                .add(y3.mulBase(0x02e9c6ca))
                .add(y4.mulBase(0x0fe00000))
                .add(y5.mulBase(0x12b9a037))
                .add(y6.mulBase(0x0fffe000))
                .add(y7.mulBase(0x7c163937))
        );
        _st(
            m + 5088,
            EF5.wrap(0x6f200001)
                .add(y1.mulBase(0x6f200001))
                .add(y2.mulBase(0x6f200001))
                .add(y3.mulBase(0x6f200001))
                .add(y4.mulBase(0x6f200001))
                .add(y5.mulBase(0x6f200001))
                .add(y6.mulBase(0x6f200001))
                .add(y7.mulBase(0x6f200001))
        );
        EF5 zeta = io.zetaPow2[0];
        EF5 zh = io.zetaPow2[9].subBase(1);
        EF5[] memory dn = new EF5[](6);
        dn[0] = zeta.subBase(0x69af7ef4);
        dn[1] = zeta.subBase(0x3bbe793a);
        dn[2] = zeta.subBase(0x0347a0c8);
        dn[3] = zeta.subBase(0x27e695fb);
        dn[4] = zeta.subBase(0x1b9bf819);
        dn[5] = zeta.subBase(0x5e6f3dfa);
        KoalaBear5.batchInv(dn);
        _st(m + 5120, dn[0].mul(zh).mulBase(0x42aed7c0));
        _st(m + 5152, dn[1].mul(zh).mulBase(0x313adf3d));
        _st(m + 5184, dn[2].mul(zh).mulBase(0x4d65a3d1));
        _st(m + 5216, dn[3].mul(zh).mulBase(0x0151734b));
        _st(m + 5248, dn[4].mul(zh).mulBase(0x78da4dfd));
        EF5 a1 = io.alpha;
        EF5 a2 = a1.mul(a1);
        EF5 a4 = a2.mul(a2);
        EF5 a8 = a4.mul(a4);
        EF5 a16 = a8.mul(a8);
        EF5 a17 = a16.mul(a1);
        _st(m + 5280, a2);
        _st(m + 5312, a4.mul(a2).mul(a1));
        _st(m + 5344, a8);
        _st(m + 5376, a8.mul(a2));
        _st(m + 5408, a16);
        _st(m + 5440, a17);
        _st(m + 5472, a17.mul(a4));
        _st(m + 5504, dn[5].mul(zh).mulBase(0x01ac379f));
    }

    function _rounds(ConstraintInputs memory io, uint256 m) private pure returns (EF5 acc) {
        EF5 alpha = io.alpha;
        // Round 0: M x^3 + c0 = (M^-1 y - d)^3 over T = 24 lanes.
        for (uint256 b = 0; b < 24; ++b) {
            EF5 x = _l(io, b);
            KoalaBear5.storeWide(m + 64 * b, x.mul(x).mul(x));
        }
        _mv(m, _MDS_M);
        _pc(m, _PC_C0, 3520);
        KoalaBear5.storeWideCalldataLE(m, io.mainLocal + 480, 24);
        _mv(m, _MDS_MI);
        _pc(m, _PC_D0, 4288);
        for (uint256 a = 0; a < 24; ++a) {
            EF5 z = _ld(m + 4288 + 32 * a);
            acc = acc.mul(alpha).add(_ld(m + 3520 + 32 * a).sub(z.mul(z).mul(z)));
        }
    }

    function _links(ConstraintInputs memory io, uint256 m, EF5 acc) private pure returns (EF5) {
        EF5 alpha = io.alpha;
        EF5 last = _ld(m + 5056);
        EF5 chain = last.sub(_ld(m + 5120)).sub(_ld(m + 5152));
        EF5 hd = KoalaBear5.ZERO;
        EF5 he = KoalaBear5.ZERO;
        for (uint256 j = 0; j < 8; ++j) {
            EF5 nj = _n(io, j);
            hd = hd.mul(alpha).add(nj.sub(_l(io, 24 + j)));
            he = he.mul(alpha).add(_n(io, 8 + j).sub(nj));
        }
        acc = acc.mul(_ld(m + 5344))
            .add(io.isTransition.mul(KoalaBear5.ONE.sub(last).add(chain).mul(hd).add(chain.mul(_n(io, 48)).mul(he))));
        EF5 notLast = KoalaBear5.ONE.sub(last);
        EF5 h2 = KoalaBear5.ZERO;
        for (uint256 j = 8; j < 24; ++j) {
            h2 = h2.mul(alpha).add(_n(io, j).sub(_l(io, 24 + j)));
        }
        acc = acc.mul(_ld(m + 5408)).add(notLast.mul(h2));
        EF5 hcap = KoalaBear5.ZERO;
        for (uint256 j = 17; j < 24; ++j) {
            hcap = hcap.mul(alpha).add(_l(io, j));
        }
        acc = acc.mul(_ld(m + 5312)).add(_ld(m + 5088).mul(hcap));
        EF5 pathPrev = chain.sub(_ld(m + 5184));
        acc = acc.mul(alpha).add(io.isTransition.mul(pathPrev.mul(_n(io, 16).subBase(2))));
        return acc;
    }

    function _misc(ConstraintInputs memory io, uint256 m, EF5 acc) private pure returns (EF5) {
        EF5 alpha = io.alpha;
        {
            EF5 v = _l(io, 48);
            acc = acc.mul(alpha).add(v.mul(v.subBase(1)));
        }
        {
            EF5 v = _l(io, 65);
            acc = acc.mul(alpha).add(v.mul(v.subBase(1)));
        }
        for (uint256 c = 66; c <= 72; c += 2) {
            EF5 v = _l(io, c);
            acc = acc.mul(alpha).add(v.mul(v.subBase(1)));
        }
        for (uint256 c = 49; c < 65; ++c) {
            acc = acc.mul(alpha).add(_n(io, c).sub(_l(io, c)));
        }
        acc = acc.mul(alpha).add(_n(io, 65).sub(_l(io, 65)));
        EF5 h = KoalaBear5.ZERO;
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_l(io, j).sub(_l(io, 49 + j)));
        }
        h = h.mul(alpha).add(_l(io, 8).subBase(1));
        for (uint256 j = 9; j < 16; ++j) {
            h = h.mul(alpha).add(_l(io, j));
        }
        h = h.mul(alpha).add(_l(io, 16).subBase(3));
        for (uint256 c = 66; c <= 70; c += 2) {
            h = h.mul(alpha).add(_l(io, c + 1).sub(_l(io, c)));
        }
        h = h.mul(alpha).add(_l(io, 72));
        acc = acc.mul(_ld(m + 5472)).add(io.isFirstRow.mul(h));

        // Reset the three amount accumulators after the high limb (row 29).
        EF5 keep = KoalaBear5.ONE.sub(_ld(m + 5216));
        h = KoalaBear5.ZERO;
        for (uint256 c = 66; c <= 70; c += 2) {
            EF5 v = _l(io, c + 1);
            h = h.mul(alpha).add(_n(io, c + 1).sub(keep.mul(v.add(v))).sub(_n(io, c)));
        }
        EF5 carry = _l(io, 72);
        EF5 sum = _l(io, 66).sub(_l(io, 68)).sub(_l(io, 70)).sub(_n(io, 72)).add(carry.add(carry));
        h = h.mul(alpha).add(sum);
        EF5 a2 = _ld(m + 5280);
        return acc.mul(a2.mul(a2)).add(io.isTransition.mul(h));
    }

    function _specials(ConstraintInputs memory io, uint256 m, EF5 acc) private pure returns (EF5) {
        EF5 alpha = io.alpha;
        uint256[] memory pv = io.publicValues;
        EF5 brw = _l(io, 65);
        EF5 vplo = _l(io, 57).subBase(pv[24]).add(brw.mulBase(0x40000000));
        EF5 vphi = _l(io, 58).subBase(pv[25]).sub(brw);
        EF5 h = KoalaBear5.ZERO;
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_l(io, 24 + j).subBase(pv[8 + j]));
        }
        h = h.mul(alpha).add(_n(io, 8).sub(vplo));
        h = h.mul(alpha).add(_n(io, 9).sub(vphi));
        for (uint256 j = 0; j < 6; ++j) {
            h = h.mul(alpha).add(_n(io, 10 + j).sub(_l(io, 59 + j)));
        }
        h = h.mul(alpha).add(_n(io, 16).subBase(1));
        acc = acc.mul(_ld(m + 5440)).add(_ld(m + 5120).mul(h));
        h = KoalaBear5.ZERO;
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_l(io, 24 + j).subBase(pv[16 + j]));
        }
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_n(io, j).sub(_l(io, 49 + j)));
        }
        h = h.mul(alpha).add(_n(io, 16).subBase(4));
        acc = acc.mul(_ld(m + 5440)).add(_ld(m + 5152).mul(h));
        h = _n(io, 48);
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_n(io, 8 + j).sub(_l(io, 57 + j)));
        }
        h = h.mul(alpha).add(_n(io, 16).subBase(1));
        acc = acc.mul(_ld(m + 5376)).add(_ld(m + 5184).mul(h));
        // Both limb boundaries bind the 30-bit accumulators to the amounts and the carry.
        EF5 a2 = _ld(m + 5280);
        EF5 a4 = a2.mul(a2);
        EF5 nextCarry = _n(io, 72);
        h = _l(io, 67).sub(_l(io, 58));
        h = h.mul(alpha).add(_l(io, 69).sub(vphi));
        h = h.mul(alpha).add(_l(io, 71).subBase(pv[25]));
        h = h.mul(alpha).add(nextCarry.sub(brw));
        acc = acc.mul(a4).add(_ld(m + 5216).mul(h));
        h = _l(io, 67).sub(_l(io, 57));
        h = h.mul(alpha).add(_l(io, 69).sub(vplo));
        h = h.mul(alpha).add(_l(io, 71).subBase(pv[24]));
        h = h.mul(alpha).add(nextCarry);
        acc = acc.mul(a4).add(_ld(m + 5504).mul(h));
        h = KoalaBear5.ZERO;
        for (uint256 j = 0; j < 8; ++j) {
            h = h.mul(alpha).add(_l(io, 24 + j).subBase(pv[j]));
        }
        return acc.mul(_ld(m + 5344)).add(_ld(m + 5248).mul(h));
    }

    function _mv(uint256 m, bytes memory mat) private pure {
        assembly ("memory-safe") {
            let matPtr := add(mat, 32)
            for { let a := 0 } lt(a, 24) { a := add(a, 1) } {
                let w0 := 0
                let w1 := 0
                let rowPtr := add(matPtr, mul(a, 96))
                for { let c := 0 } lt(c, 3) { c := add(c, 1) } {
                    let packed := mload(add(rowPtr, shl(5, c)))
                    let base := shl(3, c)
                    for { let j := 0 } lt(j, 8) { j := add(j, 1) } {
                        let coeff := and(shr(shl(5, sub(7, j)), packed), 0xffffffff)
                        let srcOff := add(m, shl(6, add(base, j)))
                        w0 := add(w0, mul(mload(srcOff), coeff))
                        w1 := add(w1, mul(mload(add(srcOff, 32)), coeff))
                    }
                }
                let dstOff := add(m, add(1984, shl(6, a)))
                mstore(dstOff, w0)
                mstore(add(dstOff, 32), w1)
            }
        }
    }

    function _pc(uint256 m, bytes memory cs, uint256 dst) private pure {
        assembly ("memory-safe") {
            let csPtr := add(cs, 32)
            for { let a := 0 } lt(a, 24) { a := add(a, 1) } {
                let packed := mload(add(csPtr, shl(5, a)))
                let waccOff := add(m, add(1984, shl(6, a)))
                let w0 := add(mload(waccOff), shr(224, packed))
                let w1 := mload(add(waccOff, 32))
                for { let e := 1 } lt(e, 8) { e := add(e, 1) } {
                    let coeff := and(shr(shl(5, sub(7, e)), packed), 0xffffffff)
                    let pwOff := add(m, add(1536, shl(6, sub(e, 1))))
                    w0 := add(w0, mul(mload(pwOff), coeff))
                    w1 := add(w1, mul(mload(add(pwOff, 32)), coeff))
                }
                mstore(
                    add(m, add(dst, shl(5, a))),
                    or(
                        or(
                            or(
                                mod(and(w0, 0x1fffffffffffffffffffff), 0x7f000001),
                                shl(48, mod(and(shr(85, w0), 0x1fffffffffffffffffffff), 0x7f000001))
                            ),
                            shl(96, mod(shr(170, w0), 0x7f000001))
                        ),
                        or(
                            shl(144, mod(and(w1, 0xffffffffffffffffffffffffffffffff), 0x7f000001)),
                            shl(192, mod(shr(128, w1), 0x7f000001))
                        )
                    )
                )
            }
        }
    }
}
