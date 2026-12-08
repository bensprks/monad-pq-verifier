#!/usr/bin/env python3
"""Profiling copy of the optimized verifier: gas checkpoints at anchors (see buckets_opt.json)."""
import shutil, sys, os, re
src_repo, dst_repo, prof_sol = sys.argv[1:4]
if os.path.exists(dst_repo):
    shutil.rmtree(dst_repo)
shutil.copytree(src_repo, dst_repo, ignore=shutil.ignore_patterns("out", "cache", "target", ".git"))
shutil.copy(prof_sol, os.path.join(dst_repo, "src", "Prof.sol"))
# Only `src/` is profiled; test harnesses would not compile against the `view` instrumented libraries.
shutil.rmtree(os.path.join(dst_repo, "test"), ignore_errors=True)

def patch(path, reps):
    p = os.path.join(dst_repo, path)
    s = open(p).read()
    for old, new in reps:
        n = s.count(old)
        if n != 1:
            sys.exit(f"{path}: anchor found {n} times:\n{old}")
        s = s.replace(old, new)
    s = re.sub(r"\bpure\b", "view", s)
    open(p, "w").write(s)

V = "src/pcs/HidingFriVerifier.sol"
patch(V, [
 ('import {LibSort} from "solady/utils/LibSort.sol";',
  'import {LibSort} from "solady/utils/LibSort.sol";\nimport {profStart, profPhase, profTick, profReturn} from "../Prof.sol";'),
 ("    ) external view override {\n        if (commitments.length", "    ) external view override {\n        profStart();\n        if (commitments.length"),
 ("        // 1. Absorb claimed public", "        profTick(0);\n        // 1. Absorb claimed public"),
 ("        // 2. Batch PoW + batching challenge `alpha`.", "        profTick(1);\n        // 2. Batch PoW + batching challenge `alpha`."),
 ("        // 3. FRI commit phase", "        profTick(2);\n        // 3. FRI commit phase"),
 ("        // 4. Final polynomial:", "        profTick(3);\n        // 4. Final polynomial:"),
 ("        // 5. Query PoW + query indices.", "        profTick(4);\n        // 5. Query PoW + query indices."),
 ("        // 6. Sort the queries once", "        profTick(5);\n        // 6. Sort the queries once"),
 ("        // 7. Verify input batch Merkle openings", "        profTick(6);\n        // 7. Verify input batch Merkle openings"),
 ("        // 10. Exact calldata length check", "        profTick(26);\n        // 10. Exact calldata length check"),
 ("        _checkFinalPolynomial(qs, finalPolyOff);\n    }", "        _checkFinalPolynomial(qs, finalPolyOff);\n        profTick(26);\n        profReturn();\n    }"),
 # input
 ("            KoalaBear5.checkCalldataFieldsLE(cursor, batchRowsBytes);\n            rowBase[b] = cursor;",
  "            profTick(26);\n            KoalaBear5.checkCalldataFieldsLE(cursor, batchRowsBytes);\n            profTick(7);\n            rowBase[b] = cursor;"),
 ("            cursor += batchRowsBytes;\n\n            uint256 nSibs;", "            cursor += batchRowsBytes;\n            profTick(8);\n\n            uint256 nSibs;"),
 ("            PrunedMerkle.verifyFrontier(frontier, nq, commitments[b], logLdeHeight, cursor, nSibs);",
  "            profPhase(9);\n            profTick(26);\n            PrunedMerkle.verifyFrontier(frontier, nq, commitments[b], logLdeHeight, cursor, nSibs);"),
 # DEEP
 ("        // `storeMat(alpha)`, the wide layout", "        profTick(26);\n        // `storeMat(alpha)`, the wide layout"),
 ("        // Per opening point: packed `D_p` coefficients", "        profTick(11);\n        // Per opening point: packed `D_p` coefficients"),
 ("                    s = KoalaBear5.hornerMatCalldataLE(matAlpha, claimValOff[ptIdx], pubW, s);\n",
  "                    s = KoalaBear5.hornerMatCalldataLE(matAlpha, claimValOff[ptIdx], pubW, s);\n                    profTick(12);\n"),
 ("                    dCoef[ptIdx] = _storeDeepCoeffs(uv + 640 * ptIdx, openZ[ptIdx], a, s);\n",
  "                    dCoef[ptIdx] = _storeDeepCoeffs(uv + 640 * ptIdx, openZ[ptIdx], a, s);\n                    profTick(28);\n"),
 ("        // `x_q` and every `1 / D_p(x_q)`", "        profTick(26);\n        // `x_q` and every `1 / D_p(x_q)`"),
 ("            KoalaBear5.batchInvBase(dInv);", "            profTick(13);\n            KoalaBear5.batchInvBase(dInv);\n            profTick(14);"),
 ("                EF5 rowDot = KoalaBear5.dotWideCalldataLE(", "                profTick(16);\n                EF5 rowDot = KoalaBear5.dotWideCalldataLE("),
 ("                ro = ro.add(rowDot.mul(KoalaBear5.fromWide(va, vb)));", "                profTick(15);\n                ro = ro.add(rowDot.mul(KoalaBear5.fromWide(va, vb)));"),
 ("            val[j] = ro.add(KoalaBear5.fromWide(ua, ub));", "            val[j] = ro.add(KoalaBear5.fromWide(ua, ub));\n            profTick(16);"),
 # FRI
 ("        for (uint256 r = 0; r < nr;) {\n            uint256 logArity = _roundLogArity(r);\n            uint256 arity",
  "        profTick(27);\n        for (uint256 r = 0; r < nr;) {\n            uint256 logArity = _roundLogArity(r);\n            uint256 arity"),
 ("            KoalaBear5.checkCalldataFieldsLE(cursor, allEntriesBytes);\n\n            FriFold.storeMats",
  "            profTick(26);\n            KoalaBear5.checkCalldataFieldsLE(cursor, allEntriesBytes);\n            profTick(17);\n\n            FriFold.storeMats"),
 ("            FriFold.storeMats(mats, betas[r], arity);", "            FriFold.storeMats(mats, betas[r], arity);\n            profTick(29);"),
 ("                uint256 s = sFold[j];\n                val[j] = FriFold.foldRow(scratch, logArity, mats, s, cb);",
  "                profTick(18);\n                uint256 s = sFold[j];\n                val[j] = FriFold.foldRow(scratch, logArity, mats, s, cb);\n                profTick(19);"),
 ("                    sFold[j] = _nextFoldFactor(s, logArity, nextLogArity, rev[j], logFoldedHeight);\n                }",
  "                    sFold[j] = _nextFoldFactor(s, logArity, nextLogArity, rev[j], logFoldedHeight);\n                }\n                profTick(20);"),
 ("            PrunedMerkle.verifyFrontier(frontier, nq, roundRoots[r], logFoldedHeight, cursor, nSibs);",
  "            profPhase(21);\n            profTick(26);\n            PrunedMerkle.verifyFrontier(frontier, nq, roundRoots[r], logFoldedHeight, cursor, nSibs);"),
 # final
 ("        uint256 logFinalHeight = logBlowup + logFinalPolyLen;", "        profTick(23);\n        uint256 logFinalHeight = logBlowup + logFinalPolyLen;"),
 ("            uint256 xFinal = _powG(tbl, (rev[j] & mask) << shift);",
  "            uint256 xFinal = _powG(tbl, (rev[j] & mask) << shift);\n            profTick(24);"),
 ("            if (EF5.unwrap(KoalaBear5.evalWideAtBase(wide, n, xFinal)) != EF5.unwrap(val[j])) revert InvalidProof();",
  "            if (EF5.unwrap(KoalaBear5.evalWideAtBase(wide, n, xFinal)) != EF5.unwrap(val[j])) revert InvalidProof();\n            profTick(25);"),
])
patch("src/crypto/PrunedMerkle.sol", [
 ('import {LibSort} from "solady/utils/LibSort.sol";', 'import {LibSort} from "solady/utils/LibSort.sol";\nimport {profTickPhase} from "../Prof.sol";'),
 ("            end := add(w, 0x40)\n", "            end := add(w, 0x40)\n            mstore(0x400840, end)\n        }\n        profTickPhase(0);\n        assembly (\"memory-safe\") {\n            let w := 0\n            let end := mload(0x400840)\n"),
 ("                mstore(0x00, 0xb05e92fa) // InvalidMerkleProof()\n                revert(0x1c, 0x04)\n            }\n        }\n    }\n}",
  "                mstore(0x00, 0xb05e92fa) // InvalidMerkleProof()\n                revert(0x1c, 0x04)\n            }\n        }\n        profTickPhase(1);\n    }\n}"),
])
print("instrumented", dst_repo)
