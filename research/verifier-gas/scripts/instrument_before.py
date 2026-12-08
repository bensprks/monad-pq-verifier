#!/usr/bin/env python3
"""Make a profiling copy of the pre-optimization verifier: insert gas checkpoints at anchors."""
import shutil, sys, os, re
src_repo, dst_repo, prof_sol = sys.argv[1:4]
if os.path.exists(dst_repo):
    shutil.rmtree(dst_repo)
shutil.copytree(src_repo, dst_repo, ignore=shutil.ignore_patterns("out", "cache", "target", ".git"))
shutil.copy(prof_sol, os.path.join(dst_repo, "src", "Prof.sol"))

def patch(path, reps):
    p = os.path.join(dst_repo, path)
    s = open(p).read()
    for old, new in reps:
        n = s.count(old)
        if n != 1:
            sys.exit(f"{path}: anchor found {n} times:\n{old}")
        s = s.replace(old, new)
    open(p, "w").write(s)

V = "src/pcs/HidingFriVerifier.sol"
patch(V, [
 ('import {PrunedMerkle} from "../crypto/PrunedMerkle.sol";',
  'import {PrunedMerkle} from "../crypto/PrunedMerkle.sol";\nimport {profStart, profPhase, profTick, profReturn} from "../Prof.sol";'),
 ("    ) external view override {\n        if (commitments.length",
  "    ) external view override {\n        profStart();\n        if (commitments.length"),
 ("        // 1. Absorb claimed public", "        profTick(0);\n        // 1. Absorb claimed public"),
 ("        // 2. Batch PoW + batching challenge `alpha`.", "        profTick(1);\n        // 2. Batch PoW + batching challenge `alpha`."),
 ("        // 3. FRI commit phase", "        profTick(2);\n        // 3. FRI commit phase"),
 ("        // 4. Final polynomial.", "        profTick(3);\n        // 4. Final polynomial."),
 ("        // 5. Query PoW + query indices.", "        profTick(4);\n        // 5. Query PoW + query indices."),
 ("        // 6. Verify input batch Merkle openings", "        profTick(5);\n        // 6. Verify input batch Merkle openings"),
 ("        // 9. Exact calldata length check", "        profTick(24);\n        // 9. Exact calldata length check"),
 ("            EF5 polyEval = _hornerBase(finalPoly, xFinal);",
  "            profTick(22);\n            EF5 polyEval = _hornerBase(finalPoly, xFinal);"),
 ("            if (EF5.unwrap(polyEval) != EF5.unwrap(folded[q])) revert InvalidProof();",
  "            if (EF5.unwrap(polyEval) != EF5.unwrap(folded[q])) revert InvalidProof();\n            profTick(23);"),
 ("            }\n        }\n    }\n\n    function _verifyInputBatches(",
  "            }\n        }\n        profTick(24);\n        profReturn();\n    }\n\n    function _verifyInputBatches("),
 # input batches
 ("            KoalaBear5.checkCalldataFieldsLE(cursor, batchRowsBytes);\n\n            uint256 baseRowIdx",
  "            profTick(24);\n            KoalaBear5.checkCalldataFieldsLE(cursor, batchRowsBytes);\n            profTick(6);\n\n            uint256 baseRowIdx"),
 ("            cursor += batchRowsBytes;\n\n            uint256 nSibs;",
  "            cursor += batchRowsBytes;\n            profTick(7);\n\n            uint256 nSibs;"),
 ("            PrunedMerkle.verify(indices, leafHashes, commitments[b], logLdeHeight, cursor, nSibs);",
  "            profPhase(8);\n            profTick(24);\n            PrunedMerkle.verify(indices, leafHashes, commitments[b], logLdeHeight, cursor, nSibs);"),
 # DEEP
 ("        // Precompute powers of `alpha` once.", "        profTick(24);\n        // Precompute powers of `alpha` once."),
 ("        // Precompute `sum_i alpha^(off + i) * p_i(z)`", "        profTick(10);\n        // Precompute `sum_i alpha^(off + i) * p_i(z)`"),
 ("        // Batch-invert every `(z - x_q)` denominator", "        profTick(11);\n        // Batch-invert every `(z - x_q)` denominator"),
 ("        KoalaBear5.batchInv(denoms);", "        profTick(12);\n        KoalaBear5.batchInv(denoms);\n        profTick(13);"),
 ("                EF5 baseDot = _dotAlpha0WithBaseRow(alphaPow, rowOffsets[b * nq + q], fullW);",
  "                profTick(15);\n                EF5 baseDot = _dotAlpha0WithBaseRow(alphaPow, rowOffsets[b * nq + q], fullW);\n                profTick(14);"),
 ("            reduced[q] = ro;", "            reduced[q] = ro;\n            profTick(15);"),
 # FRI
 ("            KoalaBear5.checkCalldataFieldsLE(cursor, allEntriesBytes);\n\n            uint256 gCur",
  "            profTick(24);\n            KoalaBear5.checkCalldataFieldsLE(cursor, allEntriesBytes);\n            profTick(16);\n\n            uint256 gCur"),
 ("                folded[q] = _foldRow(groupIdx, logFoldedHeight, logArity, gCur, order, beta, row);",
  "                profTick(17);\n                folded[q] = _foldRow(groupIdx, logFoldedHeight, logArity, gCur, order, beta, row);\n                profTick(19);"),
 ("            PrunedMerkle.verify(indices, leafHashes, roundRoots[r], logFoldedHeight, cursor, nSibs);",
  "            profPhase(20);\n            profTick(24);\n            PrunedMerkle.verify(indices, leafHashes, roundRoots[r], logFoldedHeight, cursor, nSibs);"),
 ("        uint256 invStart = revPower == 0 ? 1 : KoalaBear5.powBase(gCur, order - revPower);",
  "        uint256 invStart = revPower == 0 ? 1 : KoalaBear5.powBase(gCur, order - revPower);\n        profTick(18);"),
])
patch("src/crypto/PrunedMerkle.sol", [
 ('import {LibSort} from "solady/utils/LibSort.sol";',
  'import {LibSort} from "solady/utils/LibSort.sol";\nimport {profTickPhase} from "../Prof.sol";'),
 ("        LibSort.insertionSort(keys);", "        LibSort.insertionSort(keys);\n        profTickPhase(0);"),
 ("                revert(0x1c, 0x04)\n            }\n        }\n    }\n}",
  "                revert(0x1c, 0x04)\n            }\n        }\n        profTickPhase(1);\n    }\n}"),
])
for f in ("src/pcs/HidingFriVerifier.sol", "src/crypto/PrunedMerkle.sol"):
    q = os.path.join(dst_repo, f)
    t = open(q).read()
    t = re.sub(r"\bpure\b", "view", t)
    open(q, "w").write(t)
print("instrumented", dst_repo)
