"""Experiment 03: the WHIR reference verifier and the generated EVM verifier accept the committed
sample proof and reject tampered copies.

The sample (experiments/03-whir-baseline/results/sample/) is one Plonky3 proof as calldata, its
configuration, its transcript seeds and the compiled verifier. The EVM half needs anvil and is
skipped without it.
"""

import glob
import json
import math
import os
import shutil
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXP = os.path.join(ROOT, "experiments", "03-whir-baseline")
sys.path.insert(0, os.path.join(EXP, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "harness"))

import whir  # noqa: E402

SAMPLES = sorted(glob.glob(os.path.join(EXP, "results", "sample", "*", "config.json")))


def _read(d, name):
    with open(os.path.join(d, name)) as f:
        return f.read()


def _sample():
    """The sample, and the offset of every field element in its calldata (read by the reference
    verifier as it accepts the proof)."""
    d = os.path.dirname(SAMPLES[0])
    cfg = json.loads(_read(d, "config.json"))
    seeds = {k: bytes.fromhex(v) for k, v in json.loads(_read(d, "seeds.json")).items()}
    data = bytes.fromhex(_read(d, "proof_000.hex").strip())
    src = whir.CalldataReader(data, cfg["merkle"]["digest_bytes"])
    whir.verify(cfg, src, whir.Sponge(seeds=seeds))
    return d, cfg, seeds, data, src.layout


def _tampered(data, layout):
    """A few deterministic tamperings: one byte flipped at spread positions, x + p on spread field
    elements, one trailing byte, one byte short."""
    out = []
    for pos in (0, 37, len(data) // 3, len(data) // 2, len(data) - 1):
        b = bytearray(data)
        b[pos] ^= 0x01
        out.append(("flip %d" % pos, bytes(b)))
    for off in (layout[0], layout[len(layout) // 2], layout[-1]):
        b = bytearray(data)
        x = int.from_bytes(b[off:off + 4], "big") + whir.P
        b[off:off + 4] = x.to_bytes(4, "big")
        out.append(("x+p at %d" % off, bytes(b)))
    out.append(("trailing byte", data + b"\x00"))
    out.append(("short by one", data[:-1]))
    return out


class Keccak(unittest.TestCase):
    def test_vectors(self):
        self.assertEqual(whir.keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(whir.keccak256(b"abc").hex(), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        self.assertEqual(whir.keccak256(bytes(200)).hex(), whir.keccak256(bytes(200)).hex())


@unittest.skipUnless(SAMPLES, "no committed sample")
class ReferenceVerifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir, cls.cfg, cls.seeds, cls.data, cls.layout = _sample()

    def _verify(self, data):
        src = whir.CalldataReader(data, self.cfg["merkle"]["digest_bytes"])
        whir.verify(self.cfg, src, whir.Sponge(seeds=self.seeds))

    def test_accepts_sample(self):
        self._verify(self.data)

    def test_rejects_tampered(self):
        for what, data in _tampered(self.data, self.layout):
            with self.subTest(what):
                with self.assertRaises(whir.Reject):
                    self._verify(data)


@unittest.skipUnless(SAMPLES and shutil.which("anvil"), "needs the committed sample and anvil")
class EvmVerifier(unittest.TestCase):
    def test_monad(self):
        import evm

        d, _, _, data, layout = _sample()
        code = bytes.fromhex(_read(d, "verifier.initcode.hex").strip())
        with evm.local_node("monad") as node:
            addr = node.deploy(code)["contract_address"]

            def ok(calldata):
                try:
                    node.rpc("eth_call", {"from": node.sender, "to": addr, "data": "0x" + calldata.hex(), "gas": hex(29_000_000)}, "latest")
                    return True
                except evm.RpcError:
                    return False

            self.assertTrue(ok(data))
            for what, bad in _tampered(data, layout):
                with self.subTest(what):
                    self.assertFalse(ok(bad))


class TimingModel(unittest.TestCase):
    """The client-time model in scripts/timing.py: a proof's time less its own grinding, plus the
    configuration's grinding distribution."""

    RATE = 1e6  # hashes per second, so h hashes take h / 1000 ms

    def test_witnesses(self):
        import timing

        proof = {"initial_sumcheck": {"pow_witnesses": [3, 4]}, "rounds": [{"pow_witness": 5, "sumcheck": {"pow_witnesses": []}}],
                 "final_pow_witness": 6, "final_poly": [[7, 8]]}
        self.assertEqual(sorted(timing.witnesses(proof)), [3, 4, 5, 6])

    def test_client_time(self):
        import timing

        row = {"name": "c", "k": 16, "lir": 2, "grinding_bits": [20]}
        base = {"name": "b", "grinding_bits": [16]}
        timed = {"feasible": True, "seeds": [2, 3, 4], "prove_ms": [1100.0, 3100.0, 2100.0], "median": 2100.0, "n": 3}
        base_unit = {"feasible": True, "seeds": [2, 3, 4], "prove_ms": [600.0, 600.0, 600.0], "median": 600.0, "n": 3}
        env = {"rate": self.RATE, "confirm": {"c": timed}, "base": {(16, 2): base_unit}}
        # Each timed proof hashed 1M, 3M and 2M candidates: 1 s, 3 s and 2 s of grinding at this rate,
        # so 100 ms of each proof is the rest of the prover.
        pows = {"c": {2: 1_000_000, 3: 3_000_000, 4: 2_000_000}, "b": {2: 0, 3: 0, 4: 0}}
        t = timing.client_ms(env, row, base, pows)
        self.assertEqual(t["basis"], "timed")
        self.assertAlmostEqual(t["mean"], 100 + 2 ** 20 / self.RATE * 1e3)
        # One exponential search: its median is ln 2 of its mean, its 95th percentile ln 20.
        self.assertAlmostEqual((t["median"] - 100) / (t["mean"] - 100), math.log(2), delta=0.03)
        self.assertAlmostEqual((t["p95"] - 100) / (t["mean"] - 100), math.log(20), delta=0.1)
        # Without the timed proofs' witnesses the timed run is not used; the 16-bit run is.
        t = timing.client_ms(env, row, base, {"b": pows["b"]})
        self.assertEqual(t["basis"], "derived")
        self.assertAlmostEqual(t["mean"], 600 + 2 ** 20 / self.RATE * 1e3)

    def test_grinding_draws(self):
        import timing

        bits = [20, 20, 24]
        draws = timing._grinding_draws(tuple(bits))
        self.assertAlmostEqual(sum(draws) / len(draws) / timing.hashes(bits), 1.0, delta=0.03)


if __name__ == "__main__":
    unittest.main()
