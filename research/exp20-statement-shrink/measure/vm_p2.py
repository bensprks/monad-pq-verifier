"""Experiment 20: a table-driven constraint evaluator for a generated `UniStarkVerifier`.

The generator's straight-line `_evalConstraints` for the Poseidon2 path AIR (189 constraints,
~2,800 KoalaBear5 operations) compiles to ~464 KB of runtime code once via-IR accepts it
(flatten_p2.py --reload), far over Monad's 128 KiB contract limit. This script rewrites the same
evaluation as a program for a small interpreter:

  - every DAG node gets its own memory slot (no reuse, so reordering is safe);
  - leaves are loaded by table-driven prologue loops (trace values from calldata, base-field
    constants, public values) and a few direct `io` reads;
  - operations are grouped by DAG level and type into runs; one Yul loop per run executes
    `KoalaBear5`'s add / sub / mul / mulBase on slots (their assembly bodies, copied verbatim);
  - slots are reused by linear scan over the execution order (598 slots for 2,761 nodes);
  - the fold `acc = acc * alpha + c_i` runs over the constraint slots in Plonky3's order.

Constraint values and fold order are those of the generated code; the verifier must accept the
fixtures' proofs and reject their mutations (scripts/bench_stark.py).

Usage: vm_p2.py IN.sol OUT.sol NEW_CONTRACT_NAME   (IN = generated memory-spill verifier)
"""
import re
import sys

src_path, out_path, new_name = sys.argv[1:4]
# --dup (measurement control): every run executed twice, the second pass writing to a junk slot;
# the gas difference to the plain program is the cost of one interpreter pass over all operations.
dup = "--dup" in sys.argv[4:]
s = open(src_path).read()
old_name = re.search(r"^contract (\w+) is UniStarkVerifier", s, re.M).group(1)
start = s.index("    /// @dev Folds the AIR's constraints")
head, body = s[:start], s[start:]

ec_bodies = re.findall(r"function _ec\d+\(ConstraintInputs memory io, uint256 __m\) private pure \{\n(.*?)\n    \}\n", body, re.S)
fold_bodies = re.findall(
    r"function _fold\d+\(ConstraintInputs memory io, uint256 __m, EF5 acc, EF5 alpha\) private pure returns \(EF5\) \{\n(.*?)\n        return acc;\n    \}\n",
    body,
    re.S,
)
assert ec_bodies and fold_bodies

TOK = re.compile(r"\s*(_lE\(__m, \d+\)|_lB\(__m, \d+\)|KoalaBear5\.readCalldataCanonicalLE\([^)]*\)|"
                 r"io\.publicValues\[\d+\]|io\.\w+|0x[0-9a-fA-F]+|EF5\.wrap\(|acc|alpha|\.|\w+|\(|\))")


def tokenize(e):
    pos, out = 0, []
    while pos < len(e):
        m = TOK.match(e, pos)
        assert m and m.end() > pos, (e, pos)
        out.append(m.group(1))
        pos = m.end()
    return out


class Parser:
    def __init__(self, e):
        self.t, self.i = tokenize(e), 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self, x=None):
        v = self.t[self.i]
        assert x is None or v == x, (x, v, self.t)
        self.i += 1
        return v

    def expr(self):
        node = self.primary()
        while self.peek() == ".":
            self.take(".")
            op = self.take()
            self.take("(")
            assert op in ("add", "sub", "mul", "mulBase"), op
            arg = self.expr()
            self.take(")")
            node = (op, node, arg)
        return node

    def primary(self):
        v = self.take()
        if v == "EF5.wrap(":
            inner = self.expr()
            self.take(")")
            return ("wrap", inner)
        assert v != "("
        return ("leaf", v)


# ---- DAG with one slot per node ---------------------------------------------------------------
slots = 0
ops = []          # (type, dst, a, b)
level = {}        # slot -> DAG level
cd_reads = []     # (slot, next_row, offset)
consts = {}       # value -> slot (base-field constants; EF5.wrap(c) has the same word)
pubs = []         # (slot, index)
io_slots = {}     # io field -> slot
orig = {}         # generated slot number -> our slot


def new_slot(lv):
    global slots
    n = slots
    slots += 1
    level[n] = lv
    return n


def leaf(v):
    m = re.fullmatch(r"_l[EB]\(__m, (\d+)\)", v)
    if m:
        return orig[int(m.group(1))]
    m = re.fullmatch(r"KoalaBear5\.readCalldataCanonicalLE\(io\.(mainLocal|mainNext)(?: \+ (\d+))?\)", v)
    if m:
        n = new_slot(0)
        cd_reads.append((n, m.group(1) == "mainNext", int(m.group(2) or 0)))
        return n
    m = re.fullmatch(r"io\.publicValues\[(\d+)\]", v)
    if m:
        n = new_slot(0)
        pubs.append((n, int(m.group(1))))
        return n
    if v in ("io.isFirstRow", "io.isLastRow", "io.isTransition"):
        if v not in io_slots:
            io_slots[v] = new_slot(0)
        return io_slots[v]
    if re.fullmatch(r"0x[0-9a-fA-F]+", v):
        c = int(v, 16)
        assert c < 0x7F000001
        if c not in consts:
            consts[c] = new_slot(0)
        return consts[c]
    raise AssertionError(v)


def build(node):
    k = node[0]
    if k == "leaf":
        return leaf(node[1])
    if k == "wrap":
        return build(node[1])  # canonical base value in lane 0 is the same word
    op, x, y = node
    a, b = build(x), build(y)
    d = new_slot(1 + max(level[a], level[b]))
    ops.append((op, d, a, b))
    return d


for b in ec_bodies:
    for line in b.splitlines():
        m = re.fullmatch(r"_s([EB])\(__m, (\d+), (.*)\);", line.strip())
        assert m, line
        orig[int(m.group(2))] = build(Parser(m.group(3)).expr())

fold = []
for b in fold_bodies:
    for line in b.splitlines():
        e = re.fullmatch(r"acc = (.*);", line.strip()).group(1)
        tree = Parser(e).expr()
        if tree[0] == "add" and tree[1] == ("mul", ("leaf", "acc"), ("leaf", "alpha")):
            fold.append(build(tree[2]))
        else:
            assert not fold and "acc" not in e
            fold.append(build(tree))

assert slots < 1 << 16
TYPES = {"add": 0, "sub": 1, "mul": 2, "mulBase": 3}
runs = {}
for op, d, a, b in ops:
    runs.setdefault((level[d], TYPES[op]), []).append((d, a, b))

# ---- slot reuse: linear scan over the execution order -----------------------------------------
order = sorted(runs.items())
seq = []  # (defs, uses) in execution order
for n, _, _ in cd_reads:
    seq.append(([n], []))
for c, n in consts.items():
    seq.append(([n], []))
for n, _ in pubs:
    seq.append(([n], []))
for n in io_slots.values():
    seq.append(([n], []))
for _, items in order:
    for d, a, b in items:
        seq.append(([d], [a, b]))
seq.append(([], list(fold)))
last = {}
for i, (defs, uses) in enumerate(seq):
    for u in uses:
        last[u] = i
phys, free, nphys = {}, [], 0
for i, (defs, uses) in enumerate(seq):
    # Operands are read before the result is written, so a slot freed here can hold the result.
    for u in set(uses):
        if last[u] == i and u in phys:
            free.append(phys[u])
    for d in defs:
        assert d in last, "dead node"
        if free:
            phys[d] = free.pop()
        else:
            phys[d] = nphys
            nphys += 1
    if i == len(seq) - 1:
        break
virt_slots = slots
slots = nphys
junk = slots
if dup:
    slots += 1
P_ = phys
cd_reads = [(P_[n], nx, off) for n, nx, off in cd_reads]
consts = {c: P_[n] for c, n in consts.items()}
pubs = [(P_[n], i) for n, i in pubs]
io_slots = {f: P_[n] for f, n in io_slots.items()}
fold = [P_[n] for n in fold]
order = [(k, [(P_[d], P_[a], P_[b]) for d, a, b in items]) for k, items in order]

prog = bytearray()
# Slots are stored as byte offsets (slot * 32) so the interpreter needs no shift.
assert 32 * slots < 1 << 16
for (lv, t), items in order:
    if dup:
        items = items + [(junk, a, b) for _, a, b in items]
    prog += bytes([t]) + len(items).to_bytes(2, "big")
    for d, a, b in items:
        prog += (32 * d).to_bytes(2, "big") + (32 * a).to_bytes(2, "big") + (32 * b).to_bytes(2, "big")
cd = bytearray()
for n, nxt, off in cd_reads:
    assert off < 1 << 15
    cd += (32 * n).to_bytes(2, "big") + (off | (1 << 15 if nxt else 0)).to_bytes(2, "big")
ct = bytearray()
for c, n in consts.items():
    ct += (32 * n).to_bytes(2, "big") + c.to_bytes(4, "big")
fl = bytearray()
for n in fold:
    fl += (32 * n).to_bytes(2, "big")

size = 32 * slots
pub_lines = "\n".join(f"        _st(m, {32 * n}, io.publicValues[{i}]);" for n, i in pubs)
io_lines = "\n".join(f"        _st(m, {32 * n}, EF5.unwrap({f}));" for f, n in io_slots.items())
K = dict(
    P="0x7f000001",
    M32="0xffffffff",
    M48="0xffffffffffff",
    PL48="0x00007f00000100007f00000100007f00000100007f00000100007f000001",
    ADJ48="0x000080ffffff000080ffffff000080ffffff000080ffffff000080ffffff",
    LSB48="0x000000000001000000000001000000000001000000000001000000000001",
    BIAS="0x7f0000010000000000",
    BS8="0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff",
    BS16="0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff",
    R_INV="0x3f010000",
)
yul_fns = """
            // KoalaBear5's add, sub, mul, mulBase and readCalldataCanonicalLE, verbatim.
            function addE(a, b) -> r {
                let s := add(a, b)
                r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
            }
            function subE(a, b) -> r {
                let s := add(a, sub(PL48, b))
                r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))
            }
            function mulE(a, b) -> r {
                let a0 := and(a, M48)
                let a1 := and(shr(48, a), M48)
                let a2 := and(shr(96, a), M48)
                let a3 := and(shr(144, a), M48)
                let a4 := shr(192, a)
                let b0 := and(b, M48)
                let b1 := and(shr(48, b), M48)
                let b2 := and(shr(96, b), M48)
                let b3 := and(shr(144, b), M48)
                let b4 := shr(192, b)
                let c8 := mul(a4, b4)
                let c5 := add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, b2), mul(a4, b1)))
                r := mod(add(add(mul(a0, b0), c5), sub(BIAS, c8)), P)
                let c7 := add(mul(a3, b4), mul(a4, b3))
                r := or(r, shl(96, mod(add(add(add(mul(a0, b2), mul(a1, b1)), add(mul(a2, b0), c7)), add(c8, sub(BIAS, c5))), P)))
                let c6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a4, b2))
                r := or(r, shl(48, mod(add(add(mul(a0, b1), mul(a1, b0)), c6), P)))
                r := or(r, shl(144, mod(add(add(add(mul(a0, b3), mul(a1, b2)), add(mul(a2, b1), mul(a3, b0))), add(c8, sub(BIAS, c6))), P)))
                r := or(r, shl(192, mod(add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, b2), mul(a3, b1))), add(mul(a4, b0), sub(BIAS, c7))), P)))
            }
            function mulBaseE(a, s) -> r {
                r := mulmod(and(a, M48), s, P)
                r := or(r, shl(48, mulmod(and(shr(48, a), M48), s, P)))
                r := or(r, shl(96, mulmod(and(shr(96, a), M48), s, P)))
                r := or(r, shl(144, mulmod(and(shr(144, a), M48), s, P)))
                r := or(r, shl(192, mulmod(shr(192, a), s, P)))
            }
            function rdLE(offset) -> e {
                let w := calldataload(offset)
                w := or(shl(8, and(w, BS8)), and(shr(8, w), BS8))
                w := or(shl(16, and(w, BS16)), and(shr(16, w), BS16))
                let c0 := mulmod(shr(224, w), R_INV, P)
                let c1 := mulmod(and(shr(192, w), M32), R_INV, P)
                let c2 := mulmod(and(shr(160, w), M32), R_INV, P)
                let c3 := mulmod(and(shr(128, w), M32), R_INV, P)
                let c4 := mulmod(and(shr(96, w), M32), R_INV, P)
                e := or(or(or(c0, shl(48, c1)), shl(96, c2)), or(shl(144, c3), shl(192, c4)))
            }"""
for k in sorted(K, key=len, reverse=True):
    yul_fns = re.sub(rf"\b{k}\b", K[k], yul_fns)


# --inline: op bodies written into the run loops (no Yul function call per operation).
inline = "--inline" in sys.argv[4:]
BODIES = {
    "addE": """let s := add(a, b)
                        r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))""",
    "subE": """let s := add(a, sub(PL48, b))
                        r := sub(s, mul(and(shr(32, add(s, ADJ48)), LSB48), P))""",
    "mulBaseE": """r := mulmod(and(a, M48), b, P)
                        r := or(r, shl(48, mulmod(and(shr(48, a), M48), b, P)))
                        r := or(r, shl(96, mulmod(and(shr(96, a), M48), b, P)))
                        r := or(r, shl(144, mulmod(and(shr(144, a), M48), b, P)))
                        r := or(r, shl(192, mulmod(shr(192, a), b, P)))""",
}
mul_body = re.search(r"function mulE\(a, b\) -> r \{\n(.*?)\n            \}", yul_fns, re.S).group(1)
BODIES["mulE"] = mul_body.strip().replace("\n                ", "\n                        ")


def run(op):
    if inline:
        body = BODIES[op]
        for k in sorted(K, key=len, reverse=True):
            body = re.sub(rf"\b{k}\b", K[k], body)
        return f"""for {{ }} lt(p, lim) {{ p := add(p, 6) }} {{
                        let w := mload(p)
                        let a := mload(add(m, and(shr(224, w), 0xffff)))
                        let b := mload(add(m, and(shr(208, w), 0xffff)))
                        let r
                        {body}
                        mstore(add(m, shr(240, w)), r)
                    }}"""
    return f"""for {{ }} lt(p, lim) {{ p := add(p, 6) }} {{
                        let w := mload(p)
                        mstore(add(m, shr(240, w)), {op}(mload(add(m, and(shr(224, w), 0xffff))), mload(add(m, and(shr(208, w), 0xffff)))))
                    }}"""


fn = f"""    // Table-driven evaluation (exp20 vm_p2.py): {len(ops)} operations in {len(runs)} runs over {slots} slots.
    bytes internal constant _CD = hex"{cd.hex()}";
    bytes internal constant _CT = hex"{ct.hex()}";
    bytes internal constant _PROG = hex"{prog.hex()}";
    bytes internal constant _FOLD = hex"{fl.hex()}";

    /// @dev Folds the AIR's constraints at zeta with alpha in Plonky3 evaluation order.
    function _evalConstraints(ConstraintInputs memory io) internal pure override returns (EF5 acc) {{
        uint256 m;
        assembly ("memory-safe") {{
            m := mload(0x40)
            mstore(0x40, add(m, {size}))
        }}
{pub_lines}
{io_lines}
        bytes memory cdt = _CD;
        bytes memory ctt = _CT;
        bytes memory prog = _PROG;
        bytes memory fl = _FOLD;
        uint256 local = io.mainLocal;
        uint256 next = io.mainNext;
        EF5 alpha = io.alpha;
        assembly ("memory-safe") {{{yul_fns}

            // Trace values at zeta (bit 15 of the offset: next row).
            for {{
                let p := add(cdt, 32)
                let e := add(p, mload(cdt))
            }} lt(p, e) {{ p := add(p, 4) }} {{
                let w := mload(p)
                let o := and(shr(224, w), 0xffff)
                let base := local
                if shr(15, o) {{ base := next }}
                mstore(add(m, shr(240, w)), rdLE(add(base, and(o, 0x7fff))))
            }}
            // Base-field constants (EF5.wrap(c) is the same word).
            for {{
                let p := add(ctt, 32)
                let e := add(p, mload(ctt))
            }} lt(p, e) {{ p := add(p, 6) }} {{
                let w := mload(p)
                mstore(add(m, shr(240, w)), and(shr(208, w), 0xffffffff))
            }}
            // Runs of one operation type: header (type, count), then (dst, a, b) byte offsets.
            let p := add(prog, 32)
            let end := add(p, mload(prog))
            for {{ }} lt(p, end) {{ }} {{
                let h := mload(p)
                p := add(p, 3)
                let lim := add(p, mul(and(shr(232, h), 0xffff), 6))
                switch shr(248, h)
                case 0 {{
                    {run("addE")}
                }}
                case 1 {{
                    {run("subE")}
                }}
                case 2 {{
                    {run("mulE")}
                }}
                default {{
                    {run("mulBaseE")}
                }}
            }}
            // acc = c_0; acc = acc * alpha + c_i.
            let q := add(fl, 32)
            let qe := add(q, mload(fl))
            acc := mload(add(m, shr(240, mload(q))))
            for {{ q := add(q, 2) }} lt(q, qe) {{ q := add(q, 2) }} {{
                acc := addE(mulE(acc, alpha), mload(add(m, shr(240, mload(q)))))
            }}
        }}
    }}

    function _st(uint256 m, uint256 off, uint256 v) private pure {{
        assembly ("memory-safe") {{
            mstore(add(m, off), v)
        }}
    }}
}}
"""
head = head.replace(f"contract {old_name} is", f"contract {new_name} is", 1)
head = head.replace(f"/// @title {old_name}", f"/// @title {new_name}", 1)
open(out_path, "w").write(head + fn)
cnt = {k: sum(1 for o in ops if o[0] == k) for k in TYPES}
print(f"{new_name}: slots={slots} (of {virt_slots} nodes) ops={len(ops)} {cnt} runs={len(runs)} levels={max(level.values())} "
      f"cd_reads={len(cd_reads)} consts={len(consts)} pubs={len(pubs)} fold={len(fold)} "
      f"table_bytes={len(prog) + len(cd) + len(ct) + len(fl)} memory_bytes={size}")
