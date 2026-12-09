"""Experiment 20: rewrite a memory-spill generated verifier (patch_codegen*.py output) so that
solc via-IR can lay out its stack.

The generated `_evalConstraints` keeps every DAG node in a memory slot, but via-IR's load
resolver forwards `mstore(add(m, c1), v)` to `mload(add(m, c1))` whenever it can prove the slots
in between are disjoint, which rebuilds the long stack live ranges the spill was meant to avoid
(solc then fails with "Could not create stack layout"). This script

  1. flattens every expression so that each statement does one field operation whose right
     operand is a leaf (slot load, constant, or `io` field), with nested right operands moved
     into fresh slots, and
  2. optionally (`--opaque`) addresses slots as `m + s * w`, where `w = 32` is derived from
     `calldatasize()` so the optimizer cannot prove two slots disjoint and stops forwarding.

The constraint semantics, evaluation order and fold order are unchanged. Output statistics give
the number of extra slot stores/loads so the spill overhead can be stated next to measured gas.

Usage: flatten_p2.py IN.sol OUT.sol NEW_CONTRACT_NAME [--opaque | --reload]
"""
import re
import sys

src_path, out_path, new_name = sys.argv[1:4]
opaque = "--opaque" in sys.argv[4:]
# --reload: every statement re-derives the scratch base from the free-memory pointer. Each slot
# store then has an address the optimizer cannot relate to earlier ones, so it can neither forward
# stored values nor share address expressions across statements.
reload = "--reload" in sys.argv[4:]
assert not (opaque and reload)
s = open(src_path).read()

old_name = re.search(r"^contract (\w+) is UniStarkVerifier", s, re.M).group(1)
start = s.index("    /// @dev Folds the AIR's constraints")
head = s[:start]
body = s[start:]

ec_bodies = re.findall(r"function _ec\d+\(ConstraintInputs memory io, uint256 __m\) private pure \{\n(.*?)\n    \}\n", body, re.S)
fold_bodies = re.findall(
    r"function _fold\d+\(ConstraintInputs memory io, uint256 __m, EF5 acc, EF5 alpha\) private pure returns \(EF5\) \{\n(.*?)\n        return acc;\n    \}\n",
    body,
    re.S,
)
alloc = int(re.search(r"mstore\(0x40, add\(__m, (\d+)\)\)", body).group(1))
assert ec_bodies and fold_bodies, "expected chunked spill output"

stmts = []
for b in ec_bodies:
    for line in b.splitlines():
        line = line.strip()
        m = re.fullmatch(r"_s([EB])\(__m, (\d+), (.*)\);", line)
        assert m, line
        stmts.append(("store", m.group(1), int(m.group(2)), m.group(3)))
for b in fold_bodies:
    for line in b.splitlines():
        line = line.strip()
        m = re.fullmatch(r"acc = (.*);", line)
        assert m, line
        stmts.append(("acc", None, None, m.group(1)))

# ---- expression parser -------------------------------------------------------------------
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


class P:
    def __init__(self, e):
        self.t = tokenize(e)
        self.i = 0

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
            if op == "neg":
                self.take(")")
                node = ("neg", node)
                continue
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
        if v == "(":
            inner = self.expr()
            self.take(")")
            return inner
        return ("leaf", v)


# ---- flattening ----------------------------------------------------------------------------
next_slot = alloc // 32
extra_slots = 0
out_lines = []
spill_stores = spill_loads = 0


def slot_ref(kind, n):
    if opaque:
        return f"_l{kind}(__m, __w, {n})"
    if reload:
        return f"_l{kind}(m, {n})"
    return f"_l{kind}(__m, {n})"


def slot_store(kind, n, v):
    if opaque:
        return f"_s{kind}(__m, __w, {n}, {v});"
    if reload:
        return f"{{\n            uint256 m = _base();\n            _s{kind}(m, {n}, {v});\n        }}"
    return f"_s{kind}(__m, {n}, {v});"


def is_leaf(node):
    if node[0] == "leaf":
        return True
    if node[0] == "wrap" and node[1][0] == "leaf":
        return True
    return False


base_slot = next_slot
temp_used = 0


def fresh():
    """Temporaries are consumed within the statement that spills them, so slots are reused per
    top-level statement."""
    global next_slot, extra_slots, temp_used
    n = base_slot + temp_used
    temp_used += 1
    extra_slots += 1
    next_slot = max(next_slot, n + 1)
    return n


def leafify(node):
    """Return code for `node` usable as a right operand (a leaf), spilling compound nodes."""
    global spill_stores, spill_loads
    if is_leaf(node):
        return render(node)
    code = chain(node)
    n = fresh()
    out_lines.append("        " + slot_store("E", n, code))
    spill_stores += 1
    spill_loads += 1
    return slot_ref("E", n)


def render(node):
    k = node[0]
    if k == "leaf":
        v = node[1]
        m = re.fullmatch(r"_l([EB])\(__m, (\d+)\)", v)
        if m:
            return slot_ref(m.group(1), int(m.group(2)))
        return v
    if k == "wrap":
        return f"EF5.wrap({render(node[1])})"
    raise AssertionError(node)


def chain(node):
    """Receiver chains stay nested (one live value); compound right operands are spilled first."""
    k = node[0]
    if k in ("leaf", "wrap"):
        if k == "wrap" and not is_leaf(node):
            return f"EF5.wrap({chain(node[1])})"
        return render(node)
    if k == "neg":
        return f"{chain(node[1])}.neg()"
    op, recv, arg = node
    # Spill the argument before evaluating the receiver so that only one value is live.
    a = leafify(arg) if op != "mulBase" else render(arg)
    return f"{chain(recv)}.{op}({a})"


for kind, typ, n, e in stmts:
    temp_used = 0
    tree = P(e).expr()
    if kind == "store":
        out_lines.append("        " + slot_store(typ, n, chain(tree)))
    else:
        # acc = acc.mul(alpha).add(TERM): spill TERM first, then fold.
        if tree[0] == "add" and tree[1] == ("mul", ("leaf", "acc"), ("leaf", "alpha")):
            term = leafify(tree[2])
            if reload:
                out_lines.append(f"        {{\n            uint256 m = _base();\n            acc = acc.mul(alpha).add({term});\n        }}")
            else:
                out_lines.append(f"        acc = acc.mul(alpha).add({term});")
        else:
            assert "acc" not in e, e  # first constraint initialises the accumulator
            if reload:
                out_lines.append(f"        {{\n            uint256 m = _base();\n            acc = {chain(tree)};\n        }}")
            else:
                out_lines.append(f"        acc = {chain(tree)};")

size = 32 * next_slot
w_decl = ""
w_set = ""
if opaque:
    w_decl = "        uint256 __w;\n"
    w_set = ("            // Slot stride 32, derived from calldatasize() (never zero here) so the optimizer\n"
             "            // cannot prove slots disjoint and forward stores into long stack live ranges.\n"
             "            __w := shl(5, iszero(iszero(calldatasize())))\n")
fn = f"""    /// @dev Folds the AIR's constraints at zeta with alpha in Plonky3 evaluation order.
    function _evalConstraints(ConstraintInputs memory io) internal pure override returns (EF5 acc) {{
        uint256 __m;
{w_decl}        assembly ("memory-safe") {{
            __m := mload(0x40)
            mstore(0x40, add(__m, {size}))
{w_set}        }}
        EF5 alpha = io.alpha;
{chr(10).join(out_lines)}
    }}
"""
if reload:
    helpers = f"""
    /// @dev Scratch base, re-read from the free-memory pointer (the scratch is the last allocation).
    function _base() private pure returns (uint256 m) {{
        assembly ("memory-safe") {{
            m := sub(mload(0x40), {size})
        }}
    }}

    function _sE(uint256 m, uint256 s, EF5 v) private pure {{
        assembly ("memory-safe") {{
            mstore(add(m, shl(5, s)), v)
        }}
    }}

    function _lE(uint256 m, uint256 s) private pure returns (EF5 v) {{
        assembly ("memory-safe") {{
            v := mload(add(m, shl(5, s)))
        }}
    }}

    function _sB(uint256 m, uint256 s, uint256 v) private pure {{
        assembly ("memory-safe") {{
            mstore(add(m, shl(5, s)), v)
        }}
    }}

    function _lB(uint256 m, uint256 s) private pure returns (uint256 v) {{
        assembly ("memory-safe") {{
            v := mload(add(m, shl(5, s)))
        }}
    }}
}}
"""
elif opaque:
    helpers = """
    function _sE(uint256 m, uint256 w, uint256 s, EF5 v) private pure {
        assembly ("memory-safe") {
            mstore(add(m, mul(s, w)), v)
        }
    }

    function _lE(uint256 m, uint256 w, uint256 s) private pure returns (EF5 v) {
        assembly ("memory-safe") {
            v := mload(add(m, mul(s, w)))
        }
    }

    function _sB(uint256 m, uint256 w, uint256 s, uint256 v) private pure {
        assembly ("memory-safe") {
            mstore(add(m, mul(s, w)), v)
        }
    }

    function _lB(uint256 m, uint256 w, uint256 s) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := mload(add(m, mul(s, w)))
        }
    }
}
"""
else:
    helpers = """
    function _sE(uint256 m, uint256 s, EF5 v) private pure {
        assembly ("memory-safe") {
            mstore(add(m, shl(5, s)), v)
        }
    }

    function _lE(uint256 m, uint256 s) private pure returns (EF5 v) {
        assembly ("memory-safe") {
            v := mload(add(m, shl(5, s)))
        }
    }

    function _sB(uint256 m, uint256 s, uint256 v) private pure {
        assembly ("memory-safe") {
            mstore(add(m, shl(5, s)), v)
        }
    }

    function _lB(uint256 m, uint256 s) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := mload(add(m, shl(5, s)))
        }
    }
}
"""
head = head.replace(f"contract {old_name} is", f"contract {new_name} is", 1)
head = head.replace(f"/// @title {old_name}", f"/// @title {new_name}", 1)
open(out_path, "w").write(head + fn + helpers)
ops = sum(len(re.findall(r"\.(mul|add|sub|mulBase|neg)\(", l)) for l in out_lines)
print(f"{new_name}: statements={len(out_lines)} ops={ops} extra_slots={extra_slots} "
      f"spill_stores={spill_stores} spill_loads={spill_loads} memory_bytes={size} opaque={opaque}")
