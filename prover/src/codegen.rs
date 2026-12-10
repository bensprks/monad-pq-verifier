//! Plonky3 symbolic constraints -> Solidity constraint evaluator for `UniStarkVerifier`.
//!
//! The AIR's base-field constraints, captured with `SymbolicAirBuilder` in evaluation order,
//! are interned into a DAG (structurally equal subexpressions share one node). The DAG is
//! emitted as straight-line Solidity over `KoalaBear5` that folds the constraints with
//! `alpha` exactly like `p3-uni-stark`'s `VerifierConstraintFolder`
//! (`acc = acc * alpha + c_j`). The same DAG is evaluated in Rust by the exporter and checked
//! against Plonky3's own folder on every proof it exports.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::Arc;

use crate::{EF, F};
use p3_air::symbolic::{
    BaseEntry, BaseLeaf, ConstraintLayout, ExtEntry, ExtLeaf, SymbolicExpr, SymbolicExpression,
    SymbolicExpressionExt,
};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
use p3_keccak::Keccak256Hash;
use p3_symmetric::CryptographicHasher;

pub mod program;

/// Expressions nested deeper than this are bound to a local to keep EVM stack use bounded.
const MAX_INLINE_DEPTH: usize = 4;
/// Past this many named values the fold is emitted in "large" mode: values live at fixed scratch
/// memory addresses instead of stack locals (solc's via-IR stack layout fails on functions with
/// hundreds of live locals), and the field operations go through wrappers the optimizer does not
/// inline (inlined at every use, they push the runtime past the 128 KiB code-size limit).
const MAX_STACK_LOCALS: usize = 256;
/// Start of the large-mode scratch area, past the few small arrays the verifier allocates before
/// the fold; `_scratch` reverts if the free memory pointer is already beyond it.
const SCRATCH_BASE: usize = 0x4000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Node {
    Main {
        next: bool,
        col: usize,
    },
    Public(usize),
    Periodic(usize),
    IsFirstRow,
    IsLastRow,
    IsTransition,
    Const(u32),
    /// Aux (permutation) column, an extension element, at zeta or zeta * g.
    Aux {
        next: bool,
        col: usize,
    },
    /// Aux-phase challenge.
    Challenge(usize),
    /// Verifier-computed challenge-dependent value.
    ChallengeValue(usize),
    /// Extension constant, canonical coordinates.
    ExtConst([u32; 5]),
    Add(usize, usize),
    Sub(usize, usize),
    Neg(usize),
    Mul(usize, usize),
}

impl Node {
    fn children(&self) -> Vec<usize> {
        match *self {
            Self::Add(a, b) | Self::Sub(a, b) | Self::Mul(a, b) => vec![a, b],
            Self::Neg(a) => vec![a],
            _ => vec![],
        }
    }
}

/// Constraint DAG; every child index is smaller than its parent's.
pub struct Dag {
    pub nodes: Vec<Node>,
    pub roots: Vec<usize>,
    index: HashMap<Node, usize>,
}

impl Dag {
    pub fn build(constraints: &[SymbolicExpression<F>]) -> Result<Self, String> {
        let layout = ConstraintLayout {
            base_indices: (0..constraints.len()).collect(),
            ext_indices: Vec::new(),
        };
        Self::build_with_ext(constraints, &[], &layout)
    }

    /// Base and extension constraints, rooted in Plonky3's global emission order (`layout`), which
    /// is the order `VerifierConstraintFolder` folds them in.
    pub fn build_with_ext(
        base: &[SymbolicExpression<F>],
        ext: &[SymbolicExpressionExt<F, EF>],
        layout: &ConstraintLayout,
    ) -> Result<Self, String> {
        let total = base.len() + ext.len();
        if layout.base_indices.len() != base.len() || layout.ext_indices.len() != ext.len() {
            return Err("constraint layout does not match the constraint streams".into());
        }
        let mut order: Vec<Option<(bool, usize)>> = vec![None; total];
        for (j, &g) in layout.base_indices.iter().enumerate() {
            *order.get_mut(g).ok_or("constraint index out of range")? = Some((false, j));
        }
        for (j, &g) in layout.ext_indices.iter().enumerate() {
            *order.get_mut(g).ok_or("constraint index out of range")? = Some((true, j));
        }
        let mut dag = Self {
            nodes: Vec::new(),
            roots: Vec::new(),
            index: HashMap::new(),
        };
        let mut memo = HashMap::new();
        let mut memo_ext = HashMap::new();
        for slot in order {
            let r = match slot.ok_or("constraint layout has a gap")? {
                (false, j) => dag.visit(&base[j], &mut memo)?,
                (true, j) => dag.visit_ext(&ext[j], &mut memo, &mut memo_ext)?,
            };
            dag.roots.push(r);
        }
        Ok(dag)
    }

    fn visit_ext_arc(
        &mut self,
        e: &Arc<SymbolicExpressionExt<F, EF>>,
        memo: &mut HashMap<usize, usize>,
        memo_ext: &mut HashMap<usize, usize>,
    ) -> Result<usize, String> {
        let key = Arc::as_ptr(e) as usize;
        if let Some(&i) = memo_ext.get(&key) {
            return Ok(i);
        }
        let i = self.visit_ext(e, memo, memo_ext)?;
        memo_ext.insert(key, i);
        Ok(i)
    }

    fn visit_ext(
        &mut self,
        e: &SymbolicExpressionExt<F, EF>,
        memo: &mut HashMap<usize, usize>,
        memo_ext: &mut HashMap<usize, usize>,
    ) -> Result<usize, String> {
        let node = match e {
            SymbolicExpr::Leaf(leaf) => match leaf {
                ExtLeaf::Base(b) => return self.visit(b, memo),
                ExtLeaf::ExtVariable(v) => match v.entry {
                    ExtEntry::Permutation { offset } if offset <= 1 => Node::Aux {
                        next: offset == 1,
                        col: v.index,
                    },
                    ExtEntry::Permutation { offset } => {
                        return Err(format!("aux-trace row offset {offset} is not supported"));
                    }
                    ExtEntry::Challenge => Node::Challenge(v.index),
                    ExtEntry::PermutationValue => Node::ChallengeValue(v.index),
                },
                ExtLeaf::ExtConstant(c) => {
                    let coeffs: &[F] = c.as_basis_coefficients_slice();
                    if coeffs[1..].iter().all(|x| *x == F::ZERO) {
                        Node::Const(coeffs[0].as_canonical_u32())
                    } else {
                        Node::ExtConst(core::array::from_fn(|i| coeffs[i].as_canonical_u32()))
                    }
                }
            },
            SymbolicExpr::Add { x, y, .. } => Node::Add(
                self.visit_ext_arc(x, memo, memo_ext)?,
                self.visit_ext_arc(y, memo, memo_ext)?,
            ),
            SymbolicExpr::Sub { x, y, .. } => Node::Sub(
                self.visit_ext_arc(x, memo, memo_ext)?,
                self.visit_ext_arc(y, memo, memo_ext)?,
            ),
            SymbolicExpr::Neg { x, .. } => Node::Neg(self.visit_ext_arc(x, memo, memo_ext)?),
            SymbolicExpr::Mul { x, y, .. } => Node::Mul(
                self.visit_ext_arc(x, memo, memo_ext)?,
                self.visit_ext_arc(y, memo, memo_ext)?,
            ),
        };
        Ok(self.intern(node))
    }

    /// Largest aux column, challenge and challenge-value index the constraints read.
    pub fn aux_reads(&self) -> (Option<usize>, Option<usize>, Option<usize>) {
        let max = |f: &dyn Fn(&Node) -> Option<usize>| self.nodes.iter().filter_map(f).max();
        (
            max(&|n| {
                if let Node::Aux { col, .. } = n {
                    Some(*col)
                } else {
                    None
                }
            }),
            max(&|n| {
                if let Node::Challenge(i) = n {
                    Some(*i)
                } else {
                    None
                }
            }),
            max(&|n| {
                if let Node::ChallengeValue(i) = n {
                    Some(*i)
                } else {
                    None
                }
            }),
        )
    }

    fn intern(&mut self, n: Node) -> usize {
        if let Some(&i) = self.index.get(&n) {
            return i;
        }
        let i = self.nodes.len();
        self.nodes.push(n);
        self.index.insert(n, i);
        i
    }

    fn visit_arc(
        &mut self,
        e: &Arc<SymbolicExpression<F>>,
        memo: &mut HashMap<usize, usize>,
    ) -> Result<usize, String> {
        let key = Arc::as_ptr(e) as usize;
        if let Some(&i) = memo.get(&key) {
            return Ok(i);
        }
        let i = self.visit(e, memo)?;
        memo.insert(key, i);
        Ok(i)
    }

    fn visit(
        &mut self,
        e: &SymbolicExpression<F>,
        memo: &mut HashMap<usize, usize>,
    ) -> Result<usize, String> {
        let node = match e {
            SymbolicExpr::Leaf(leaf) => match leaf {
                BaseLeaf::Variable(v) => match v.entry {
                    BaseEntry::Main { offset } if offset <= 1 => Node::Main {
                        next: offset == 1,
                        col: v.index,
                    },
                    BaseEntry::Main { offset } => {
                        return Err(format!("main-trace row offset {offset} is not supported"));
                    }
                    BaseEntry::Public => Node::Public(v.index),
                    BaseEntry::Periodic => Node::Periodic(v.index),
                    BaseEntry::Preprocessed { .. } => {
                        return Err("preprocessed columns are not supported".into());
                    }
                },
                BaseLeaf::IsFirstRow => Node::IsFirstRow,
                BaseLeaf::IsLastRow => Node::IsLastRow,
                BaseLeaf::IsTransition => Node::IsTransition,
                BaseLeaf::Constant(c) => Node::Const(c.as_canonical_u32()),
            },
            SymbolicExpr::Add { x, y, .. } => {
                Node::Add(self.visit_arc(x, memo)?, self.visit_arc(y, memo)?)
            }
            SymbolicExpr::Sub { x, y, .. } => {
                Node::Sub(self.visit_arc(x, memo)?, self.visit_arc(y, memo)?)
            }
            SymbolicExpr::Neg { x, .. } => Node::Neg(self.visit_arc(x, memo)?),
            SymbolicExpr::Mul { x, y, .. } => {
                Node::Mul(self.visit_arc(x, memo)?, self.visit_arc(y, memo)?)
            }
        };
        Ok(self.intern(node))
    }

    pub fn reads_next_row(&self) -> bool {
        self.nodes
            .iter()
            .any(|n| matches!(n, Node::Main { next: true, .. }))
    }

    pub fn max_main_col(&self) -> Option<usize> {
        self.nodes
            .iter()
            .filter_map(|n| match n {
                Node::Main { col, .. } => Some(*col),
                _ => None,
            })
            .max()
    }

    /// Evaluates every node at the out-of-domain point.
    pub fn eval(&self, inp: &EvalInputs<'_>) -> Vec<EF> {
        let mut v: Vec<EF> = Vec::with_capacity(self.nodes.len());
        for n in &self.nodes {
            let x = match *n {
                Node::Main { next: false, col } => inp.local[col],
                Node::Main { next: true, col } => inp.next[col],
                Node::Public(i) => EF::from(inp.public[i]),
                Node::Periodic(i) => inp.periodic[i],
                Node::IsFirstRow => inp.is_first_row,
                Node::IsLastRow => inp.is_last_row,
                Node::IsTransition => inp.is_transition,
                Node::Const(c) => EF::from(F::from_u32(c)),
                Node::Aux { next: false, col } => inp.aux_local[col],
                Node::Aux { next: true, col } => inp.aux_next[col],
                Node::Challenge(i) => inp.challenges[i],
                Node::ChallengeValue(i) => inp.challenge_values[i],
                Node::ExtConst(c) => EF::from_basis_coefficients_fn(|i| F::from_u32(c[i])),
                Node::Add(a, b) => v[a] + v[b],
                Node::Sub(a, b) => v[a] - v[b],
                Node::Neg(a) => -v[a],
                Node::Mul(a, b) => v[a] * v[b],
            };
            v.push(x);
        }
        v
    }

    /// `VerifierConstraintFolder`: `acc = acc * alpha + c_j` in evaluation order.
    pub fn fold(&self, inp: &EvalInputs<'_>, alpha: EF) -> EF {
        let v = self.eval(inp);
        self.roots
            .iter()
            .fold(EF::ZERO, |acc, &r| acc * alpha + v[r])
    }

    /// Canonical byte encoding of the constraint system, bound into `configHash` as `airDigest`.
    ///
    /// `aux` is `[num_aux_challenges, aux_width, num_challenge_values]`; it is encoded only when
    /// nonzero, so digests of AIRs without an aux phase are unchanged.
    pub fn digest(
        &self,
        width: usize,
        num_public: usize,
        periodic: &[Vec<F>],
        aux: [usize; 3],
    ) -> [u8; 32] {
        let mut b: Vec<u8> = b"monad-pq-verifier/air-dag/v1".to_vec();
        let u32be = |b: &mut Vec<u8>, x: usize| {
            b.extend_from_slice(&u32::try_from(x).expect("fits u32").to_be_bytes());
        };
        u32be(&mut b, width);
        u32be(&mut b, num_public);
        u32be(&mut b, periodic.len());
        for col in periodic {
            u32be(&mut b, col.len());
            for v in col {
                u32be(&mut b, v.as_canonical_u32() as usize);
            }
        }
        if aux != [0; 3] {
            b.extend_from_slice(b"aux");
            for x in aux {
                u32be(&mut b, x);
            }
        }
        u32be(&mut b, self.nodes.len());
        for n in &self.nodes {
            match *n {
                Node::Main { next, col } => {
                    b.push(0x01);
                    b.push(u8::from(next));
                    u32be(&mut b, col);
                }
                Node::Public(i) => {
                    b.push(0x02);
                    u32be(&mut b, i);
                }
                Node::Periodic(i) => {
                    b.push(0x03);
                    u32be(&mut b, i);
                }
                Node::IsFirstRow => b.push(0x04),
                Node::IsLastRow => b.push(0x05),
                Node::IsTransition => b.push(0x06),
                Node::Const(c) => {
                    b.push(0x07);
                    u32be(&mut b, c as usize);
                }
                Node::Aux { next, col } => {
                    b.push(0x08);
                    b.push(u8::from(next));
                    u32be(&mut b, col);
                }
                Node::Challenge(i) => {
                    b.push(0x09);
                    u32be(&mut b, i);
                }
                Node::ChallengeValue(i) => {
                    b.push(0x0a);
                    u32be(&mut b, i);
                }
                Node::ExtConst(c) => {
                    b.push(0x0b);
                    for x in c {
                        u32be(&mut b, x as usize);
                    }
                }
                Node::Add(x, y) => {
                    b.push(0x10);
                    u32be(&mut b, x);
                    u32be(&mut b, y);
                }
                Node::Sub(x, y) => {
                    b.push(0x11);
                    u32be(&mut b, x);
                    u32be(&mut b, y);
                }
                Node::Neg(x) => {
                    b.push(0x12);
                    u32be(&mut b, x);
                }
                Node::Mul(x, y) => {
                    b.push(0x13);
                    u32be(&mut b, x);
                    u32be(&mut b, y);
                }
            }
        }
        u32be(&mut b, self.roots.len());
        for &r in &self.roots {
            u32be(&mut b, r);
        }
        Keccak256Hash {}.hash_iter(b)
    }
}

pub struct EvalInputs<'a> {
    pub local: &'a [EF],
    pub next: &'a [EF],
    pub public: &'a [F],
    pub periodic: &'a [EF],
    pub is_first_row: EF,
    pub is_last_row: EF,
    pub is_transition: EF,
    pub aux_local: &'a [EF],
    pub aux_next: &'a [EF],
    pub challenges: &'a [EF],
    pub challenge_values: &'a [EF],
}

/// Monomial coefficients of the interpolant of a periodic column over the two-adic subgroup of
/// its period (natural order). Its value at `zeta` is `sum_k c_k * zeta^(k * N / period)`.
pub fn periodic_coefficients(col: &[F]) -> Vec<F> {
    let p = col.len();
    assert!(p.is_power_of_two());
    let g_inv = F::two_adic_generator(p.trailing_zeros() as usize).inverse();
    let p_inv = F::from_u32(p as u32).inverse();
    (0..p)
        .map(|k| {
            let w = g_inv.exp_u64(k as u64);
            let mut acc = F::ZERO;
            let mut wi = F::ONE;
            for &v in col {
                acc += v * wi;
                wi *= w;
            }
            acc * p_inv
        })
        .collect()
}

/// Horner evaluation of `periodic_coefficients` at `zeta^(N / period)`.
pub fn eval_periodic(coeffs: &[F], y: EF) -> EF {
    coeffs
        .iter()
        .rev()
        .fold(EF::ZERO, |acc, &c| acc * y + EF::from(c))
}

/// Operand class: base-field values stay `uint256` (`< P`), the rest are `EF5`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Base,
    Ext,
}

/// Public values and constants are base-field values, and so is any sum, difference, negation
/// or product of base-field values; everything else is an extension value.
fn node_kinds(dag: &Dag) -> Vec<Kind> {
    let mut kind = vec![Kind::Ext; dag.nodes.len()];
    for (i, node) in dag.nodes.iter().enumerate() {
        kind[i] = match *node {
            Node::Public(_) | Node::Const(_) => Kind::Base,
            Node::Add(a, b) | Node::Sub(a, b) | Node::Mul(a, b) => {
                if kind[a] == Kind::Base && kind[b] == Kind::Base {
                    Kind::Base
                } else {
                    Kind::Ext
                }
            }
            Node::Neg(a) => kind[a],
            _ => Kind::Ext,
        };
    }
    kind
}

pub struct EmitParams<'a> {
    pub contract_name: &'a str,
    pub air_name: &'a str,
    pub import_prefix: &'a str,
    pub log_trace_height: usize,
    pub trace_width: usize,
    pub num_public_values: usize,
    pub log_num_quotient_chunks: usize,
    pub opens_next_row: bool,
    pub ood_pow_bits: usize,
    pub air_digest: [u8; 32],
    pub log_blowup: usize,
    pub log_final_poly_len: usize,
    pub num_queries: usize,
    pub batch_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub query_pow_bits: usize,
    pub log_arities: &'a [usize],
    pub stark_seed: &'a [u8],
    pub pcs_seed: &'a [u8],
    pub fri_seed: &'a [u8],
    pub periodic: &'a [Vec<F>],
    pub plonky3_rev: &'a str,
    /// When set, emit a thin leaf contract inheriting this abstract `UniStarkVerifier` base
    /// (which supplies `_evalConstraints`) instead of straight-line DAG codegen. The second field is
    /// the base contract's source path relative to the repository root.
    pub base_contract: Option<(&'a str, &'a str)>,
    /// `[num_aux_challenges, aux_width, num_challenge_values]`; all zero without an aux phase.
    pub aux: [usize; 3],
    /// Abstract `UniStarkVerifier` subcontract (name, path relative to the repository root) that
    /// overrides `_challengeValues`. The generated contract inherits it and still emits the
    /// constraints. Required when the AIR has challenge-dependent values.
    pub hook_contract: Option<(&'a str, &'a str)>,
    /// Emit the constraints as `ConstraintProgram` bytecode instead of straight-line Solidity, for
    /// folds too large for the code-size limit (see [`program`]).
    pub program: bool,
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .fold(String::with_capacity(2 * b.len()), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn lit(c: u32) -> String {
    format!("0x{c:08x}")
}

/// `EF5` literal: coefficient `i` in bits `[48 * i, 48 * i + 31]`.
fn ext_lit(c: [u32; 5]) -> String {
    let mut word = [0u8; 32];
    for (i, &x) in c.iter().enumerate() {
        let bit = 48 * i;
        for k in 0..4 {
            let byte = (bit / 8) + k; // little-endian byte index
            word[31 - byte] = (x >> (8 * k)) as u8;
        }
    }
    format!("EF5.wrap({})", crate::hex_bytes(&word))
}

/// Scratch-memory accessors of the large fold.
const MEMORY_ACCESS: &str = r#"
    function _ld(uint256 at) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            v := mload(at)
        }
    }

    function _st(uint256 at, uint256 v) private pure {
        assembly ("memory-safe") {
            mstore(at, v)
        }
    }
"#;

/// Field operations of the large fold: the never-taken self-calls keep the optimizer from inlining
/// them at every use.
const LARGE_FOLD_OPS: &str = r#"// Never-taken self-calls keep the optimizer from inlining these at each of the fold's uses.
function add(EF5 a, EF5 b) pure returns (EF5) {
    if (EF5.unwrap(a) == type(uint256).max) return add(b, a);
    return KoalaBear5.add(a, b);
}

function sub(EF5 a, EF5 b) pure returns (EF5) {
    if (EF5.unwrap(a) == type(uint256).max) return sub(b, a);
    return KoalaBear5.sub(a, b);
}

function mul(EF5 a, EF5 b) pure returns (EF5) {
    if (EF5.unwrap(a) == type(uint256).max) return mul(b, a);
    return KoalaBear5.mul(a, b);
}

function mulBase(EF5 a, uint256 s) pure returns (EF5) {
    if (s == type(uint256).max) return mulBase(a, 0);
    return KoalaBear5.mulBase(a, s);
}

function neg(EF5 a) pure returns (EF5) {
    if (EF5.unwrap(a) == type(uint256).max) return neg(neg(a));
    return KoalaBear5.neg(a);
}
"#;

struct Emitter<'a> {
    dag: &'a Dag,
    kind: Vec<Kind>,
    /// Local variable name for nodes that are bound once and reused.
    local: Vec<Option<String>>,
    body: String,
}

impl Emitter<'_> {
    /// Solidity expression for node `i` as a `Kind` value.
    fn expr(&self, i: usize) -> String {
        if let Some(name) = &self.local[i] {
            return name.clone();
        }
        match self.dag.nodes[i] {
            Node::Const(c) => lit(c),
            Node::ExtConst(c) => ext_lit(c),
            Node::Add(a, b) => self.binop(a, b, "add"),
            Node::Sub(a, b) => self.binop(a, b, "sub"),
            Node::Mul(a, b) => self.binop(a, b, "mul"),
            Node::Neg(a) => match self.kind[a] {
                Kind::Base => format!(
                    "addmod(0, {} - {}, {})",
                    "KoalaBear5.P",
                    self.expr(a),
                    "KoalaBear5.P"
                ),
                Kind::Ext => format!("{}.neg()", self.expr(a)),
            },
            _ => unreachable!("leaves are always bound to locals"),
        }
    }

    fn ext(&self, i: usize) -> String {
        match self.kind[i] {
            Kind::Ext => self.expr(i),
            Kind::Base => format!("EF5.wrap({})", self.expr(i)),
        }
    }

    fn binop(&self, a: usize, b: usize, op: &str) -> String {
        let (ka, kb) = (self.kind[a], self.kind[b]);
        let p = "KoalaBear5.P";
        match (ka, kb, op) {
            (Kind::Base, Kind::Base, "add") => {
                format!("addmod({}, {}, {p})", self.expr(a), self.expr(b))
            }
            (Kind::Base, Kind::Base, "sub") => {
                format!("addmod({}, {p} - {}, {p})", self.expr(a), self.expr(b))
            }
            (Kind::Base, Kind::Base, "mul") => {
                format!("mulmod({}, {}, {p})", self.expr(a), self.expr(b))
            }
            (Kind::Ext, Kind::Base, "mul") => format!("{}.mulBase({})", self.expr(a), self.expr(b)),
            (Kind::Base, Kind::Ext, "mul") => format!("{}.mulBase({})", self.expr(b), self.expr(a)),
            _ => format!("{}.{op}({})", self.ext(a), self.ext(b)),
        }
    }
}

/// Periodic interpolants with more coefficients are evaluated by `UniStarkVerifier._hornerPacked`
/// over a packed constant instead of unrolled Horner steps, which would exceed the code-size limit.
const UNROLLED_PERIODIC_COEFFS: usize = 16;
/// forge fmt's default line length.
const SOLIDITY_LINE_LIMIT: usize = 120;

/// Base contract, imports, `using` directive and constraint code; large folds add the out-of-line
/// field operations.
fn with_fold_ops(
    base: &str,
    imports: String,
    (constraints, large): (String, bool),
) -> (&str, String, &'static str, String) {
    if large {
        (
            base,
            format!("{imports}\n{LARGE_FOLD_OPS}"),
            "    using {add, mul, mulBase, neg, sub} for EF5;\n\n",
            constraints,
        )
    } else {
        (
            base,
            imports,
            "    using KoalaBear5 for EF5;\n\n",
            constraints,
        )
    }
}

/// [`with_fold_ops`] over the straight-line constraints, or the program-mode constraints.
fn constraints_for<'b>(
    base: &'b str,
    imports: String,
    dag: &Dag,
    p: &EmitParams<'_>,
) -> (&'b str, String, &'static str, String) {
    if p.program {
        let ip = p.import_prefix;
        (
            base,
            format!(
                "{imports}import {{ConstraintProgram}} from \"{ip}stark/ConstraintProgram.sol\";\n"
            ),
            "    using KoalaBear5 for EF5;\n\n",
            emit_program(dag, p),
        )
    } else {
        with_fold_ops(base, imports, emit_constraints(dag, p))
    }
}

/// Emits `_evalConstraints` as a [`program`] run: the periodic columns are evaluated up front, the
/// rest of the DAG is interpreted by `ConstraintProgram`.
fn emit_program(dag: &Dag, p: &EmitParams<'_>) -> String {
    let prog = program::encode(dag);
    let mut used = vec![false; p.periodic.len()];
    for n in &dag.nodes {
        if let Node::Periodic(i) = *n {
            used[i] = true;
        }
    }
    let mut per = String::new();
    if !p.periodic.is_empty() {
        let _ = writeln!(
            per,
            "        EF5[] memory per = new EF5[]({});",
            p.periodic.len()
        );
    } else {
        let _ = writeln!(per, "        EF5[] memory per;");
    }
    let mut one_hots: Vec<(usize, usize, usize)> = Vec::new();
    for (idx, col) in p.periodic.iter().enumerate() {
        if !used[idx] {
            continue;
        }
        if let Some(r) = one_hot_row(col) {
            one_hots.push((idx, col.len(), r));
            continue;
        }
        let _ = writeln!(per, "        {{");
        // Looped Horner keeps the runtime small; unrolled `EF5.mul`s are inlined one by one.
        for line in periodic_eval(idx, col, p.log_trace_height, 1, 12).lines() {
            let _ = writeln!(per, "    {line}");
        }
        let _ = writeln!(per, "            per[{idx}] = per{idx};");
        let _ = writeln!(per, "        }}");
    }
    per.push_str(&one_hot_eval(&one_hots, p.log_trace_height));
    format!(
        r#"
    /// @dev The AIR's constraints as `ConstraintProgram` bytecode: {ops} loads and field operations
    ///      over {slots} registers, folded with alpha in Plonky3 evaluation order.
    bytes internal constant PROGRAM =
        hex"{code}";

    function _evalConstraints(ConstraintInputs memory io) internal pure override returns (EF5) {{
{per}        return ConstraintProgram.run(PROGRAM, {slots}, io, per);
    }}
"#,
        ops = prog.num_ops,
        slots = prog.num_slots,
        code = hex(&prog.code),
    )
}

/// Emits the complete generated verifier contract for one AIR and configuration.
pub fn emit_contract(dag: &Dag, p: &EmitParams<'_>) -> String {
    let arities = p
        .log_arities
        .iter()
        .enumerate()
        .map(|(i, a)| format!("        p.logArities[{i}] = {a};\n"))
        .collect::<String>();

    let (base, imports, using, constraints) = if let Some((base, base_path)) = p.base_contract {
        let prefix = p.import_prefix;
        // `import_prefix` points at `src/`; `base_path` is relative to the repository root, or to the
        // generated file when it starts with `./` or `../` (a verifier outside this repository).
        let root = prefix.strip_suffix("src/").unwrap_or(prefix);
        let path = if prefix == "./" {
            format!("./{base}.sol")
        } else if base_path.starts_with("./") || base_path.starts_with("../") {
            base_path.to_string()
        } else {
            format!("{root}{base_path}")
        };
        (
            base,
            format!("import {{{base}}} from \"{path}\";\n"),
            "",
            String::new(),
        )
    } else if let Some((hook, hook_path)) = p.hook_contract {
        let ip = p.import_prefix;
        let root = ip.strip_suffix("src/").unwrap_or(ip);
        let path = if ip == "./" {
            format!("./{hook}.sol")
        } else if hook_path.starts_with("./") || hook_path.starts_with("../") {
            hook_path.to_string()
        } else {
            format!("{root}{hook_path}")
        };
        let imports = format!(
            "import {{EF5, KoalaBear5}} from \"{ip}fields/KoalaBear5.sol\";\n\
             import {{{hook}}} from \"{path}\";\n"
        );
        constraints_for(hook, imports, dag, p)
    } else {
        let ip = p.import_prefix;
        let imports = format!(
            "import {{EF5, KoalaBear5}} from \"{ip}fields/KoalaBear5.sol\";\n\
             import {{UniStarkVerifier}} from \"{ip}stark/UniStarkVerifier.sol\";\n"
        );
        constraints_for("UniStarkVerifier", imports, dag, p)
    };
    assert!(
        p.aux[2] == 0 || p.hook_contract.is_some() || p.base_contract.is_some(),
        "challenge-dependent values need a hook contract overriding _challengeValues"
    );
    let [num_challenges, aux_width, num_values] = p.aux;
    let (aux_doc, aux_fn) = if p.aux == [0; 3] {
        (String::new(), String::new())
    } else {
        (
            format!(
                "\n///         Challenge phase: {num_challenges} extension challenge(s), {aux_width} aux \
                 extension column(s), {num_values} challenge-dependent value(s)."
            ),
            format!(
                "\n    function _auxParams() internal pure override returns (AuxParams memory) {{\n        \
                 return AuxParams({{numChallenges: {num_challenges}, width: {aux_width}, numChallengeValues: {num_values}}});\n    \
                 }}\n"
            ),
        )
    };

    format!(
        r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Generated by `monad-pq-stark` (prover/) from the Plonky3 AIR `{air}` at Plonky3 rev {rev}.
// Do not edit by hand: regenerate with the command in this contract's fixture.
{imports}
/// @title {name}
/// @notice Uni-STARK verifier pinned to the AIR `{air}` ({width} columns, {npv} public values,
///         {ncons} constraints, {nq} quotient chunks) on 2^{logn} rows, with HidingFriPcs at
///         rate 2^-{blowup}, {queries} queries, PoW bits batch/commit/query/ood = {bpow}/{cpow}/{qpow}/{opow}.{aux_doc}
contract {name} is {base} {{
{using}    constructor() {base}(_starkParams(), _friParams()) {{}}

    function _starkParams() private pure returns (StarkParams memory) {{
        return StarkParams({{
            logTraceHeight: {logn},
            traceWidth: {width},
            numPublicValues: {npv},
            logNumQuotientChunks: {lqc},
            opensNextRow: {next},
            oodPowBits: {opow},
            airDigest: 0x{digest}
        }});
    }}

    function _friParams() private pure returns (FriParams memory p) {{
        p.logBlowup = {blowup};
        p.logFinalPolyLen = {lfinal};
        p.numQueries = {queries};
        p.batchPowBits = {bpow};
        p.commitPowBits = {cpow};
        p.queryPowBits = {qpow};
        p.logArities = new uint256[]({nrounds});
{arities}        p.pcsSeed =
            hex"{pcs_seed}";
        p.friSeed =
            hex"{fri_seed}";
    }}

    /// @dev Transcript domain-separator seed (`AuxStarkShape::domain_separator`).
    function _starkSeed() internal pure override returns (bytes memory) {{
        return hex"{stark_seed}";
    }}
{aux_fn}{constraints}}}
"#,
        air = p.air_name,
        rev = p.plonky3_rev,
        name = p.contract_name,
        width = p.trace_width,
        npv = p.num_public_values,
        ncons = dag.roots.len(),
        nq = 1usize << (p.log_num_quotient_chunks),
        logn = p.log_trace_height,
        blowup = p.log_blowup,
        queries = p.num_queries,
        bpow = p.batch_pow_bits,
        cpow = p.commit_pow_bits,
        qpow = p.query_pow_bits,
        opow = p.ood_pow_bits,
        lqc = p.log_num_quotient_chunks,
        next = p.opens_next_row,
        digest = hex(&p.air_digest),
        lfinal = p.log_final_poly_len,
        nrounds = p.log_arities.len(),
        arities = arities,
        pcs_seed = hex(p.pcs_seed),
        fri_seed = hex(p.fri_seed),
        stark_seed = hex(p.stark_seed),
    )
}

/// Smallest period at which a one-hot column is evaluated by its Lagrange basis polynomial rather
/// than by Horner over its (dense) interpolant.
const ONE_HOT_MIN_PERIOD: usize = 16;

/// The row of a one-hot periodic column (a single 1, zeros elsewhere) of period at least
/// [`ONE_HOT_MIN_PERIOD`].
fn one_hot_row(col: &[F]) -> Option<usize> {
    if col.len() < ONE_HOT_MIN_PERIOD {
        return None;
    }
    let mut nonzero = col.iter().enumerate().filter(|(_, v)| **v != F::ZERO);
    match (nonzero.next(), nonzero.next()) {
        (Some((r, &v)), None) if v == F::ONE => Some(r),
        _ => None,
    }
}

/// Sets `per[idx]` for one-hot columns `(idx, period M, row r)` to the Lagrange basis polynomial
/// `L_r(y) = (y^M - 1) w^r / (M (y - w^r))` at `y = zeta^(N / M)`, `w` the generator of order `M`
/// (`y^M = zeta^N`), with one extension inversion for all of them (Montgomery's batch trick). No
/// denominator vanishes: `y = w^r` would put `zeta^N = 1`, which the verifier rejects earlier.
fn one_hot_eval(cols: &[(usize, usize, usize)], log_trace_height: usize) -> String {
    if cols.is_empty() {
        return String::new();
    }
    let mut spec = Vec::with_capacity(11 * cols.len());
    for &(idx, m, r) in cols {
        let log_m = m.trailing_zeros() as usize;
        let w_r = F::two_adic_generator(log_m).exp_u64(r as u64);
        let scale = w_r * F::from_u32(m as u32).inverse();
        spec.extend_from_slice(&u16::try_from(idx).expect("periodic index").to_be_bytes());
        spec.push(u8::try_from(log_trace_height - log_m).expect("log ratio"));
        spec.extend_from_slice(&w_r.as_canonical_u32().to_be_bytes());
        spec.extend_from_slice(&scale.as_canonical_u32().to_be_bytes());
    }
    format!(
        "        // {} one-hot periodic column(s): Lagrange basis at zeta^(N / period), one batched inversion.\n        \
         ConstraintProgram.oneHots(\n            hex\"{}\",\n            io.zetaPow2,\n            {log_trace_height},\n            per\n        );\n",
        cols.len(),
        hex(&spec)
    )
}

/// Defines `EF5 per{idx}`, periodic column `idx` at `zeta^(N / period)`: Horner over its
/// interpolant's coefficients. Lines are indented by 8; `indent` is the indent the caller emits
/// them at, so that long calls wrap as forge fmt wraps them.
fn periodic_eval(
    idx: usize,
    col: &[F],
    log_trace_height: usize,
    unroll_max: usize,
    indent: usize,
) -> String {
    let mut code = String::new();
    // Zero high-order coefficients contribute nothing to Horner's rule.
    let mut coeffs = periodic_coefficients(col);
    while coeffs.len() > 1 && coeffs.last() == Some(&F::ZERO) {
        coeffs.pop();
    }
    let log_period = col.len().trailing_zeros() as usize;
    let _ = writeln!(
        code,
        "        // Periodic column {idx} (period {}) at zeta^(N / {}): Horner over its interpolant's coefficients.",
        col.len(),
        col.len()
    );
    let y = format!("io.zetaPow2[{}]", log_trace_height - log_period);
    if coeffs.len() > unroll_max {
        let packed: Vec<u8> = coeffs
            .iter()
            .rev()
            .flat_map(|c| c.as_canonical_u32().to_be_bytes())
            .collect();
        let head = format!("EF5 per{idx} =");
        let call = format!("_hornerPacked(hex\"{}\", {y});", hex(&packed));
        if indent + head.len() + 1 + call.len() <= SOLIDITY_LINE_LIMIT {
            let _ = writeln!(code, "        {head} {call}");
        } else if indent + 4 + call.len() <= SOLIDITY_LINE_LIMIT {
            let _ = writeln!(code, "        {head}\n            {call}");
        } else {
            let _ = writeln!(
                code,
                "        {head} _hornerPacked(\n            hex\"{}\",\n            {y}\n        );",
                hex(&packed)
            );
        }
    } else {
        let mut it = coeffs.iter().rev();
        let first = it
            .next()
            .expect("non-empty periodic column")
            .as_canonical_u32();
        let _ = writeln!(code, "        EF5 per{idx} = EF5.wrap({});", lit(first));
        if coeffs.len() > 1 {
            let _ = writeln!(code, "        {{");
            let _ = writeln!(code, "            EF5 y = {y};");
            for c in it {
                let _ = writeln!(
                    code,
                    "            per{idx} = per{idx}.mul(y).add(EF5.wrap({}));",
                    lit(c.as_canonical_u32())
                );
            }
            let _ = writeln!(code, "        }}");
        }
    }
    code
}

/// Emits `_evalConstraints`, and whether it uses the large mode (see [`MAX_STACK_LOCALS`]).
fn emit_constraints(dag: &Dag, p: &EmitParams<'_>) -> (String, bool) {
    let n = dag.nodes.len();
    let kind = node_kinds(dag);
    let mut refs = vec![0usize; n];
    for node in &dag.nodes {
        for c in node.children() {
            refs[c] += 1;
        }
    }
    for &r in &dag.roots {
        refs[r] += 1;
    }

    // Bind leaves (other than constants), shared nodes and deep nodes to locals.
    let mut local: Vec<Option<String>> = vec![None; n];
    let mut depth = vec![0usize; n];
    let mut prologue = String::new();
    let mut shared = String::new();
    let mut periodic_used = vec![false; p.periodic.len()];
    // Leaves read once up front: (node, Solidity type, initializer).
    let mut leaves: Vec<(usize, &str, String)> = Vec::new();
    for (i, node) in dag.nodes.iter().enumerate() {
        if refs[i] == 0 {
            continue;
        }
        match *node {
            Node::Main { next, col } => {
                let (name, base) = if next {
                    (format!("n{col}"), "io.mainNext")
                } else {
                    (format!("l{col}"), "io.mainLocal")
                };
                let off = if col == 0 {
                    base.to_string()
                } else {
                    format!("{base} + {}", 20 * col)
                };
                leaves.push((
                    i,
                    "EF5",
                    format!("KoalaBear5.readCalldataCanonicalLE({off})"),
                ));
                local[i] = Some(name);
            }
            Node::Public(idx) => {
                leaves.push((i, "uint256", format!("io.publicValues[{idx}]")));
                local[i] = Some(format!("pv{idx}"));
            }
            Node::Periodic(idx) => {
                periodic_used[idx] = true;
                local[i] = Some(format!("per{idx}"));
            }
            Node::IsFirstRow => local[i] = Some("io.isFirstRow".into()),
            Node::IsLastRow => local[i] = Some("io.isLastRow".into()),
            Node::IsTransition => local[i] = Some("io.isTransition".into()),
            Node::Aux { next, col } => {
                let (name, arr) = if next {
                    (format!("an{col}"), "auxNext")
                } else {
                    (format!("a{col}"), "auxLocal")
                };
                leaves.push((i, "EF5", format!("io.{arr}[{col}]")));
                local[i] = Some(name);
            }
            Node::Challenge(idx) => {
                leaves.push((i, "EF5", format!("io.challenges[{idx}]")));
                local[i] = Some(format!("ch{idx}"));
            }
            Node::ChallengeValue(idx) => {
                leaves.push((i, "EF5", format!("io.challengeValues[{idx}]")));
                local[i] = Some(format!("cv{idx}"));
            }
            Node::Const(_) | Node::ExtConst(_) => {}
            _ => {
                let d = 1 + node.children().iter().map(|&c| depth[c]).max().unwrap_or(0);
                if refs[i] > 1 || d > MAX_INLINE_DEPTH {
                    local[i] = Some(format!("t{i}"));
                } else {
                    depth[i] = d;
                }
            }
        }
    }

    let mut em = Emitter {
        dag,
        kind,
        local: vec![None; n],
        body: String::new(),
    };
    // Each named value is a stack local, or in memory mode a scratch word at `m + 32 * slot`.
    let in_memory = local
        .iter()
        .flatten()
        .filter(|name| !name.starts_with("io."))
        .count()
        > MAX_STACK_LOCALS;
    let mut slots = 0usize;
    let scratch_base = SCRATCH_BASE + 64 * p.num_public_values;
    let mut slot = || {
        slots += 1;
        format!("0x{:x}", scratch_base + 32 * (slots - 1))
    };
    let bind = |out: &mut String, at: Option<String>, name: &str, ty: &str, rhs: &str| -> String {
        match at {
            None => {
                let _ = writeln!(out, "        {ty} {name} = {rhs};");
                name.to_string()
            }
            Some(at) if ty == "EF5" => {
                let _ = writeln!(out, "        _st({at}, EF5.unwrap({rhs}));");
                format!("EF5.wrap(_ld({at}))")
            }
            Some(at) => {
                let _ = writeln!(out, "        _st({at}, {rhs});");
                format!("_ld({at})")
            }
        }
    };
    // Leaves are named before any expression is rendered.
    for (i, ty, rhs) in &leaves {
        let at = in_memory.then(&mut slot);
        em.local[*i] = Some(bind(
            &mut prologue,
            at,
            local[*i].as_deref().unwrap(),
            ty,
            rhs,
        ));
    }
    let mut periodic_at: Vec<Option<String>> = vec![None; p.periodic.len()];
    for (i, node) in dag.nodes.iter().enumerate() {
        match *node {
            Node::Periodic(idx) if in_memory => {
                let at = periodic_at[idx].get_or_insert_with(&mut slot);
                em.local[i] = Some(format!("EF5.wrap(_ld({at}))"));
            }
            Node::Periodic(_) | Node::IsFirstRow | Node::IsLastRow | Node::IsTransition => {
                em.local[i] = local[i].clone()
            }
            _ => {}
        }
    }
    for (i, loc) in local.iter().enumerate() {
        if em.local[i].is_some() || loc.is_none() {
            continue;
        }
        let ty = if em.kind[i] == Kind::Base {
            "uint256"
        } else {
            "EF5"
        };
        let rhs = em.expr(i);
        let at = in_memory.then(&mut slot);
        em.local[i] = Some(bind(&mut shared, at, &format!("t{i}"), ty, &rhs));
    }

    let mut periodic_code = String::new();
    for (idx, col) in p.periodic.iter().enumerate() {
        if !periodic_used[idx] {
            continue;
        }
        let indent = if periodic_at[idx].is_some() { 12 } else { 8 };
        let mut code = periodic_eval(
            idx,
            col,
            p.log_trace_height,
            UNROLLED_PERIODIC_COEFFS,
            indent,
        );
        match &periodic_at[idx] {
            // Scoped so that only the scratch word outlives the evaluation.
            Some(at) => {
                let _ = writeln!(code, "        _st({at}, EF5.unwrap(per{idx}));");
                let _ = writeln!(periodic_code, "        {{");
                for line in code.lines() {
                    let _ = writeln!(periodic_code, "    {line}");
                }
                let _ = writeln!(periodic_code, "        }}");
            }
            None => periodic_code.push_str(&code),
        }
    }

    let mut fold = String::new();
    for (j, &r) in dag.roots.iter().enumerate() {
        let e = em.ext(r);
        if j == 0 {
            let _ = writeln!(fold, "        acc = {e};");
        } else {
            let _ = writeln!(fold, "        acc = acc.mul(alpha).add({e});");
        }
    }
    // In memory mode the scratch area is allocated before anything is stored in it.
    em.body = if in_memory {
        format!("        _scratch();\n{prologue}{periodic_code}{shared}")
    } else {
        format!("{prologue}{periodic_code}{shared}")
    };

    let alpha_bind = if dag.roots.len() > 1 {
        "        EF5 alpha = io.alpha;\n"
    } else {
        ""
    };

    // Large folds have expressions wider than forge fmt's line limit; leave them as generated.
    let (fmt_off, fmt_on) = if in_memory {
        (
            "    // forgefmt: disable-start\n",
            "    // forgefmt: disable-end\n",
        )
    } else {
        ("", "")
    };
    let helpers = if in_memory {
        let end = scratch_base + 32 * slots;
        format!(
            r#"
    /// @dev Claims `[{scratch_base:#x}, {end:#x})` for the fold's values.
    function _scratch() private pure {{
        assembly ("memory-safe") {{
            if gt(mload(0x40), {scratch_base:#x}) {{ revert(0, 0) }}
            mstore(0x40, {end:#x})
        }}
    }}
{MEMORY_ACCESS}"#
        )
    } else {
        String::new()
    };
    let code = format!(
        r#"
{fmt_off}    /// @dev Folds the AIR's constraints at zeta with alpha in Plonky3 evaluation order.
    function _evalConstraints(ConstraintInputs memory io) internal pure override returns (EF5 acc) {{
{body}{alpha_bind}{fold}    }}
{fmt_on}{helpers}"#,
        body = em.body,
    );
    (code, in_memory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::symbolic::SymbolicVariable;
    use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, TwoAdicField};

    fn var(entry: BaseEntry, idx: usize) -> SymbolicExpression<F> {
        SymbolicExpr::Leaf(BaseLeaf::Variable(SymbolicVariable::new(entry, idx)))
    }

    fn k(v: u32) -> SymbolicExpression<F> {
        SymbolicExpr::Leaf(BaseLeaf::Constant(F::from_u32(v)))
    }

    fn emit_dummy(dag: &Dag, width: usize, npv: usize, periodic: &[Vec<F>]) -> String {
        emit_contract(
            dag,
            &EmitParams {
                contract_name: "DummyVerifier",
                air_name: "DummyAir",
                import_prefix: "../../../src/",
                log_trace_height: 4,
                trace_width: width,
                num_public_values: npv,
                log_num_quotient_chunks: 1,
                opens_next_row: dag.reads_next_row(),
                ood_pow_bits: 0,
                air_digest: dag.digest(width, npv, periodic, [0; 3]),
                log_blowup: 2,
                log_final_poly_len: 2,
                num_queries: 4,
                batch_pow_bits: 0,
                commit_pow_bits: 0,
                query_pow_bits: 0,
                log_arities: &[3],
                stark_seed: &[0u8; 32],
                pcs_seed: &[0u8; 32],
                fri_seed: &[0u8; 32],
                periodic,
                plonky3_rev: "test",
                base_contract: None,
                aux: [0; 3],
                hook_contract: None,
                program: false,
            },
        )
    }

    #[test]
    fn neg_and_mixed_base_ext_ops_eval_and_share_subexprs() {
        let p0 = var(BaseEntry::Public, 0);
        let l0 = var(BaseEntry::Main { offset: 0 }, 0);
        // Shared base subexpression: -(p0 + 3)
        let shared_base = SymbolicExpr::Neg {
            x: Arc::new(p0 + k(3)),
            degree_multiple: 0,
        };
        // Ext negation: -(l0 * shared_base)
        let c0 = SymbolicExpr::Neg {
            x: Arc::new(l0.clone() * shared_base.clone()),
            degree_multiple: 1,
        };
        let c1 = l0 + shared_base;
        let dag = Dag::build(&[c0, c1]).expect("dag");

        let pv0 = F::from_u32(11);
        let main0 = EF::from_basis_coefficients_slice(&[
            F::from_u32(2),
            F::from_u32(3),
            F::from_u32(5),
            F::from_u32(7),
            F::from_u32(13),
        ])
        .unwrap();
        let alpha = EF::from_basis_coefficients_slice(&[
            F::from_u32(17),
            F::from_u32(19),
            F::from_u32(23),
            F::from_u32(29),
            F::from_u32(31),
        ])
        .unwrap();

        let got = dag.fold(
            &EvalInputs {
                local: &[main0],
                next: &[],
                public: &[pv0],
                periodic: &[],
                is_first_row: EF::ZERO,
                is_last_row: EF::ZERO,
                is_transition: EF::ONE,
                aux_local: &[],
                aux_next: &[],
                challenges: &[],
                challenge_values: &[],
            },
            alpha,
        );
        let sb = -(pv0 + F::from_u32(3));
        let exp0 = -(main0 * sb);
        let exp1 = main0 + EF::from(sb);
        assert_eq!(got, exp0 * alpha + exp1);

        let sol = emit_dummy(&dag, 1, 1, &[]);
        assert!(sol.contains("EF5 alpha = io.alpha;"));
        assert!(sol.contains("readCalldataCanonicalLE"));
    }

    #[test]
    fn single_constraint_omits_unused_alpha() {
        let l0 = var(BaseEntry::Main { offset: 0 }, 0);
        let c0 = l0.clone() * (l0 - k(1));
        let dag = Dag::build(&[c0]).expect("dag");
        let sol = emit_dummy(&dag, 1, 0, &[]);
        assert!(!sol.contains("EF5 alpha = io.alpha;"));
    }

    #[test]
    fn rejects_preprocessed_and_high_offset() {
        let pre = var(BaseEntry::Preprocessed { offset: 0 }, 0);
        assert!(Dag::build(&[pre]).is_err());
        let far = var(BaseEntry::Main { offset: 2 }, 0);
        assert!(Dag::build(&[far]).is_err());
    }

    #[test]
    fn periodic_coefficients_interpolates_period_1_and_n() {
        let p1 = vec![F::from_u32(9)];
        assert_eq!(periodic_coefficients(&p1), p1);

        let p4 = vec![
            F::from_u32(1),
            F::from_u32(2),
            F::from_u32(3),
            F::from_u32(5),
        ];
        let coeffs = periodic_coefficients(&p4);
        let g = F::two_adic_generator(2);
        for (i, &expected) in p4.iter().enumerate() {
            let x = EF::from(g.exp_u64(i as u64));
            assert_eq!(eval_periodic(&coeffs, x), EF::from(expected));
        }
    }

    #[test]
    fn digest_changes_on_root_order_or_periodic_change() {
        let l0 = var(BaseEntry::Main { offset: 0 }, 0);
        let c0 = l0.clone();
        let c1 = l0 + k(1);
        let d_ab = Dag::build(&[c0.clone(), c1.clone()]).unwrap();
        let d_ba = Dag::build(&[c1, c0]).unwrap();
        assert_ne!(
            d_ab.digest(1, 0, &[], [0; 3]),
            d_ba.digest(1, 0, &[], [0; 3])
        );
        assert_ne!(
            d_ab.digest(1, 0, &[vec![F::ONE]], [0; 3]),
            d_ab.digest(1, 0, &[vec![F::from_u32(2)]], [0; 3])
        );
    }
}
