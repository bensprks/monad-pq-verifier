//! Constraint DAG -> register bytecode for `src/stark/ConstraintProgram.sol`, and a Rust interpreter
//! with the same semantics (the exporter checks it against [`Dag::fold`] on every proof).
//!
//! Straight-line Solidity stops fitting the 128 KiB code-size limit at a few thousand field
//! operations, so large folds run as bytecode. The encoding keeps the interpreter's per-instruction
//! overhead off the hot paths:
//!
//! - Every leaf (selectors, trace openings, public values, periodic values, aux openings,
//!   challenges and challenge values) has a fixed register, filled once before the first
//!   instruction, so loads are not instructions.
//! - Every maximal linear subexpression (sums, differences, negations and products with
//!   constants) is one `LIN` instruction, `c + sum(+x) - sum(y) + sum(c_i * z_i)`, which the
//!   interpreter accumulates without intermediate reductions.
//! - Products of two non-constant values are `MUL` (`MUL_BASE` when one side is a base-field value).
//! - A constraint whose value is used nowhere else is folded (`acc = acc * alpha + v`) by the
//!   instruction that computes it (`dst = FOLD`); `MOV` folds one that also feeds other
//!   constraints.
//!
//! Registers are reused once a value's last reader has run.

use std::collections::BTreeMap;

use super::{Dag, EvalInputs, Node};
use crate::{EF, F};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};

/// Bytecode format version (first byte of every program).
pub const VERSION: u8 = 2;
const END: u8 = 0x00;
const MUL: u8 = 0x01;
const MUL_BASE: u8 = 0x02;
const LIN: u8 = 0x03;
const EXT_CONST: u8 = 0x04;
const MOV: u8 = 0x05;
/// `dst` of an instruction whose result is folded into the accumulator instead of stored.
pub const FOLD: usize = 0xffff;
/// `LIN` multiplier register meaning "none".
const NO_MULT: usize = 0xffff;
/// Most terms in one `LIN` group (a one-byte count).
const MAX_GROUP: usize = 255;
/// Header: version, then the seven leaf counts and the register count, 16 bits each.
pub const HEADER_BYTES: usize = 1 + 2 * 8;

/// Leaf counts of the AIR a program is encoded for; they fix the register layout.
#[derive(Clone, Copy, Debug)]
pub struct Shape {
    pub width: usize,
    pub opens_next: bool,
    pub num_public: usize,
    pub num_periodic: usize,
    pub aux_width: usize,
    pub num_challenges: usize,
    pub num_challenge_values: usize,
}

impl Shape {
    fn next_width(&self) -> usize {
        if self.opens_next { self.width } else { 0 }
    }

    /// Registers holding leaves: `isFirstRow`, `isLastRow`, `isTransition`, the trace row at zeta
    /// [and zeta * g], public values, periodic values, aux row at zeta and zeta * g, challenges,
    /// challenge values; in that order.
    pub fn num_leaves(&self) -> usize {
        3 + self.width
            + self.next_width()
            + self.num_public
            + self.num_periodic
            + 2 * self.aux_width
            + self.num_challenges
            + self.num_challenge_values
    }

    fn leaf(&self, n: &Node) -> Option<usize> {
        let local = 3;
        let next = local + self.width;
        let public = next + self.next_width();
        let periodic = public + self.num_public;
        let aux_local = periodic + self.num_periodic;
        let aux_next = aux_local + self.aux_width;
        let challenge = aux_next + self.aux_width;
        let value = challenge + self.num_challenges;
        let at = |base: usize, i: usize, len: usize| {
            assert!(i < len, "leaf index {i} outside its section of {len}");
            base + i
        };
        Some(match *n {
            Node::IsFirstRow => 0,
            Node::IsLastRow => 1,
            Node::IsTransition => 2,
            Node::Main { next: false, col } => at(local, col, self.width),
            Node::Main { next: true, col } => at(next, col, self.next_width()),
            Node::Public(i) => at(public, i, self.num_public),
            Node::Periodic(i) => at(periodic, i, self.num_periodic),
            Node::Aux { next: false, col } => at(aux_local, col, self.aux_width),
            Node::Aux { next: true, col } => at(aux_next, col, self.aux_width),
            Node::Challenge(i) => at(challenge, i, self.num_challenges),
            Node::ChallengeValue(i) => at(value, i, self.num_challenge_values),
            _ => return None,
        })
    }
}

/// Encoded constraint program.
#[derive(Clone, Debug)]
pub struct Program {
    pub code: Vec<u8>,
    pub shape: Shape,
    /// Leaf registers plus temporaries.
    pub num_slots: usize,
    pub stats: Stats,
}

/// Instruction counts, for the generated contract's documentation and the exporter's report.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub mul: usize,
    pub mul_base: usize,
    pub lin: usize,
    /// `LIN` terms with coefficient 1 or -1.
    pub unit_terms: usize,
    /// `LIN` terms with any other coefficient.
    pub scaled_terms: usize,
    /// `LIN` product terms.
    pub prod_terms: usize,
    /// `LIN`s with a multiplier.
    pub mult: usize,
    pub ext_const: usize,
    pub mov: usize,
    /// Instructions whose result is folded (`dst = FOLD`), `MOV`s included.
    pub folds: usize,
}

impl Stats {
    pub fn instructions(&self) -> usize {
        self.mul + self.mul_base + self.lin + self.ext_const + self.mov
    }
}

/// How node `i` is computed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    /// A fixed leaf register.
    Leaf(usize),
    /// Constant-valued: folded into its readers.
    Const,
    /// Sum, difference, negation or product with a constant.
    Linear,
    /// Product of two non-constant values.
    Product,
    ExtConst,
}

/// `mult * (cst + sum terms[v] * v + sum c * a * b)` over values `v`, `a`, `b` and products `(a, b, c)`.
#[derive(Clone, Debug, Default)]
struct Form {
    cst: F,
    terms: BTreeMap<usize, F>,
    prods: Vec<(usize, usize, F)>,
    mult: Option<usize>,
}

/// One instruction over abstract values (node ids, then ids past the DAG for partial sums).
#[derive(Clone, Debug)]
enum Op {
    Mul(usize, usize),
    MulBase(usize, usize),
    Lin(Form),
    ExtConst([u32; 5]),
    Mov(usize),
}

impl Op {
    fn reads(&self) -> Vec<usize> {
        match self {
            Op::Mul(a, b) | Op::MulBase(a, b) => vec![*a, *b],
            Op::Lin(f) => f
                .terms
                .keys()
                .copied()
                .chain(f.prods.iter().flat_map(|&(a, b, _)| [a, b]))
                .chain(f.mult)
                .collect(),
            Op::ExtConst(_) => vec![],
            Op::Mov(a) => vec![*a],
        }
    }
}

struct Instr {
    op: Op,
    /// Value written, or `None` for a fold.
    dst: Option<usize>,
}

fn constant_values(dag: &Dag) -> Vec<Option<F>> {
    let mut cval: Vec<Option<F>> = Vec::with_capacity(dag.nodes.len());
    for n in &dag.nodes {
        let v = match *n {
            Node::Const(c) => Some(F::from_u32(c)),
            Node::Add(a, b) => cval[a].zip(cval[b]).map(|(x, y)| x + y),
            Node::Sub(a, b) => cval[a].zip(cval[b]).map(|(x, y)| x - y),
            Node::Neg(a) => cval[a].map(|x| -x),
            Node::Mul(a, b) => match (cval[a], cval[b]) {
                (Some(x), Some(y)) => Some(x * y),
                (Some(x), _) | (_, Some(x)) if x == F::ZERO => Some(F::ZERO),
                _ => None,
            },
            _ => None,
        };
        cval.push(v);
    }
    cval
}

pub fn encode(dag: &Dag, shape: &Shape) -> Program {
    let n = dag.nodes.len();
    let cval = constant_values(dag);
    let class: Vec<Class> = dag
        .nodes
        .iter()
        .enumerate()
        .map(|(i, node)| {
            if cval[i].is_some() {
                return Class::Const;
            }
            if let Some(r) = shape.leaf(node) {
                return Class::Leaf(r);
            }
            match *node {
                Node::ExtConst(_) => Class::ExtConst,
                Node::Add(..) | Node::Sub(..) | Node::Neg(_) => Class::Linear,
                Node::Mul(a, b) if cval[a].is_some() || cval[b].is_some() => Class::Linear,
                Node::Mul(..) => Class::Product,
                _ => unreachable!("constants are Class::Const"),
            }
        })
        .collect();

    // A linear node gets its own instruction when it is a constraint, a product operand, or read by
    // more than one linear node; otherwise it is expanded into its single reader.
    let mut lin_uses = vec![0usize; n];
    let mut other_uses = vec![0usize; n];
    for (i, node) in dag.nodes.iter().enumerate() {
        if class[i] == Class::Const {
            continue;
        }
        for c in node.children() {
            if class[i] == Class::Linear {
                lin_uses[c] += 1;
            } else {
                other_uses[c] += 1;
            }
        }
    }
    for &r in &dag.roots {
        other_uses[r] += 1;
    }
    let materialized: Vec<bool> = (0..n)
        .map(|i| class[i] == Class::Linear && (other_uses[i] > 0 || lin_uses[i] > 1))
        .collect();
    let is_value = |i: usize| match class[i] {
        Class::Leaf(_) | Class::Product | Class::ExtConst => true,
        Class::Linear => materialized[i],
        Class::Const => false,
    };

    // Linear forms of materialized nodes, children first. `alias[i]` is the value a materialized
    // node equals outright (`1 * v + 0`); `forms[i]` is `None` for such nodes.
    let mut forms: Vec<Option<Form>> = vec![None; n];
    let mut alias: Vec<usize> = (0..n).collect();
    for m in 0..n {
        if !materialized[m] {
            continue;
        }
        let mut f = Form::default();
        let mut stack = vec![(m, F::ONE)];
        while let Some((i, coef)) = stack.pop() {
            if coef == F::ZERO {
                continue;
            }
            if let Some(c) = cval[i] {
                f.cst += coef * c;
                continue;
            }
            if i != m && is_value(i) {
                let v = alias[i];
                match &forms[v] {
                    // A materialized node that reduced to a constant contributes its constant.
                    Some(g) if g.terms.is_empty() => f.cst += coef * g.cst,
                    _ => *f.terms.entry(v).or_insert(F::ZERO) += coef,
                }
                continue;
            }
            match dag.nodes[i] {
                Node::Add(a, b) => {
                    stack.push((b, coef));
                    stack.push((a, coef));
                }
                Node::Sub(a, b) => {
                    stack.push((b, -coef));
                    stack.push((a, coef));
                }
                Node::Neg(a) => stack.push((a, -coef)),
                Node::Mul(a, b) => match cval[a] {
                    Some(c) => stack.push((b, coef * c)),
                    None => stack.push((a, coef * cval[b].expect("linear product"))),
                },
                _ => unreachable!("only linear nodes are expanded"),
            }
        }
        f.terms.retain(|_, c| *c != F::ZERO);
        if f.cst == F::ZERO && f.terms.len() == 1 && *f.terms.values().next().unwrap() == F::ONE {
            alias[m] = *f.terms.keys().next().unwrap();
        } else {
            forms[m] = Some(f);
        }
    }
    let resolve = |i: usize| alias[i];

    // Base-field values: public values and anything computed from them and constants alone.
    let mut base = vec![false; n];
    for i in 0..n {
        base[i] = match (class[i], dag.nodes[i]) {
            (Class::Leaf(_), Node::Public(_)) => true,
            (Class::Product, Node::Mul(a, b)) => base[resolve(a)] && base[resolve(b)],
            (Class::Linear, _) if materialized[i] && alias[i] == i => forms[i]
                .as_ref()
                .is_some_and(|f| f.terms.keys().all(|&v| base[v])),
            (Class::Linear, _) if materialized[i] => base[alias[i]],
            _ => false,
        };
    }

    // The instruction computing value `v`, its operands resolved.
    let op_of = |v: usize| -> Op {
        match (class[v], dag.nodes[v]) {
            (Class::Product, Node::Mul(a, b)) => {
                let (a, b) = (resolve(a), resolve(b));
                match (base[a], base[b]) {
                    (_, true) => Op::MulBase(a, b),
                    (true, false) => Op::MulBase(b, a),
                    _ => Op::Mul(a, b),
                }
            }
            (Class::Linear, _) => Op::Lin(forms[v].clone().expect("materialized, not an alias")),
            (Class::ExtConst, Node::ExtConst(c)) => Op::ExtConst(c),
            _ => unreachable!("value {v} has no instruction"),
        }
    };

    // How often each value is read: as an operand or as a constraint.
    let mut reads = vec![0usize; n];
    let mut seen = vec![false; n];
    let mut stack: Vec<usize> = dag.roots.iter().map(|&r| resolve(r)).collect();
    for &r in &dag.roots {
        if cval[r].is_none() {
            reads[resolve(r)] += 1;
        }
    }
    while let Some(v) = stack.pop() {
        if seen[v] || cval[v].is_some() || matches!(class[v], Class::Leaf(_)) {
            continue;
        }
        seen[v] = true;
        for c in op_of(v).reads() {
            reads[c] += 1;
            stack.push(c);
        }
    }

    // Demand-driven schedule: before each constraint, everything it needs that is not yet computed.
    let mut instrs: Vec<Instr> = Vec::new();
    let mut done = vec![false; n];
    let mut stats = Stats::default();
    let emit = |instrs: &mut Vec<Instr>, v: usize, fold: bool| {
        let op = op_of(v);
        instrs.push(Instr {
            op,
            dst: (!fold).then_some(v),
        });
    };
    for &r in &dag.roots {
        let constant = cval[r].or_else(|| {
            forms[r]
                .as_ref()
                .filter(|f| f.terms.is_empty())
                .map(|f| f.cst)
        });
        if let Some(c) = constant {
            instrs.push(Instr {
                op: Op::Lin(Form {
                    cst: c,
                    ..Form::default()
                }),
                dst: None,
            });
            continue;
        }
        let v = resolve(r);
        // A constraint read nowhere else is folded by the instruction that computes it.
        let fuse = reads[v] == 1 && !done[v] && !matches!(class[v], Class::Leaf(_));
        let mut todo = vec![(v, false)];
        while let Some((u, ready)) = todo.pop() {
            if done[u] || matches!(class[u], Class::Leaf(_)) {
                continue;
            }
            if ready {
                emit(&mut instrs, u, fuse && u == v);
                done[u] = true;
                continue;
            }
            todo.push((u, true));
            for c in op_of(u).reads().into_iter().rev() {
                if !done[c] {
                    todo.push((c, false));
                }
            }
        }
        if !fuse {
            instrs.push(Instr {
                op: Op::Mov(v),
                dst: None,
            });
        }
    }

    let instrs = fuse(instrs);

    // Split `LIN`s with more than MAX_GROUP terms of a kind into partial sums.
    let mut next_id = n;
    let mut split: Vec<Instr> = Vec::with_capacity(instrs.len());
    for ins in instrs {
        let Op::Lin(mut f) = ins.op else {
            split.push(ins);
            continue;
        };
        loop {
            let groups = group_terms(&f);
            let Some(k) = (0..6)
                .max_by_key(|&k| groups[k].len())
                .filter(|&k| groups[k].len() > MAX_GROUP)
            else {
                break;
            };
            // Move MAX_GROUP terms of the largest group into a partial sum read with coefficient 1.
            let mut part = Form::default();
            for t in groups[k].iter().take(MAX_GROUP) {
                match *t {
                    Term::Value(v, c) => {
                        f.terms.remove(&v);
                        part.terms.insert(v, c);
                    }
                    Term::Prod(i, a, b, c) => {
                        part.prods.push((a, b, c));
                        f.prods[i].2 = F::ZERO;
                    }
                }
            }
            f.prods.retain(|p| p.2 != F::ZERO);
            let id = next_id;
            next_id += 1;
            split.push(Instr {
                op: Op::Lin(part),
                dst: Some(id),
            });
            f.terms.insert(id, F::ONE);
        }
        split.push(Instr {
            op: Op::Lin(f),
            dst: ins.dst,
        });
    }
    let instrs = split;

    // Registers: leaves are fixed; a temporary's register is free after its last reader.
    let num_leaves = shape.num_leaves();
    let mut last = vec![usize::MAX; next_id];
    for (k, ins) in instrs.iter().enumerate() {
        for v in ins.op.reads() {
            last[v] = k;
        }
    }
    let mut reg = vec![usize::MAX; next_id];
    for (i, c) in class.iter().enumerate() {
        if let Class::Leaf(r) = *c {
            reg[i] = r;
        }
    }
    let mut free: Vec<usize> = Vec::new();
    let mut num_slots = num_leaves;
    let mut code = vec![VERSION];
    for x in [
        shape.width,
        shape.next_width(),
        shape.num_public,
        shape.num_periodic,
        shape.aux_width,
        shape.num_challenges,
        shape.num_challenge_values,
    ] {
        u16be(&mut code, x);
    }
    let slots_at = code.len();
    u16be(&mut code, 0);
    let is_temp = |v: usize| v >= n || !matches!(class[v], Class::Leaf(_));
    for (k, ins) in instrs.iter().enumerate() {
        let src: Vec<usize> = ins.op.reads();
        let at: std::collections::HashMap<usize, usize> = src
            .iter()
            .map(|&v| {
                assert_ne!(reg[v], usize::MAX, "value {v} read before it is written");
                (v, reg[v])
            })
            .collect();
        let addr = |v: usize| at[&v];
        // Operands are read before `dst` is written, so a dying operand's register is reusable.
        for &v in &src {
            if last[v] == k && is_temp(v) && !free.contains(&reg[v]) {
                free.push(reg[v]);
            }
        }
        let dst = match ins.dst {
            None => {
                stats.folds += 1;
                FOLD
            }
            Some(v) => {
                let r = free.pop().unwrap_or_else(|| {
                    num_slots += 1;
                    num_slots - 1
                });
                reg[v] = r;
                r
            }
        };
        match &ins.op {
            Op::Mul(a, b) | Op::MulBase(a, b) => {
                let is_base = matches!(ins.op, Op::MulBase(..));
                code.push(if is_base { MUL_BASE } else { MUL });
                if is_base {
                    stats.mul_base += 1;
                } else {
                    stats.mul += 1;
                }
                u16be(&mut code, dst);
                u16be(&mut code, addr(*a));
                u16be(&mut code, addr(*b));
            }
            Op::Lin(f) => {
                stats.lin += 1;
                let groups = group_terms(f);
                code.push(LIN);
                u16be(&mut code, dst);
                u16be(&mut code, f.mult.map_or(NO_MULT, &addr));
                for g in &groups {
                    code.push(g.len() as u8);
                }
                code.extend_from_slice(&f.cst.as_canonical_u32().to_be_bytes());
                for (k, g) in groups.iter().enumerate() {
                    for t in g {
                        match *t {
                            Term::Value(v, c) => {
                                if k == 2 {
                                    code.extend_from_slice(&c.as_canonical_u32().to_be_bytes());
                                }
                                u16be(&mut code, addr(v));
                            }
                            Term::Prod(_, a, b, c) => {
                                if k == 5 {
                                    code.extend_from_slice(&c.as_canonical_u32().to_be_bytes());
                                }
                                u16be(&mut code, addr(a));
                                u16be(&mut code, addr(b));
                            }
                        }
                    }
                }
                stats.unit_terms += groups[0].len() + groups[1].len();
                stats.scaled_terms += groups[2].len();
                stats.prod_terms += groups[3].len() + groups[4].len() + groups[5].len();
                stats.mult += usize::from(f.mult.is_some());
            }
            Op::ExtConst(c) => {
                stats.ext_const += 1;
                code.push(EXT_CONST);
                u16be(&mut code, dst);
                for x in c {
                    code.extend_from_slice(&x.to_be_bytes());
                }
            }
            Op::Mov(a) => {
                stats.mov += 1;
                code.push(MOV);
                u16be(&mut code, dst);
                u16be(&mut code, addr(*a));
            }
        }
        if let Some(v) = ins.dst
            && last[v] == usize::MAX
        {
            free.push(reg[v]);
        }
    }
    code.push(END);
    assert!(num_slots <= FOLD, "too many registers");
    code[slots_at..slots_at + 2].copy_from_slice(&(num_slots as u16).to_be_bytes());
    assert_eq!(stats.folds, dag.roots.len());
    Program {
        code,
        shape: *shape,
        num_slots,
        stats,
    }
}

/// A `LIN` term: a value, or product `i` of the form's `prods`.
#[derive(Clone, Copy)]
enum Term {
    Value(usize, F),
    Prod(usize, usize, usize, F),
}

/// `LIN` groups in encoding order: values with coefficient 1, -1, other; products with 1, -1, other.
fn group_terms(f: &Form) -> [Vec<Term>; 6] {
    let mut g: [Vec<Term>; 6] = Default::default();
    let class = |c: F| {
        if c == F::ONE {
            0
        } else if c == F::NEG_ONE {
            1
        } else {
            2
        }
    };
    for (&v, &c) in &f.terms {
        g[class(c)].push(Term::Value(v, c));
    }
    for (i, &(a, b, c)) in f.prods.iter().enumerate() {
        g[3 + class(c)].push(Term::Prod(i, a, b, c));
    }
    g
}

/// Folds single-use products into the `LIN` that reads them, and a single-use `LIN` into the product
/// that reads it as its multiplier: each saves an instruction, a register store and a load.
fn fuse(instrs: Vec<Instr>) -> Vec<Instr> {
    let mut reads: BTreeMap<usize, usize> = BTreeMap::new();
    for ins in &instrs {
        for v in ins.op.reads() {
            *reads.entry(v).or_default() += 1;
        }
    }
    let single = |v: usize| reads.get(&v) == Some(&1);
    let mut producer: BTreeMap<usize, usize> = BTreeMap::new();
    for (k, ins) in instrs.iter().enumerate() {
        if let Some(v) = ins.dst {
            producer.insert(v, k);
        }
    }
    let mut instrs: Vec<Option<Instr>> = instrs.into_iter().map(Some).collect();
    // Products read once, by a `LIN`, become product terms of it.
    for k in 0..instrs.len() {
        let Some(Instr { op: Op::Lin(f), .. }) = &instrs[k] else {
            continue;
        };
        let candidates: Vec<(usize, F)> = f.terms.iter().map(|(&v, &c)| (v, c)).collect();
        for (v, c) in candidates {
            let Some(&p) = producer.get(&v) else { continue };
            if !single(v) {
                continue;
            }
            let Some(Instr {
                op: Op::Mul(a, b), ..
            }) = instrs[p]
            else {
                continue;
            };
            instrs[p] = None;
            let Some(Instr { op: Op::Lin(f), .. }) = &mut instrs[k] else {
                unreachable!()
            };
            f.terms.remove(&v);
            f.prods.push((a, b, c));
        }
    }
    // A product of a value and a `LIN` read once becomes that `LIN` with a multiplier.
    for k in 0..instrs.len() {
        let Some(Instr {
            op: Op::Mul(a, b),
            dst,
        }) = instrs[k]
        else {
            continue;
        };
        let lin_of = |v: usize, instrs: &[Option<Instr>]| -> Option<usize> {
            let &p = producer.get(&v)?;
            match &instrs[p] {
                Some(Instr { op: Op::Lin(f), .. }) if single(v) && f.mult.is_none() => Some(p),
                _ => None,
            }
        };
        let (m, p) = match (lin_of(b, &instrs), lin_of(a, &instrs)) {
            (Some(p), _) => (a, p),
            (None, Some(p)) => (b, p),
            _ => continue,
        };
        let Some(Instr {
            op: Op::Lin(mut f), ..
        }) = instrs[p].take()
        else {
            unreachable!()
        };
        f.mult = Some(m);
        instrs[k] = Some(Instr {
            op: Op::Lin(f),
            dst,
        });
    }
    instrs.into_iter().flatten().collect()
}

fn u16be(code: &mut Vec<u8>, x: usize) {
    code.extend_from_slice(&u16::try_from(x).expect("fits u16").to_be_bytes());
}

fn read_u16(code: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([code[at], code[at + 1]]))
}

fn read_u32(code: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(code[at..at + 4].try_into().unwrap())
}

/// Runs `prog` exactly as `ConstraintProgram.run` does.
pub fn run(prog: &Program, inp: &EvalInputs<'_>, alpha: EF) -> EF {
    let code = &prog.code;
    assert_eq!(code[0], VERSION);
    let count = |k: usize| read_u16(code, 1 + 2 * k);
    let (w, wn, npv, nper, naux, nch, ncv, nslots) = (
        count(0),
        count(1),
        count(2),
        count(3),
        count(4),
        count(5),
        count(6),
        count(7),
    );
    let mut s: Vec<EF> = Vec::with_capacity(nslots);
    s.extend([inp.is_first_row, inp.is_last_row, inp.is_transition]);
    s.extend_from_slice(&inp.local[..w]);
    s.extend_from_slice(&inp.next[..wn]);
    s.extend(inp.public[..npv].iter().map(|&x| EF::from(x)));
    s.extend_from_slice(&inp.periodic[..nper]);
    s.extend_from_slice(&inp.aux_local[..naux]);
    s.extend_from_slice(&inp.aux_next[..naux]);
    s.extend_from_slice(&inp.challenges[..nch]);
    s.extend_from_slice(&inp.challenge_values[..ncv]);
    s.resize(nslots, EF::ZERO);
    let base = |c: u32| EF::from(F::from_u32(c));
    let mut acc = EF::ZERO;
    let mut pc = HEADER_BYTES;
    loop {
        let op = code[pc];
        if op == END {
            return acc;
        }
        let dst = read_u16(code, pc + 1);
        let (v, len) = match op {
            MUL => (s[read_u16(code, pc + 3)] * s[read_u16(code, pc + 5)], 7),
            // Only the base coordinate of `b` is read, as on-chain.
            MUL_BASE => {
                let b: F =
                    BasedVectorSpace::<F>::as_basis_coefficients_slice(&s[read_u16(code, pc + 5)])
                        [0];
                (s[read_u16(code, pc + 3)] * b, 7)
            }
            LIN => {
                let mult = read_u16(code, pc + 3);
                let n: Vec<usize> = (0..6).map(|k| usize::from(code[pc + 5 + k])).collect();
                let mut v = base(read_u32(code, pc + 11));
                let mut at = pc + 15;
                for k in 0..n[0] + n[1] {
                    let x = s[read_u16(code, at)];
                    v = if k < n[0] { v + x } else { v - x };
                    at += 2;
                }
                for _ in 0..n[2] {
                    v += s[read_u16(code, at + 4)] * base(read_u32(code, at));
                    at += 6;
                }
                for k in 0..n[3] + n[4] {
                    let x = s[read_u16(code, at)] * s[read_u16(code, at + 2)];
                    v = if k < n[3] { v + x } else { v - x };
                    at += 4;
                }
                for _ in 0..n[5] {
                    v += s[read_u16(code, at + 4)]
                        * s[read_u16(code, at + 6)]
                        * base(read_u32(code, at));
                    at += 8;
                }
                if mult != NO_MULT {
                    v *= s[mult];
                }
                (v, at - pc)
            }
            EXT_CONST => (
                EF::from_basis_coefficients_fn(|k| F::from_u32(read_u32(code, pc + 3 + 4 * k))),
                23,
            ),
            MOV => (s[read_u16(code, pc + 3)], 5),
            _ => panic!("invalid instruction {op:#04x}"),
        };
        if dst == FOLD {
            acc = acc * alpha + v;
        } else {
            s[dst] = v;
        }
        pc += len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_air::symbolic::{
        BaseEntry, BaseLeaf, SymbolicExpr, SymbolicExpression, SymbolicVariable,
    };
    use rand::rngs::StdRng as SmallRng;
    use rand::{RngExt, SeedableRng};
    use std::sync::Arc;

    type E = SymbolicExpression<F>;

    fn var(entry: BaseEntry, i: usize) -> E {
        SymbolicExpr::Leaf(BaseLeaf::Variable(SymbolicVariable::new(entry, i)))
    }

    fn k(v: u32) -> E {
        SymbolicExpr::Leaf(BaseLeaf::Constant(F::from_u32(v)))
    }

    fn rand_ef(rng: &mut SmallRng) -> EF {
        EF::from_basis_coefficients_fn(|_| F::from_u32(rng.random_range(0..F::ORDER_U32)))
    }

    const SHAPE: Shape = Shape {
        width: 6,
        opens_next: true,
        num_public: 3,
        num_periodic: 2,
        aux_width: 0,
        num_challenges: 0,
        num_challenge_values: 0,
    };

    /// Random expression over every leaf kind, constants, sums, products and negations, with
    /// reuse of earlier subexpressions so the DAG shares nodes.
    fn rand_expr(rng: &mut SmallRng, pool: &mut Vec<E>, depth: usize) -> E {
        if depth == 0 || rng.random_range(0..4) == 0 {
            return match rng.random_range(0..9) {
                0 => var(BaseEntry::Main { offset: 0 }, rng.random_range(0..6)),
                1 => var(BaseEntry::Main { offset: 1 }, rng.random_range(0..6)),
                2 => var(BaseEntry::Public, rng.random_range(0..3)),
                3 => var(BaseEntry::Periodic, rng.random_range(0..2)),
                4 => SymbolicExpr::Leaf(BaseLeaf::IsTransition),
                5 => k(rng.random_range(0..4)),
                6 => k(F::ORDER_U32 - 1),
                7 if !pool.is_empty() => pool[rng.random_range(0..pool.len())].clone(),
                _ => k(rng.random_range(0..F::ORDER_U32)),
            };
        }
        let a = rand_expr(rng, pool, depth - 1);
        let e = match rng.random_range(0..6) {
            0 | 1 => a + rand_expr(rng, pool, depth - 1),
            2 => a - rand_expr(rng, pool, depth - 1),
            3 => a * rand_expr(rng, pool, depth - 1),
            4 => SymbolicExpr::Neg {
                x: Arc::new(a),
                degree_multiple: 0,
            },
            _ => a * k(rng.random_range(0..1 << 16)),
        };
        if rng.random_range(0..3) == 0 {
            pool.push(e.clone());
        }
        e
    }

    fn check(constraints: &[E], rng: &mut SmallRng) -> Program {
        let dag = Dag::build(constraints).unwrap();
        let prog = encode(&dag, &SHAPE);
        let local: Vec<EF> = (0..6).map(|_| rand_ef(rng)).collect();
        let next: Vec<EF> = (0..6).map(|_| rand_ef(rng)).collect();
        let public: Vec<F> = (0..3)
            .map(|_| F::from_u32(rng.random_range(0..F::ORDER_U32)))
            .collect();
        let periodic: Vec<EF> = (0..2).map(|_| rand_ef(rng)).collect();
        let inp = EvalInputs {
            local: &local,
            next: &next,
            public: &public,
            periodic: &periodic,
            is_first_row: rand_ef(rng),
            is_last_row: rand_ef(rng),
            is_transition: rand_ef(rng),
            aux_local: &[],
            aux_next: &[],
            challenges: &[],
            challenge_values: &[],
        };
        let alpha = rand_ef(rng);
        assert_eq!(run(&prog, &inp, alpha), dag.fold(&inp, alpha));
        prog
    }

    #[test]
    fn random_dags_match_the_fold() {
        let mut rng = SmallRng::seed_from_u64(7);
        for _ in 0..400 {
            let mut pool = Vec::new();
            let m = rng.random_range(1..12);
            let cs: Vec<E> = (0..m).map(|_| rand_expr(&mut rng, &mut pool, 6)).collect();
            check(&cs, &mut rng);
        }
    }

    #[test]
    fn constant_duplicate_and_leaf_constraints_fold() {
        let mut rng = SmallRng::seed_from_u64(1);
        let x = var(BaseEntry::Main { offset: 0 }, 0);
        let y = var(BaseEntry::Main { offset: 1 }, 2);
        let p = var(BaseEntry::Public, 1);
        let xy = x.clone() * y.clone();
        let prog = check(
            &[
                k(0),
                k(5),
                x.clone(),
                xy.clone(),
                xy.clone() + k(1),
                xy.clone(),
                x.clone() - x.clone(),
                (x.clone() + p.clone()) * (y.clone() - k(3)),
                p.clone() * p.clone() * x.clone(),
                x.clone() * k(0) + y.clone(),
            ],
            &mut rng,
        );
        assert_eq!(prog.stats.folds, 10);
        assert!(prog.stats.mul_base >= 1);
    }

    #[test]
    fn long_sums_split_into_partial_sums() {
        let mut rng = SmallRng::seed_from_u64(2);
        // 600 distinct products summed with coefficient 1, -1 and 3: every group overflows.
        let prods: Vec<E> = (0..600)
            .map(|i| {
                var(BaseEntry::Main { offset: 0 }, i % 6)
                    * var(BaseEntry::Main { offset: 1 }, (i / 6) % 6)
                    * k(i as u32 + 2)
            })
            .collect();
        let mut plus = k(9);
        let mut minus = k(0);
        let mut scaled = k(0);
        for (i, p) in prods.iter().enumerate() {
            let q = p.clone() * var(BaseEntry::Periodic, i % 2);
            match i % 3 {
                0 => plus += q,
                1 => minus -= q,
                _ => scaled += q * k(3),
            }
        }
        check(
            &[plus.clone() + minus.clone() + scaled.clone(), plus * minus],
            &mut rng,
        );
    }
}
