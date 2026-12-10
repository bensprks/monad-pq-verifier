//! Constraint DAG -> register bytecode for `src/stark/ConstraintProgram.sol`, and a Rust interpreter
//! with the same semantics (the exporter checks it against [`Dag::fold`] on every proof).
//!
//! Straight-line Solidity stops fitting the 128 KiB code-size limit at a few thousand field
//! operations; the same DAG as bytecode costs about six bytes per operation plus a fixed
//! interpreter. Values are single words, a base value being an extension value with zero high
//! coefficients, so only multiplications are typed. Slots are reused once a value's last reader
//! has run.

use super::{Dag, EvalInputs, Kind, Node, node_kinds};
use crate::{EF, F};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};

const END: u8 = 0x00;
const LOCAL: u8 = 0x01;
const NEXT: u8 = 0x02;
const PUBLIC: u8 = 0x03;
const PERIODIC: u8 = 0x04;
const AUX_LOCAL: u8 = 0x05;
const AUX_NEXT: u8 = 0x06;
const CHALLENGE: u8 = 0x07;
const CHALLENGE_VALUE: u8 = 0x08;
const FIRST: u8 = 0x09;
const LAST: u8 = 0x0a;
const TRANSITION: u8 = 0x0b;
const CONST: u8 = 0x0c;
const EXT_CONST: u8 = 0x0d;
const ADD: u8 = 0x10;
const SUB: u8 = 0x11;
const MUL: u8 = 0x12;
const NEG: u8 = 0x13;
const MUL_BASE: u8 = 0x14;
const MUL_CONST: u8 = 0x15;
const ADD_CONST: u8 = 0x16;
const BASE_ADD: u8 = 0x18;
const BASE_SUB: u8 = 0x19;
const BASE_MUL: u8 = 0x1a;
const BASE_NEG: u8 = 0x1b;
const FOLD: u8 = 0x20;

/// Encoded constraint program.
#[derive(Clone, Debug)]
pub struct Program {
    pub code: Vec<u8>,
    pub num_slots: usize,
    /// Instructions other than `FOLD` and `END`: the on-chain field-operation and load count.
    pub num_ops: usize,
}

/// How node `i` is computed: its instruction, or folded into its readers.
#[derive(Clone, Copy)]
enum Plan {
    /// A constant read only through `MUL_CONST` / `ADD_CONST`.
    Inline,
    Op,
}

fn const_of(dag: &Dag, i: usize) -> Option<u32> {
    match dag.nodes[i] {
        Node::Const(c) => Some(c),
        _ => None,
    }
}

/// The fused form of node `i`, if any: `(op, operand, constant)`.
fn fused(dag: &Dag, kind: &[Kind], i: usize) -> Option<(u8, usize, u32)> {
    let p = F::ORDER_U32;
    match dag.nodes[i] {
        Node::Mul(a, b) => match (const_of(dag, a), const_of(dag, b)) {
            (_, Some(c)) if kind[a] == Kind::Ext => Some((MUL_CONST, a, c)),
            (Some(c), _) if kind[b] == Kind::Ext => Some((MUL_CONST, b, c)),
            _ => None,
        },
        Node::Add(a, b) => match (const_of(dag, a), const_of(dag, b)) {
            (_, Some(c)) if kind[a] == Kind::Ext => Some((ADD_CONST, a, c)),
            (Some(c), _) if kind[b] == Kind::Ext => Some((ADD_CONST, b, c)),
            _ => None,
        },
        Node::Sub(a, b) => match const_of(dag, b) {
            Some(c) if kind[a] == Kind::Ext => Some((ADD_CONST, a, (p - c) % p)),
            _ => None,
        },
        _ => None,
    }
}

/// Operands node `i`'s instruction reads.
fn operands(dag: &Dag, kind: &[Kind], i: usize) -> Vec<usize> {
    if let Some((_, a, _)) = fused(dag, kind, i) {
        return vec![a];
    }
    dag.nodes[i].children()
}

pub fn encode(dag: &Dag) -> Program {
    let n = dag.nodes.len();
    let kind = node_kinds(dag);

    // A constant needs a slot unless every reader inlines it.
    let mut plan = vec![Plan::Op; n];
    let mut slot_readers = vec![0usize; n];
    for i in 0..n {
        for c in operands(dag, &kind, i) {
            slot_readers[c] += 1;
        }
    }
    for &r in &dag.roots {
        slot_readers[r] += 1;
    }
    for i in 0..n {
        if matches!(dag.nodes[i], Node::Const(_)) && slot_readers[i] == 0 {
            plan[i] = Plan::Inline;
        }
    }

    // Events in emission order: node instructions in index order, each root folded as soon as it
    // and every earlier root exist. `last[i]` is the event of the last read of node i.
    #[derive(Clone, Copy)]
    enum Event {
        Node(usize),
        Fold(usize),
    }
    let mut events = Vec::with_capacity(n + dag.roots.len());
    let mut next_root = 0;
    for (i, p) in plan.iter().enumerate() {
        if let Plan::Op = p {
            events.push(Event::Node(i));
        }
        while next_root < dag.roots.len() && dag.roots[next_root] <= i {
            events.push(Event::Fold(dag.roots[next_root]));
            next_root += 1;
        }
    }
    let mut last = vec![usize::MAX; n];
    for (e, ev) in events.iter().enumerate() {
        match *ev {
            Event::Node(i) => {
                for c in operands(dag, &kind, i) {
                    last[c] = e;
                }
            }
            Event::Fold(r) => last[r] = e,
        }
    }

    let mut slot = vec![usize::MAX; n];
    let mut free: Vec<usize> = Vec::new();
    let mut num_slots = 0usize;
    let mut code = Vec::new();
    let mut num_ops = 0usize;
    let u16be = |code: &mut Vec<u8>, x: usize| {
        code.extend_from_slice(
            &u16::try_from(x)
                .expect("slot or index fits u16")
                .to_be_bytes(),
        );
    };
    for (e, ev) in events.iter().enumerate() {
        match *ev {
            Event::Fold(r) => {
                code.push(FOLD);
                u16be(&mut code, slot[r]);
                if last[r] == e {
                    free.push(slot[r]);
                }
            }
            Event::Node(i) => {
                let reads = operands(dag, &kind, i);
                let src: Vec<usize> = reads.iter().map(|&c| slot[c]).collect();
                // Operands are read before `dst` is written, so a dying operand's slot is reusable.
                for &c in &reads {
                    if last[c] == e && !free.contains(&slot[c]) {
                        free.push(slot[c]);
                    }
                }
                let dst = free.pop().unwrap_or_else(|| {
                    num_slots += 1;
                    num_slots - 1
                });
                slot[i] = dst;
                num_ops += 1;
                let op_idx = |code: &mut Vec<u8>, op: u8, idx: usize| {
                    code.push(op);
                    u16be(code, dst);
                    u16be(code, idx);
                };
                match (fused(dag, &kind, i), dag.nodes[i]) {
                    (Some((op, _, c)), _) => {
                        code.push(op);
                        u16be(&mut code, dst);
                        u16be(&mut code, src[0]);
                        code.extend_from_slice(&c.to_be_bytes());
                    }
                    (None, Node::Main { next, col }) => {
                        op_idx(&mut code, if next { NEXT } else { LOCAL }, col)
                    }
                    (None, Node::Public(k)) => op_idx(&mut code, PUBLIC, k),
                    (None, Node::Periodic(k)) => op_idx(&mut code, PERIODIC, k),
                    (None, Node::Aux { next, col }) => {
                        op_idx(&mut code, if next { AUX_NEXT } else { AUX_LOCAL }, col)
                    }
                    (None, Node::Challenge(k)) => op_idx(&mut code, CHALLENGE, k),
                    (None, Node::ChallengeValue(k)) => op_idx(&mut code, CHALLENGE_VALUE, k),
                    (None, Node::IsFirstRow | Node::IsLastRow | Node::IsTransition) => {
                        code.push(match dag.nodes[i] {
                            Node::IsFirstRow => FIRST,
                            Node::IsLastRow => LAST,
                            _ => TRANSITION,
                        });
                        u16be(&mut code, dst);
                    }
                    (None, Node::Const(c)) => {
                        code.push(CONST);
                        u16be(&mut code, dst);
                        code.extend_from_slice(&c.to_be_bytes());
                    }
                    (None, Node::ExtConst(c)) => {
                        code.push(EXT_CONST);
                        u16be(&mut code, dst);
                        for x in c {
                            code.extend_from_slice(&x.to_be_bytes());
                        }
                    }
                    (None, Node::Neg(_)) => {
                        code.push(if kind[i] == Kind::Base { BASE_NEG } else { NEG });
                        u16be(&mut code, dst);
                        u16be(&mut code, src[0]);
                    }
                    (None, Node::Add(a, b) | Node::Sub(a, b) | Node::Mul(a, b)) => {
                        let (ka, kb) = (kind[a], kind[b]);
                        let base = ka == Kind::Base && kb == Kind::Base;
                        let (op, x, y) = match dag.nodes[i] {
                            Node::Add(..) if base => (BASE_ADD, src[0], src[1]),
                            Node::Add(..) => (ADD, src[0], src[1]),
                            Node::Sub(..) if base => (BASE_SUB, src[0], src[1]),
                            Node::Sub(..) => (SUB, src[0], src[1]),
                            _ if base => (BASE_MUL, src[0], src[1]),
                            _ if kb == Kind::Base => (MUL_BASE, src[0], src[1]),
                            _ if ka == Kind::Base => (MUL_BASE, src[1], src[0]),
                            _ => (MUL, src[0], src[1]),
                        };
                        code.push(op);
                        u16be(&mut code, dst);
                        u16be(&mut code, x);
                        u16be(&mut code, y);
                    }
                }
                if last[i] == usize::MAX {
                    free.push(dst);
                }
            }
        }
    }
    assert_eq!(next_root, dag.roots.len());
    code.push(END);
    Program {
        code,
        num_slots: num_slots.max(1),
        num_ops,
    }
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
    let mut s = vec![EF::ZERO; prog.num_slots];
    let mut acc = EF::ZERO;
    let mut pc = 0usize;
    let base = |c: u32| EF::from(F::from_u32(c));
    loop {
        let op = code[pc];
        if op == END {
            return acc;
        }
        if op == FOLD {
            acc = acc * alpha + s[read_u16(code, pc + 1)];
            pc += 3;
            continue;
        }
        let dst = read_u16(code, pc + 1);
        let a = || read_u16(code, pc + 3);
        let b = || read_u16(code, pc + 5);
        let (v, len) = match op {
            LOCAL => (inp.local[a()], 5),
            NEXT => (inp.next[a()], 5),
            PUBLIC => (EF::from(inp.public[a()]), 5),
            PERIODIC => (inp.periodic[a()], 5),
            AUX_LOCAL => (inp.aux_local[a()], 5),
            AUX_NEXT => (inp.aux_next[a()], 5),
            CHALLENGE => (inp.challenges[a()], 5),
            CHALLENGE_VALUE => (inp.challenge_values[a()], 5),
            FIRST => (inp.is_first_row, 3),
            LAST => (inp.is_last_row, 3),
            TRANSITION => (inp.is_transition, 3),
            CONST => (base(read_u32(code, pc + 3)), 7),
            EXT_CONST => (
                EF::from_basis_coefficients_fn(|k| F::from_u32(read_u32(code, pc + 3 + 4 * k))),
                23,
            ),
            ADD | BASE_ADD => (s[a()] + s[b()], 7),
            SUB | BASE_SUB => (s[a()] - s[b()], 7),
            MUL | MUL_BASE | BASE_MUL => (s[a()] * s[b()], 7),
            NEG | BASE_NEG => (-s[a()], 5),
            MUL_CONST => (s[a()] * base(read_u32(code, pc + 5)), 9),
            ADD_CONST => (s[a()] + base(read_u32(code, pc + 5)), 9),
            _ => panic!("invalid instruction {op:#04x}"),
        };
        s[dst] = v;
        pc += len;
    }
}
