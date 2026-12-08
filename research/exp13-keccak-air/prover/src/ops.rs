//! Operation counts for evaluating an AIR's constraints at the out-of-domain point, the work
//! an on-chain verifier does on top of the PCS.
//!
//! Constraints come from Plonky3's own symbolic builder. Identical sub-expressions are
//! merged (structural common-subexpression elimination, commutative operands sorted), so the
//! counts are those of a straight-line program that computes every distinct node once. All
//! opened values are extension-field elements at the out-of-domain point, so every operation
//! is an extension-field operation; a multiplication by a constant is a base-field scaling.

use std::collections::HashMap;
use std::sync::Arc;

use p3_air::symbolic::{BaseEntry, BaseLeaf, SymbolicExpr, SymbolicExpression};
use p3_field::{Field, PrimeField32};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Ops {
    pub constraints: usize,
    /// Extension × extension multiplications.
    pub mul: usize,
    /// Extension × base-constant multiplications.
    pub mul_const: usize,
    /// Additions and subtractions.
    pub add: usize,
    pub neg: usize,
    /// Distinct opened values read (main columns at ζ and gζ, periodic columns).
    pub leaves: usize,
    /// Distinct base-field constants.
    pub constants: usize,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Var(u8, usize, usize),
    First,
    Last,
    Transition,
    Const(u32),
    Add(u32, u32),
    Sub(u32, u32),
    Neg(u32),
    Mul(u32, u32),
}

struct Interner<F> {
    ids: HashMap<Key, u32>,
    by_ptr: HashMap<*const SymbolicExpression<F>, u32>,
    consts: HashMap<u32, u32>,
    ops: Ops,
}

impl<F: Field + PrimeField32> Interner<F> {
    fn new() -> Self {
        Self { ids: HashMap::new(), by_ptr: HashMap::new(), consts: HashMap::new(), ops: Ops::default() }
    }

    fn id(&mut self, key: Key) -> u32 {
        let n = self.ids.len() as u32;
        let ops = &mut self.ops;
        *self.ids.entry(key.clone()).or_insert_with(|| {
            match key {
                Key::Var(..) | Key::First | Key::Last | Key::Transition => ops.leaves += 1,
                Key::Const(_) => ops.constants += 1,
                Key::Add(..) | Key::Sub(..) => ops.add += 1,
                Key::Neg(_) => ops.neg += 1,
                Key::Mul(..) => {}
            }
            n
        })
    }

    fn constant_of(&self, id: u32) -> Option<u32> {
        self.consts.get(&id).copied()
    }

    fn arc(&mut self, e: &Arc<SymbolicExpression<F>>) -> u32 {
        let p = Arc::as_ptr(e);
        if let Some(&id) = self.by_ptr.get(&p) {
            return id;
        }
        let id = self.node(e);
        self.by_ptr.insert(p, id);
        id
    }

    fn node(&mut self, e: &SymbolicExpression<F>) -> u32 {
        match e {
            SymbolicExpr::Leaf(leaf) => match leaf {
                BaseLeaf::Variable(v) => {
                    let (tag, off) = match v.entry {
                        BaseEntry::Preprocessed { offset } => (0, offset),
                        BaseEntry::Main { offset } => (1, offset),
                        BaseEntry::Periodic => (2, 0),
                        BaseEntry::Public => (3, 0),
                    };
                    self.id(Key::Var(tag, v.index, off))
                }
                BaseLeaf::IsFirstRow => self.id(Key::First),
                BaseLeaf::IsLastRow => self.id(Key::Last),
                BaseLeaf::IsTransition => self.id(Key::Transition),
                BaseLeaf::Constant(c) => {
                    let v = c.as_canonical_u32();
                    let id = self.id(Key::Const(v));
                    self.consts.insert(id, v);
                    id
                }
            },
            SymbolicExpr::Add { x, y, .. } => {
                let (a, b) = (self.arc(x), self.arc(y));
                self.id(Key::Add(a.min(b), a.max(b)))
            }
            SymbolicExpr::Sub { x, y, .. } => {
                let (a, b) = (self.arc(x), self.arc(y));
                self.id(Key::Sub(a, b))
            }
            SymbolicExpr::Neg { x, .. } => {
                let a = self.arc(x);
                self.id(Key::Neg(a))
            }
            SymbolicExpr::Mul { x, y, .. } => {
                let (a, b) = (self.arc(x), self.arc(y));
                let key = Key::Mul(a.min(b), a.max(b));
                let fresh = !self.ids.contains_key(&key);
                let id = self.id(key);
                if fresh {
                    if self.constant_of(a).is_some() || self.constant_of(b).is_some() {
                        self.ops.mul_const += 1;
                    } else {
                        self.ops.mul += 1;
                    }
                }
                id
            }
        }
    }
}

/// Counts for a list of constraints (base-field symbolic expressions).
pub fn count<F: Field + PrimeField32>(constraints: &[SymbolicExpression<F>]) -> Ops {
    let mut it = Interner::<F>::new();
    for c in constraints {
        it.node(c);
    }
    let mut ops = it.ops;
    ops.constraints = constraints.len();
    ops
}

#[cfg(test)]
mod tests {
    use p3_air::symbolic::{BaseEntry, SymbolicVariable};
    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear as F;

    use super::*;

    #[test]
    fn shared_subexpressions_count_once() {
        let a = SymbolicExpression::<F>::from(SymbolicVariable::new(BaseEntry::Main { offset: 0 }, 0));
        let b = SymbolicExpression::<F>::from(SymbolicVariable::new(BaseEntry::Main { offset: 0 }, 1));
        let ab = a.clone() * b.clone();
        let ba = b.clone() * a.clone();
        let c1 = ab.clone() + F::TWO;
        let c2 = ba - a.clone() * F::from_u8(3);
        let ops = count(&[c1, c2]);
        assert_eq!((ops.mul, ops.mul_const, ops.add, ops.leaves), (1, 1, 2, 2));
    }
}
