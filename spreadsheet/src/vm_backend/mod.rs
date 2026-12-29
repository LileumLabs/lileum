use crate::vm_backend::{
    Value::Number,
    checker::{
        AverageFormula, Check, CountFormula, DivFormula, EqFormula, GeFormula, GeqFormula,
        LeFormula, LeqFormula, MaxFormula, MinFormula, MinusFormula, MulFormula, PlusFormula,
        SumFormula, UneqFormula,
    },
};
use alloc::vec::Vec;

mod checker;

pub enum Set {
    Public,
    Dataset,
    Intermediate,
}

pub struct Address {
    pos: usize,
    set: Set,
}

impl Address {
    pub fn new(pos: usize, set: Set) -> Self {
        Self { pos, set }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormulaId {
    //p0
    SUM,
    MAX,
    Le,
    Eq,
    //p1
    Plus,
    Minus,
    Mul,
    Div,
    //p1
    Ge,
    Leq,
    Geq,
    Uneq,
    //p1
    MIN,
    AVERAGE,
    COUNT,
}

pub struct Formula {
    id: FormulaId,
    inputs: Vec<Address>,
}

#[derive(Clone, Copy, Debug)]
pub enum Value {
    Number(f64),
    Bool(bool),
}

impl From<Value> for f64 {
    fn from(value: Value) -> Self {
        match value {
            Value::Number(x) => x,
            Value::Bool(true) => 1.,
            Value::Bool(false) => 0.,
        }
    }
}

impl From<f64> for Value {
    fn from(value: f64) -> Self {
        Number(value)
    }
}

pub struct Circuit {
    pub formulas: Vec<Formula>,
    pub dataset_size: usize,
}

pub trait CommitmentScheme {
    type Commitment;

    fn commit(data: &[Value]) -> Self::Commitment;

    fn decommit(commit: Self::Commitment, data: &[Value]) -> bool;
}

// fn check_formula<F:Check>()

impl Formula {
    fn check<C: Check>(
        &self,
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &mut Vec<Value>,
    ) -> bool {
        let inputs = self.inputs.as_slice();
        assert_eq!(self.id, C::FORMULA);
        let (checks, val) = C::check(inputs, dataset, public_inputs, intermediates);
        match (val, C::PUSH_VALUE) {
            (None, false) => {}
            (Some(value), true) => {
                intermediates.push(value);
            }
            (Some(_), false) | (None, true) => panic!(),
        };
        checks
    }
}

// pub fn check<C:CommitmentScheme>(circuit:&Circuit, data:) {}
impl Circuit {
    pub fn check<C: CommitmentScheme>(
        &self,
        data: &[Value],
        data_commit: C::Commitment,
        public_data: &[Value],
        public_data_commit: C::Commitment,
    ) -> bool {
        //TODO: set capacity
        let mut intermediates: Vec<Value> = Vec::with_capacity(0);

        if C::decommit(data_commit, data) {
            return false;
        }

        if C::decommit(public_data_commit, public_data) {
            return false;
        }

        for formula in &self.formulas {
            use FormulaId::*;

            let intermediates = &mut intermediates;

            let checks = match formula.id {
                SUM => formula.check::<SumFormula>(data, public_data, intermediates),
                MAX => formula.check::<MaxFormula>(data, public_data, intermediates),
                Le => formula.check::<LeFormula>(data, public_data, intermediates),
                Eq => formula.check::<EqFormula>(data, public_data, intermediates),
                Plus => formula.check::<PlusFormula>(data, public_data, intermediates),
                Minus => formula.check::<MinusFormula>(data, public_data, intermediates),
                Mul => formula.check::<MulFormula>(data, public_data, intermediates),
                Div => formula.check::<DivFormula>(data, public_data, intermediates),
                Ge => formula.check::<GeFormula>(data, public_data, intermediates),
                Leq => formula.check::<LeqFormula>(data, public_data, intermediates),
                Geq => formula.check::<GeqFormula>(data, public_data, intermediates),
                Uneq => formula.check::<UneqFormula>(data, public_data, intermediates),
                MIN => formula.check::<MinFormula>(data, public_data, intermediates),
                AVERAGE => formula.check::<AverageFormula>(data, public_data, intermediates),
                COUNT => formula.check::<CountFormula>(data, public_data, intermediates),
            };

            if !checks {
                return false;
            }
        }

        true
    }
}
