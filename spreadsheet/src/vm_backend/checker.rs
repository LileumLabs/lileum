use crate::vm_backend::{Address, FormulaId, Set, Value};
use alloc::vec::Vec;
use core::ops::{BitXor, Not};

pub trait Check {
    const FORMULA: FormulaId;

    const PUSH_VALUE: bool;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>);
}

#[allow(dead_code)]
pub struct UnimplementedFormula;

impl Check for UnimplementedFormula {
    const FORMULA: FormulaId = FormulaId::SUM;
    const PUSH_VALUE: bool = false;

    fn check(
        _inputs: &[Address],
        _dataset: &[Value],
        _public_inputs: &[Value],
        _intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        unimplemented!()
    }
}

struct ValuesIter<'a> {
    inputs: core::slice::Iter<'a, Address>,
    dataset: &'a [Value],
    public_inputs: &'a [Value],
    intermediates: &'a [Value],
}

impl<'a> Iterator for ValuesIter<'a> {
    //TODO: maybe do some bound check if needed
    type Item = Value;

    fn next(&mut self) -> Option<Self::Item> {
        let address = self.inputs.next()?;
        let Address { pos, set } = address;

        let data = match set {
            Set::Public => self.public_inputs,
            Set::Dataset => self.dataset,
            Set::Intermediate => self.intermediates,
        };

        Some(data[*pos])
    }
}

impl<'a> ValuesIter<'a> {
    fn new(
        inputs: &'a [Address],
        dataset: &'a [Value],
        public_inputs: &'a [Value],
        intermediates: &'a [Value],
    ) -> Self {
        let inputs = inputs.iter();
        Self {
            inputs,
            dataset,
            public_inputs,
            intermediates,
        }
    }
}

pub struct SumFormula;

impl Check for SumFormula {
    const FORMULA: FormulaId = FormulaId::SUM;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let values = ValuesIter::new(inputs, dataset, public_inputs, intermediates);

        let val = values.fold(0., |acc, x| acc + f64::from(x));

        (true, Some(val.into()))
    }
}

pub struct MaxFormula;

impl Check for MaxFormula {
    const FORMULA: FormulaId = FormulaId::MAX;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let values = ValuesIter::new(inputs, dataset, public_inputs, intermediates);

        let val: f64 = values.fold(f64::MIN, |acc, x| acc.max(f64::from(x)));

        (true, Some(val.into()))
    }
}

fn expect_n<const N: usize>(
    inputs: &[Address],
    dataset: &[Value],
    public_inputs: &[Value],
    intermediates: &[Value],
) -> [Value; N] {
    assert_eq!(inputs.len(), N);

    inputs
        .iter()
        .map(|addr| match addr.set {
            Set::Public => public_inputs[addr.pos],
            Set::Dataset => dataset[addr.pos],
            Set::Intermediate => intermediates[addr.pos],
        })
        .collect::<Vec<Value>>()
        .try_into()
        .unwrap()
}

pub struct LeFormula;

impl Check for LeFormula {
    const FORMULA: FormulaId = FormulaId::Le;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let [a, b] = expect_n(inputs, dataset, public_inputs, intermediates);

        match (a, b) {
            (Value::Number(a), Value::Number(b)) => {
                let b = a < b;
                (true, Some(Value::Bool(b)))
            }
            // (Value::Number(_), Value::Bool(_)) => todo!(),
            // (Value::Bool(_), Value::Number(_)) => todo!(),
            // (Value::Bool(_), Value::Bool(_)) => todo!(),
            _ => (false, None),
        }
    }
}

pub struct EqFormula;

impl Check for EqFormula {
    const FORMULA: FormulaId = FormulaId::Eq;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        use Value::*;
        let [a, b] = expect_n(inputs, dataset, public_inputs, intermediates);
        let val = match (a, b) {
            (Number(a), Number(b)) => a == b,
            (Number(_), Bool(_)) => false,
            (Bool(_), Number(_)) => false,
            (Bool(a), Bool(b)) => a.bitxor(b).not(),
        };

        (true, Some(Bool(val)))
    }
}

pub struct PlusFormula;

impl Check for PlusFormula {
    const FORMULA: FormulaId = FormulaId::Plus;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let vals = expect_n(inputs, dataset, public_inputs, intermediates);

        let [a, b] = vals.map(f64::from);

        (true, Some((a + b).into()))
    }
}

pub struct MinusFormula;

impl Check for MinusFormula {
    const FORMULA: FormulaId = FormulaId::Minus;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let vals = expect_n(inputs, dataset, public_inputs, intermediates);

        let [a, b] = vals.map(f64::from);

        (true, Some((a - b).into()))
    }
}

pub struct MulFormula;

impl Check for MulFormula {
    const FORMULA: FormulaId = FormulaId::Mul;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let vals = expect_n(inputs, dataset, public_inputs, intermediates);

        let [a, b] = vals.map(f64::from);

        (true, Some((a * b).into()))
    }
}

pub struct DivFormula;

impl Check for DivFormula {
    const FORMULA: FormulaId = FormulaId::Div;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let vals = expect_n(inputs, dataset, public_inputs, intermediates);

        let [a, b] = vals.map(f64::from);

        (true, Some((a / b).into()))
    }
}

pub struct GeFormula;

impl Check for GeFormula {
    const FORMULA: FormulaId = FormulaId::Ge;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let [a, b] = expect_n(inputs, dataset, public_inputs, intermediates);

        match (a, b) {
            (Value::Number(a), Value::Number(b)) => {
                let b = a > b;
                (true, Some(Value::Bool(b)))
            }

            _ => (false, None),
        }
    }
}

pub struct LeqFormula;

impl Check for LeqFormula {
    const FORMULA: FormulaId = FormulaId::Leq;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let [a, b] = expect_n(inputs, dataset, public_inputs, intermediates);

        match (a, b) {
            (Value::Number(a), Value::Number(b)) => {
                let b = a <= b;
                (true, Some(Value::Bool(b)))
            }

            _ => (false, None),
        }
    }
}

pub struct GeqFormula;

impl Check for GeqFormula {
    const FORMULA: FormulaId = FormulaId::Geq;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let [a, b] = expect_n(inputs, dataset, public_inputs, intermediates);

        match (a, b) {
            (Value::Number(a), Value::Number(b)) => {
                let b = a >= b;
                (true, Some(Value::Bool(b)))
            }

            _ => (false, None),
        }
    }
}

pub struct UneqFormula;

impl Check for UneqFormula {
    const FORMULA: FormulaId = FormulaId::Uneq;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let [a, b] = expect_n(inputs, dataset, public_inputs, intermediates);

        match (a, b) {
            (Value::Number(a), Value::Number(b)) => {
                let b = a != b;
                (true, Some(Value::Bool(b)))
            }

            _ => (false, None),
        }
    }
}

pub struct MinFormula;

impl Check for MinFormula {
    const FORMULA: FormulaId = FormulaId::MIN;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let values = ValuesIter::new(inputs, dataset, public_inputs, intermediates);

        let val: f64 = values.fold(f64::MAX, |acc, x| acc.min(f64::from(x)));

        (true, Some(val.into()))
    }
}

pub struct AverageFormula;

impl Check for AverageFormula {
    const FORMULA: FormulaId = FormulaId::AVERAGE;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let values = ValuesIter::new(inputs, dataset, public_inputs, intermediates);

        let (count, sum) = values.fold((0, 0.), |(count, sum), x| (count + 1, sum + f64::from(x)));
        let val = sum / f64::from(count);

        (true, Some(val.into()))
    }
}

pub struct CountFormula;

//TODO: not all cells should be counted.
impl Check for CountFormula {
    const FORMULA: FormulaId = FormulaId::COUNT;

    const PUSH_VALUE: bool = true;

    fn check(
        inputs: &[Address],
        dataset: &[Value],
        public_inputs: &[Value],
        intermediates: &[Value],
    ) -> (bool, Option<Value>) {
        let values = ValuesIter::new(inputs, dataset, public_inputs, intermediates);

        let val: f64 = values.count() as f64;

        (true, Some(val.into()))
    }
}
