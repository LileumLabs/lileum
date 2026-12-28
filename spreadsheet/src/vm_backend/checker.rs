use crate::vm_backend::{Address, FormulaId, Set, Value};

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
