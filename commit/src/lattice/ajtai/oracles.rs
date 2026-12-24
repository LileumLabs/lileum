use crate::lattice::{
    ajtai::{EncodedCommit, TwoLayerCommit},
    arithmetic::{E4, F32},
};
use alloc::vec;
use alloc::{rc::Rc, vec::IntoIter, vec::Vec};
use ark_ff::Field;
use core::fmt::Debug;
use reduction::{Message, NoError};
use sumcheck::evals::EvalsExt;
use sumcheck::{
    MultiPoint, Var,
    evals::{Evals, EvalsCore, Mles},
    oracles::{EvalLocation, Oracle, SumcheckFunction, partial::Nature},
};
use sumcheck_derive::EvalsCore;

#[derive(Clone, Debug)]
struct AjtaiOracle<const N: usize, const D: usize> {
    vars: usize,
}

#[derive(Clone, Copy, Debug)]
enum AjtaiNature {
    Eq,
    G,
}

impl From<AjtaiNature> for EvalLocation {
    fn from(value: AjtaiNature) -> Self {
        match value {
            AjtaiNature::Eq => EvalLocation::Instance,
            AjtaiNature::G => EvalLocation::Instance,
        }
    }
}

impl Nature for AjtaiNature {}

#[derive(Clone, Copy, Debug, EvalsCore)]
struct AjtaiOracleEvals<V: Debug + Clone> {
    eq: V,
    g: V,
}

impl SumcheckFunction<E4> for AjtaiOracleEvals<()> {
    type Natures = AjtaiNature;

    type Data = ();

    fn natures() -> Self::Mles<Self::Natures> {
        AjtaiOracleEvals {
            eq: AjtaiNature::Eq,
            g: AjtaiNature::G,
        }
    }

    fn function<V: Var<E4> + Debug>(_: &(), evals: &AjtaiOracleEvals<V>) -> V {
        let AjtaiOracleEvals { eq, g } = evals.clone();
        eq * g
    }
}

impl<const D: usize, const N: usize> Message<E4> for TwoLayerCommit<D, N> {
    type Params = ();

    type Error = NoError;

    fn len(params: &Self::Params) -> usize {
        EncodedCommit::<D, N>::len(params) / 4
    }

    fn to_field_elements(&self, params: &Self::Params) -> Result<Vec<E4>, Self::Error> {
        let _ = self.0.to_field_elements(params);
        todo!()
    }
}

impl<const N: usize, const D: usize> Oracle<E4> for AjtaiOracle<N, D>
where
    F32: Field,
    E4: Field,
{
    type Function = AjtaiOracleEvals<()>;

    type Instance = TwoLayerCommit<N, D>;

    type Witness = Vec<AjtaiOracleEvals<E4>>;

    type Nature = AjtaiNature;

    fn instance_evals(_: &TwoLayerCommit<N, D>) -> Mles<Self::Function, E4> {
        AjtaiOracleEvals {
            eq: E4::ZERO,
            g: E4::ZERO,
        }
    }

    fn structure(&self) -> Rc<Vec<Mles<Self::Function, E4>>> {
        let zero = AjtaiOracleEvals {
            eq: E4::ZERO,
            g: E4::ZERO,
        };
        Rc::new(vec![zero; 1 << self.vars])
    }

    fn data(&self) -> &() {
        &()
    }

    fn vars(&self) -> usize {
        self.vars
    }

    fn oracle_params(&self) {}

    fn eval(
        &self,
        point: &MultiPoint<E4>,
        _: &Self::Instance,
        witness: &Self::Witness,
    ) -> Mles<Self::Function, E4> {
        EvalsExt::eval(witness, point)
    }

    fn witness_from_evals(evals: Vec<Mles<Self::Function, E4>>) -> Self::Witness {
        evals
    }

    fn natures(&self) -> Mles<Self::Function, Self::Nature> {
        todo!()
    }
}
