use crate::lattice::{
    ajtai::{EncodedCommit, OpenInstance, TwoLayerCommit, argument::AjtaiSqrtOpen},
    arithmetic::{E4, F32},
};
use alloc::vec;
use alloc::{rc::Rc, vec::IntoIter, vec::Vec};
use ark_ff::Field;
use ark_serialize::CanonicalSerialize;
use core::fmt::Debug;
use reduction::{
    GuardedProof, Message, NoError, ProverOutput, Reduction, Transcript, TranscriptBuilder,
    VerifierTranscript,
};
use sponge::sponge::Duplex;
use sumcheck::{
    MultiPoint, OracleQueryInstance, Var,
    evals::{Evals, EvalsCore, EvalsExt, Mles},
    oracles::{EvalLocation, Oracle, QueryRelation, SumcheckFunction, partial::Nature},
};
use sumcheck_derive::EvalsCore;

#[derive(Clone, Copy, Debug, CanonicalSerialize)]
pub struct AjtaiOracle<const N: usize, const D: usize> {
    vars: usize,
}

impl<const N: usize, const D: usize> AjtaiOracle<N, D> {
    pub fn new(vars: usize) -> Self {
        Self { vars }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum AjtaiNature {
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
pub struct AjtaiOracleEvals<V: Debug + Clone> {
    /// An = eq(r,x) split by E coordinate and then folded back with a challenge.
    an: V,
    /// Original committed polynomial packed into E.
    g: V,
}

impl SumcheckFunction<E4> for AjtaiOracleEvals<()> {
    type Natures = AjtaiNature;

    type Data = ();

    fn natures() -> Self::Mles<Self::Natures> {
        AjtaiOracleEvals {
            an: AjtaiNature::Eq,
            g: AjtaiNature::G,
        }
    }

    fn function<V: Var<E4> + Debug>(_: &(), evals: &AjtaiOracleEvals<V>) -> V {
        let AjtaiOracleEvals { an, g } = evals.clone();
        an * g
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

#[derive(Clone, Debug)]
pub struct AjtaiOracleInstance<const N: usize, const D: usize> {
    commit: TwoLayerCommit<D, N>,
    eval_point: Vec<E4>,
    //TODO: maybe sample 2 and folde with eq.
    challenge: E4,
}

impl<const N: usize, const D: usize> AjtaiOracleInstance<N, D> {
    pub fn new(commit: TwoLayerCommit<D, N>, eval_point: Vec<E4>, challenge: E4) -> Self {
        Self {
            commit,
            eval_point,
            challenge,
        }
    }
}

impl<const N: usize, const D: usize> Message<F32> for AjtaiOracleInstance<N, D> {
    type Params = usize;

    type Error = ();

    fn len(params: &Self::Params) -> usize {
        <TwoLayerCommit<D, N> as Message<F32>>::len(&())
            + (params + 1) * E4::extension_degree() as usize
    }

    fn to_field_elements(&self, params: &Self::Params) -> Result<Vec<F32>, Self::Error> {
        let Self {
            commit,
            eval_point,
            challenge,
        } = self;
        let Ok(mut elems) = commit.to_field_elements(&());
        if eval_point.len() != *params {
            return Err(());
        }
        for var in eval_point {
            elems.extend(var.to_base_prime_field_elements());
        }
        elems.extend(challenge.to_base_prime_field_elements());
        Ok(elems)
    }
}

impl<const N: usize, const D: usize> Message<E4> for AjtaiOracleInstance<N, D> {
    type Params = usize;

    type Error = ();

    fn len(params: &Self::Params) -> usize {
        <TwoLayerCommit<D, N> as Message<E4>>::len(&()) + params + 1
    }

    fn to_field_elements(&self, params: &Self::Params) -> Result<Vec<E4>, Self::Error> {
        let Self {
            commit,
            eval_point,
            challenge,
        } = self;
        let Ok(mut elems) = commit.to_field_elements(&());
        if eval_point.len() != *params {
            return Err(());
        }
        elems.extend(eval_point);
        elems.push(*challenge);
        Ok(elems)
    }
}

impl<const N: usize, const D: usize> Oracle<E4> for AjtaiOracle<N, D>
where
    F32: Field,
    E4: Field,
{
    type Function = AjtaiOracleEvals<()>;

    type Instance = AjtaiOracleInstance<N, D>;

    type Witness = Vec<AjtaiOracleEvals<E4>>;

    type Nature = AjtaiNature;

    fn instance_evals(_: &AjtaiOracleInstance<N, D>) -> Mles<Self::Function, E4> {
        AjtaiOracleEvals {
            an: E4::ZERO,
            g: E4::ZERO,
        }
    }

    fn structure(&self) -> Rc<Vec<Mles<Self::Function, E4>>> {
        let zero = AjtaiOracleEvals {
            an: E4::ZERO,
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

    fn oracle_params(&self) -> usize {
        self.vars
    }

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

pub struct AjtaiQueryReduction<const N: usize, const D: usize>;

impl<const N: usize, const D: usize>
    Reduction<E4, QueryRelation<E4, AjtaiOracle<N, D>>, AjtaiSqrtOpen<D, N>>
    for AjtaiQueryReduction<N, D>
{
    type ProverKey = AjtaiOracle<N, D>;

    type VerifierKey = AjtaiOracle<N, D>;

    type Proof = ();

    type Error = ();

    type Params = ();

    fn transcript_pattern(
        _key: &Self::VerifierKey,
        _builder: TranscriptBuilder,
    ) -> TranscriptBuilder {
        todo!()
    }

    fn verifier_key(structure: &AjtaiOracle<N, D>) -> Self::VerifierKey {
        *structure
    }

    fn key_pair(structure: &AjtaiOracle<N, D>) -> (Self::VerifierKey, Self::ProverKey) {
        (*structure, *structure)
    }

    fn params(key: &Self::VerifierKey) -> Self::Params {
        let _ = key;
    }

    fn prove<S: Duplex<E4>>(
        _key: &Self::ProverKey,
        _instance: OracleQueryInstance<E4, AjtaiOracleInstance<N, D>>,
        _witness: Vec<AjtaiOracleEvals<E4>>,
        _transcript: &mut Transcript<E4, S>,
    ) -> ProverOutput<AjtaiSqrtOpen<D, N>, Self::Proof> {
        todo!()
    }

    fn verify<S: Duplex<E4>>(
        _key: &Self::VerifierKey,
        _instance: OracleQueryInstance<E4, AjtaiOracleInstance<N, D>>,
        _proof: GuardedProof<Self::Proof>,
        _transcript: &mut VerifierTranscript<E4, S>,
    ) -> Result<OpenInstance<D, N>, Self::Error> {
        todo!()
    }
}
