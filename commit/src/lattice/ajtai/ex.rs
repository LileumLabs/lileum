use crate::lattice::{
    ajtai::{TwoLayerCommit, TwoLayerDeCommit, TwoLayerPcs},
    arithmetic::{ExtensionField, F32, F32Field},
};
use alloc::vec::Vec;
use common::power_of_two_vec::Pow2Vec;
use reduction::{
    GuardedProof, ProverOutput, Reduction, Relation, Transcript, TranscriptBuilder,
    VerifierTranscript,
};
use sponge::sponge::Duplex;

#[derive(Clone, Copy, Debug)]
struct BaseOpen<const D: usize, const N: usize>;

pub struct OpenInstanceEx<const D: usize, const N: usize> {
    commit: TwoLayerCommit<D, N>,
    point: Vec<ExtensionField>,
    eval: ExtensionField,
}

fn eval_on_ext(mle: Pow2Vec<F32>, point: &[ExtensionField]) -> ExtensionField {
    assert_eq!(mle.inner().len(), 1 << point.len());

    if point.len() == 1 {
        let mle = mle.into_inner();
        let r = point[0];
        r * (mle[0] - mle[1]) + mle[1]
    } else {
        let r = point[0];
        let (left, right) = mle.split();
        let [left, right] = [left, right].map(|mle| eval_on_ext(mle, &point[1..]));
        r * (left - right) + right
    }
}

fn pack(mle: Pow2Vec<F32>) -> Pow2Vec<ExtensionField> {
    let _ = mle;
    todo!()
}

fn eval_ex_on_ex(mle: Pow2Vec<ExtensionField>, point: &[ExtensionField]) -> ExtensionField {
    assert_eq!(mle.inner().len(), 1 << point.len());

    if point.len() == 1 {
        let mle = mle.into_inner();
        let r = point[0];
        r * (mle[0] - mle[1]) + mle[1]
    } else {
        let r = point[0];
        let (left, right) = mle.split();
        let [left, right] = [left, right].map(|mle| eval_ex_on_ex(mle, &point[1..]));
        r * (left - right) + right
    }
}

impl<const D: usize, const N: usize> Relation for BaseOpen<D, N> {
    type Structure = TwoLayerPcs<D, N>;

    type Instance = OpenInstanceEx<D, N>;

    type Witness = Pow2Vec<F32>;

    fn check(
        structure: &Self::Structure,
        instance: &Self::Instance,
        witness: &Self::Witness,
    ) -> bool {
        let OpenInstanceEx {
            commit,
            point,
            eval,
        } = &instance;

        if !TwoLayerDeCommit::check(structure, commit, witness) {
            return false;
        }

        eval_on_ext(witness.clone(), point) == *eval
    }
}

#[derive(Clone, Copy, Debug)]
struct ExtensionOpen<const D: usize, const N: usize>;

impl<const D: usize, const N: usize> Relation for ExtensionOpen<D, N> {
    type Structure = TwoLayerPcs<D, N>;

    type Instance = OpenInstanceEx<D, N>;

    type Witness = Pow2Vec<F32>;

    fn check(
        structure: &Self::Structure,
        instance: &Self::Instance,
        witness: &Self::Witness,
    ) -> bool {
        let OpenInstanceEx {
            commit,
            point,
            eval,
        } = &instance;

        if !TwoLayerDeCommit::check(structure, commit, witness) {
            return false;
        }

        let mle = pack(witness.clone());

        eval_ex_on_ex(mle, point) == *eval
    }
}

#[derive(Clone, Copy, Debug)]
/// Reduces an opening of a base-field valued polynomial at an extension point to
/// an opening of an extension valued polynomial at an extension point.
struct ExtensionOpening<const D: usize, const N: usize>;

impl<const D: usize, const N: usize> Reduction<F32Field, BaseOpen<D, N>, ExtensionOpen<D, N>>
    for ExtensionOpening<D, N>
{
    type ProverKey = ();

    type VerifierKey = ();

    type Proof = ();

    type Error = ();

    type Params = ();

    fn transcript_pattern(
        _key: &Self::VerifierKey,
        _builder: TranscriptBuilder,
    ) -> TranscriptBuilder {
        todo!()
    }

    fn verifier_key(_structure: &TwoLayerPcs<D, N>) -> Self::VerifierKey {
        todo!()
    }

    fn key_pair(_structure: &TwoLayerPcs<D, N>) -> (Self::VerifierKey, Self::ProverKey) {
        todo!()
    }

    fn params(_key: &Self::VerifierKey) -> Self::Params {
        todo!()
    }

    fn prove<S: Duplex<F32Field>>(
        _key: &Self::ProverKey,
        _instance: OpenInstanceEx<D, N>,
        _witness: Pow2Vec<F32>,
        _transcript: &mut Transcript<F32Field, S>,
    ) -> ProverOutput<ExtensionOpen<D, N>, Self::Proof> {
        todo!()
    }

    fn verify<S: Duplex<F32Field>>(
        _key: &Self::VerifierKey,
        _instance: OpenInstanceEx<D, N>,
        _proof: GuardedProof<Self::Proof>,
        _transcript: &mut VerifierTranscript<F32Field, S>,
    ) -> Result<OpenInstanceEx<D, N>, Self::Error> {
        todo!()
    }
}
