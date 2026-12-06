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

#[allow(dead_code)]
pub struct AjtaiSqrtOpen<const D: usize, const N: usize>;

#[allow(dead_code)]
pub struct OpenInstance<const D: usize, const N: usize> {
    commit: TwoLayerCommit<D, N>,
    point: Vec<ExtensionField>,
    eval: ExtensionField,
}

impl<const D: usize, const N: usize> Relation for AjtaiSqrtOpen<D, N> {
    type Structure = TwoLayerPcs<D, N>;

    type Instance = OpenInstance<D, N>;

    type Witness = Pow2Vec<F32>;

    fn check(
        structure: &Self::Structure,
        instance: &Self::Instance,
        witness: &Self::Witness,
    ) -> bool {
        if !TwoLayerDeCommit::check(structure, &instance.commit, witness) {
            return false;
        }
        let eval = eval_mle(witness.clone(), &instance.point);
        eval == instance.eval
    }
}

#[allow(dead_code)]
fn eval_mle(mle: Pow2Vec<F32>, point: &[ExtensionField]) -> ExtensionField {
    assert_eq!(mle.inner().len(), 1 << point.len());

    if point.len() == 1 {
        let mle = mle.into_inner();
        let r = point[0];
        r * (mle[0] - mle[1]) + mle[1]
    } else {
        let r = point[0];
        let (left, right) = mle.split();
        let [left, right] = [left, right].map(|mle| eval_mle(mle, &point[1..]));
        r * (left - right) + right
    }
}

impl<const D: usize, const N: usize> Reduction<F32Field, AjtaiSqrtOpen<D, N>, ()>
    for AjtaiSqrtOpen<D, N>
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
        _instance: OpenInstance<D, N>,
        _witness: Pow2Vec<F32>,
        _transcript: &mut Transcript<F32Field, S>,
    ) -> ProverOutput<(), Self::Proof> {
        todo!()
    }

    fn verify<S: Duplex<F32Field>>(
        _key: &Self::VerifierKey,
        _instance: OpenInstance<D, N>,
        _proof: GuardedProof<Self::Proof>,
        _transcript: &mut VerifierTranscript<F32Field, S>,
    ) -> Result<(), Self::Error> {
        todo!()
    }
}
