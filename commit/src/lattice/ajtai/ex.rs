use crate::lattice::{
    ajtai::{
        OpenInstance, TwoLayerDeCommit, TwoLayerPcs,
        ex_transcript::ex_verifier_transcript,
        oracles::{AjtaiOracle, AjtaiOracleInstance, AjtaiQueryReduction},
    },
    arithmetic::{E4, ExtensionField, F32},
};
use alloc::vec::Vec;
use ark_ff::Field;
use ark_serialize::CanonicalSerialize;
use common::power_of_two_vec::Pow2Vec;
use reduction::{
    GuardedProof, ProverOutput, Reduction, Relation, Transcript, TranscriptBuilder,
    VerifierTranscript,
};
use sponge::sponge::Duplex;
use sumcheck::{SumcheckInstance, SumcheckMessage, SumcheckReduction, SumcheckVerifierKey};

#[derive(Clone, Copy, Debug)]
pub struct BaseOpen<const D: usize, const N: usize>;

pub fn eval_on_ext(mle: Pow2Vec<F32>, point: &[ExtensionField]) -> ExtensionField {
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

pub fn eval_ex_on_ex(mle: Pow2Vec<ExtensionField>, point: &[ExtensionField]) -> ExtensionField {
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

impl<const D: usize, const N: usize> Relation for BaseOpen<D, N>
where
    F32: Clone,
{
    type Structure = TwoLayerPcs<D, N>;

    type Instance = OpenInstance<D, N>;

    type Witness = Pow2Vec<F32>;

    fn check(
        structure: &Self::Structure,
        instance: &Self::Instance,
        witness: &Self::Witness,
    ) -> bool {
        let OpenInstance {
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
pub struct ExtensionOpen<const D: usize, const N: usize>;

impl<const D: usize, const N: usize> Relation for ExtensionOpen<D, N>
where
    F32: Clone,
{
    type Structure = TwoLayerPcs<D, N>;

    type Instance = OpenInstance<D, N>;

    type Witness = Pow2Vec<F32>;

    fn check(
        structure: &Self::Structure,
        instance: &Self::Instance,
        witness: &Self::Witness,
    ) -> bool {
        let OpenInstance {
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
pub struct ExtensionOpening<const D: usize, const N: usize>;

#[derive(Clone, Debug)]
pub struct Proof {
    colum_partials: [ExtensionField; 4],
    sumcheck: Vec<SumcheckMessage<E4>>,
}

#[derive(Clone, Debug, CanonicalSerialize)]
pub struct VerifierKey<const D: usize, const N: usize> {
    sumcheck: SumcheckVerifierKey<E4, AjtaiOracle<N, D>>,
    oracle: AjtaiOracle<N, D>,
}

impl<const D: usize, const N: usize> Reduction<F32, BaseOpen<D, N>, ExtensionOpen<D, N>>
    for ExtensionOpening<D, N>
where
    F32: Field,
{
    type ProverKey = ();

    type VerifierKey = VerifierKey<D, N>;

    type Proof = Proof;

    type Error = ();

    type Params = ();

    fn transcript_pattern(
        key: &Self::VerifierKey,
        builder: TranscriptBuilder,
    ) -> TranscriptBuilder {
        builder
            .round::<F32, [ExtensionField; 4], 4>(&())
            .subprotocol::<SumcheckReduction<E4, AjtaiOracle<N, D>>, E4, _, _>(&key.sumcheck)
            .subprotocol::<AjtaiQueryReduction<N, D>, E4, _, _>(&key.oracle)
    }

    fn verifier_key(structure: &TwoLayerPcs<D, N>) -> Self::VerifierKey {
        let domain_size = structure.block_size() * structure.blocks;
        let packed_domain_size = domain_size / E4::extension_degree() as usize;
        let vars = packed_domain_size.ilog2() as usize;

        let oracle = AjtaiOracle::<N, D>::new(vars);
        let sumcheck = SumcheckReduction::verifier_key(&oracle);
        VerifierKey { sumcheck, oracle }
    }

    fn key_pair(_structure: &TwoLayerPcs<D, N>) -> (Self::VerifierKey, Self::ProverKey) {
        todo!()
    }

    fn params(_key: &Self::VerifierKey) -> Self::Params {
        todo!()
    }

    fn prove<S: Duplex<F32>>(
        _key: &Self::ProverKey,
        _instance: OpenInstance<D, N>,
        _witness: Pow2Vec<F32>,
        _transcript: &mut Transcript<F32, S>,
    ) -> ProverOutput<ExtensionOpen<D, N>, Self::Proof> {
        todo!()
    }

    fn verify<S: Duplex<F32>>(
        key: &Self::VerifierKey,
        instance: OpenInstance<D, N>,
        proof: GuardedProof<Self::Proof>,
        transcript: &mut VerifierTranscript<F32, S>,
    ) -> Result<OpenInstance<D, N>, Self::Error> {
        let OpenInstance {
            commit,
            point,
            eval,
        } = instance;

        //TODO: parameterize
        let point_low = &point[0..2];
        let point_high = &point[2..];

        let (column_partials, challenges) = transcript
            .receive_message(|proof| proof.colum_partials, &proof, &())
            .unwrap();

        if eval_ex_on_ex(Pow2Vec::new(column_partials.to_vec()), point_low) != eval {
            return Err(());
        }

        // to fold the 4 sumcheck claims into 1.
        let challenges: [F32; 4] = challenges;
        let challenge = pack(Pow2Vec::new(challenges.to_vec()));
        assert_eq!(challenge.inner().len(), 1);
        let challenge: E4 = challenge.into_inner()[0].into();

        let row_partials = transpose(column_partials);
        let row_partials: [E4; 4] = row_partials.map(Into::into);

        let sum = row_partials
            .iter()
            .fold(E4::ZERO, |acc, partial| acc * challenge + partial);

        let point = point_high.iter().map(|x| (*x).into()).collect();
        let oracle_instance = AjtaiOracleInstance::new(commit, point, challenge);
        let instance = SumcheckInstance::<E4, AjtaiOracle<N, D>>::new(sum, oracle_instance);

        let sumcheck_proof = proof.map(|proof| proof.sumcheck);

        let mut ex_tr = ex_verifier_transcript::<S>();
        let query_instance =
            SumcheckReduction::verify(&key.sumcheck, instance, sumcheck_proof, &mut ex_tr).unwrap();

        let e = AjtaiQueryReduction::verify(
            &key.oracle,
            query_instance,
            GuardedProof::empty(),
            &mut ex_tr,
        )
        .unwrap();

        Ok(e)
    }
}

fn transpose(column_partials: [ExtensionField; 4]) -> [ExtensionField; 4] {
    let _ = column_partials;
    todo!()
}
