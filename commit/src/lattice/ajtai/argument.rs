use crate::lattice::{
    ajtai::{
        EncodedCommit, OpenInstance, TwoLayerDeCommit, TwoLayerPcs,
        ex::{self, ExtensionOpening, eval_on_ext},
    },
    arithmetic::{CycloRing, F32, multilinear::RingValuedMle},
};
use alloc::vec::Vec;
use ark_ff::Field;
use ark_serialize::CanonicalSerialize;
use common::power_of_two_vec::Pow2Vec;
use reduction::{
    GuardedProof, Message, ProverOutput, Reduction, Relation, Transcript, TranscriptBuilder,
    VerifierTranscript,
};
use sponge::sponge::Duplex;

pub struct AjtaiSqrtOpen<const D: usize, const N: usize>;

impl<const D: usize, const N: usize> Relation for AjtaiSqrtOpen<D, N>
where
    F32: Field,
{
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
        let eval = eval_on_ext(witness.clone(), &instance.point);
        eval == instance.eval
    }
}

fn eval_mle(mle: Pow2Vec<F32>, point: &[F32]) -> F32 {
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

/// Commitments to blocks and their partial evaluations.
#[derive(Clone, Debug)]
struct Blocks<const D: usize, const N: usize> {
    block_commitments: Vec<EncodedCommit<D, N>>,
    block_partials: Vec<CycloRing<D>>,
}

impl<const D: usize, const N: usize> Message<F32> for Blocks<D, N> {
    type Params = usize;

    type Error = ();

    fn len(params: &Self::Params) -> usize {
        let _ = params;
        todo!()
    }

    fn to_field_elements(&self, params: &Self::Params) -> Result<Vec<F32>, Self::Error> {
        let _ = params;
        todo!()
    }
}

#[derive(Clone, Debug)]
struct FoldedBlock<const D: usize>(Pow2Vec<CycloRing<D>>);

impl<const D: usize> Message<F32> for FoldedBlock<D> {
    type Params = usize;

    type Error = ();

    fn len(params: &Self::Params) -> usize {
        let _ = params;
        todo!()
    }

    fn to_field_elements(&self, params: &Self::Params) -> Result<Vec<F32>, Self::Error> {
        let _ = params;
        todo!()
    }
}

impl<const D: usize> FoldedBlock<D> {
    /// Recompose digits returning a vector the size of a block.
    fn recompose(self) -> Pow2Vec<CycloRing<D>> {
        todo!()
    }
}

#[derive(Clone, Debug)]
pub struct Proof<const D: usize, const N: usize> {
    blocks: Blocks<D, N>,
    folded_witness: FoldedBlock<D>,
    eor: ex::Proof,
}

fn fold_challenges<const D: usize, const N: usize>(chall: F32, blocks: usize) -> Vec<CycloRing<D>> {
    let _ = (chall, blocks);
    todo!()
}

#[derive(Clone, Debug, CanonicalSerialize)]
pub struct VerifierKey<const D: usize, const N: usize> {
    pcs: TwoLayerPcs<D, N>,
    eor: ex::VerifierKey<D, N>,
}

impl<const D: usize, const N: usize> Reduction<F32, AjtaiSqrtOpen<D, N>, ()> for AjtaiSqrtOpen<D, N>
where
    F32: Field,
{
    type ProverKey = TwoLayerPcs<D, N>;

    type VerifierKey = VerifierKey<D, N>;

    type Proof = Proof<D, N>;

    type Error = ();

    type Params = ();

    fn transcript_pattern(
        key: &Self::VerifierKey,
        builder: TranscriptBuilder,
    ) -> TranscriptBuilder {
        builder
            .subprotocol::<ExtensionOpening<D, N>, _, _, _>(&key.eor)
            .round::<F32, Blocks<D, N>, 1>(&key.pcs.blocks)
            .round::<F32, FoldedBlock<D>, 0>(&key.pcs.block_size())
    }

    fn verifier_key(structure: &TwoLayerPcs<D, N>) -> Self::VerifierKey {
        let eor = ExtensionOpening::verifier_key(structure);
        let pcs = structure.clone();

        VerifierKey { eor, pcs }
    }

    fn key_pair(structure: &TwoLayerPcs<D, N>) -> (Self::VerifierKey, Self::ProverKey) {
        let verifier_key = Self::verifier_key(structure);
        (verifier_key, structure.clone())
    }

    fn params(_key: &Self::VerifierKey) -> Self::Params {}

    fn prove<S: Duplex<F32>>(
        key: &Self::ProverKey,
        instance: OpenInstance<D, N>,
        witness: Pow2Vec<F32>,
        transcript: &mut Transcript<F32, S>,
    ) -> ProverOutput<(), Self::Proof> {
        let ProverOutput {
            instance,
            witness,
            proof: eor,
        } = ExtensionOpening::prove(&(), instance, witness, transcript);

        let OpenInstance {
            commit: _,
            point,
            eval: _,
        } = instance;

        let block_commitments = key.commit_rec(key.blocks, witness.clone());
        let mle = RingValuedMle::<D>::new(witness, key.blocks);

        let split_point = mle.split_point(point);

        let block_partials = mle.eval_on_position(&split_point);

        let blocks = Blocks {
            block_commitments,
            block_partials,
        };

        let [challenge] = transcript.send_message(&blocks, &key.blocks);

        let challenges = fold_challenges::<D, N>(challenge, key.blocks);

        let folded_witness = FoldedBlock(mle.fold_blocks(challenges));

        let [] = transcript.send_message(&folded_witness, &key.block_size());

        let proof = Proof {
            blocks,
            folded_witness,
            eor,
        };

        ProverOutput {
            instance: (),
            witness: (),
            proof,
        }
    }

    fn verify<S: Duplex<F32>>(
        key: &Self::VerifierKey,
        instance: OpenInstance<D, N>,
        proof: GuardedProof<Self::Proof>,
        transcript: &mut VerifierTranscript<F32, S>,
    ) -> Result<(), Self::Error> {
        let blocks = key.pcs.blocks;

        let OpenInstance {
            commit,
            point,
            eval,
        } = ExtensionOpening::verify(
            &key.eor,
            instance,
            proof.clone().map(|proof| proof.eor),
            transcript,
        )
        .unwrap();

        let (
            Blocks {
                block_commitments,
                block_partials,
            },
            [challenge],
        ) = transcript
            .receive_message(|proof| proof.blocks.clone(), &proof, &blocks)
            .unwrap();

        // Decommit outer commit
        if commit.0 != key.pcs.commit_commits(block_commitments.clone()) {
            return Err(());
        }

        // Split point
        let point = RingValuedMle::<D>::split_point_for(point, blocks);

        // Eval block coordinate
        let ring_eval = RingValuedMle::eval_on_blocks(&block_partials, &point);

        // Evaluate coefficient coordinate and compare with claim.
        if eval != RingValuedMle::eval_full(ring_eval, &point) {
            return Err(());
        }

        // Sample challenges to fold commitments
        let challenges = fold_challenges::<D, N>(challenge, blocks);

        let folded_commit = block_commitments
            .into_iter()
            .zip(&challenges)
            .fold(EncodedCommit::ZERO, |acc, (comm, chall)| {
                acc.hadd(comm.hmul(chall))
            });

        let folded_eval = block_partials
            .into_iter()
            .zip(challenges)
            .fold(CycloRing::ZERO, |acc, (eval, chall)| acc + eval * chall);

        // TODO: check norm bound when added.
        let (folded_block, []) = transcript
            .receive_message(|proof| proof.folded_witness.clone(), &proof, &blocks)
            .unwrap();

        // Decommit and evaluate folded commitment, then compare with folded eval.
        if key.pcs.inner_matrix.commit(&folded_block.0) != folded_commit.0 {
            return Err(());
        }

        let expected_evals = folded_block.recompose();
        let expected_evals = RingValuedMle::new_single_block(expected_evals);
        let expected_eval = expected_evals.eval_on_position(&point);
        assert_eq!(expected_eval.len(), 1);

        if folded_eval != expected_eval[0] {
            Ok(())
        } else {
            Err(())
        }
    }
}
