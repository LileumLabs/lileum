use crate::lattice::arithmetic::{CycloRing, ExtensionField, F32, decomposition::Digit, p32};
use alloc::vec;
use ark_serialize::CanonicalSerialize;
use common::power_of_two_vec::Pow2Vec;
use reduction::{Message, NoError, Relation};
use vec::Vec;

mod argument;
pub mod ex;
mod ex_transcript;
mod oracles;

#[derive(Clone, Debug)]
pub struct AjtaiMatix<const D: usize, const N: usize>(Pow2Vec<[CycloRing<D>; N]>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AjtaiCommitment<const D: usize, const N: usize>([CycloRing<D>; N]);

impl<const D: usize, const N: usize> AjtaiMatix<D, N> {
    pub fn commit(&self, vector: &Pow2Vec<CycloRing<D>>) -> AjtaiCommitment<D, N> {
        assert_eq!(self.0.inner().len(), vector.inner().len());

        let commit = self.0.inner().iter().zip(vector.inner()).fold(
            [CycloRing::ZERO; N],
            |mut acc, (col, v)| {
                for (acc, cell) in acc.iter_mut().zip(col) {
                    *acc += *cell * *v;
                }
                acc
            },
        );

        AjtaiCommitment(commit)
    }
}

impl<const D: usize, const N: usize> Message<F32> for AjtaiCommitment<D, N> {
    type Params = ();

    type Error = NoError;

    fn len(_: &()) -> usize {
        D * N
    }

    fn to_field_elements(&self, _: &()) -> Result<Vec<F32>, Self::Error> {
        Ok(self
            .0
            .into_iter()
            .flat_map(|x| x.to_field_elements())
            .collect())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodedCommit<const D: usize, const N: usize>(AjtaiCommitment<D, N>);

impl<const D: usize, const N: usize> EncodedCommit<D, N> {
    const ZERO: Self = EncodedCommit(AjtaiCommitment([CycloRing::ZERO; N]));
    pub fn to_elements(self) -> Vec<F32> {
        self.0
            .0
            .into_iter()
            .flat_map(|e| e.to_field_elements().into_iter())
            .collect()
    }

    /// Homomorphic commitment add.
    pub(crate) fn hadd(&self, _other: Self) -> Self {
        todo!()
    }

    /// Homomorphic commitment mul.
    pub(crate) fn hmul(self, _scalar: &CycloRing<D>) -> Self {
        todo!()
    }
}

impl<const D: usize, const N: usize> Message<F32> for EncodedCommit<D, N> {
    type Params = ();

    type Error = NoError;

    fn len(params: &Self::Params) -> usize {
        AjtaiCommitment::<D, N>::len(params)
    }

    fn to_field_elements(&self, params: &Self::Params) -> Result<Vec<F32>, Self::Error> {
        self.0.to_field_elements(params)
    }
}

impl<const D: usize, const N: usize> AjtaiMatix<D, N> {
    pub fn commit_encoded(&self, vector: &Pow2Vec<F32>) -> EncodedCommit<D, N> {
        assert_eq!(vector.inner().len() % D, 0);
        assert_eq!(vector.inner().len() * p32::DIGITS, self.0.inner().len() * D);

        let mut v = Vec::new();
        for chunk in vector.inner().as_chunks::<D>().0 {
            let digits: Vec<[Digit; p32::DIGITS]> = chunk.iter().map(p32::decompose).collect();
            let digits: [[Digit; p32::DIGITS]; D] = digits.try_into().unwrap();
            for i in 0..p32::DIGITS {
                let elem = CycloRing::from_digits(digits.each_ref().map(|digits| digits[i]));
                v.push(elem);
            }
        }
        let v = Pow2Vec::new(v);

        EncodedCommit(self.commit(&v))
    }
}

pub struct DeCommit<const D: usize, const N: usize>;

impl<const D: usize, const N: usize> Relation for DeCommit<D, N> {
    type Structure = AjtaiMatix<D, N>;

    type Instance = EncodedCommit<D, N>;

    type Witness = Pow2Vec<F32>;

    fn check(
        structure: &Self::Structure,
        instance: &Self::Instance,
        witness: &Self::Witness,
    ) -> bool {
        if witness.inner().len() % D != 0 {
            return false;
        }
        if witness.inner().len() * p32::DIGITS != structure.0.inner().len() * D {
            return false;
        }

        let commit = structure.commit_encoded(witness);
        &commit == instance
    }
}

#[derive(Clone, Debug)]
pub struct TwoLayerPcs<const D: usize, const N: usize> {
    blocks: usize,
    inner_matrix: AjtaiMatix<D, N>,
    outer_matrix: AjtaiMatix<D, N>,
}

impl<const D: usize, const N: usize> CanonicalSerialize for TwoLayerPcs<D, N> {
    fn serialize_with_mode<W: ark_serialize::Write>(
        &self,
        _writer: W,
        _compress: ark_serialize::Compress,
    ) -> Result<(), ark_serialize::SerializationError> {
        todo!()
    }

    fn serialized_size(&self, _compress: ark_serialize::Compress) -> usize {
        todo!()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TwoLayerCommit<const D: usize, const N: usize>(EncodedCommit<D, N>);

impl<const D: usize, const N: usize> Message<F32> for TwoLayerCommit<D, N> {
    type Params = ();

    type Error = NoError;

    fn len(params: &Self::Params) -> usize {
        EncodedCommit::<D, N>::len(params)
    }

    fn to_field_elements(&self, params: &Self::Params) -> Result<Vec<F32>, Self::Error> {
        self.0.to_field_elements(params)
    }
}

impl<const D: usize, const N: usize> TwoLayerPcs<D, N> {
    /// Block size in number of ring elements.
    pub fn block_size(&self) -> usize {
        self.inner_matrix.0.inner().len()
    }

    pub fn commit_rec(&self, blocks: usize, vector: Pow2Vec<F32>) -> Vec<EncodedCommit<D, N>> {
        assert!(blocks.is_power_of_two());
        if blocks == 1 {
            vec![self.inner_matrix.commit_encoded(&vector)]
        } else {
            let (l, r) = vector.split();
            let [l, r] = [l, r].map(|v| self.commit_rec(blocks / 2, v));
            l.into_iter().chain(r).collect()
        }
    }

    pub(crate) fn commit_commits(&self, commits: Vec<EncodedCommit<D, N>>) -> EncodedCommit<D, N> {
        let outer_witness: Vec<F32> = commits
            .into_iter()
            .flat_map(|commit| commit.to_elements().into_iter())
            .collect();
        let outer_vector = Pow2Vec::new(outer_witness);
        self.outer_matrix.commit_encoded(&outer_vector)
    }

    pub fn commit(&self, vector: &Pow2Vec<F32>) -> TwoLayerCommit<D, N>
    where
        F32: Clone,
    {
        let Self {
            blocks,
            inner_matrix,
            ..
        } = self;
        assert_eq!(vector.inner().len() * 16, inner_matrix.0.inner().len() * D);
        let block_commits = self.commit_rec(*blocks, vector.clone());

        let outer_commit = self.commit_commits(block_commits);
        TwoLayerCommit(outer_commit)
    }
}

pub struct TwoLayerDeCommit<const D: usize, const N: usize>;

impl<const D: usize, const N: usize> Relation for TwoLayerDeCommit<D, N> {
    type Structure = TwoLayerPcs<D, N>;

    type Instance = TwoLayerCommit<D, N>;

    type Witness = Pow2Vec<F32>;

    fn check(
        structure: &Self::Structure,
        instance: &Self::Instance,
        witness: &Self::Witness,
    ) -> bool {
        if witness.inner().len() * 16 != structure.inner_matrix.0.inner().len() * D {
            return false;
        }

        let commit = structure.commit(witness);

        &commit == instance
    }
}

pub struct OpenInstance<const D: usize, const N: usize> {
    commit: TwoLayerCommit<D, N>,
    point: Vec<ExtensionField>,
    eval: ExtensionField,
}
