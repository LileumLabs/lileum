use crate::lattice::arithmetic::{CycloRing, F32, decomposition::Digit};
use alloc::vec::Vec;
use common::power_of_two_vec::Pow2Vec;
use reduction::Relation;

#[allow(dead_code)]
pub struct AjtaiMatix<const D: usize, const N: usize>(Pow2Vec<[CycloRing<D>; N]>);

#[allow(dead_code)]
pub struct AjtaiCommitment<const D: usize, const N: usize>([CycloRing<D>; N]);

impl<const D: usize, const N: usize> AjtaiMatix<D, N> {
    #[allow(dead_code)]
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

#[allow(dead_code)]
pub struct DeCommit<const D: usize, const N: usize>;

impl<const D: usize, const N: usize> Relation for DeCommit<D, N> {
    type Structure = AjtaiMatix<D, N>;

    type Instance = AjtaiCommitment<D, N>;

    type Witness = Pow2Vec<CycloRing<D>>;

    fn check(
        _structure: &Self::Structure,
        _instance: &Self::Instance,
        _witness: &Self::Witness,
    ) -> bool {
        todo!()
    }
}

#[allow(dead_code)]
pub struct EncodedCommit<const D: usize, const N: usize>(AjtaiCommitment<D, N>);

impl<const D: usize, const N: usize> AjtaiMatix<D, N> {
    #[allow(dead_code)]
    pub fn commit_encoded(&self, vector: &Pow2Vec<F32>) -> EncodedCommit<D, N> {
        assert_eq!(vector.inner().len() % D, 0);
        assert_eq!(vector.inner().len() * F32::DIGITS, self.0.inner().len() * D);

        let mut v = Vec::new();
        for chunk in vector.inner().chunks_exact(D) {
            let digits: Vec<[Digit; F32::DIGITS]> = chunk.iter().map(|x| x.decompose()).collect();
            let digits: [[Digit; F32::DIGITS]; D] = digits.try_into().unwrap();
            for i in 0..F32::DIGITS {
                let elem = CycloRing::from_digits(digits.each_ref().map(|digits| digits[i]));
                v.push(elem);
            }
        }
        let v = Pow2Vec::new(v);

        EncodedCommit(self.commit(&v))
    }
}
