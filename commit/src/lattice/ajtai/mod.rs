use crate::lattice::arithmetic::CycloRing;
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
