use crate::lattice::{
    ajtai::{TwoLayerCommit, TwoLayerDeCommit, TwoLayerPcs},
    arithmetic::{ExtensionField, F32},
};
use alloc::vec::Vec;
use common::power_of_two_vec::Pow2Vec;
use reduction::Relation;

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
