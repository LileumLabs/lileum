use crate::lattice::{
    ajtai::{TwoLayerCommit, TwoLayerDeCommit, TwoLayerPcs},
    arithmetic::{ExtensionField, F32},
};
use alloc::vec::Vec;
use common::power_of_two_vec::Pow2Vec;
use reduction::Relation;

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
