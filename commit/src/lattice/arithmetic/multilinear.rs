use crate::lattice::arithmetic::{CycloRing, ExtensionField, F32};
use alloc::vec::Vec;
use common::power_of_two_vec::Pow2Vec;

pub struct RingValuedMle<const D: usize> {
    mle: Pow2Vec<F32>,
    blocks: usize,
}

pub struct SplitPoint {
    pub cyclotomic_coeff: Vec<ExtensionField>,
    pub position: Vec<ExtensionField>,
    pub block: Vec<ExtensionField>,
}

impl<const D: usize> RingValuedMle<D> {
    pub fn new(mle: Pow2Vec<F32>, blocks: usize) -> Self {
        Self { mle, blocks }
    }

    pub fn new_single_block(mle: Pow2Vec<CycloRing<D>>) -> Self {
        let _ = mle;
        todo!()
    }

    pub fn split_point(&self, point: Vec<ExtensionField>) -> SplitPoint {
        let Self { mle, blocks } = self;
        let _ = (mle, blocks);
        let _ = point;
        todo!()
    }

    pub fn split_point_for(point: Vec<ExtensionField>, blocks: usize) -> SplitPoint {
        let _ = (point, blocks);
        todo!()
    }

    /// Evaluates on position, returning one partial evaluation per block.
    pub fn eval_on_position(&self, point: &SplitPoint) -> Vec<CycloRing<D>> {
        let _ = point;
        todo!()
    }

    /// From the evaluations of each block, evaluate the block coordinate.
    pub fn eval_on_blocks(partials: &[CycloRing<D>], point: &SplitPoint) -> CycloRing<D> {
        let _ = (partials, point);
        todo!()
    }

    /// After position and block have been evaluated, finish evaluating the coefficient
    /// coordinate and thus the entire MLE.
    pub fn eval_full(partial: CycloRing<D>, point: &SplitPoint) -> ExtensionField {
        let _ = (partial, point);
        todo!()
    }

    pub fn fold_blocks(self, challenges: Vec<CycloRing<D>>) -> Pow2Vec<CycloRing<D>> {
        assert_eq!(challenges.len(), self.blocks);
        let _ = challenges;
        todo!()
    }
}
