use alloc::vec::Vec;
use ark_ff::Field;
use reduction::VerifierTranscript;
use sponge::sponge::Duplex;

use crate::lattice::arithmetic::{E4, F32};

pub struct ExDuplex<S: Duplex<F32>>(S);

impl<S: Duplex<F32>> Duplex<E4> for ExDuplex<S> {
    type Initializer = S::Initializer;

    fn from_builder(builder: sponge::sponge::SpongeBuilder) -> Self::Initializer {
        S::from_builder(builder)
    }

    fn instantiate(init: &Self::Initializer) -> Self {
        ExDuplex(S::instantiate(init))
    }

    fn absorb(&mut self, elem: E4) -> Result<(), sponge::error::Error> {
        for elem in elem.to_base_prime_field_elements() {
            self.0.absorb(elem)?
        }
        Ok(())
    }

    fn squeeze(&mut self) -> Result<E4, sponge::error::Error> {
        let mut elems = Vec::new();
        for _ in 0..E4::extension_degree() {
            elems.push(self.0.squeeze()?);
        }
        Ok(E4::from_base_prime_field_elems(&elems).unwrap())
    }

    fn finish(self) -> Result<(), sponge::error::Error> {
        self.0.finish()
    }
}

// This will have to be implemented in the trascript crate
pub fn ex_verifier_transcript<S: Duplex<F32>>() -> VerifierTranscript<E4, ExDuplex<S>> {
    todo!()
}
