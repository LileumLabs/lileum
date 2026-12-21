use crate::lattice::arithmetic::decomposition::Digit;
use ark_ff::BigInteger;

// (2^16 - 2)^2 + 1
// const Q: u32 = (2u32.pow(16) - 2).pow(2) + 1;

// 2^32 - 99
// const Q: u32 = u32::MAX - 98;

// Q = 2^32 - R
// const R: u32 = u32::MAX - Q + 1;

#[allow(non_local_definitions)]
mod f32config {
    use ark_ff::{Fp64, MontBackend, MontConfig};

    #[derive(MontConfig)]
    #[modulus = "4294967197"]
    #[generator = "3"]
    pub struct F32Config;

    pub type F32Field = Fp64<MontBackend<F32Config, 1>>;
}

pub use f32config::F32Field as F32;

fn to_u32(x: F32) -> u32 {
    let mut x = x.0.to_bytes_le();
    x.truncate(4);
    u32::from_le_bytes(x.try_into().unwrap())
}

// #[allow(dead_code)]
// #[derive(Clone, Copy, Debug, Eq)]
// pub struct F32(u32);

// pub const ZERO: F32 = F32(0);
// pub const ONE: F32 = F32(1);
pub const DIGITS: usize = 16;

pub fn decompose(x: &F32) -> [Digit; 16] {
    let mut x = to_u32(*x);
    let mut digits = [Digit::Zero; 16];
    // TODO: not correct.
    for digit in digits.iter_mut() {
        *digit = match x % 4 {
            0 => Digit::MinusTwo,
            1 => Digit::MinusOne,
            2 => Digit::Zero,
            3 => Digit::PlusOne,
            _ => Digit::Zero,
        };
        x >>= 2;
    }
    digits
}

// pub fn compose(x: [Digit; 16]) -> Self {
//     let _ = x;
//     todo!()
// }

// pub fn compose_from_elements(x: [Self; 16]) -> Self {
//     let _ = x;
//     todo!()
// }

pub fn from_digit(digit: Digit) -> F32 {
    // TODO: not correct.
    let x: u8 = match digit {
        Digit::MinusTwo => 0,
        Digit::MinusOne => 1,
        Digit::Zero => 4,
        Digit::PlusOne => 3,
    };
    F32::from(x)
}
