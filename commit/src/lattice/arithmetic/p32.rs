use crate::lattice::arithmetic::decomposition::Digit;
use core::ops::{Add, AddAssign, Mul, Sub, SubAssign};

// (2^16 - 2)^2 + 1
const Q: u32 = (2u32.pow(16) - 2).pow(2) + 1;

// Q = 2^32 - R
const R: u32 = u32::MAX - Q + 1;

#[allow(non_local_definitions)]
mod f32config {
    use ark_ff::{Fp64, MontBackend, MontConfig};

    #[derive(MontConfig)]
    #[modulus = "4294705157"]
    #[generator = "3"]
    pub struct F32Config;

    pub type F32Field = Fp64<MontBackend<F32Config, 1>>;
}

pub use f32config::F32Field;

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq)]
pub struct F32(u32);

impl From<F32> for F32Field {
    fn from(value: F32) -> Self {
        let _ = value;
        todo!()
    }
}

impl From<F32Field> for F32 {
    fn from(value: F32Field) -> Self {
        let _ = value;
        todo!()
    }
}

impl PartialEq for F32 {
    fn eq(&self, other: &Self) -> bool {
        let a = self.0 % Q;
        let b = other.0 % Q;
        a == b
    }
}

impl F32 {
    pub const ZERO: F32 = F32(0);
    pub const ONE: F32 = F32(1);
    pub const DIGITS: usize = 16;

    pub fn decompose(&self) -> [Digit; 16] {
        let mut x = self.0;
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

    pub fn compose(x: [Digit; 16]) -> Self {
        let _ = x;
        todo!()
    }

    pub fn compose_from_elements(x: [Self; 16]) -> Self {
        let _ = x;
        todo!()
    }

    pub fn from_digit(digit: Digit) -> Self {
        // TODO: not correct.
        let x = match digit {
            Digit::MinusTwo => 0,
            Digit::MinusOne => 1,
            Digit::Zero => 4,
            Digit::PlusOne => 3,
        };
        F32(x)
    }
}

impl Add for F32 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        let (c, carry) = self.0.overflowing_add(rhs.0);
        //NOTE: not necessarily constant time.
        if carry { F32(c + R) } else { F32(c) }
    }
}

impl Sub for F32 {
    type Output = Self;

    fn sub(self, _rhs: Self) -> Self::Output {
        todo!()
    }
}

impl Mul for F32 {
    type Output = Self;

    fn mul(self, _rhs: Self) -> Self::Output {
        todo!()
    }
}

impl AddAssign for F32 {
    fn add_assign(&mut self, _rhs: Self) {
        todo!()
    }
}

impl SubAssign for F32 {
    fn sub_assign(&mut self, _rhs: Self) {
        todo!()
    }
}

impl Add<&Self> for F32 {
    type Output = Self;

    fn add(self, _rhs: &Self) -> Self::Output {
        todo!()
    }
}

impl Sub<&Self> for F32 {
    type Output = Self;

    fn sub(self, _rhs: &Self) -> Self::Output {
        todo!()
    }
}

impl Mul<&Self> for F32 {
    type Output = Self;

    fn mul(self, _rhs: &Self) -> Self::Output {
        todo!()
    }
}
