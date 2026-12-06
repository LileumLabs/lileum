use core::ops::{Add, AddAssign, Mul, Sub, SubAssign};

use crate::lattice::arithmetic::decomposition::Digit;

// (2^16 - 2)^2 + 1
const Q: u32 = (2u32.pow(16) - 2).pow(2) + 1;

// Q = 2^32 - R
const R: u32 = u32::MAX - Q + 1;

#[derive(Clone, Copy, Debug, Eq)]
pub struct F32(u32);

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
