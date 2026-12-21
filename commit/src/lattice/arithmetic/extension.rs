use crate::lattice::arithmetic::F32;
use ark_ff::Field;
use core::ops::{Add, AddAssign, Mul, MulAssign, Sub, SubAssign};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtensionField([F32; 4]);

impl ExtensionField {
    pub const ZERO: Self = ExtensionField([F32::ZERO; 4]);
    pub const ONE: Self = ExtensionField([F32::ONE, F32::ZERO, F32::ZERO, F32::ZERO]);
    /// Extension degree
    pub const DEGREE: usize = 4;

    pub fn as_elements(&self) -> &[F32; 4] {
        &self.0
    }
}

impl AddAssign for ExtensionField {
    fn add_assign(&mut self, rhs: Self) {
        for (a, b) in self.0.iter_mut().zip(rhs.0) {
            *a += b;
        }
    }
}

impl SubAssign for ExtensionField {
    fn sub_assign(&mut self, rhs: Self) {
        for (a, b) in self.0.iter_mut().zip(rhs.0) {
            *a -= b;
        }
    }
}

impl MulAssign for ExtensionField {
    fn mul_assign(&mut self, _rhs: Self) {
        todo!()
    }
}

impl Add for ExtensionField {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        let mut a = self;
        a += rhs;
        a
    }
}

impl Sub for ExtensionField {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        let mut a = self;
        a -= rhs;
        a
    }
}

impl Mul for ExtensionField {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self::Output {
        let mut a = self;
        a *= rhs;
        a
    }
}

impl Add<&Self> for ExtensionField {
    type Output = Self;

    fn add(self, rhs: &Self) -> Self::Output {
        self + *rhs
    }
}

impl Sub<&Self> for ExtensionField {
    type Output = Self;

    fn sub(self, rhs: &Self) -> Self::Output {
        self - *rhs
    }
}

impl Mul<&Self> for ExtensionField {
    type Output = Self;

    fn mul(self, rhs: &Self) -> Self::Output {
        self * *rhs
    }
}

impl Add<F32> for ExtensionField {
    type Output = Self;

    fn add(self, rhs: F32) -> Self::Output {
        let mut a = self;
        a.0[0] += rhs;
        a
    }
}

impl Mul<F32> for ExtensionField {
    type Output = Self;

    fn mul(self, rhs: F32) -> Self::Output {
        let b = ExtensionField([rhs, F32::ZERO, F32::ZERO, F32::ZERO]);
        self * b
    }
}
