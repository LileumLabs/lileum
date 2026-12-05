use crate::lattice::arithmetic::F32;
use core::ops::{Add, AddAssign, Mul, MulAssign, Sub, SubAssign};

#[derive(Clone, Copy, Debug)]
pub struct ExtensionField([F32; 4]);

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
