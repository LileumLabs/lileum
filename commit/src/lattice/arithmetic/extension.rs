use crate::lattice::arithmetic::F32;
use ark_ff::{Field, Fp2, Fp2Config, Fp4, Fp4Config, MontFp};
use core::ops::{Add, AddAssign, Mul, MulAssign, Sub, SubAssign};
use reduction::{Message, NoError};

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

impl Message<F32> for ExtensionField {
    type Params = ();

    type Error = NoError;

    fn len(_: &Self::Params) -> usize {
        ExtensionField::DEGREE
    }

    fn to_field_elements(&self, _: &Self::Params) -> Result<alloc::vec::Vec<F32>, Self::Error> {
        Ok(self.0.to_vec())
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

pub struct E2Config;

impl Fp2Config for E2Config {
    type Fp = F32;

    //TODO: check
    // B
    const NONRESIDUE: Self::Fp = MontFp!("3");

    //TODO: check
    // 1 , -1
    const FROBENIUS_COEFF_FP2_C1: &'static [Self::Fp] = &[MontFp!("1"), MontFp!("-1")];
}

pub type E2 = Fp2<E2Config>;

pub struct E4config;

impl Fp4Config for E4config {
    type Fp2Config = E2Config;

    // TODO: check
    // 0 , 1
    const NONRESIDUE: Fp2<Self::Fp2Config> = E2::new(MontFp!("0"), MontFp!("1"));

    //TODO:
    // 1, t, -1, -t
    // for t = B^(p-1)/4
    const FROBENIUS_COEFF_FP4_C1: &'static [<Self::Fp2Config as Fp2Config>::Fp] =
        &[MontFp!("1"), MontFp!("1"), MontFp!("1"), MontFp!("1")];
}

pub type E4 = Fp4<E4config>;

impl From<E4> for ExtensionField {
    fn from(value: E4) -> Self {
        let _ = value;
        todo!()
    }
}

impl From<ExtensionField> for E4 {
    fn from(val: ExtensionField) -> Self {
        let _ = val;
        todo!()
    }
}
