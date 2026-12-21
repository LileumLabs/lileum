use crate::lattice::arithmetic::{F32, decomposition::Digit, p32};
use ark_ff::Field;
use core::ops::{Add, AddAssign, Mul, Sub};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CycloRing<const D: usize>([F32; D]);

impl<const D: usize> CycloRing<D> {
    pub const ZERO: Self = CycloRing([F32::ZERO; D]);

    pub fn from_digits(digits: [Digit; D]) -> Self {
        Self(digits.map(p32::from_digit))
    }

    pub fn as_field_elements(&self) -> &[F32; D] {
        &self.0
    }

    pub fn to_field_elements(self) -> [F32; D] {
        self.0
    }
}

impl<const D: usize> Add for CycloRing<D> {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        let a = self.0;
        let b = rhs.0;
        let mut c = [F32::ZERO; D];
        for i in 0..D {
            c[i] = a[i] + b[i];
        }
        Self(c)
    }
}

impl<const D: usize> Sub for CycloRing<D> {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        let a = self.0;
        let b = rhs.0;
        let mut c = [F32::ZERO; D];
        for i in 0..D {
            c[i] = a[i] - b[i];
        }
        Self(c)
    }
}

//TODO: Improve with CRT, Karatsuba, etc.
impl<const D: usize> Mul for CycloRing<D> {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self::Output {
        let a = self.0;
        let b = rhs.0;
        let mut c = [F32::ZERO; D];
        for i in 0..D {
            for j in 0..D {
                if i + j < D {
                    c[i + j] += a[i] * b[i]
                } else {
                    c[i + j - D] -= a[i] * b[i]
                }
            }
        }
        CycloRing(c)
    }
}

impl<const D: usize> AddAssign for CycloRing<D> {
    fn add_assign(&mut self, rhs: Self) {
        for i in 0..D {
            self.0[i] += rhs.0[i];
        }
    }
}
