use crate::lattice::arithmetic::F32;
use core::ops::{Add, Mul, Sub};

pub struct CycloRing<const N: usize>([F32; N]);

impl<const N: usize> Add for CycloRing<N> {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        let a = self.0;
        let b = rhs.0;
        let mut c = [F32::ZERO; N];
        for i in 0..N {
            c[i] = a[i] + b[i];
        }
        Self(c)
    }
}

impl<const N: usize> Sub for CycloRing<N> {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        let a = self.0;
        let b = rhs.0;
        let mut c = [F32::ZERO; N];
        for i in 0..N {
            c[i] = a[i] - b[i];
        }
        Self(c)
    }
}

//TODO: Improve with CRT, Karatsuba, etc.
impl<const N: usize> Mul for CycloRing<N> {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self::Output {
        let a = self.0;
        let b = rhs.0;
        let mut c = [F32::ZERO; N];
        for i in 0..N {
            for j in 0..N {
                if i + j < N {
                    c[i + j] += a[i] * b[i]
                } else {
                    c[i + j - N] -= a[i] * b[i]
                }
            }
        }
        CycloRing(c)
    }
}
