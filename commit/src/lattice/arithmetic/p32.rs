use core::ops::{Add, Mul, Sub};

// (2^16 - 2)^2 + 1
const Q: u32 = (2u32.pow(16) - 2).pow(2) + 1;

// Q = 2^32 - R
const R: u32 = u32::MAX - Q + 1;

#[derive(Clone, Copy, Debug)]
pub struct F32(u32);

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
