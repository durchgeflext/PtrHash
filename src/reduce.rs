//! Defines fast reduction strategies for mapping hash values into bounded
//! integer ranges, used to select shards, parts, buckets, and slots.

use mem_dbg::MemSize;

use crate::{
    hash::{self},
    util::mul_high,
};

pub trait Reduce: Copy + Sync + std::fmt::Debug {
    /// Reduce into the range [0, d).
    fn new(d: usize) -> Self;
    /// Reduce a (uniform random 32 bit) number into the range [0, d).
    fn reduce(self, h: u32) -> usize;
    /// Reduce a (uniform random 32 bit) number into the range [0, d),
    /// and also return a remainder that can be used for further reductions.
    fn reduce_with_remainder(self, _h: u32) -> (usize, u32) {
        unimplemented!();
    }
}

/// FastReduce32
/// Taken from https://lemire.me/blog/2016/06/27/a-fast-alternative-to-the-modulo-reduction/
/// NOTE: This only uses the lg(n) high-order bits of entropy from the hash.
#[derive(Copy, Clone, Debug, MemSize)]
#[mem_size(flat)]
#[cfg_attr(feature = "epserde", derive(epserde::prelude::Epserde))]
#[cfg_attr(feature = "epserde", epserde(deep_copy))]
pub struct FastReduce {
    d: u32,
}
impl Reduce for FastReduce {
    fn new(d: usize) -> Self {
        Self { d: d as u32 }
    }
    fn reduce(self, h: u32) -> usize {

        ((self.d as u64 * h as u64) >> 32) as usize
    }
    fn reduce_with_remainder(self, h: u32) -> (usize, u32) {
        let r = self.d as u64 * h as u64;
        ((r >> 32) as usize, r as u32)
    }
}

/// Multiply-Reduce 32
/// Multiply by mixing constant C and take the required number of bits.
/// Only works when the modulus is a power of 2.
#[derive(Copy, Clone, Debug, MemSize)]
#[mem_size(flat)]
#[cfg_attr(feature = "epserde", derive(epserde::prelude::Epserde))]
#[cfg_attr(feature = "epserde", epserde(deep_copy))]
#[allow(unused)]
pub struct MulReduce {
    mask: u32,
}
impl Reduce for MulReduce {
    fn new(d: usize) -> Self {
        assert!(d.is_power_of_two(), "{d} is not a power of 2");
        Self {
            mask: (d - 1) as u32,
        }
    }
    fn reduce(self, h: u32) -> usize {
        (((hash::C as u64 * h as u64) >> 32) as u32 & self.mask) as usize
    }
}
