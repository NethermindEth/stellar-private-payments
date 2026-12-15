//! Global View Key (GVK) mode and ciphertext types.
//!
//! Same style as `pool_core::policy`: a small discrete mode plus pure
//! validation functions. Unlike `PolicyFlags`, view-only and traceable are
//! mutually exclusive: a pool that wants GVK off is deployed from
//! `contracts/pool`.

use contract_types::Curve;
use core::ops::{Add, Mul};
use soroban_sdk::{Env, U256, contracttype, crypto::bn254::Bn254Fr};

/// A curve's scalar field, as the host computes in it, with the twisted Edwards
/// curve `a·x² + y² = 1 + d·x²·y²` embedded in it.
pub(crate) trait EmbeddingField:
    From<U256> + Add<Output = Self> + Mul<Output = Self> + Clone + PartialEq
{
    /// The coefficients `a` and `d`.
    fn coefficients(env: &Env) -> (Self, Self);
}

/// Baby JubJub.
impl EmbeddingField for Bn254Fr {
    fn coefficients(env: &Env) -> (Self, Self) {
        (
            U256::from_u32(env, 168_700).into(),
            U256::from_u32(env, 168_696).into(),
        )
    }
}

/// Only output notes are encrypted under the admin view key.
pub const VIEW_ONLY: u32 = 1;
/// Both input and output notes are encrypted under the admin view key.
pub const TRACEABLE: u32 = 2;

/// Whether `mode` is one of the two supported GVK modes.
pub fn is_valid(mode: u32) -> bool {
    mode == VIEW_ONLY || mode == TRACEABLE
}

/// Whether `mode` requires input notes to be encrypted (traceable only).
pub fn requires_input_encryption(mode: u32) -> bool {
    mode == TRACEABLE
}

/// Affine coordinates of a point on the twisted Edwards curve embedded in the
/// pool's curve: Baby JubJub on BN254.
///
/// The type itself carries no guarantee: ciphertext `R` points are circuit
/// outputs and are stored as received, while the admin view key is checked
/// once at construction.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdwardsPoint {
    pub x: U256,
    pub y: U256,
}

impl EdwardsPoint {
    /// Whether the point satisfies the equation of the curve embedded in
    /// `curve`.
    ///
    /// Coordinates must already be below the field modulus: the host's field
    /// types reduce larger values silently.
    pub fn is_on_curve(&self, curve: Curve) -> bool {
        match curve {
            Curve::Bn254 => self.is_on_curve_in::<Bn254Fr>(),
        }
    }

    /// Whether `8·P` is the identity, for a point on the curve embedded in
    /// `curve`.
    ///
    /// These are the eight points with `x = 0` (orders 1 and 2), `y = 0`
    /// (order 4) or `y² = a·x²` (order 8: their double has `y = 0`).
    pub fn has_small_order(&self, curve: Curve) -> bool {
        let zero = U256::from_u32(self.x.env(), 0);
        if self.x == zero || self.y == zero {
            return true;
        }
        match curve {
            Curve::Bn254 => self.has_order_eight_in::<Bn254Fr>(),
        }
    }

    #[allow(clippy::arithmetic_side_effects)] // modular arithmetic in the host
    fn is_on_curve_in<F: EmbeddingField>(&self) -> bool {
        let env = self.x.env();
        let (a, d) = F::coefficients(env);
        let x = F::from(self.x.clone());
        let y = F::from(self.y.clone());
        let x2 = x.clone() * x;
        let y2 = y.clone() * y;
        let one = F::from(U256::from_u32(env, 1));
        a * x2.clone() + y2.clone() == one + d * x2 * y2
    }

    #[allow(clippy::arithmetic_side_effects)] // modular arithmetic in the host
    fn has_order_eight_in<F: EmbeddingField>(&self) -> bool {
        let (a, _) = F::coefficients(self.x.env());
        let x = F::from(self.x.clone());
        let y = F::from(self.y.clone());
        y.clone() * y == a * (x.clone() * x)
    }
}

/// A single note's Global View Key ciphertext: ephemeral key `R` and the
/// three masked field elements. Field names mirror
/// `stellar_private_payments::types::GlobalViewKeyCiphertext` (no code sharing
/// is possible since this crate is `#![no_std]`).
#[contracttype]
#[derive(Clone)]
pub struct GvkCiphertext {
    pub r: EdwardsPoint,
    pub c1: U256,
    pub c2: U256,
    pub c3: U256,
}

#[cfg(test)]
mod test {
    use super::{TRACEABLE, VIEW_ONLY, is_valid, requires_input_encryption};

    #[test]
    fn view_only_and_traceable_are_valid() {
        assert!(is_valid(VIEW_ONLY));
        assert!(is_valid(TRACEABLE));
    }

    #[test]
    fn anything_else_is_invalid() {
        assert!(!is_valid(0));
        assert!(!is_valid(3));
        assert!(!is_valid(u32::MAX));
    }

    #[test]
    fn only_traceable_requires_input_encryption() {
        assert!(!requires_input_encryption(VIEW_ONLY));
        assert!(requires_input_encryption(TRACEABLE));
    }
}
