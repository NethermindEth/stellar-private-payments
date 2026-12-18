//! Global View Key (GVK) mode and ciphertext types.
//!
//! Same style as `pool_core::policy`: a small discrete mode plus pure
//! validation functions. Unlike `PolicyFlags`, view-only and traceable are
//! mutually exclusive: a pool that wants GVK off is deployed from
//! `contracts/pool`.

use contract_types::Curve;
use core::ops::{Add, Mul};
use soroban_sdk::{
    Bytes, Env, U256, contracttype,
    crypto::{bls12_381::Bls12381Fr, bn254::Bn254Fr},
};
use soroban_utils::constants::zk_curve;

/// A curve's scalar field as the host computes in it.
trait HostField: From<U256> + Add<Output = Self> + Mul<Output = Self> + Clone + PartialEq {}

impl<F: From<U256> + Add<Output = F> + Mul<Output = F> + Clone + PartialEq> HostField for F {}

/// Coefficients `a` and `d` of the twisted Edwards curve
/// `a·x² + y² = 1 + d·x²·y²` embedded in `curve`'s scalar field.
fn coefficients(env: &Env, curve: Curve) -> (U256, U256) {
    let (a, d) = zk_curve(curve).embedded_coefficients_be();
    let u256 = |be: [u8; 32]| U256::from_be_bytes(env, &Bytes::from_array(env, &be));
    (u256(a), u256(d))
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
/// pool's curve: Baby JubJub on BN254, Jubjub on BLS12-381.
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
        let (a, d) = coefficients(self.x.env(), curve);
        match curve {
            Curve::Bn254 => self.is_on_curve_in::<Bn254Fr>(a, d),
            Curve::Bls12_381 => self.is_on_curve_in::<Bls12381Fr>(a, d),
        }
    }

    /// Whether `8·P` is the identity, for a point on the curve embedded in
    /// `curve`.
    ///
    /// These are the eight points with `x = 0` (orders 1 and 2), `y = 0`
    /// (order 4) or `y² = a·x²` (order 8: their double has `y = 0`).
    pub fn has_small_order(&self, curve: Curve) -> bool {
        let env = self.x.env();
        let zero = U256::from_u32(env, 0);
        if self.x == zero || self.y == zero {
            return true;
        }
        let (a, _) = coefficients(env, curve);
        match curve {
            Curve::Bn254 => self.has_order_eight_in::<Bn254Fr>(a),
            Curve::Bls12_381 => self.has_order_eight_in::<Bls12381Fr>(a),
        }
    }

    #[allow(clippy::arithmetic_side_effects)] // modular arithmetic in the host
    fn is_on_curve_in<F: HostField>(&self, a: U256, d: U256) -> bool {
        let x = F::from(self.x.clone());
        let y = F::from(self.y.clone());
        let x2 = x.clone() * x;
        let y2 = y.clone() * y;
        let one = F::from(U256::from_u32(self.x.env(), 1));
        F::from(a) * x2.clone() + y2.clone() == one + F::from(d) * x2 * y2
    }

    #[allow(clippy::arithmetic_side_effects)] // modular arithmetic in the host
    fn has_order_eight_in<F: HostField>(&self, a: U256) -> bool {
        let x = F::from(self.x.clone());
        let y = F::from(self.y.clone());
        y.clone() * y == F::from(a) * (x.clone() * x)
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
