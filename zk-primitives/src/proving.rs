use crate::Curve;
use ark_ec::pairing::Pairing;
use ark_ff::PrimeField;
use core::fmt::Debug;

mod sealed {
    pub trait Sealed {}
}

/// A [`Curve`] as types, for code generic over the proving curve.
///
/// Implemented only by this crate's zero-sized curve markers. Turn a runtime
/// [`Curve`] into one with [`with_curve!`](crate::with_curve).
pub trait ProvingCurve: sealed::Sealed + Copy + Debug + Send + Sync + 'static {
    const ID: Curve;

    /// Pairing engine Groth16 keys, proofs and points are defined over.
    type Engine: Pairing<ScalarField = Self::Fr>;

    /// Scalar field: circuit signals, hashes and public inputs.
    type Fr: PrimeField;
}

/// BN254, the curve circom calls `bn128`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bn254;

impl sealed::Sealed for Bn254 {}

impl ProvingCurve for Bn254 {
    type Engine = ark_bn254::Bn254;
    type Fr = ark_bn254::Fr;

    const ID: Curve = Curve::Bn254;
}
