use crate::{
    Curve,
    edwards::{self, BabyJubJub, EdwardsParams, Jubjub},
};
use ark_ec::{
    pairing::Pairing,
    short_weierstrass::{Affine, SWCurveConfig},
};
use ark_ff::{BigInt, PrimeField};
use core::fmt::Debug;

mod sealed {
    pub trait Sealed {}
}

/// A point of `C`'s embedded twisted Edwards curve.
pub type EmbeddedPoint<C> = edwards::Point<<C as ProvingCurve>::Embedded>;

/// A [`Curve`] as types, for code generic over the proving curve.
///
/// Implemented only by this crate's zero-sized curve markers. Turn a runtime
/// [`Curve`] into one with [`with_curve!`](crate::with_curve).
pub trait ProvingCurve: sealed::Sealed + Copy + Debug + Send + Sync + 'static {
    const ID: Curve;

    /// Pairing engine Groth16 keys, proofs and points are defined over.
    type Engine: Pairing<ScalarField = Self::Fr, G1Affine = Affine<Self::G1>, G2Affine = Affine<Self::G2>>;

    /// Scalar field: circuit signals, hashes and public inputs. Its elements
    /// fit in 256 bits.
    type Fr: PrimeField<BigInt = BigInt<4>>;

    /// G1 curve model; its base field is the curve's base prime field.
    type G1: SWCurveConfig<BaseField: PrimeField>;

    /// G2 curve model, over an extension of the G1 base field.
    type G2: SWCurveConfig;

    /// Twisted Edwards curve over [`Self::Fr`] that in-circuit public-key
    /// encryption uses.
    type Embedded: EdwardsParams<Base = Self::Fr>;

    /// Poseidon2 permutation of width 2 over [`Self::Fr`].
    #[cfg(feature = "poseidon2")]
    fn poseidon2_t2(state: &[Self::Fr; 2]) -> [Self::Fr; 2];

    /// Poseidon2 permutation of width 3 over [`Self::Fr`].
    #[cfg(feature = "poseidon2")]
    fn poseidon2_t3(state: &[Self::Fr; 3]) -> [Self::Fr; 3];

    /// Poseidon2 permutation of width 4 over [`Self::Fr`].
    #[cfg(feature = "poseidon2")]
    fn poseidon2_t4(state: &[Self::Fr; 4]) -> [Self::Fr; 4];
}

/// BN254, the curve circom calls `bn128`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bn254;

impl sealed::Sealed for Bn254 {}

impl ProvingCurve for Bn254 {
    type Embedded = BabyJubJub;
    type Engine = ark_bn254::Bn254;
    type Fr = ark_bn254::Fr;
    type G1 = ark_bn254::g1::Config;
    type G2 = ark_bn254::g2::Config;

    const ID: Curve = Curve::Bn254;

    #[cfg(feature = "poseidon2")]
    fn poseidon2_t2(state: &[Self::Fr; 2]) -> [Self::Fr; 2] {
        taceo_poseidon2::bn254::t2::permutation(state)
    }

    #[cfg(feature = "poseidon2")]
    fn poseidon2_t3(state: &[Self::Fr; 3]) -> [Self::Fr; 3] {
        taceo_poseidon2::bn254::t3::permutation(state)
    }

    #[cfg(feature = "poseidon2")]
    fn poseidon2_t4(state: &[Self::Fr; 4]) -> [Self::Fr; 4] {
        taceo_poseidon2::bn254::t4::permutation(state)
    }
}

/// BLS12-381, the curve circom calls `bls12381`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bls12_381;

impl sealed::Sealed for Bls12_381 {}

impl ProvingCurve for Bls12_381 {
    type Embedded = Jubjub;
    type Engine = ark_bls12_381::Bls12_381;
    type Fr = ark_bls12_381::Fr;
    type G1 = ark_bls12_381::g1::Config;
    type G2 = ark_bls12_381::g2::Config;

    const ID: Curve = Curve::Bls12_381;

    #[cfg(feature = "poseidon2")]
    fn poseidon2_t2(state: &[Self::Fr; 2]) -> [Self::Fr; 2] {
        taceo_poseidon2::bls12_381::t2::permutation(state)
    }

    #[cfg(feature = "poseidon2")]
    fn poseidon2_t3(state: &[Self::Fr; 3]) -> [Self::Fr; 3] {
        taceo_poseidon2::bls12_381::t3::permutation(state)
    }

    #[cfg(feature = "poseidon2")]
    fn poseidon2_t4(state: &[Self::Fr; 4]) -> [Self::Fr; 4] {
        taceo_poseidon2::bls12_381::t4::permutation(state)
    }
}
