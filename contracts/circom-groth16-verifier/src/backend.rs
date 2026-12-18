//! The host's pairing operations, one implementation per curve.

use contract_types::Curve;
use core::ops::Neg;
use soroban_sdk::{
    Bytes, BytesN, Env, IntoVal, TryFromVal, U256, Val, Vec,
    crypto::{bls12_381, bn254},
};

pub trait PairingBackend {
    const CURVE: Curve;

    type G1: Clone + Neg<Output = Self::G1> + IntoVal<Env, Val> + TryFromVal<Env, Val>;
    type G2: Clone + IntoVal<Env, Val> + TryFromVal<Env, Val>;
    type Fr: IntoVal<Env, Val> + TryFromVal<Env, Val>;
    /// Uncompressed encoding of a G1 point.
    type G1Bytes: for<'a> TryFrom<&'a Bytes>;
    /// Uncompressed encoding of a G2 point.
    type G2Bytes: for<'a> TryFrom<&'a Bytes>;

    fn g1(bytes: Self::G1Bytes) -> Self::G1;
    fn g2(bytes: Self::G2Bytes) -> Self::G2;
    /// Reduces `value` modulo the scalar field order.
    fn fr(value: U256) -> Self::Fr;
    fn g1_add(env: &Env, p: &Self::G1, q: &Self::G1) -> Self::G1;
    fn g1_msm(env: &Env, points: Vec<Self::G1>, scalars: Vec<Self::Fr>) -> Self::G1;
    fn pairing_check(env: &Env, g1: Vec<Self::G1>, g2: Vec<Self::G2>) -> bool;
}

#[allow(dead_code)] // only the embedded key's backend is used outside tests
pub struct Bn254;

impl PairingBackend for Bn254 {
    type Fr = bn254::Bn254Fr;
    type G1 = bn254::Bn254G1Affine;
    type G1Bytes = BytesN<{ bn254::BN254_G1_SERIALIZED_SIZE }>;
    type G2 = bn254::Bn254G2Affine;
    type G2Bytes = BytesN<{ bn254::BN254_G2_SERIALIZED_SIZE }>;

    const CURVE: Curve = Curve::Bn254;

    fn g1(bytes: Self::G1Bytes) -> Self::G1 {
        Self::G1::from_bytes(bytes)
    }

    fn g2(bytes: Self::G2Bytes) -> Self::G2 {
        Self::G2::from_bytes(bytes)
    }

    fn fr(value: U256) -> Self::Fr {
        Self::Fr::from_u256(value)
    }

    fn g1_add(env: &Env, p: &Self::G1, q: &Self::G1) -> Self::G1 {
        env.crypto().bn254().g1_add(p, q)
    }

    fn g1_msm(env: &Env, points: Vec<Self::G1>, scalars: Vec<Self::Fr>) -> Self::G1 {
        env.crypto().bn254().g1_msm(points, scalars)
    }

    fn pairing_check(env: &Env, g1: Vec<Self::G1>, g2: Vec<Self::G2>) -> bool {
        env.crypto().bn254().pairing_check(g1, g2)
    }
}

#[allow(dead_code)] // only the embedded key's backend is used outside tests
pub struct Bls12_381;

impl PairingBackend for Bls12_381 {
    type Fr = bls12_381::Bls12381Fr;
    type G1 = bls12_381::Bls12381G1Affine;
    type G1Bytes = BytesN<{ bls12_381::G1_SERIALIZED_SIZE }>;
    type G2 = bls12_381::Bls12381G2Affine;
    type G2Bytes = BytesN<{ bls12_381::G2_SERIALIZED_SIZE }>;

    const CURVE: Curve = Curve::Bls12_381;

    fn g1(bytes: Self::G1Bytes) -> Self::G1 {
        Self::G1::from_bytes(bytes)
    }

    fn g2(bytes: Self::G2Bytes) -> Self::G2 {
        Self::G2::from_bytes(bytes)
    }

    fn fr(value: U256) -> Self::Fr {
        Self::Fr::from_u256(value)
    }

    fn g1_add(env: &Env, p: &Self::G1, q: &Self::G1) -> Self::G1 {
        env.crypto().bls12_381().g1_add(p, q)
    }

    fn g1_msm(env: &Env, points: Vec<Self::G1>, scalars: Vec<Self::Fr>) -> Self::G1 {
        env.crypto().bls12_381().g1_msm(points, scalars)
    }

    fn pairing_check(env: &Env, g1: Vec<Self::G1>, g2: Vec<Self::G2>) -> bool {
        env.crypto().bls12_381().pairing_check(g1, g2)
    }
}
