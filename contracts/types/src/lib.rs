#![no_std]

use soroban_sdk::{Bytes, BytesN, Vec, contracterror, contracttype};

/// Pairing-friendly curve a deployment proves over. Mirrors
/// `zk_primitives::Curve`.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Curve {
    Bn254,
    Bls12_381,
}

/// Errors that can occur during Groth16 proof verification.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Groth16Error {
    /// The pairing product did not equal identity.
    InvalidProof = 0,
    /// The public inputs length does not match the verification key.
    MalformedPublicInputs = 1,
    /// The proof bytes are malformed.
    MalformedProof = 2,
}

/// Groth16 verification key for BN254 curve (byte-oriented).
/// All G2 points use Soroban's c1||c0 (imaginary||real) ordering.
#[contracttype]
#[derive(Clone)]
pub struct VerificationKeyBytes {
    /// Alpha G1 point
    pub alpha: BytesN<64>,
    /// Beta G2 point
    pub beta: BytesN<128>,
    /// Gamma G2 point
    pub gamma: BytesN<128>,
    /// Delta G2 point
    pub delta: BytesN<128>,
    /// IC (public input commitments)
    pub ic: Vec<BytesN<64>>,
}

/// Groth16 proof composed of points A, B, and C, each in Soroban's
/// uncompressed encoding for the verifier's curve. G2 point B uses Soroban's
/// c1||c0 (imaginary||real) ordering.
#[derive(Clone)]
#[contracttype]
pub struct Groth16Proof {
    /// Point A (G1)
    pub a: Bytes,
    /// Point B (G2)
    pub b: Bytes,
    /// Point C (G1)
    pub c: Bytes,
}
