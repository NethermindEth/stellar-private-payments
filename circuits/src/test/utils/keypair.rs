use ark_ff::Zero;
use zk_primitives::ProvingCurve;

use super::general::{poseidon2_hash2, poseidon2_hash3};

/// Derive a public key from a private key using Poseidon2 hash
///
/// Computes `publicKey = Poseidon2(privateKey, 0)` with domain separation value
/// 3. Please note the 0 is used as padding as Poseidon2 hash does not support
/// T=1 inputs.
///
/// # Arguments
///
/// * `private_key` - Private key scalar value
///
/// # Returns
///
/// Returns the derived public key as a scalar value.
pub fn derive_public_key<C: ProvingCurve>(private_key: C::Fr) -> C::Fr {
    poseidon2_hash2::<C>(private_key, C::Fr::zero(), Some(C::Fr::from(3))) // We use 3 as domain separation for Keypair
}

/// Generate a signature using Poseidon2 hash
///
/// Computes `signature = Poseidon2(privateKey, commitment, merklePath)` with
/// domain separation value 4.
///
/// # Arguments
///
/// * `private_key` - Private key scalar value
/// * `commitment` - Commitment scalar value
/// * `merkle_path` - Merkle path scalar value
///
/// # Returns
///
/// Returns the signature as a scalar value.
pub fn sign<C: ProvingCurve>(private_key: C::Fr, commitment: C::Fr, merkle_path: C::Fr) -> C::Fr {
    poseidon2_hash3::<C>(private_key, commitment, merkle_path, Some(C::Fr::from(4))) // We use 4 as domain separation for Signature
}
