//! Cryptographic utilities for input preparation
//!
//! Provides Poseidon2 hashing and key derivation functions matching
//! the Circom circuit implementations.
use crate::{
    types::{Curve, Field as AppField, NotePublicKey},
    zk::serialization::{bytes_to_scalar, scalar_to_bytes, scalar_to_field},
};
use anyhow::{Result, anyhow};
use core::ops::Add;
use std::vec::Vec;
use zk_primitives::{ProvingCurve, with_curve};

/// Poseidon2 hash with 2 inputs and optional domain separation (t=3, r=2, c=1)
///
/// This is the core hash function used throughout the crate for merkle trees
/// and other cryptographic operations.
pub(crate) fn poseidon2_hash2_internal<C: ProvingCurve>(
    a: C::Fr,
    b: C::Fr,
    domain: Option<C::Fr>,
) -> C::Fr {
    let perm = C::poseidon2_t3(&[a, b, domain.unwrap_or_else(|| C::Fr::from(0u64))]);
    perm[0]
}

/// Poseidon2 hash with 3 inputs and optional domain separation
///
/// Used for leaf hashing in sparse merkle trees and commitment generation.
pub(crate) fn poseidon2_hash3_internal<C: ProvingCurve>(
    a: C::Fr,
    b: C::Fr,
    c: C::Fr,
    domain: Option<C::Fr>,
) -> C::Fr {
    let perm = C::poseidon2_t4(&[a, b, c, domain.unwrap_or_else(|| C::Fr::from(0u64))]);
    perm[0]
}

/// Poseidon2 compression (2 inputs, no domain separation)
///
/// Used for internal nodes in merkle trees.
pub(crate) fn poseidon2_compression<C: ProvingCurve>(left: C::Fr, right: C::Fr) -> C::Fr {
    let perm = C::poseidon2_t2(&[left, right]);
    // Feed-forward: add inputs back to permutation output
    perm[0].add(left)
}

/// Poseidon2 hash with 2 inputs and domain separation
///
/// Matches the Circom Poseidon2(2) template
pub fn poseidon2_hash2(
    curve: Curve,
    input0: &[u8],
    input1: &[u8],
    domain_separation: u8,
) -> Result<Vec<u8>> {
    with_curve!(curve, C => {
        let a = bytes_to_scalar(input0)?;
        let b = bytes_to_scalar(input1)?;
        let result = poseidon2_hash2_internal::<C>(a, b, Some(domain_separation.into()));
        Ok(scalar_to_bytes(&result))
    })
}

/// Derive public key from private key
///
/// publicKey = Poseidon2(privateKey, 0, domain=0x03)
pub fn derive_public_key(curve: Curve, private_key: &[u8]) -> Result<Vec<u8>> {
    with_curve!(curve, C => {
        let sk = bytes_to_scalar(private_key)?;
        let pk = derive_public_key_internal::<C>(sk);
        Ok(scalar_to_bytes(&pk))
    })
}

/// Compute commitment: hash(amount, publicKey, blinding)
///
/// Uses domain separation 0x01 for leaf commitments
pub fn compute_commitment(
    curve: Curve,
    amount: &[u8],
    public_key: &[u8],
    blinding: &[u8],
) -> Result<Vec<u8>> {
    with_curve!(curve, C => {
        let amt = bytes_to_scalar(amount)?;
        let pk = bytes_to_scalar(public_key)?;
        let blind = bytes_to_scalar(blinding)?;

        Ok(scalar_to_bytes(&commitment::<C>(amt, pk, blind)))
    })
}

/// Compute signature: hash(privateKey, commitment, merklePath)
pub fn compute_signature(
    curve: Curve,
    private_key: &[u8],
    commitment: &[u8],
    merkle_path: &[u8],
) -> Result<Vec<u8>> {
    with_curve!(curve, C => {
        let sk = bytes_to_scalar(private_key)?;
        let comm = bytes_to_scalar(commitment)?;
        let path = bytes_to_scalar(merkle_path)?;

        Ok(scalar_to_bytes(&signature::<C>(sk, comm, path)))
    })
}

/// Compute nullifier: hash(commitment, pathIndices, signature)
///
/// Uses domain separation 0x02 for nullifiers
pub fn compute_nullifier(
    curve: Curve,
    commitment: &[u8],
    path_indices: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>> {
    with_curve!(curve, C => {
        let comm = bytes_to_scalar(commitment)?;
        let indices = bytes_to_scalar(path_indices)?;
        let sig = bytes_to_scalar(signature)?;

        Ok(scalar_to_bytes(&nullifier::<C>(comm, indices, sig)))
    })
}

/// The leaf of an empty Merkle tree slot, `poseidon2("XLM")`, as in the
/// circuits and contracts.
pub(crate) fn zero_leaf_internal<C: ProvingCurve>() -> C::Fr {
    let [x, l, m] = (*b"XLM").map(|b| C::Fr::from(u64::from(b)));
    poseidon2_hash3_internal::<C>(x, l, m, None)
}

/// The leaf of an empty Merkle tree slot on `curve`.
pub fn zero_leaf(curve: Curve) -> AppField {
    with_curve!(curve, C => scalar_to_field(&zero_leaf_internal::<C>()))
}

/// Computes the ASP membership leaf used by the circuit and contract.
///
/// `leaf = poseidon2_hash2(note_pubkey, membership_blinding, domain=1)`
pub fn asp_membership_leaf(
    curve: Curve,
    note_pubkey: &NotePublicKey,
    membership_blinding: &AppField,
) -> Result<AppField> {
    let leaf_le = poseidon2_hash2(
        curve,
        note_pubkey.as_ref(),
        &membership_blinding.to_le_bytes(),
        1,
    )?;
    let leaf_le: [u8; 32] = leaf_le
        .try_into()
        .map_err(|_| anyhow!("asp_membership_leaf: expected 32 bytes"))?;
    AppField::try_from_le_bytes(leaf_le)
}

/// Internal public key derivation
/// Uses domain separation 0x03 (matching Keypair template in circom)
pub(crate) fn derive_public_key_internal<C: ProvingCurve>(private_key: C::Fr) -> C::Fr {
    poseidon2_hash2_internal::<C>(private_key, C::Fr::from(0u64), Some(C::Fr::from(3u64)))
}

/// `Poseidon2(amount, publicKey, blinding)` with domain separation 0x01.
pub(crate) fn commitment<C: ProvingCurve>(
    amount: C::Fr,
    public_key: C::Fr,
    blinding: C::Fr,
) -> C::Fr {
    poseidon2_hash3_internal::<C>(amount, public_key, blinding, Some(1u64.into()))
}

/// `Poseidon2(privateKey, commitment, pathIndices)` with domain separation
/// 0x04.
pub(crate) fn signature<C: ProvingCurve>(
    private_key: C::Fr,
    commitment: C::Fr,
    path_indices: C::Fr,
) -> C::Fr {
    poseidon2_hash3_internal::<C>(private_key, commitment, path_indices, Some(4u64.into()))
}

/// `Poseidon2(commitment, pathIndices, signature)` with domain separation 0x02.
pub(crate) fn nullifier<C: ProvingCurve>(
    commitment: C::Fr,
    path_indices: C::Fr,
    signature: C::Fr,
) -> C::Fr {
    poseidon2_hash3_internal::<C>(commitment, path_indices, signature, Some(2u64.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinned outputs for fixed inputs, per curve.
    struct Pinned {
        zero_leaf: &'static str,
        public_key: &'static str,
        commitment: &'static str,
        signature: &'static str,
        nullifier: &'static str,
        asp_leaf: &'static str,
    }

    fn pinned(curve: Curve) -> Pinned {
        match curve {
            Curve::Bn254 => Pinned {
                zero_leaf: "25302288db99350344974183ce310d63b53abb9ef0f8575753eed36e0118f9ce",
                public_key: "188600ca9158a0d4226526b5d68e3f2d5f480fdeeb13b8127f1ef60a2478b82a",
                commitment: "c5276960d78e83fd6a0b9be2e3217cb12924dd9f9833be216529f7a7f123e72b",
                signature: "7b9aa2600ada2a07d401c46273c283e8f0d1cd80d5732aa98508bf8c6b858c1b",
                nullifier: "0a478275d6ef0c2401d834c642eeff4e2f884dcff38f08b646c579881a01f31f",
                asp_leaf: "e9a4889a4597badbe38099747747729bf1f0df550b4907ee07bc0a0551c23016",
            },
            Curve::Bls12_381 => Pinned {
                zero_leaf: "1f252f8438e35b2b27862a1fdd6c3118297d2919112c4857bbf26d77189bbea4",
                public_key: "c41dd523ae8dfa6a27fcd4524c0aaad00520b25c007f0bf2f3bdf9e6b1c25011",
                commitment: "3b35ccdc9220b31d82bef6c9e529e3059850a69960147e4b17a23e65ba2e8c44",
                signature: "a54259d34010dcd90e5b37d75a991e3d29b4563e6b527b5da35bdd338b80e453",
                nullifier: "f2858fa5432f64b568709b6a4a438b6992bb2020a2cdbc3a754dc44a9dc7d736",
                asp_leaf: "c13ddfcb8e87ba4f09d365262f64197fb356044bd4a967e0fd66cc06357a6f10",
            },
        }
    }

    /// The zero leaf is `poseidon2("XLM")`, the value the contracts' zero
    /// hash table starts with.
    fn zero_leaf_is_pinned<C: ProvingCurve>() {
        let expected = AppField::from_0x_hex_be(&format!("0x{}", pinned(C::ID).zero_leaf))
            .expect("zero leaf hex");
        assert_eq!(zero_leaf(C::ID), expected);
    }

    fn asp_membership_leaf_matches_poseidon2_hash2<C: ProvingCurve>() {
        let pk = NotePublicKey([7u8; 32]);
        let blinding = AppField::try_from_le_bytes([9u8; 32]).expect("valid field bytes");

        let got = asp_membership_leaf(C::ID, &pk, &blinding).expect("asp_membership_leaf failed");

        let leaf_le = poseidon2_hash2(C::ID, pk.as_ref(), &blinding.to_le_bytes(), 1)
            .expect("poseidon2_hash2 failed");
        let leaf_le: [u8; 32] = leaf_le.try_into().expect("expected 32 bytes");
        let expected = AppField::try_from_le_bytes(leaf_le).expect("valid field bytes");

        assert_eq!(got, expected);
    }

    /// Pinned outputs for fixed inputs (32-byte little-endian small integers).
    /// These hashes are what the circuits and contracts recompute, so changing
    /// one breaks every existing note, nullifier and tree leaf.
    fn poseidon_derived_values_are_pinned<C: ProvingCurve>() {
        let curve = C::ID;
        let want = pinned(curve);
        let n = |v: u8| {
            let mut b = [0u8; 32];
            b[0] = v;
            b
        };
        let h = |bytes: Vec<u8>| hex::encode(bytes);

        assert_eq!(
            h(derive_public_key(curve, &n(5)).expect("public key")),
            want.public_key
        );
        let commitment = compute_commitment(curve, &n(1), &n(2), &n(3)).expect("commitment");
        assert_eq!(h(commitment.clone()), want.commitment);
        let signature = compute_signature(curve, &n(5), &commitment, &n(6)).expect("signature");
        assert_eq!(h(signature.clone()), want.signature);
        assert_eq!(
            h(compute_nullifier(curve, &commitment, &n(7), &signature).expect("nullifier")),
            want.nullifier
        );
        let leaf = asp_membership_leaf(
            curve,
            &NotePublicKey(n(2)),
            &AppField::try_from_le_bytes(n(3)).expect("blinding"),
        )
        .expect("leaf");
        assert_eq!(hex::encode(leaf.to_le_bytes()), want.asp_leaf);
    }

    zk_primitives::for_each_curve!(
        zero_leaf_is_pinned,
        asp_membership_leaf_matches_poseidon2_hash2,
        poseidon_derived_values_are_pinned,
    );
}
