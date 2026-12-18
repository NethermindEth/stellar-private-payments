//! Poseidon2 hash functions for Soroban contracts

use crate::constants::{bls12_381, bn254, round_constants, scalar_modulus};
use contract_types::Curve;
use soroban_sdk::{Bytes, Env, Symbol, U256, Vec, symbol_short, vec};

/// Field name the host's Poseidon2 permutation takes for `curve`.
fn host_field(curve: Curve) -> Symbol {
    match curve {
        Curve::Bn254 => symbol_short!("BN254"),
        Curve::Bls12_381 => symbol_short!("BLS12_381"),
    }
}

fn round_constants_t2(env: &Env, curve: Curve) -> Vec<Vec<U256>> {
    match curve {
        Curve::Bn254 => round_constants(env, bn254::ROUND_CONSTANTS_T2),
        Curve::Bls12_381 => round_constants(env, bls12_381::ROUND_CONSTANTS_T2),
    }
}

fn round_constants_t3(env: &Env, curve: Curve) -> Vec<Vec<U256>> {
    match curve {
        Curve::Bn254 => round_constants(env, bn254::ROUND_CONSTANTS_T3),
        Curve::Bls12_381 => round_constants(env, bls12_381::ROUND_CONSTANTS_T3),
    }
}

/// Poseidon2 compression of two field elements of `curve`.
///
/// # Panics
/// Panics if an input is not below `curve`'s scalar modulus.
// SAFETY: The Soroban SDK's poseidon2_permutation function is guaranteed to return exactly 't'
// elements. Therefore, out.get(0) is statically guaranteed to succeed.
#[allow(clippy::unwrap_used)]
pub fn poseidon2_compress(env: &Env, curve: Curve, left: U256, right: U256) -> U256 {
    let modulus = scalar_modulus(env, curve);
    if left >= modulus || right >= modulus {
        panic!("Hash inputs must be below the scalar modulus");
    }

    let out = env.crypto_hazmat().poseidon2_permutation(
        &vec![env, left.clone(), right.clone()],
        host_field(curve),
        2,
        5,
        8,
        56,
        &vec![env, U256::from_u32(env, 1u32), U256::from_u32(env, 2u32)],
        &round_constants_t2(env, curve),
    );

    // Feed-forward of the first lane only: the output is truncated to it.
    let compressed = out.get(0).unwrap().add(&left);
    if compressed >= modulus {
        compressed.rem_euclid(&modulus)
    } else {
        compressed
    }
}

/// Poseidon2 hash of two field elements of `curve` and a domain separation
/// tag (0 when `None`).
///
/// # Panics
/// Panics if an input is not below `curve`'s scalar modulus.
// SAFETY: The Soroban SDK's poseidon2_permutation function is guaranteed to return exactly 't'
// elements. Therefore, out.get(0) is statically guaranteed to succeed.
#[allow(clippy::unwrap_used)]
pub fn poseidon2_hash2(env: &Env, curve: Curve, a: U256, b: U256, sep: Option<U256>) -> U256 {
    let modulus = scalar_modulus(env, curve);
    let sep = sep.unwrap_or_else(|| U256::from_u32(env, 0u32));
    if a >= modulus || b >= modulus || sep >= modulus {
        panic!("Hash inputs must be below the scalar modulus");
    }

    let out = env.crypto_hazmat().poseidon2_permutation(
        &vec![env, a, b, sep],
        host_field(curve),
        3,
        5,
        8,
        56,
        &vec![
            env,
            U256::from_u32(env, 1u32),
            U256::from_u32(env, 1u32),
            U256::from_u32(env, 2u32),
        ],
        &round_constants_t3(env, curve),
    );

    out.get(0).unwrap()
}

/// Number of levels the compiled zero hash tables cover.
pub const ZERO_HASH_LEVELS: u32 = 33;

/// `curve`'s zero hash of every Merkle tree level, lowest level first.
///
/// The leaf-level value is the Poseidon2 hash of "XLM" encoded as ASCII:
/// t=4, domain_sep=0, poseidon2(88, 76, 77). Each level above it is the
/// Poseidon2 compression of the level below with itself, so the last element
/// is the root of an empty tree of 32 levels.
fn zero_hashes(curve: Curve) -> &'static [[u8; 32]; ZERO_HASH_LEVELS as usize] {
    match curve {
        Curve::Bn254 => &bn254::ZERO_HASHES,
        Curve::Bls12_381 => &bls12_381::ZERO_HASHES,
    }
}

/// Returns `curve`'s zero hash at `level`, or `None` at or above
/// [`ZERO_HASH_LEVELS`].
pub fn zero_hash(env: &Env, curve: Curve, level: u32) -> Option<U256> {
    let bytes = zero_hashes(curve).get(usize::try_from(level).ok()?)?;
    Some(U256::from_be_bytes(env, &Bytes::from_array(env, bytes)))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // field arithmetic
mod test {
    use super::*;
    use crate::constants::zk_curve;
    use ark_ff::{BigInteger, PrimeField};
    use zk_primitives::{ProvingCurve, with_curve};

    const CURVES: [Curve; 2] = [Curve::Bn254, Curve::Bls12_381];

    fn to_u256<F: PrimeField>(env: &Env, v: F) -> U256 {
        U256::from_be_bytes(env, &Bytes::from_slice(env, &v.into_bigint().to_bytes_be()))
    }

    fn inputs<F: PrimeField>() -> [F; 3] {
        [F::from(7u64), -F::from(3u64), F::from(u64::MAX).square()]
    }

    fn compress_matches_the_reference<C: ProvingCurve>(curve: Curve) {
        let env = Env::default();
        let [l, r, _] = inputs::<C::Fr>();
        let expected = C::poseidon2_t2(&[l, r])[0] + l;
        let got = poseidon2_compress(&env, curve, to_u256(&env, l), to_u256(&env, r));
        assert_eq!(got, to_u256(&env, expected), "{curve:?}");
    }

    fn hash2_matches_the_reference<C: ProvingCurve>(curve: Curve) {
        let env = Env::default();
        let [a, b, sep] = inputs::<C::Fr>();
        let expected = C::poseidon2_t3(&[a, b, sep])[0];
        let got = poseidon2_hash2(
            &env,
            curve,
            to_u256(&env, a),
            to_u256(&env, b),
            Some(to_u256(&env, sep)),
        );
        assert_eq!(got, to_u256(&env, expected), "{curve:?}");
    }

    fn zero_leaf_is_poseidon2_of_xlm<C: ProvingCurve>(curve: Curve) {
        let env = Env::default();
        let xlm = [88u64, 76, 77, 0].map(C::Fr::from);
        let leaf = C::poseidon2_t4(&xlm)[0];
        assert_eq!(
            zero_hash(&env, curve, 0),
            Some(to_u256(&env, leaf)),
            "{curve:?}"
        );
    }

    #[test]
    fn hashes_match_the_reference_permutations() {
        for curve in CURVES {
            with_curve!(zk_curve(curve), C => {
                compress_matches_the_reference::<C>(curve);
                hash2_matches_the_reference::<C>(curve);
                zero_leaf_is_poseidon2_of_xlm::<C>(curve);
            });
        }
    }

    #[test]
    fn each_zero_hash_is_the_level_below_compressed_with_itself() {
        let env = Env::default();

        for curve in CURVES {
            for level in 1..ZERO_HASH_LEVELS {
                let below = zero_hash(&env, curve, level.saturating_sub(1))
                    .unwrap_or_else(|| panic!("expected a zero hash below level {level}"));
                let derived = poseidon2_compress(&env, curve, below.clone(), below);

                assert_eq!(
                    zero_hash(&env, curve, level),
                    Some(derived),
                    "{curve:?} level {level}"
                );
            }
        }
    }

    #[test]
    fn zero_hash_is_none_above_the_table() {
        let env = Env::default();

        for curve in CURVES {
            assert_eq!(zero_hash(&env, curve, ZERO_HASH_LEVELS), None);
        }
    }
}
