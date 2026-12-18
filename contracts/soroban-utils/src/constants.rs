//! Per-curve constants: the scalar-field modulus, the Poseidon2 round
//! constants and the Merkle zero hashes.

pub(crate) mod bls12_381;
pub(crate) mod bn254;

use contract_types::Curve;
use soroban_sdk::{Bytes, Env, U256, Vec};

/// The `zk_primitives` curve `curve` names.
pub fn zk_curve(curve: Curve) -> zk_primitives::Curve {
    match curve {
        Curve::Bn254 => zk_primitives::Curve::Bn254,
        Curve::Bls12_381 => zk_primitives::Curve::Bls12_381,
    }
}

/// The contracts' name for the `zk_primitives` curve `curve`.
pub fn contract_curve(curve: zk_primitives::Curve) -> Curve {
    match curve {
        zk_primitives::Curve::Bn254 => Curve::Bn254,
        zk_primitives::Curve::Bls12_381 => Curve::Bls12_381,
    }
}

/// The scalar-field modulus of `curve`.
pub fn scalar_modulus(env: &Env, curve: Curve) -> U256 {
    U256::from_be_bytes(
        env,
        &Bytes::from_array(env, &zk_curve(curve).fr_modulus_be()),
    )
}

/// Poseidon2 rounds: 8 full and 56 partial.
pub(crate) const ROUNDS: usize = 64;

/// Round constants in the layout the host's Poseidon2 permutation takes.
pub(crate) fn round_constants(env: &Env, table: &[&[[u8; 32]]; ROUNDS]) -> Vec<Vec<U256>> {
    Vec::from_array(env, table.map(|row| round_row(env, row)))
}

fn round_row(env: &Env, row: &[[u8; 32]]) -> Vec<U256> {
    let u256 = |v| U256::from_be_bytes(env, &Bytes::from_array(env, v));
    match row {
        [a] => Vec::from_array(env, [u256(a)]),
        [a, b] => Vec::from_array(env, [u256(a), u256(b)]),
        [a, b, c] => Vec::from_array(env, [u256(a), u256(b), u256(c)]),
        _ => panic!("Poseidon2 round rows have one to three lanes"),
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn curve_mirrors_zk_primitives() {
        for zk in zk_primitives::Curve::ALL {
            assert_eq!(zk_curve(contract_curve(zk)), zk);
        }
    }

    #[test]
    fn scalar_modulus_is_the_zk_primitives_modulus() {
        let env = Env::default();
        for curve in [Curve::Bn254, Curve::Bls12_381] {
            let mut be = [0u8; 32];
            scalar_modulus(&env, curve)
                .to_be_bytes()
                .copy_into_slice(&mut be);
            assert_eq!(be, zk_curve(curve).fr_modulus_be());
        }
    }
}
