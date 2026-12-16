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

/// The scalar-field modulus of `curve`.
pub fn scalar_modulus(env: &Env, curve: Curve) -> U256 {
    U256::from_be_bytes(
        env,
        &Bytes::from_array(env, &zk_curve(curve).fr_modulus_be()),
    )
}

/// Round constants in the layout the host's Poseidon2 permutation takes.
pub(crate) fn round_constants(env: &Env, table: &[&[[u8; 32]]]) -> Vec<Vec<U256>> {
    let mut rounds = Vec::new(env);
    for row in table {
        let mut lanes = Vec::new(env);
        for value in *row {
            lanes.push_back(U256::from_be_bytes(env, &Bytes::from_array(env, value)));
        }
        rounds.push_back(lanes);
    }
    rounds
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn curve_mirrors_zk_primitives() {
        for zk in zk_primitives::Curve::ALL {
            let curve = match zk {
                zk_primitives::Curve::Bn254 => Curve::Bn254,
                zk_primitives::Curve::Bls12_381 => Curve::Bls12_381,
            };
            assert_eq!(zk_curve(curve), zk);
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
