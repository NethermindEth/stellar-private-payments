// Vendored from circom-witness-rs 0.3.0 (MIT), as published on crates.io:
//   https://github.com/philsippl/circom-witness-rs
//
// Local changes: the graph types and the evaluator moved to the
// `stellar-private-payments-zk` crate (`zk_primitives::witness`), generic over
// the scalar field; this crate keeps the graph generator and its optimizer.
// The optimizer takes the modulus and Montgomery constant from the field
// instead of BN254 literals, and `Shl` masks to the modulus' bit length
// instead of 254 bits. The generator (`build-witness`) compiles the circuit
// for the prime in `CIRCOM_PRIME` (default `bn128`) and uses that prime's
// field.

pub mod graph;

#[cfg(feature = "build-witness")]
pub mod generate;

#[cfg(feature = "build-witness")]
mod field;

pub use zk_primitives::witness::{modulus, HashSignalInfo, WitnessField};

/// `-p^-1 mod 2^64`, the Montgomery constant for the modulus `p` of `F`.
pub fn montgomery_inv<F: WitnessField>() -> u64 {
    // Newton's iteration doubles the correct low bits of `p^-1` each step,
    // starting from the 1 bit every odd `p` gives.
    let p0 = F::MODULUS.0[0];
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(p0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

#[cfg(test)]
mod tests {
    use super::*;
    use graph::Operation;
    use ruint::{aliases::U256, uint};

    type Fr = ark_bn254::Fr;

    #[test]
    fn bn254_constants_match_upstream() {
        assert_eq!(
            modulus::<Fr>(),
            uint!(21888242871839275222246405745257275088548364400416034343698204186575808495617_U256)
        );
        assert_eq!(montgomery_inv::<Fr>(), 14042775128853446655);
    }

    #[test]
    fn shl_masks_to_the_modulus_bits() {
        let shl = |a: U256, b: u64| graph::eval::<Fr>(Operation::Shl, a, U256::from(b));
        assert_eq!(shl(U256::ONE, 253), U256::ONE << 253);
        assert_eq!(shl(U256::ONE, 254), U256::ZERO);
    }
}
