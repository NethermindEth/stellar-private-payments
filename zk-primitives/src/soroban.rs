//! Curve points in the uncompressed big-endian encoding Soroban's host
//! functions take.

use crate::ProvingCurve;
use alloc::vec::Vec;
use ark_ec::{AffineRepr, pairing::Pairing};
use ark_ff::{BigInteger, Field, PrimeField};

/// G1 point as `x || y`. The point at infinity is all zeros.
pub fn g1_bytes<C: ProvingCurve>(p: &<C::Engine as Pairing>::G1Affine) -> Vec<u8> {
    point_bytes(p, C::ID.fq_bytes(), C::ID.g1_bytes())
}

/// G2 point as `x.c1 || x.c0 || y.c1 || y.c0`. The point at infinity is all
/// zeros.
pub fn g2_bytes<C: ProvingCurve>(p: &<C::Engine as Pairing>::G2Affine) -> Vec<u8> {
    point_bytes(p, C::ID.fq_bytes(), C::ID.g2_bytes())
}

/// Groth16 proof as `A || B || C`.
pub fn proof_bytes<C: ProvingCurve>(
    a: &<C::Engine as Pairing>::G1Affine,
    b: &<C::Engine as Pairing>::G2Affine,
    c: &<C::Engine as Pairing>::G1Affine,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(C::ID.proof_bytes());
    out.extend(g1_bytes::<C>(a));
    out.extend(g2_bytes::<C>(b));
    out.extend(g1_bytes::<C>(c));
    out
}

fn point_bytes<A: AffineRepr>(p: &A, fq_bytes: usize, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    if let Some((x, y)) = p.xy() {
        push_coordinate(&mut out, &x, fq_bytes);
        push_coordinate(&mut out, &y, fq_bytes);
    }
    out.resize(len, 0);
    out
}

/// Appends the base-field coefficients of `value`, highest degree first.
fn push_coordinate<F: Field>(out: &mut Vec<u8>, value: &F, fq_bytes: usize) {
    let coefficients: Vec<_> = value.to_base_prime_field_elements().collect();
    for c in coefficients.iter().rev() {
        let be = c.into_bigint().to_bytes_be();
        out.extend(core::iter::repeat_n(0u8, fq_bytes.saturating_sub(be.len())));
        out.extend_from_slice(&be[be.len().saturating_sub(fq_bytes)..]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Bn254;
    use ark_ec::PrimeGroup;
    use ark_ff::BigInteger;

    fn be(f: impl PrimeField) -> Vec<u8> {
        f.into_bigint().to_bytes_be()
    }

    #[test]
    fn bn254_g1_is_x_then_y() {
        let g = ark_bn254::G1Affine::generator();
        let bytes = g1_bytes::<Bn254>(&g);
        assert_eq!(bytes.len(), 64);
        assert_eq!(bytes[..32], be(g.x));
        assert_eq!(bytes[32..], be(g.y));
    }

    #[test]
    fn bn254_g2_puts_the_imaginary_part_first() {
        let g = ark_bn254::G2Affine::generator();
        let bytes = g2_bytes::<Bn254>(&g);
        let expected = [be(g.x.c1), be(g.x.c0), be(g.y.c1), be(g.y.c0)].concat();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn bn254_infinity_is_all_zeros() {
        assert_eq!(
            g1_bytes::<Bn254>(&ark_bn254::G1Affine::zero()),
            [0u8; 64].to_vec()
        );
        assert_eq!(
            g2_bytes::<Bn254>(&ark_bn254::G2Affine::zero()),
            [0u8; 128].to_vec()
        );
    }

    #[test]
    fn proof_concatenates_its_points() {
        let a = (ark_bn254::G1Projective::generator() * ark_bn254::Fr::from(3u64)).into();
        let b = ark_bn254::G2Affine::generator();
        let c = ark_bn254::G1Affine::generator();
        let bytes = proof_bytes::<Bn254>(&a, &b, &c);
        assert_eq!(bytes.len(), Bn254::ID.proof_bytes());
        assert_eq!(
            bytes,
            [
                g1_bytes::<Bn254>(&a),
                g2_bytes::<Bn254>(&b),
                g1_bytes::<Bn254>(&c)
            ]
            .concat()
        );
    }
}
