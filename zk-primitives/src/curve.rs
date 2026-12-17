use core::{fmt, str::FromStr};

/// A pairing-friendly curve a deployment proves over.
///
/// Serialized as its [`name`](Curve::name).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Curve {
    #[cfg_attr(feature = "serde", serde(rename = "bn254"))]
    Bn254,
    #[default]
    #[cfg_attr(feature = "serde", serde(rename = "bls12-381"))]
    Bls12_381,
}

impl Curve {
    /// Every supported curve.
    pub const ALL: [Curve; 2] = [Curve::Bn254, Curve::Bls12_381];

    /// Name used in configuration, on the command line and in artifact paths.
    pub const fn name(self) -> &'static str {
        match self {
            Curve::Bn254 => "bn254",
            Curve::Bls12_381 => "bls12-381",
        }
    }

    /// Name circom and snarkjs give the curve (`--prime`, the key's `"curve"`).
    pub const fn circom_prime(self) -> &'static str {
        match self {
            Curve::Bn254 => "bn128",
            Curve::Bls12_381 => "bls12381",
        }
    }

    /// Why a deployment should not use this curve, if it is deprecated.
    pub const fn warning(self) -> Option<&'static str> {
        match self {
            Curve::Bn254 => Some(
                "BN254 is deprecated: tower number field sieve attacks put its security below 100 bits, short of the 128 it was designed for. Use BLS12-381 unless you need BN254.",
            ),
            Curve::Bls12_381 => None,
        }
    }

    /// Bytes of a canonical scalar-field element.
    pub const fn fr_bytes(self) -> usize {
        match self {
            Curve::Bn254 | Curve::Bls12_381 => 32,
        }
    }

    /// Bytes of a canonical base-field element.
    pub const fn fq_bytes(self) -> usize {
        match self {
            Curve::Bn254 => 32,
            Curve::Bls12_381 => 48,
        }
    }

    /// Uncompressed G1 point, `x || y`.
    pub const fn g1_bytes(self) -> usize {
        match self {
            Curve::Bn254 => 64,
            Curve::Bls12_381 => 96,
        }
    }

    /// Uncompressed G2 point, `x.c1 || x.c0 || y.c1 || y.c0`.
    pub const fn g2_bytes(self) -> usize {
        match self {
            Curve::Bn254 => 128,
            Curve::Bls12_381 => 192,
        }
    }

    /// Uncompressed Groth16 proof, `A || B || C`.
    pub const fn proof_bytes(self) -> usize {
        match self {
            Curve::Bn254 => 256,
            Curve::Bls12_381 => 384,
        }
    }

    /// Groth16 proof in arkworks' compressed serialization.
    pub const fn compressed_proof_bytes(self) -> usize {
        match self {
            Curve::Bn254 => 128,
            Curve::Bls12_381 => 192,
        }
    }

    /// The scalar-field modulus, big-endian.
    pub const fn fr_modulus_be(self) -> [u8; 32] {
        match self {
            Curve::Bn254 => [
                0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81,
                0x58, 0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93,
                0xf0, 0x00, 0x00, 0x01,
            ],
            Curve::Bls12_381 => [
                0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1,
                0xd8, 0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff,
                0x00, 0x00, 0x00, 0x01,
            ],
        }
    }

    /// Coefficients `a` and `d`, big-endian, of the twisted Edwards curve
    /// embedded in the scalar field: Baby JubJub on BN254, Jubjub on
    /// BLS12-381.
    pub const fn embedded_coefficients_be(self) -> ([u8; 32], [u8; 32]) {
        match self {
            Curve::Bn254 => (be_u32(168_700), be_u32(168_696)),
            // a = -1, d = -10240/10241
            Curve::Bls12_381 => (
                [
                    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09,
                    0xa1, 0xd8, 0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff,
                    0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
                ],
                [
                    0x2a, 0x93, 0x18, 0xe7, 0x4b, 0xfa, 0x2b, 0x48, 0xf5, 0xfd, 0x92, 0x07, 0xe6,
                    0xbd, 0x7f, 0xd4, 0x29, 0x2d, 0x7f, 0x6d, 0x37, 0x57, 0x9d, 0x26, 0x01, 0x06,
                    0x5f, 0xd6, 0xd6, 0x34, 0x3e, 0xb1,
                ],
            ),
        }
    }

    /// Bits set in the first byte of an uncompressed point to mark the point
    /// at infinity, whose other bytes are zero.
    pub const fn infinity_flag(self) -> u8 {
        match self {
            Curve::Bn254 => 0,
            Curve::Bls12_381 => 0x40,
        }
    }
}

const fn be_u32(v: u32) -> [u8; 32] {
    let [b0, b1, b2, b3] = v.to_be_bytes();
    let mut out = [0u8; 32];
    out[28] = b0;
    out[29] = b1;
    out[30] = b2;
    out[31] = b3;
    out
}

impl fmt::Display for Curve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A curve name no [`Curve`] answers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownCurve;

impl fmt::Display for UnknownCurve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown curve")
    }
}

impl core::error::Error for UnknownCurve {}

impl FromStr for Curve {
    type Err = UnknownCurve;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Curve::ALL
            .into_iter()
            .find(|c| c.name() == s)
            .ok_or(UnknownCurve)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProvingCurve, edwards::EdwardsParams, with_curve};
    use ark_ec::pairing::Pairing;
    use ark_ff::{BigInteger, PrimeField};
    use ark_groth16::Proof;
    use ark_serialize::CanonicalSerialize;

    fn sizes_match_arkworks<C: ProvingCurve>() {
        let curve = C::ID;
        let fr = <C::Fr as PrimeField>::MODULUS.to_bytes_be();
        assert_eq!(fr.len(), curve.fr_bytes());
        assert_eq!(fr.as_slice(), curve.fr_modulus_be().as_slice());

        let fq = <<C::Engine as Pairing>::BaseField as PrimeField>::MODULUS.to_bytes_be();
        assert_eq!(fq.len(), curve.fq_bytes());

        let proof = Proof::<C::Engine>::default();
        assert_eq!(proof.uncompressed_size(), curve.proof_bytes());
        assert_eq!(proof.compressed_size(), curve.compressed_proof_bytes());
        assert_eq!(proof.a.uncompressed_size(), curve.g1_bytes());
        assert_eq!(proof.b.uncompressed_size(), curve.g2_bytes());

        let (a, d) = curve.embedded_coefficients_be();
        let be = |f: C::Fr| f.into_bigint().to_bytes_be();
        assert_eq!(
            be(<C::Embedded as EdwardsParams>::A).as_slice(),
            a.as_slice()
        );
        assert_eq!(
            be(<C::Embedded as EdwardsParams>::D).as_slice(),
            d.as_slice()
        );
    }

    #[test]
    fn sizes_and_constants_match_arkworks() {
        for curve in Curve::ALL {
            with_curve!(curve, C => sizes_match_arkworks::<C>());
        }
    }

    fn id_is_one_of_all<C: ProvingCurve>() {
        assert!(Curve::ALL.contains(&C::ID));
    }

    fn returns_a_result<C: ProvingCurve>() -> Result<(), UnknownCurve> {
        C::ID.name().parse::<Curve>().map(|_| ())
    }

    crate::for_each_curve!(id_is_one_of_all, returns_a_result);

    /// `for_each_curve!` lists the curves by hand: a new curve needs its test
    /// there.
    #[test]
    fn for_each_curve_names_every_curve() {
        assert_eq!(Curve::ALL, [Curve::Bn254, Curve::Bls12_381]);
    }

    #[test]
    fn dispatch_reaches_the_named_curve() {
        for curve in Curve::ALL {
            assert_eq!(with_curve!(curve, C => C::ID), curve);
        }
    }

    #[test]
    fn names_round_trip() {
        for curve in Curve::ALL {
            assert_eq!(curve.name().parse::<Curve>(), Ok(curve));
        }
        assert_eq!("bn128".parse::<Curve>(), Err(UnknownCurve));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_uses_the_name() -> Result<(), serde_json::Error> {
        for curve in Curve::ALL {
            let json = serde_json::to_string(&curve)?;
            assert_eq!(json, alloc::format!("\"{}\"", curve.name()));
            assert_eq!(serde_json::from_str::<Curve>(&json)?, curve);
        }
        assert!(serde_json::from_str::<Curve>("\"bn128\"").is_err());
        Ok(())
    }
}
