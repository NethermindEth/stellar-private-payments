use core::{fmt, str::FromStr};

/// A pairing-friendly curve a deployment proves over.
///
/// Serialized as its [`name`](Curve::name).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Curve {
    #[default]
    #[cfg_attr(feature = "serde", serde(rename = "bn254"))]
    Bn254,
}

impl Curve {
    /// Every supported curve.
    pub const ALL: [Curve; 1] = [Curve::Bn254];

    /// Name used in configuration, on the command line and in artifact paths.
    pub const fn name(self) -> &'static str {
        match self {
            Curve::Bn254 => "bn254",
        }
    }

    /// Name circom and snarkjs give the curve (`--prime`, the key's `"curve"`).
    pub const fn circom_prime(self) -> &'static str {
        match self {
            Curve::Bn254 => "bn128",
        }
    }

    /// Bytes of a canonical scalar-field element.
    pub const fn fr_bytes(self) -> usize {
        match self {
            Curve::Bn254 => 32,
        }
    }

    /// Bytes of a canonical base-field element.
    pub const fn fq_bytes(self) -> usize {
        match self {
            Curve::Bn254 => 32,
        }
    }

    /// Uncompressed G1 point, `x || y`.
    pub const fn g1_bytes(self) -> usize {
        match self {
            Curve::Bn254 => 64,
        }
    }

    /// Uncompressed G2 point, `x.c1 || x.c0 || y.c1 || y.c0`.
    pub const fn g2_bytes(self) -> usize {
        match self {
            Curve::Bn254 => 128,
        }
    }

    /// Uncompressed Groth16 proof, `A || B || C`.
    pub const fn proof_bytes(self) -> usize {
        match self {
            Curve::Bn254 => 256,
        }
    }

    /// Groth16 proof in arkworks' compressed serialization.
    pub const fn compressed_proof_bytes(self) -> usize {
        match self {
            Curve::Bn254 => 128,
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
        }
    }

    /// Coefficients `a` and `d`, big-endian, of the twisted Edwards curve
    /// embedded in the scalar field: Baby JubJub on BN254.
    pub const fn embedded_coefficients_be(self) -> ([u8; 32], [u8; 32]) {
        match self {
            Curve::Bn254 => (be_u32(168_700), be_u32(168_696)),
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
