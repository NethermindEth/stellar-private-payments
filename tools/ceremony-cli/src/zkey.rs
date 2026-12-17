// Vendored from arkworks-rs/circom-compat (MIT OR Apache-2.0), commit 09e92d4:
//   https://github.com/arkworks-rs/circom-compat/blob/09e92d4c5887cec9ea558dc7e775a8ab3b02aafc/src/zkey.rs
//
// Local changes: only the proving key is read (the constraint matrices are
// dropped), every section must be consumed exactly, unsupported versions,
// duplicated sections, malformed headers, missing sections, non-canonical
// field elements, invalid curve points, identity verifying key points and a
// delta equal to gamma return errors instead of panicking or being accepted,
// the upstream test module (which needs the upstream test vectors and the
// wasmer witness calculator) is replaced, and the reader is generic over the
// proving curve.
#![allow(clippy::arithmetic_side_effects)]

//! ZKey Parsing
//!
//! Each ZKey file is broken into sections:
//!  Header(1)
//!       Prover Type 1 Groth
//!  HeaderGroth(2)
//!       n8q
//!       q
//!       n8r
//!       r
//!       NVars
//!       NPub
//!       DomainSize  (multiple of 2
//!       alpha1
//!       beta1
//!       delta1
//!       beta2
//!       gamma2
//!       delta2
//!  IC(3)
//!  Coefs(4)
//!  PointsA(5)
//!  PointsB1(6)
//!  PointsB2(7)
//!  PointsC(8)
//!  PointsH(9)
//!  Contributions(10)
use ark_ec::{
    AffineRepr, CurveConfig,
    short_weierstrass::{Affine, SWCurveConfig},
};
use ark_ff::{BigInteger, Field, PrimeField, Zero};
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, SerializationError, Valid};
use byteorder::{LittleEndian, ReadBytesExt};
use std::{
    collections::HashMap,
    io::{Read, Seek, SeekFrom, Take},
};
use zk_primitives::{Curve, ProvingCurve};

type IoResult<T> = Result<T, SerializationError>;

type G1<C> = Affine<<C as ProvingCurve>::G1>;
type G2<C> = Affine<<C as ProvingCurve>::G2>;
/// Prime field the coordinates of `P`'s points are written over.
type BasePrime<P> = <<P as CurveConfig>::BaseField as Field>::BasePrimeField;

const ZKEY_MAGIC: &[u8; 4] = b"zkey";
const ZKEY_VERSION: u32 = 1;
const PROTOCOL_GROTH16: u32 = 1;

#[derive(Clone, Debug)]
struct Section {
    position: u64,
    size: u64,
}

/// Returns the curve whose scalar field a SnarkJS ZKey is over.
pub fn zkey_curve<R: Read + Seek>(reader: &mut R) -> IoResult<Curve> {
    let mut binfile = BinFile::new(reader)?;
    binfile.check_protocol()?;
    let section = binfile.get_section(2)?;
    let reader = &mut *binfile.reader;
    reader.seek(SeekFrom::Start(section.position))?;
    let n8q = reader.read_u32::<LittleEndian>()?;
    reader.seek(SeekFrom::Current(i64::from(n8q)))?;
    let r = read_modulus(reader)?;
    Curve::ALL
        .into_iter()
        .find(|curve| r.iter().rev().eq(curve.fr_modulus_be().iter()))
        .ok_or(SerializationError::InvalidData)
}

/// Reads a SnarkJS ZKey over `C` into an Arkworks ProvingKey.
pub fn read_zkey<C: ProvingCurve, R: Read + Seek>(
    reader: &mut R,
) -> IoResult<ProvingKey<C::Engine>> {
    let mut binfile = BinFile::new(reader)?;
    binfile.check_protocol()?;
    binfile.proving_key::<C>()
}

#[derive(Debug)]
struct BinFile<'a, R> {
    sections: HashMap<u32, Section>,
    reader: &'a mut R,
}

impl<'a, R: Read + Seek> BinFile<'a, R> {
    fn new(reader: &'a mut R) -> IoResult<Self> {
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic)?;
        if &magic != ZKEY_MAGIC {
            return Err(SerializationError::InvalidData);
        }

        if reader.read_u32::<LittleEndian>()? != ZKEY_VERSION {
            return Err(SerializationError::InvalidData);
        }

        let num_sections = reader.read_u32::<LittleEndian>()?;

        let mut sections = HashMap::new();
        for _ in 0..num_sections {
            let section_id = reader.read_u32::<LittleEndian>()?;
            let section_length = reader.read_u64::<LittleEndian>()?;

            let section = Section {
                position: reader.stream_position()?,
                size: section_length,
            };
            if sections.insert(section_id, section).is_some() {
                return Err(SerializationError::InvalidData);
            }

            let skip =
                i64::try_from(section_length).map_err(|_| SerializationError::InvalidData)?;
            reader.seek(SeekFrom::Current(skip))?;
        }

        Ok(Self { sections, reader })
    }

    fn check_protocol(&mut self) -> IoResult<()> {
        let protocol = self.read_section(1, |r| Ok(r.read_u32::<LittleEndian>()?))?;
        if protocol != PROTOCOL_GROTH16 {
            return Err(SerializationError::InvalidData);
        }
        Ok(())
    }

    fn proving_key<C: ProvingCurve>(&mut self) -> IoResult<ProvingKey<C::Engine>> {
        let g1 = Montgomery::new();
        let g2 = Montgomery::new();
        let header = self.read_section(2, |r| HeaderGroth::<C>::read(r, &g1, &g2))?;
        let ic = self.points_section(header.n_public + 1, 3, &g1)?;
        // An identity IC point drops its public input from the verification
        // equation, so the verifier would accept any value for it.
        if ic.iter().any(|p| p.is_zero()) {
            return Err(SerializationError::InvalidData);
        }

        let n_private = header
            .n_vars
            .checked_sub(header.n_public + 1)
            .ok_or(SerializationError::InvalidData)?;

        let a_query = self.points_section(header.n_vars, 5, &g1)?;
        let b_g1_query = self.points_section(header.n_vars, 6, &g1)?;
        let b_g2_query = self.points_section(header.n_vars, 7, &g2)?;
        let l_query = self.points_section(n_private, 8, &g1)?;
        let h_query = self.points_section(header.domain_size as usize, 9, &g1)?;

        let vk = VerifyingKey::<C::Engine> {
            alpha_g1: header.verifying_key.alpha_g1,
            beta_g2: header.verifying_key.beta_g2,
            gamma_g2: header.verifying_key.gamma_g2,
            delta_g2: header.verifying_key.delta_g2,
            gamma_abc_g1: ic,
        };

        let pk = ProvingKey::<C::Engine> {
            vk,
            beta_g1: header.verifying_key.beta_g1,
            delta_g1: header.verifying_key.delta_g1,
            a_query,
            b_g1_query,
            b_g2_query,
            h_query,
            l_query,
        };

        Ok(pk)
    }

    fn get_section(&self, id: u32) -> IoResult<Section> {
        self.sections
            .get(&id)
            .cloned()
            .ok_or(SerializationError::InvalidData)
    }

    /// Runs `read` over section `id`, bounded to the section's length, and
    /// fails unless it consumes the section exactly.
    fn read_section<T>(
        &mut self,
        id: u32,
        read: impl FnOnce(&mut Take<&mut R>) -> IoResult<T>,
    ) -> IoResult<T> {
        let section = self.get_section(id)?;
        self.reader.seek(SeekFrom::Start(section.position))?;
        let mut reader = (&mut *self.reader).take(section.size);
        let value = read(&mut reader)?;
        if reader.limit() != 0 {
            return Err(SerializationError::InvalidData);
        }
        Ok(value)
    }

    fn points_section<P: SWCurveConfig>(
        &mut self,
        num: usize,
        section_id: u32,
        mont: &Montgomery<BasePrime<P>>,
    ) -> IoResult<Vec<Affine<P>>> {
        self.read_section(section_id, |r| deserialize_points(r, num, mont))
    }
}

#[derive(Clone, Debug)]
struct ZVerifyingKey<C: ProvingCurve> {
    alpha_g1: G1<C>,
    beta_g1: G1<C>,
    beta_g2: G2<C>,
    gamma_g2: G2<C>,
    delta_g1: G1<C>,
    delta_g2: G2<C>,
}

impl<C: ProvingCurve> ZVerifyingKey<C> {
    fn new<R: Read>(
        reader: &mut R,
        g1: &Montgomery<BasePrime<C::G1>>,
        g2: &Montgomery<BasePrime<C::G2>>,
    ) -> IoResult<Self> {
        let alpha_g1 = deserialize_point(reader, g1)?;
        let beta_g1 = deserialize_point(reader, g1)?;
        let beta_g2 = deserialize_point(reader, g2)?;
        let gamma_g2 = deserialize_point(reader, g2)?;
        let delta_g1 = deserialize_point(reader, g1)?;
        let delta_g2 = deserialize_point(reader, g2)?;

        // No valid setup has identity points here. `zkey new` emits
        // delta == gamma before any contribution, which lets anyone forge a
        // proof for any public input by cancelling C against the IC term.
        if [alpha_g1, beta_g1, delta_g1]
            .iter()
            .any(AffineRepr::is_zero)
            || [beta_g2, gamma_g2, delta_g2]
                .iter()
                .any(AffineRepr::is_zero)
            || delta_g2 == gamma_g2
        {
            return Err(SerializationError::InvalidData);
        }

        Ok(Self {
            alpha_g1,
            beta_g1,
            beta_g2,
            gamma_g2,
            delta_g1,
            delta_g2,
        })
    }
}

#[derive(Clone, Debug)]
struct HeaderGroth<C: ProvingCurve> {
    n_vars: usize,
    n_public: usize,
    domain_size: u32,
    verifying_key: ZVerifyingKey<C>,
}

impl<C: ProvingCurve> HeaderGroth<C> {
    fn read<R: Read>(
        mut reader: &mut R,
        g1: &Montgomery<BasePrime<C::G1>>,
        g2: &Montgomery<BasePrime<C::G2>>,
    ) -> IoResult<Self> {
        // Base field modulus q, then the group order r.
        let q = read_modulus(&mut reader)?;
        let r = read_modulus(&mut reader)?;
        if q != BasePrime::<C::G1>::MODULUS.to_bytes_le() || r != C::Fr::MODULUS.to_bytes_le() {
            return Err(SerializationError::InvalidData);
        }

        let n_vars = u32::deserialize_uncompressed(&mut reader)? as usize;
        let n_public = u32::deserialize_uncompressed(&mut reader)? as usize;

        let domain_size: u32 = u32::deserialize_uncompressed(&mut reader)?;

        let verifying_key = ZVerifyingKey::new(&mut reader, g1, g2)?;

        Ok(Self {
            n_vars,
            n_public,
            domain_size,
            verifying_key,
        })
    }
}

/// Reads a length-prefixed modulus (`n8`, then `n8` little-endian bytes).
fn read_modulus<R: Read>(reader: &mut R) -> IoResult<Vec<u8>> {
    let n8 = reader.read_u32::<LittleEndian>()?;
    if n8 > 64 {
        return Err(SerializationError::InvalidData);
    }
    let mut modulus = vec![0u8; n8 as usize];
    reader.read_exact(&mut modulus)?;
    Ok(modulus)
}

/// Decodes the Montgomery form circom writes, `x * R mod p` with
/// `R = 2^(8 * n8)`, into elements of `F`.
#[derive(Debug)]
struct Montgomery<F> {
    r_inv: F,
}

impl<F: PrimeField> Montgomery<F> {
    fn new() -> Self {
        let bits = F::MODULUS.to_bytes_le().len() * 8;
        let r = F::from(2u64).pow([bits as u64]);
        Self {
            r_inv: r
                .inverse()
                .expect("R is a power of two, so invertible mod an odd prime"),
        }
    }

    fn read<R: Read>(&self, reader: &mut R) -> IoResult<F> {
        let bigint = F::BigInt::deserialize_uncompressed(reader)?;
        if bigint >= F::MODULUS {
            return Err(SerializationError::InvalidData);
        }
        let value = F::from_bigint(bigint).ok_or(SerializationError::InvalidData)?;
        Ok(value * self.r_inv)
    }
}

/// Reads an extension-field element as its base-prime-field coefficients.
fn deserialize_coordinate<P: SWCurveConfig, R: Read>(
    reader: &mut R,
    mont: &Montgomery<BasePrime<P>>,
) -> IoResult<P::BaseField> {
    let degree = P::BaseField::extension_degree();
    let elems = (0..degree)
        .map(|_| mont.read(reader))
        .collect::<IoResult<Vec<_>>>()?;
    P::BaseField::from_base_prime_field_elems(elems).ok_or(SerializationError::InvalidData)
}

/// Reads a point as `x || y`, all zeros being the point at infinity, and
/// checks it is on the curve and in the prime-order subgroup.
fn deserialize_point<P: SWCurveConfig, R: Read>(
    reader: &mut R,
    mont: &Montgomery<BasePrime<P>>,
) -> IoResult<Affine<P>> {
    let x = deserialize_coordinate::<P, _>(reader, mont)?;
    let y = deserialize_coordinate::<P, _>(reader, mont)?;
    if x.is_zero() && y.is_zero() {
        return Ok(Affine::identity());
    }
    let point = Affine::new_unchecked(x, y);
    point.check()?;
    Ok(point)
}

fn deserialize_points<P: SWCurveConfig, R: Read>(
    reader: &mut R,
    num: usize,
    mont: &Montgomery<BasePrime<P>>,
) -> IoResult<Vec<Affine<P>>> {
    (0..num).map(|_| deserialize_point(reader, mont)).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;
    use ark_bn254::{Fq, Fq2, Fr, G1Affine, G2Affine, g1, g2};
    use ark_ff::{AdditiveGroup, BigInteger256};
    use ark_serialize::CanonicalSerialize;
    use zk_primitives::Bn254;

    type C = Bn254;

    fn write_fq(out: &mut Vec<u8>, value: BigInteger256) {
        value.serialize_uncompressed(out).unwrap();
    }

    fn deserialize_g1(bytes: &[u8]) -> IoResult<G1Affine> {
        deserialize_point(&mut &bytes[..], &Montgomery::new())
    }

    fn deserialize_g2(bytes: &[u8]) -> IoResult<G2Affine> {
        deserialize_point(&mut &bytes[..], &Montgomery::new())
    }

    fn g1_bytes(point: &G1Affine) -> Vec<u8> {
        let mut out = Vec::new();
        write_fq(&mut out, point.x.0);
        write_fq(&mut out, point.y.0);
        out
    }

    fn g2_bytes(point: &G2Affine) -> Vec<u8> {
        let mut out = Vec::new();
        for c in [point.x.c0, point.x.c1, point.y.c0, point.y.c1] {
            write_fq(&mut out, c.0);
        }
        out
    }

    #[test]
    fn g1_roundtrip() {
        let g = G1Affine::new_unchecked(g1::G1_GENERATOR_X, g1::G1_GENERATOR_Y);
        assert_eq!(deserialize_g1(&g1_bytes(&g)).unwrap(), g);
        let zero = [0u8; 64];
        assert_eq!(deserialize_g1(&zero).unwrap(), G1Affine::identity());
    }

    #[test]
    fn g1_rejects_off_curve_point() {
        let point = G1Affine::new_unchecked(Fq::ONE, Fq::ONE);
        assert!(deserialize_g1(&g1_bytes(&point)).is_err());
    }

    #[test]
    fn g1_rejects_non_canonical_coordinate() {
        let mut bytes = Vec::new();
        write_fq(&mut bytes, Fq::MODULUS);
        write_fq(&mut bytes, Fq::ONE.0);
        assert!(deserialize_g1(&bytes).is_err());
    }

    #[test]
    fn g2_roundtrip() {
        let g = G2Affine::new_unchecked(g2::G2_GENERATOR_X, g2::G2_GENERATOR_Y);
        assert_eq!(deserialize_g2(&g2_bytes(&g)).unwrap(), g);
    }

    #[test]
    fn g2_rejects_point_outside_subgroup() {
        let mut x = Fq2::ZERO;
        let point = loop {
            x += Fq2::ONE;
            if let Some(p) = G2Affine::get_point_from_x_unchecked(x, false) {
                break p;
            }
        };
        assert!(point.is_on_curve());
        assert!(!point.is_in_correct_subgroup_assuming_on_curve());
        assert!(deserialize_g2(&g2_bytes(&point)).is_err());
    }

    fn zkey_file(sections: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(ZKEY_MAGIC);
        out.extend_from_slice(&ZKEY_VERSION.to_le_bytes());
        out.extend_from_slice(&u32::try_from(sections.len()).unwrap().to_le_bytes());
        for (id, body) in sections {
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&u64::try_from(body.len()).unwrap().to_le_bytes());
            out.extend_from_slice(body);
        }
        out
    }

    fn g1_generator() -> G1Affine {
        G1Affine::new_unchecked(g1::G1_GENERATOR_X, g1::G1_GENERATOR_Y)
    }

    fn g2_generator() -> G2Affine {
        G2Affine::new_unchecked(g2::G2_GENERATOR_X, g2::G2_GENERATOR_Y)
    }

    /// Generator points everywhere, except delta, which is doubled so it
    /// differs from gamma.
    fn valid_header() -> ZVerifyingKey<C> {
        let (g1, g2) = (g1_generator(), g2_generator());
        ZVerifyingKey {
            alpha_g1: g1,
            beta_g1: g1,
            beta_g2: g2,
            gamma_g2: g2,
            delta_g1: (g1 + g1).into(),
            delta_g2: (g2 + g2).into(),
        }
    }

    pub(crate) fn valid_zkey() -> Vec<u8> {
        minimal_zkey(&valid_header(), &g1_generator())
    }

    /// A one-variable, zero-public-input zkey with the given header points and
    /// IC[0]. The proving key queries are all identity.
    fn minimal_zkey(vk: &ZVerifyingKey<C>, ic0: &G1Affine) -> Vec<u8> {
        let g1 = vec![0u8; 64];
        let g2 = vec![0u8; 128];

        let mut header = Vec::new();
        header.extend_from_slice(&32u32.to_le_bytes());
        write_fq(&mut header, Fq::MODULUS);
        header.extend_from_slice(&32u32.to_le_bytes());
        write_fq(&mut header, Fr::MODULUS);
        header.extend_from_slice(&1u32.to_le_bytes()); // n_vars
        header.extend_from_slice(&0u32.to_le_bytes()); // n_public
        header.extend_from_slice(&1u32.to_le_bytes()); // domain_size
        header.extend(g1_bytes(&vk.alpha_g1));
        header.extend(g1_bytes(&vk.beta_g1));
        header.extend(g2_bytes(&vk.beta_g2));
        header.extend(g2_bytes(&vk.gamma_g2));
        header.extend(g1_bytes(&vk.delta_g1));
        header.extend(g2_bytes(&vk.delta_g2));

        zkey_file(&[
            (1, PROTOCOL_GROTH16.to_le_bytes().to_vec()),
            (2, header),
            (3, g1_bytes(ic0)),
            (5, g1.clone()),
            (6, g1.clone()),
            (7, g2),
            (8, Vec::new()),
            (9, g1),
        ])
    }

    fn parses(vk: &ZVerifyingKey<C>, ic0: &G1Affine) -> bool {
        read_zkey::<C, _>(&mut std::io::Cursor::new(minimal_zkey(vk, ic0))).is_ok()
    }

    #[test]
    fn zkey_curve_reads_the_scalar_field() {
        let curve = zkey_curve(&mut std::io::Cursor::new(valid_zkey())).unwrap();
        assert_eq!(curve, Curve::Bn254);

        // r sits after n8q, q and n8r in the header section.
        let mut bytes = valid_zkey();
        let header = bytes
            .windows(Fq::MODULUS.to_bytes_le().len())
            .position(|w| w == Fq::MODULUS.to_bytes_le())
            .unwrap();
        bytes[header + 32 + 4] ^= 1;
        assert!(zkey_curve(&mut std::io::Cursor::new(bytes)).is_err());
    }

    #[test]
    fn montgomery_decoding_matches_arkworks() {
        let mont = Montgomery::<Fq>::new();
        for value in [Fq::from(0u64), Fq::from(1u64), -Fq::from(7u64)] {
            let mut bytes = Vec::new();
            write_fq(&mut bytes, value.0);
            assert_eq!(mont.read(&mut &bytes[..]).unwrap(), value);
        }
    }

    #[test]
    fn read_zkey_accepts_valid_key() {
        let pk = read_zkey::<C, _>(&mut std::io::Cursor::new(valid_zkey())).unwrap();
        assert_eq!(pk.vk.gamma_abc_g1, vec![g1_generator()]);
        assert_eq!(pk.delta_g1, valid_header().delta_g1);
    }

    #[test]
    fn read_zkey_rejects_identity_ic() {
        assert!(!parses(&valid_header(), &G1Affine::identity()));
    }

    #[test]
    fn read_zkey_rejects_identity_header_points() {
        let edits: [fn(&mut ZVerifyingKey<C>); 6] = [
            |vk| vk.alpha_g1 = G1Affine::identity(),
            |vk| vk.beta_g1 = G1Affine::identity(),
            |vk| vk.beta_g2 = G2Affine::identity(),
            |vk| vk.gamma_g2 = G2Affine::identity(),
            |vk| vk.delta_g1 = G1Affine::identity(),
            |vk| vk.delta_g2 = G2Affine::identity(),
        ];
        for edit in edits {
            let mut vk = valid_header();
            edit(&mut vk);
            assert!(!parses(&vk, &g1_generator()));
        }
    }

    #[test]
    fn read_zkey_rejects_uncontributed_key() {
        let vk = ZVerifyingKey {
            delta_g1: g1_generator(),
            delta_g2: g2_generator(),
            ..valid_header()
        };
        assert!(!parses(&vk, &g1_generator()));
    }

    #[test]
    fn section_must_be_consumed_exactly() {
        let bytes = zkey_file(&[(5, vec![0u8; 2 * 64])]);
        let mut reader = std::io::Cursor::new(bytes);
        let mut binfile = BinFile::new(&mut reader).unwrap();

        let g1 = Montgomery::new();
        let g2 = Montgomery::new();
        let g1_section = |b: &mut BinFile<_>, n| b.points_section::<g1::Config>(n, 5, &g1);
        let g2_section = |b: &mut BinFile<_>, n| b.points_section::<g2::Config>(n, 5, &g2);

        assert_eq!(g1_section(&mut binfile, 2).unwrap().len(), 2);
        assert!(g1_section(&mut binfile, 1).is_err());
        assert!(g1_section(&mut binfile, 3).is_err());
        assert!(g2_section(&mut binfile, 1).is_ok());
        assert!(g2_section(&mut binfile, 2).is_err());
    }

    #[test]
    fn binfile_rejects_unsupported_version() {
        let mut bytes = zkey_file(&[]);
        assert!(BinFile::new(&mut std::io::Cursor::new(bytes.clone())).is_ok());
        bytes[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert!(BinFile::new(&mut std::io::Cursor::new(bytes)).is_err());
    }

    #[test]
    fn binfile_rejects_duplicated_section() {
        let unique = zkey_file(&[(3, Vec::new()), (4, Vec::new())]);
        assert!(BinFile::new(&mut std::io::Cursor::new(unique)).is_ok());
        let duplicated = zkey_file(&[(3, Vec::new()), (3, Vec::new())]);
        assert!(BinFile::new(&mut std::io::Cursor::new(duplicated)).is_err());
    }
}
