//! Twisted Edwards curves embedded in a proving curve's scalar field, with
//! circomlib's point semantics.
//!
//! `ark-ed-on-bn254` uses a normalized form of Baby JubJub that differs from
//! the coordinates circuits use, so the arithmetic is implemented here over
//! the curve equation `a·x² + y² = 1 + d·x²·y²` as circomlib writes it.

#![allow(clippy::arithmetic_side_effects)]

use ark_ff::{BigInteger, BitIteratorBE, Field, Fp, FpConfig, MontFp, One, PrimeField, Zero};
use core::fmt::Debug;
use subtle::{Choice, ConditionallySelectable};

mod sealed {
    use super::*;

    pub trait Sealed {}

    /// Swaps two field elements when `swap` is set, without branching on it.
    pub trait CtSwap {
        fn ct_swap(a: &mut Self, b: &mut Self, swap: Choice);
    }

    impl<P: FpConfig<N>, const N: usize> CtSwap for Fp<P, N> {
        fn ct_swap(a: &mut Self, b: &mut Self, swap: Choice) {
            // The limbs are `#[doc(hidden)]` in ark-ff: no semver guarantee.
            for (u, v) in a.0.0.iter_mut().zip(&mut b.0.0) {
                u64::conditional_swap(u, v, swap);
            }
        }
    }
}

/// Parameters of a twisted Edwards curve over [`Self::Base`].
///
/// `a` must be a square and `d` a non-square in the base field, which makes
/// the addition law complete.
pub trait EdwardsParams:
    sealed::Sealed + Copy + Debug + PartialEq + Eq + Send + Sync + 'static
{
    /// Field of the coordinates: the proving curve's scalar field.
    type Base: PrimeField + sealed::CtSwap;

    /// Coefficient `a`.
    const A: Self::Base;
    /// Coefficient `d`.
    const D: Self::Base;
    /// Generator of the prime-order subgroup.
    const GENERATOR: (Self::Base, Self::Base);
    /// Order `l` of the subgroup [`Self::GENERATOR`] generates.
    const SUBGROUP_ORDER: Self::Base;
    /// `log2` of the cofactor.
    const COFACTOR_LOG2: u32;
}

/// Baby JubJub, embedded in BN254's scalar field, with circomlib's
/// parameters and its `BASE8` generator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BabyJubJub;

impl sealed::Sealed for BabyJubJub {}

impl EdwardsParams for BabyJubJub {
    type Base = ark_bn254::Fr;

    const A: Self::Base = MontFp!("168700");
    const COFACTOR_LOG2: u32 = 3;
    const D: Self::Base = MontFp!("168696");
    const GENERATOR: (Self::Base, Self::Base) = (
        MontFp!("5299619240641551281634865583518297030282874472190772894086521144482721001553"),
        MontFp!("16950150798460657717958625567821834550301663161624707787222815936182638968203"),
    );
    const SUBGROUP_ORDER: Self::Base =
        MontFp!("2736030358979909402780800718157159386076813972158567259200215660948447373041");
}

/// Jubjub, embedded in BLS12-381's scalar field, with the parameters and
/// generator of `ark-ed-on-bls12-381`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Jubjub;

impl sealed::Sealed for Jubjub {}

impl EdwardsParams for Jubjub {
    type Base = ark_bls12_381::Fr;

    const A: Self::Base = MontFp!("-1");
    const COFACTOR_LOG2: u32 = 3;
    // -10240/10241
    const D: Self::Base =
        MontFp!("19257038036680949359750312669786877991949435402254120286184196891950884077233");
    const GENERATOR: (Self::Base, Self::Base) = (
        MontFp!("8076246640662884909881801758704306714034609987455869804520522091855516602923"),
        MontFp!("13262374693698910701929044844600465831413122818447359594527400194675274060458"),
    );
    const SUBGROUP_ORDER: Self::Base =
        MontFp!("6554484396890773809930967563523245729705921265872317281365359162392183254199");
}

/// An affine point in circomlib coordinates. The identity is `(0, 1)`.
///
/// Points are not validated on construction, mirroring the circuits'
/// treatment of untrusted public points: check [`Point::is_on_curve`] where
/// it matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point<P: EdwardsParams> {
    pub x: P::Base,
    pub y: P::Base,
}

impl<P: EdwardsParams> Point<P> {
    /// The point `(x, y)`, unchecked.
    pub const fn new(x: P::Base, y: P::Base) -> Self {
        Self { x, y }
    }

    /// The group identity `(0, 1)`.
    pub fn identity() -> Self {
        Self::new(P::Base::zero(), P::Base::one())
    }

    /// The generator of the prime-order subgroup.
    pub fn generator() -> Self {
        Self::new(P::GENERATOR.0, P::GENERATOR.1)
    }

    /// Complete twisted Edwards addition, matching circomlib's `BabyAdd`.
    ///
    /// Returns `None` only when a denominator is not invertible, which only a
    /// point off the curve can cause.
    pub fn checked_add(self, q: Self) -> Option<Self> {
        let beta = self.x * q.y;
        let gamma = self.y * q.x;
        let delta = (self.y - P::A * self.x) * (q.x + q.y);
        let tau = beta * gamma;

        let x_den = (P::Base::one() + P::D * tau).inverse()?;
        let y_den = (P::Base::one() - P::D * tau).inverse()?;

        Some(Self::new(
            (beta + gamma) * x_den,
            (delta + P::A * beta - gamma) * y_den,
        ))
    }

    /// Point doubling, matching circomlib's `BabyDbl`.
    pub fn double(self) -> Option<Self> {
        self.checked_add(self)
    }

    /// Multiplies this point by the integer value of `scalar` with a
    /// Montgomery ladder.
    ///
    /// Every bit costs one projective addition and one doubling, with a
    /// `subtle` swap choosing the operands, so neither the steps nor the
    /// memory accesses depend on the scalar's bits. Field arithmetic in ark-ff
    /// still branches on operand values.
    ///
    /// Returns `None` when the result has no affine form, which only a point
    /// off the curve can produce.
    pub fn checked_mul(self, scalar: P::Base) -> Option<Self> {
        let mut r0 = Projective::from_affine(Self::identity());
        let mut r1 = Projective::from_affine(self);
        for bit in BitIteratorBE::new(scalar.into_bigint()) {
            let swap = Choice::from(u8::from(bit));
            Projective::ct_swap(&mut r0, &mut r1, swap);
            r1 = r0.add(r1);
            r0 = r0.add(r0);
            Projective::ct_swap(&mut r0, &mut r1, swap);
        }
        r0.to_affine()
    }

    /// Multiplies this point by the cofactor, by repeated doubling, as the
    /// circuits do.
    pub fn mul_by_cofactor(self) -> Option<Self> {
        (0..P::COFACTOR_LOG2).try_fold(self, |p, _| p.double())
    }

    /// Whether this point satisfies the curve equation.
    pub fn is_on_curve(self) -> bool {
        let x2 = self.x.square();
        let y2 = self.y.square();
        P::A * x2 + y2 == P::Base::one() + P::D * x2 * y2
    }

    /// Whether `l·self` is the identity, for a point on the curve. The
    /// identity itself passes.
    pub fn is_in_prime_subgroup(self) -> bool {
        self.checked_mul(P::SUBGROUP_ORDER) == Some(Self::identity())
    }

    /// A point of order 8, as small-order input for tests of point checks.
    ///
    /// Its double `(x, y)` has order 4, so `y = 0` there, which the doubling
    /// formula turns into `y² = a·x²`; on the curve that leaves
    /// `a·d·x⁴ - 2a·x² + 1 = 0`. `None` if the 8-torsion is not rational.
    pub fn order_eight() -> Option<Self> {
        let (a, d) = (P::A, P::D);
        let disc = (a * a - a * d).sqrt()?;
        [a + disc, a - disc].into_iter().find_map(|num| {
            let x2 = num * (a * d).inverse()?;
            Some(Self::new(x2.sqrt()?, (a * x2).sqrt()?))
        })
    }
}

/// A projective point `(x : y : z)`, the affine point `(x/z, y/z)`.
#[derive(Clone, Copy)]
struct Projective<P: EdwardsParams> {
    x: P::Base,
    y: P::Base,
    z: P::Base,
}

impl<P: EdwardsParams> Projective<P> {
    fn from_affine(p: Point<P>) -> Self {
        Self {
            x: p.x,
            y: p.y,
            z: P::Base::one(),
        }
    }

    /// Unified addition add-2008-bbjlp, complete on the curve because `a` is a
    /// square and `d` is not.
    fn add(self, q: Self) -> Self {
        let a = self.z * q.z;
        let b = a.square();
        let c = self.x * q.x;
        let d = self.y * q.y;
        let e = P::D * c * d;
        let f = b - e;
        let g = b + e;
        Self {
            x: a * f * ((self.x + self.y) * (q.x + q.y) - c - d),
            y: a * g * (d - P::A * c),
            z: f * g,
        }
    }

    fn to_affine(self) -> Option<Point<P>> {
        if self.z.is_zero() {
            return None;
        }
        // Fermat inversion; `inverse` is a GCD whose steps depend on `z`.
        let mut p_minus_2 = P::Base::MODULUS;
        p_minus_2.sub_with_borrow(&2u64.into());
        let z_inv = self.z.pow(p_minus_2);
        Some(Point::new(self.x * z_inv, self.y * z_inv))
    }

    fn ct_swap(a: &mut Self, b: &mut Self, swap: Choice) {
        use sealed::CtSwap;
        P::Base::ct_swap(&mut a.x, &mut b.x, swap);
        P::Base::ct_swap(&mut a.y, &mut b.y, swap);
        P::Base::ct_swap(&mut a.z, &mut b.z, swap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generator_has_prime_order<P: EdwardsParams>() {
        let g = Point::<P>::generator();
        assert!(g.is_on_curve());
        assert_ne!(g, Point::identity());
        assert_eq!(g.checked_mul(P::SUBGROUP_ORDER), Some(Point::identity()));
    }

    fn mul_by_cofactor_matches_mul<P: EdwardsParams>() {
        let g = Point::<P>::generator();
        let cofactor = P::Base::from(1u64 << P::COFACTOR_LOG2);
        assert_eq!(g.mul_by_cofactor(), g.checked_mul(cofactor));
    }

    fn mul_is_homomorphic<P: EdwardsParams>() {
        let g = Point::<P>::generator();
        let a = P::Base::from(123_456u64);
        let b = P::Base::from(654_321u64);
        assert_eq!(
            g.checked_mul(a + b),
            g.checked_mul(a)
                .expect("valid mul")
                .checked_add(g.checked_mul(b).expect("valid mul"))
        );
    }

    /// Variable-time double-and-add, the reference for [`Point::checked_mul`].
    fn double_and_add<P: EdwardsParams>(point: Point<P>, scalar: P::Base) -> Option<Point<P>> {
        let mut acc = Point::identity();
        let mut base = point;
        for bit in scalar.into_bigint().to_bits_le() {
            if bit {
                acc = acc.checked_add(base)?;
            }
            base = base.double()?;
        }
        Some(acc)
    }

    /// The ladder agrees with double-and-add on the identity, the order-2 and
    /// order-4 torsion points, and scalars at and above the subgroup order.
    fn mul_matches_double_and_add<P: EdwardsParams>() {
        let g = Point::<P>::generator();
        let l = P::SUBGROUP_ORDER;
        let one = P::Base::one();
        let inv_sqrt_a = P::A
            .sqrt()
            .and_then(|s| s.inverse())
            .expect("a is a nonzero square");
        let torsion = [
            Point::new(P::Base::zero(), -one),
            Point::new(inv_sqrt_a, P::Base::zero()),
            Point::new(-inv_sqrt_a, P::Base::zero()),
        ];
        let points = [
            Point::identity(),
            g,
            g.mul_by_cofactor().expect("valid mul"),
        ]
        .into_iter()
        .chain(torsion)
        .chain(torsion.map(|t| g.checked_add(t).expect("valid addition")));
        let scalars = [
            P::Base::zero(),
            one,
            P::Base::from(2u64),
            P::Base::from(8u64),
            l - one,
            l,
            l + one,
            -one,
            P::Base::from(0x0123_4567_89ab_cdefu64).pow([4u64]),
        ];
        for p in points {
            for k in scalars {
                assert_eq!(p.checked_mul(k), double_and_add(p, k), "{p:?} * {k}");
            }
        }
    }

    /// Multiples of the generator are in the subgroup; adding a torsion point
    /// moves them out of it.
    fn prime_subgroup_membership<P: EdwardsParams>() {
        let g = Point::<P>::generator();
        let p = g
            .checked_mul(P::Base::from(987_654_321u64))
            .expect("valid mul");
        let order_two = Point::new(P::Base::zero(), -P::Base::one());
        assert!(Point::<P>::identity().is_in_prime_subgroup());
        assert!(g.is_in_prime_subgroup());
        assert!(p.is_in_prime_subgroup());
        assert!(!order_two.is_in_prime_subgroup());
        assert!(
            !p.checked_add(order_two)
                .expect("valid addition")
                .is_in_prime_subgroup()
        );
    }

    fn order_eight_point_is_small<P: EdwardsParams>() {
        let p = Point::<P>::order_eight().expect("rational 8-torsion");
        assert!(p.is_on_curve());
        assert_ne!(p.checked_mul(P::Base::from(4u64)), Some(Point::identity()));
        assert_eq!(p.mul_by_cofactor(), Some(Point::identity()));
        assert!(!p.is_in_prime_subgroup());
    }

    fn all<P: EdwardsParams>() {
        generator_has_prime_order::<P>();
        mul_by_cofactor_matches_mul::<P>();
        mul_is_homomorphic::<P>();
        mul_matches_double_and_add::<P>();
        prime_subgroup_membership::<P>();
        order_eight_point_is_small::<P>();
    }

    #[test]
    fn baby_jubjub() {
        all::<BabyJubJub>();
    }

    #[test]
    fn jubjub() {
        all::<Jubjub>();
    }

    /// Jubjub's parameters and group law agree with `ark-ed-on-bls12-381`,
    /// which uses the same coordinates.
    #[test]
    fn jubjub_matches_arkworks() {
        use ark_ec::{AffineRepr, CurveConfig, CurveGroup, twisted_edwards::TECurveConfig};
        use ark_ed_on_bls12_381::{EdwardsAffine, EdwardsConfig};

        assert_eq!(Jubjub::A, EdwardsConfig::COEFF_A);
        assert_eq!(Jubjub::D, EdwardsConfig::COEFF_D);
        assert_eq!(
            Jubjub::SUBGROUP_ORDER.into_bigint(),
            ark_ed_on_bls12_381::Fr::MODULUS
        );
        assert_eq!(1u64 << Jubjub::COFACTOR_LOG2, EdwardsConfig::COFACTOR[0]);

        let ours = |p: EdwardsAffine| Point::<Jubjub>::new(p.x, p.y);
        let g = EdwardsAffine::generator();
        assert_eq!(ours(g), Point::generator());

        let small = Point::<Jubjub>::order_eight().expect("rational 8-torsion");
        let torsion = EdwardsAffine::new_unchecked(small.x, small.y);
        let points = [
            g,
            (g * ark_ed_on_bls12_381::Fr::from(987_654_321u64)).into_affine(),
            torsion,
            (g + torsion).into_affine(),
        ];
        for p in points {
            for q in points {
                assert_eq!(
                    ours(p).checked_add(ours(q)),
                    Some(ours((p + q).into_affine()))
                );
            }
            assert_eq!(ours(p).double(), Some(ours((p + p).into_affine())));
            let k = ark_ed_on_bls12_381::Fr::from(0x0123_4567_89ab_cdefu64);
            assert_eq!(
                ours(p).checked_mul(ark_bls12_381::Fr::from(0x0123_4567_89ab_cdefu64)),
                Some(ours((p * k).into_affine()))
            );
            assert_eq!(
                ours(p).is_in_prime_subgroup(),
                p.is_in_correct_subgroup_assuming_on_curve()
            );
        }
    }
}
