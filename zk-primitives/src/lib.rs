//! The curves Groth16 proofs are made over, and the primitives defined over
//! their scalar fields.
//!
//! A deployment picks its curve at run time as a [`Curve`]. Code that needs
//! the curve's arkworks types is generic over [`ProvingCurve`], and
//! [`with_curve!`] connects the two.

#![no_std]

extern crate alloc;
#[cfg(feature = "witness")]
extern crate std;

mod curve;
pub mod edwards;
mod proving;
pub mod soroban;
#[cfg(feature = "witness")]
pub mod witness;

pub use curve::{Curve, UnknownCurve};
pub use proving::{Bls12_381, Bn254, EmbeddedPoint, ProvingCurve};

/// Evaluates `$body` with `$C` naming the [`ProvingCurve`] type of the runtime
/// [`Curve`] `$curve`.
///
/// ```
/// use zk_primitives::{Curve, ProvingCurve, with_curve};
///
/// fn proof_len<C: ProvingCurve>() -> usize {
///     C::ID.proof_bytes()
/// }
///
/// assert_eq!(with_curve!(Curve::Bn254, C => proof_len::<C>()), 256);
/// ```
#[macro_export]
macro_rules! with_curve {
    ($curve:expr, $C:ident => $body:expr) => {
        match $curve {
            $crate::Curve::Bn254 => {
                type $C = $crate::Bn254;
                $body
            }
            $crate::Curve::Bls12_381 => {
                type $C = $crate::Bls12_381;
                $body
            }
        }
    };
}

/// Defines, for each generic test function `$test::<C: ProvingCurve>()`, a
/// module `$test` with one `#[test]` per [`Curve`] that runs it. The function
/// may return anything a `#[test]` may.
///
/// ```ignore
/// fn hashes_agree<C: ProvingCurve>() { /* ... */ }
///
/// zk_primitives::for_each_curve!(hashes_agree);
/// // runs as `hashes_agree::bn254` and `hashes_agree::bls12_381`
/// ```
#[macro_export]
macro_rules! for_each_curve {
    ($($test:ident),+ $(,)?) => {$(
        mod $test {
            #[test]
            fn bn254() -> impl ::std::process::Termination {
                super::$test::<$crate::Bn254>()
            }

            #[test]
            fn bls12_381() -> impl ::std::process::Termination {
                super::$test::<$crate::Bls12_381>()
            }
        }
    )+};
}
