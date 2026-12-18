//! The curves Groth16 proofs are made over, and the primitives defined over
//! their scalar fields.
//!
//! A deployment picks its curve at run time as a [`Curve`]. Code that needs
//! the curve's arkworks types is generic over [`ProvingCurve`], and
//! [`with_curve!`] connects the two.

#![no_std]

extern crate alloc;
#[cfg(any(test, feature = "witness"))]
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

/// Like [`for_each_curve!`], for tests that need a curve's compiled circuits,
/// keys or contracts: each `#[test]` runs only when the `CURVES` environment
/// variable selects its curve, and passes without running otherwise. `CURVES`
/// is a comma-separated list of curve names, or `all`; unset, it selects
/// BLS12-381. Attributes before the names apply to every generated test.
///
/// ```ignore
/// fn proves<C: ProvingCurve>() -> anyhow::Result<()> { /* ... */ }
///
/// zk_primitives::for_each_selected_curve!(#[ignore] proves);
/// // `CURVES=all cargo test -- --ignored proves` runs both
/// ```
#[macro_export]
macro_rules! for_each_selected_curve {
    ($(#[$attr:meta])* $($test:ident),+ $(,)?) => {
        $crate::for_each_selected_curve!(@each [$(#[$attr])*] $($test),+);
    };
    (@each $attrs:tt $($test:ident),+) => {$(
        $crate::for_each_selected_curve!(@one $attrs $test);
    )+};
    (@one [$(#[$attr:meta])*] $test:ident) => {
        mod $test {
            #[test]
            $(#[$attr])*
            fn bn254() -> impl ::std::process::Termination {
                $crate::selected_test::run(
                    $crate::Curve::Bn254,
                    ::std::env::var("CURVES").ok().as_deref(),
                    super::$test::<$crate::Bn254>,
                )
            }

            #[test]
            $(#[$attr])*
            fn bls12_381() -> impl ::std::process::Termination {
                $crate::selected_test::run(
                    $crate::Curve::Bls12_381,
                    ::std::env::var("CURVES").ok().as_deref(),
                    super::$test::<$crate::Bls12_381>,
                )
            }
        }
    };
}

#[doc(hidden)]
pub mod selected_test {
    use crate::Curve;

    /// What a test returns when its curve is not selected.
    pub trait Skipped {
        fn skipped() -> Self;
    }

    impl Skipped for () {
        fn skipped() -> Self {}
    }

    impl<E> Skipped for Result<(), E> {
        fn skipped() -> Self {
            Ok(())
        }
    }

    /// Whether `curves`, the value of `CURVES`, selects `curve`.
    ///
    /// # Panics
    ///
    /// Panics on a name that is not a curve, so a typo does not skip
    /// every test.
    pub fn selects(curves: Option<&str>, curve: Curve) -> bool {
        match curves.map(str::trim) {
            None | Some("") => curve == Curve::default(),
            Some("all") => true,
            Some(names) => names.split(',').any(|name| {
                let name = name.trim();
                name.parse::<Curve>()
                    .unwrap_or_else(|_| panic!("CURVES names an unknown curve: {name}"))
                    == curve
            }),
        }
    }

    pub fn run<T: Skipped>(curve: Curve, curves: Option<&str>, test: impl FnOnce() -> T) -> T {
        if selects(curves, curve) {
            test()
        } else {
            T::skipped()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn selects_bls12_381_by_default() {
            for curves in [None, Some(""), Some(" ")] {
                assert!(selects(curves, Curve::Bls12_381));
                assert!(!selects(curves, Curve::Bn254));
            }
        }

        #[test]
        fn selects_named_curves() {
            for curve in Curve::ALL {
                assert!(selects(Some("all"), curve));
                assert!(selects(Some("bn254, bls12-381"), curve));
                assert!(selects(Some(curve.name()), curve));
            }
            assert!(!selects(Some("bn254"), Curve::Bls12_381));
        }

        #[test]
        #[should_panic(expected = "unknown curve: bn256")]
        fn refuses_an_unknown_curve() {
            selects(Some("bn256"), Curve::Bn254);
        }

        #[test]
        fn skips_an_unselected_curve() {
            let ran: Result<(), &str> = run(Curve::Bn254, None, || Err("ran"));
            assert_eq!(ran, Ok(()));
            let ran: Result<(), &str> = run(Curve::Bn254, Some("bn254"), || Err("ran"));
            assert_eq!(ran, Err("ran"));
        }
    }
}
