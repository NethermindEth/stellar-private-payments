use ark_ff::{BigInteger, PrimeField};
use num_bigint::{BigInt, BigUint};
use std::{ops::AddAssign, path::PathBuf};
use zk_primitives::ProvingCurve;

/// Poseidon2 hash of two field elements using optimized compression mode
///
/// # Arguments
///
/// * `left` - First field element to hash
/// * `right` - Second field element to hash
///
/// # Returns
///
/// Returns the first element of the permutation result after adding the inputs.
pub fn poseidon2_compression<C: ProvingCurve>(left: C::Fr, right: C::Fr) -> C::Fr {
    let mut perm = C::poseidon2_t2(&[left, right]);
    perm[0].add_assign(&left);
    perm[1].add_assign(&right);
    perm[0] // By default, we truncate to one element
}

/// Poseidon2 hash of 2 field elements (t = 3, r=2, c=1)
///
/// Performs a Poseidon2 permutation on two field elements with an optional
/// domain separator, returning the first element (state\[0\]).
///
/// # Arguments
///
/// * `a` - First field element to hash
/// * `b` - Second field element to hash
/// * `dom_sep` - Optional domain separator (uses 0 if None)
///
/// # Returns
///
/// Returns the first lane (state\[0\]) of the permutation result.
pub fn poseidon2_hash2<C: ProvingCurve>(a: C::Fr, b: C::Fr, dom_sep: Option<C::Fr>) -> C::Fr {
    let perm = C::poseidon2_t3(&[a, b, dom_sep.unwrap_or_default()]);
    perm[0]
}

/// Poseidon2 hash of 3 field elements (t = 4, r=3, c=1)
///
/// Performs a Poseidon2 permutation on three field elements with an optional
/// domain separator, returning the first element (state\[0\]).
///
/// # Arguments
///
/// * `a` - First field element to hash
/// * `b` - Second field element to hash
/// * `c` - Third field element to hash
/// * `dom_sep` - Optional domain separator (uses 0 if None)
///
/// # Returns
///
/// Returns the first element (state\[0\]) of the permutation result.
pub fn poseidon2_hash3<C: ProvingCurve>(
    a: C::Fr,
    b: C::Fr,
    c: C::Fr,
    dom_sep: Option<C::Fr>,
) -> C::Fr {
    let perm = C::poseidon2_t4(&[a, b, c, dom_sep.unwrap_or_default()]);
    perm[0]
}

/// Convert a field `Scalar` into a signed `BigInt`
///  
/// # Arguments
///
/// * `s` - Field element scalar to convert
///
/// # Returns
///
/// Returns the scalar as a signed `BigInt` value.
pub fn scalar_to_bigint<F: PrimeField>(s: F) -> BigInt {
    let bi = s.into_bigint();
    let bytes_le = bi.to_bytes_le();
    let u = BigUint::from_bytes_le(&bytes_le);
    BigInt::from(u)
}

/// Load the compiled WASM and R1CS artifacts for a circuit by name from
/// `target/circuits-artifacts/<curve>/` (`make circuits CURVE=<curve>`).
pub fn load_artifacts<C: ProvingCurve>(name: &str) -> anyhow::Result<(PathBuf, PathBuf)> {
    let publish = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/circuits-artifacts")
        .join(C::ID.name());

    let wasm = publish.join(format!("{name}.wasm"));
    let r1cs = publish.join(format!("{name}.r1cs"));
    if wasm.is_file() && r1cs.is_file() {
        return Ok((wasm, r1cs));
    }

    artifacts_in_out_dir(&publish.join("out"), name).ok_or_else(|| {
        anyhow::anyhow!(
            "artifacts for `{name}` not found; run \
                 `make circuits CURVE={} TESTS=1`",
            C::ID.name()
        )
    })
}

fn artifacts_in_out_dir(out_dir: &std::path::Path, name: &str) -> Option<(PathBuf, PathBuf)> {
    let wasm = out_dir.join(format!("wasm/{name}_js/{name}.wasm"));
    let r1cs = out_dir.join(format!("{name}.r1cs"));
    (wasm.is_file() && r1cs.is_file()).then_some((wasm, r1cs))
}
