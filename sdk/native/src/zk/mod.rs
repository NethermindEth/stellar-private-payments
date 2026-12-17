//! Zero-knowledge proving stack: circuit crypto, Groth16, witness generation,
//! and selective-disclosure receipt validation.

#[cfg(feature = "parallel")]
mod chunked_msm;
pub mod circom_reduction;
pub mod crypto;
pub mod disclosure;
pub mod encryption;
pub mod flows;
pub mod gvk;
pub mod merkle;
pub mod notes;
pub mod prover;
pub mod r1cs;
pub mod serialization;
pub mod sparse_merkle;
pub mod types;
pub mod witness;

/// The committed testnet keys of `curve` and the circuits `make circuits`
/// built for it, as `(keys, circuits)`.
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) fn test_artifact_dirs(
    curve: zk_primitives::Curve,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    (
        repo.join("deployments/testnet/circuit_keys")
            .join(curve.name()),
        repo.join("target/circuits-artifacts").join(curve.name()),
    )
}
