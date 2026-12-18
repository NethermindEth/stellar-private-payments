//! Build script for `circom-groth16-verifier`.
//!
//! Reads a snarkjs `verification_key.json` and generates `vk.rs` in the Cargo
//! output directory.  `lib.rs` includes that file at compile time, embedding
//! the verification key as static byte arrays with no persistent storage, and
//! `VkCurve`, the pairing backend of the key's `curve`.
//!
//! A Cargo feature picks the key file. Each `policy_tx_2_2[_<key>]_vk.json`
//! and `keyOwnership_vk.json` in `deployments/<network>/circuit_keys/<curve>`
//! has the feature `vk-<network>-<curve>-<key>`, lowercased, with `_` as `-`
//! and the empty key as `none`: `vk-testnet-bn254-b-gvk-t` embeds
//! `bn254/policy_tx_2_2_B_gvk_T_vk.json`. The key must be over its directory's
//! curve. With no `vk-*` feature on, `VERIFIER_VK_JSON` names the key file.
//!
//! The script panics when more than one `vk-*` feature is on. With one on, it
//! panics when the feature matches no key file or two key files map to one
//! feature. With none on, it reads no `deployments/` file and panics when
//! `VERIFIER_VK_JSON` is unset.
//!
//! # Usage
//!
//! ```bash
//! cargo build -p circom-groth16-verifier --release --features vk-testnet-bn254-b
//! VERIFIER_VK_JSON=/path/to/verification_key.json \
//!   cargo build -p circom-groth16-verifier --release
//! ```

use std::{
    collections::HashMap,
    env,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

use serde_json::Value;
use zk_primitives::{Curve, ProvingCurve, soroban, with_curve};

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));

    let features: Vec<String> = env::var("CARGO_CFG_FEATURE")
        .unwrap_or_default()
        .split(',')
        .filter(|f| f.starts_with("vk-"))
        .map(str::to_owned)
        .collect();
    let (path, dir_curve) = match features.as_slice() {
        [] => {
            println!("cargo:rerun-if-env-changed=VERIFIER_VK_JSON");
            let path = PathBuf::from(env::var("VERIFIER_VK_JSON").expect(
                "no vk-* feature is on and VERIFIER_VK_JSON is not set; enable one \
                 vk-<network>-<curve>-<key> feature or set VERIFIER_VK_JSON to a key file",
            ));
            (path, None)
        }
        [feature] => {
            let (path, curve) = key_files().remove(feature).unwrap_or_else(|| {
                panic!("feature `{feature}` matches no key file in deployments/*/circuit_keys/*")
            });
            (path, Some(curve))
        }
        _ => panic!(
            "enable at most one vk-* feature, got {}",
            features.join(", ")
        ),
    };
    println!("cargo:rerun-if-changed={}", path.display());
    let json = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read VK file `{}`: {e}", path.display()));
    let content = vk_rs_from_json(&json, dir_curve);

    fs::write(out_dir.join("vk.rs"), content).expect("failed to write vk.rs");
}

/// Maps each `vk-*` feature to the key file it embeds and its directory's
/// curve.
fn key_files() -> HashMap<String, (PathBuf, Curve)> {
    // Not `env!`: Cargo reuses this binary across worktrees sharing a target.
    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set");
    let deployments = Path::new(&manifest_dir).join("../../deployments");
    let mut keys: HashMap<String, (PathBuf, Curve)> = HashMap::new();
    for network in fs::read_dir(&deployments).expect("failed to list deployments/") {
        let network = network.expect("failed to read deployments/").file_name();
        for curve in Curve::ALL {
            let dir = deployments
                .join(&network)
                .join("circuit_keys")
                .join(curve.name());
            let Ok(files) = fs::read_dir(dir) else {
                continue;
            };
            for file in files {
                let path = file.expect("failed to read circuit_keys/").path();
                let Some(key) = path.file_name().and_then(|n| n.to_str()).and_then(key_name) else {
                    continue;
                };
                let feature = format!("vk-{}-{}-{key}", network.to_string_lossy(), curve.name())
                    .to_lowercase()
                    .replace('_', "-");
                if let Some((other, _)) = keys.insert(feature.clone(), (path.clone(), curve)) {
                    panic!(
                        "`{}` and `{}` both map to feature `{feature}`",
                        other.display(),
                        path.display()
                    );
                }
            }
        }
    }
    keys
}

/// Returns the key a `circuit_keys` file name carries, `none` for the plain
/// policy key, or `None` when the file is not a verifier key.
fn key_name(file: &str) -> Option<&str> {
    let stem = file.strip_suffix("_vk.json")?;
    if stem == "keyOwnership" {
        return Some(stem);
    }
    match stem.strip_prefix("policy_tx_2_2")? {
        "" => Some("none"),
        rest => rest.strip_prefix('_'),
    }
}

/// Render a byte slice as a Rust array literal (`[0x.., 0x.., ...]`).
fn fmt_bytes(bytes: &[u8]) -> String {
    let mut s = String::from("[");
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        write!(s, "0x{b:02x}").expect("infallible write to String");
    }
    s.push(']');
    s
}

/// The `backend` type in `lib.rs` that verifies over `curve`.
fn backend(curve: Curve) -> &'static str {
    match curve {
        Curve::Bn254 => "Bn254",
        Curve::Bls12_381 => "Bls12_381",
    }
}

/// Generate the contents of `vk.rs` from a snarkjs `verification_key.json`,
/// which must be over `expected` when given.
fn vk_rs_from_json(json: &str, expected: Option<Curve>) -> String {
    let v: Value = serde_json::from_str(json).expect("VK file is not valid JSON");
    let prime = v["curve"].as_str().expect("VK has no `curve`");
    let curve = Curve::ALL
        .into_iter()
        .find(|c| c.circom_prime() == prime)
        .unwrap_or_else(|| panic!("VK is over `{prime}`, which is not a supported curve"));
    if let Some(expected) = expected {
        assert_eq!(
            curve,
            expected,
            "VK is over `{prime}` but sits in the `{}` key directory",
            expected.name()
        );
    }
    with_curve!(curve, C => vk_rs::<C>(&v))
}

fn vk_rs<C: ProvingCurve>(v: &Value) -> String {
    let vk = circuit_keys::vk_from_snarkjs_json::<C>(v)
        .unwrap_or_else(|e| panic!("invalid VK file: {e:#}"));

    let alpha = soroban::g1_bytes::<C>(&vk.alpha_g1);
    let beta = soroban::g2_bytes::<C>(&vk.beta_g2);
    let gamma = soroban::g2_bytes::<C>(&vk.gamma_g2);
    let delta = soroban::g2_bytes::<C>(&vk.delta_g2);
    let g1 = C::ID.g1_bytes();
    let g2 = C::ID.g2_bytes();

    let ic_len = vk.gamma_abc_g1.len();
    let ic_items: Vec<String> = vk
        .gamma_abc_g1
        .iter()
        .map(|pt| fmt_bytes(&soroban::g1_bytes::<C>(pt)))
        .collect();

    let mut out = String::new();
    writeln!(out, "// Auto-generated by build.rs — do not edit manually.")
        .expect("infallible write to String");
    writeln!(out, "type VkCurve = backend::{};", backend(C::ID))
        .expect("infallible write to String");
    writeln!(
        out,
        "const VK_ALPHA_G1: [u8; {g1}] = {};",
        fmt_bytes(&alpha)
    )
    .expect("infallible write to String");
    writeln!(out, "const VK_BETA_G2: [u8; {g2}] = {};", fmt_bytes(&beta))
        .expect("infallible write to String");
    writeln!(
        out,
        "const VK_GAMMA_G2: [u8; {g2}] = {};",
        fmt_bytes(&gamma)
    )
    .expect("infallible write to String");
    writeln!(
        out,
        "const VK_DELTA_G2: [u8; {g2}] = {};",
        fmt_bytes(&delta)
    )
    .expect("infallible write to String");
    writeln!(
        out,
        "const VK_IC: [[u8; {g1}]; {ic_len}] = [{}];",
        ic_items.join(",")
    )
    .expect("infallible write to String");
    out
}
