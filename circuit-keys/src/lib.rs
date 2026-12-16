//! Shared helpers for emitting Groth16 key material in the repo-specific
//! formats used by deployments and tests.
//!
//! This crate centralizes serialization/encoding so that
//! `tools/circuit-compiler` and `tools/ceremony-cli` produce identical outputs.

use anyhow::{Context, Result, anyhow, bail};
use ark_ec::{
    AffineRepr,
    short_weierstrass::{Affine, SWCurveConfig},
};
use ark_ff::{BigInteger, Field, PrimeField};
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_serialize::CanonicalSerialize;
use num_bigint::BigUint;
use serde_json::{Value, json};
use std::{
    fs,
    fs::{File, OpenOptions},
    io::Write,
    path::Path,
};
use zk_primitives::{ProvingCurve, soroban};

#[cfg(unix)]
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("missing parent directory for {}", path.display()))?;

    let file_name = path
        .file_name()
        .with_context(|| format!("missing file name for {}", path.display()))?
        .to_string_lossy();

    let pid = std::process::id();
    let mut temp_path = parent.join(format!(".{file_name}.tmp.{pid}"));

    let mut temp_file = None;
    for attempt in 0u32..1000 {
        if attempt != 0 {
            temp_path = parent.join(format!(".{file_name}.tmp.{pid}.{attempt}"));
        }

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => {
                temp_file = Some(file);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to create temp file {}", temp_path.display())
                });
            }
        }
    }

    let result = (|| -> Result<()> {
        let mut temp_file = temp_file
            .with_context(|| format!("failed to create unique temp file for {}", path.display()))?;

        temp_file
            .write_all(bytes)
            .with_context(|| format!("failed to write temp file {}", temp_path.display()))?;
        temp_file
            .sync_all()
            .with_context(|| format!("failed to sync temp file {}", temp_path.display()))?;
        drop(temp_file);

        fs::rename(&temp_path, path).with_context(|| {
            format!(
                "failed to rename temp file {} to {}",
                temp_path.display(),
                path.display()
            )
        })?;

        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result?;

    // Ensure rename is durably recorded.
    File::open(parent)
        .with_context(|| format!("failed to open parent directory {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("failed to sync parent directory {}", parent.display()))?;

    Ok(())
}

#[cfg(not(unix))]
fn atomic_write(path: &Path, _bytes: &[u8]) -> Result<()> {
    Err(anyhow!(
        "atomic writes are currently supported only on unix targets (attempted: {})",
        path.display()
    ))
}

/// Writes a Groth16 proving key as compressed arkworks bytes.
pub fn write_proving_key_bin<C: ProvingCurve>(
    pk: &ProvingKey<C::Engine>,
    path: &Path,
) -> Result<()> {
    let mut bytes = Vec::new();
    pk.serialize_compressed(&mut bytes)
        .map_err(|e| anyhow!("failed to serialize proving key: {e}"))?;
    atomic_write(path, &bytes).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

/// Writes a Groth16 verifying key as snarkjs-compatible JSON.
pub fn write_vk_snarkjs_json<C: ProvingCurve>(
    vk: &VerifyingKey<C::Engine>,
    path: &Path,
) -> Result<()> {
    let json_str = serde_json::to_string_pretty(&vk_to_snarkjs_json::<C>(vk))?;
    atomic_write(path, json_str.as_bytes())
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

/// Converts an ark-groth16 verifying key into the snarkjs JSON format used by
/// this repo.
pub fn vk_to_snarkjs_json<C: ProvingCurve>(vk: &VerifyingKey<C::Engine>) -> Value {
    json!({
        "protocol": "groth16",
        "curve": C::ID.circom_prime(),
        "nPublic": vk.gamma_abc_g1.len().saturating_sub(1),
        "vk_alpha_1": g1_to_snarkjs(&vk.alpha_g1),
        "vk_beta_2": g2_to_snarkjs(&vk.beta_g2),
        "vk_gamma_2": g2_to_snarkjs(&vk.gamma_g2),
        "vk_delta_2": g2_to_snarkjs(&vk.delta_g2),
        "IC": vk.gamma_abc_g1.iter().map(g1_to_snarkjs).collect::<Vec<_>>(),
    })
}

/// Parses a verifying key in the snarkjs JSON format of
/// [`vk_to_snarkjs_json`], checking its `curve` and that every point is in the
/// prime-order subgroup.
pub fn vk_from_snarkjs_json<C: ProvingCurve>(json: &Value) -> Result<VerifyingKey<C::Engine>> {
    let curve = json["curve"].as_str().context("VK has no `curve`")?;
    if curve != C::ID.circom_prime() {
        bail!("VK is over `{curve}`, expected `{}`", C::ID.circom_prime());
    }
    let ic = json["IC"].as_array().context("VK `IC` is not an array")?;
    Ok(VerifyingKey {
        alpha_g1: point_from_snarkjs(&json["vk_alpha_1"]).context("vk_alpha_1")?,
        beta_g2: point_from_snarkjs(&json["vk_beta_2"]).context("vk_beta_2")?,
        gamma_g2: point_from_snarkjs(&json["vk_gamma_2"]).context("vk_gamma_2")?,
        delta_g2: point_from_snarkjs(&json["vk_delta_2"]).context("vk_delta_2")?,
        gamma_abc_g1: ic
            .iter()
            .enumerate()
            .map(|(i, p)| point_from_snarkjs(p).with_context(|| format!("IC[{i}]")))
            .collect::<Result<_>>()?,
    })
}

/// Coordinates of `p` over the base prime field, `x` then `y`; zeros for the
/// point at infinity.
fn coordinates<P: SWCurveConfig>(
    p: &Affine<P>,
) -> [Vec<<P::BaseField as Field>::BasePrimeField>; 2] {
    let (x, y) = p.xy().unwrap_or_default();
    [
        x.to_base_prime_field_elements().collect(),
        y.to_base_prime_field_elements().collect(),
    ]
}

fn g1_to_snarkjs<P: SWCurveConfig>(p: &Affine<P>) -> Value {
    let [x, y] = coordinates(p);
    json!([to_decimal(&x[0]), to_decimal(&y[0]), "1"])
}

fn g2_to_snarkjs<P: SWCurveConfig>(p: &Affine<P>) -> Value {
    let [x, y] = coordinates(p);
    json!([
        x.iter().map(to_decimal).collect::<Vec<_>>(),
        y.iter().map(to_decimal).collect::<Vec<_>>(),
        ["1", "0"]
    ])
}

fn to_decimal<F: PrimeField>(f: &F) -> String {
    BigUint::from_bytes_be(&f.into_bigint().to_bytes_be()).to_string()
}

/// Parses a canonical decimal element of `F`.
fn from_decimal<F: PrimeField>(value: &Value) -> Result<F> {
    let value = value.as_str().context("field element is not a string")?;
    let n = BigUint::parse_bytes(value.as_bytes(), 10)
        .with_context(|| format!("invalid decimal field element: {value}"))?;
    let modulus = BigUint::from_bytes_be(&F::MODULUS.to_bytes_be());
    if n >= modulus {
        bail!("field element {value} is not below the modulus");
    }
    Ok(F::from_be_bytes_mod_order(&n.to_bytes_be()))
}

/// An element of `P`'s base field from its base-prime-field coordinates.
fn base_field<P: SWCurveConfig>(value: &Value) -> Result<P::BaseField> {
    let elems = match value.as_array() {
        Some(parts) => parts.iter().map(from_decimal).collect::<Result<Vec<_>>>()?,
        None => vec![from_decimal(value)?],
    };
    P::BaseField::from_base_prime_field_elems(elems)
        .context("wrong number of coordinates for the field")
}

fn point_from_snarkjs<P: SWCurveConfig>(value: &Value) -> Result<Affine<P>> {
    let parts = value.as_array().context("point is not an array")?;
    let [x, y, ..] = parts.as_slice() else {
        bail!("point has fewer than two coordinates");
    };
    let point = Affine::<P>::new_unchecked(base_field::<P>(x)?, base_field::<P>(y)?);
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        bail!("point is not in the prime-order subgroup");
    }
    Ok(point)
}

/// Writes a Soroban-friendly binary representation of the verifying key.
///
/// Layout, with point encodings from [`zk_primitives::soroban`]:
/// - alpha (G1)
/// - beta, gamma, delta (G2)
/// - ic_count (u32 LE)
/// - IC points (G1)
pub fn write_vk_soroban_bin<C: ProvingCurve>(
    vk: &VerifyingKey<C::Engine>,
    path: &Path,
) -> Result<()> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&soroban::g1_bytes::<C>(&vk.alpha_g1));
    bytes.extend_from_slice(&soroban::g2_bytes::<C>(&vk.beta_g2));
    bytes.extend_from_slice(&soroban::g2_bytes::<C>(&vk.gamma_g2));
    bytes.extend_from_slice(&soroban::g2_bytes::<C>(&vk.delta_g2));

    let ic_count = u32::try_from(vk.gamma_abc_g1.len()).context("IC count exceeds u32 max")?;
    bytes.extend_from_slice(&ic_count.to_le_bytes());

    for ic in &vk.gamma_abc_g1 {
        bytes.extend_from_slice(&soroban::g1_bytes::<C>(ic));
    }

    atomic_write(path, &bytes).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

/// Writes a Rust source file containing VK constants for Soroban contracts.
pub fn write_vk_rust_const<C: ProvingCurve>(
    vk: &VerifyingKey<C::Engine>,
    path: &Path,
) -> Result<()> {
    atomic_write(path, vk_rust_const::<C>(vk).as_bytes())
        .with_context(|| format!("failed to write {}", path.display()))
}

fn vk_rust_const<C: ProvingCurve>(vk: &VerifyingKey<C::Engine>) -> String {
    let g1 = C::ID.g1_bytes();
    let g2 = C::ID.g2_bytes();
    let ic_count = vk.gamma_abc_g1.len();

    let mut content = String::new();
    content.push_str("//! Auto-generated verification key constants for Soroban contracts.\n");
    content.push_str("//! DO NOT EDIT - regenerate from the final ceremony zkey.\n\n");
    content.push_str("#![allow(dead_code)]\n\n");
    content.push_str(&format!(
        "pub const VK_ALPHA: [u8; {g1}] = {:?};\n\n",
        soroban::g1_bytes::<C>(&vk.alpha_g1)
    ));
    content.push_str(&format!(
        "pub const VK_BETA: [u8; {g2}] = {:?};\n\n",
        soroban::g2_bytes::<C>(&vk.beta_g2)
    ));
    content.push_str(&format!(
        "pub const VK_GAMMA: [u8; {g2}] = {:?};\n\n",
        soroban::g2_bytes::<C>(&vk.gamma_g2)
    ));
    content.push_str(&format!(
        "pub const VK_DELTA: [u8; {g2}] = {:?};\n\n",
        soroban::g2_bytes::<C>(&vk.delta_g2)
    ));
    content.push_str(&format!("pub const VK_IC_COUNT: usize = {ic_count};\n\n"));
    content.push_str(&format!("pub const VK_IC: [[u8; {g1}]; {ic_count}] = [\n"));
    for ic in &vk.gamma_abc_g1 {
        content.push_str(&format!("    {:?},\n", soroban::g1_bytes::<C>(ic)));
    }
    content.push_str("];\n");
    content
}

#[cfg(all(test, unix))]
mod tests {
    use super::atomic_write;
    use anyhow::Result;
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::atomic::{AtomicUsize, Ordering},
    };

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn unique_test_dir(prefix: &str) -> Result<PathBuf> {
        let mut dir = std::env::temp_dir();
        let count = COUNTER.fetch_add(1, Ordering::SeqCst);
        dir.push(format!(
            "circuit_keys_{prefix}_{}_{}",
            std::process::id(),
            count
        ));
        fs::create_dir(&dir)?;
        Ok(dir)
    }

    fn list_file_names(dir: &Path) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            names.push(entry.file_name().to_string_lossy().to_string());
        }
        names.sort();
        Ok(names)
    }

    #[cfg_attr(miri, ignore = "Filesystem I/O not supported under Miri isolation")]
    #[test]
    fn atomic_write_replaces_contents_and_cleans_up_temp() -> Result<()> {
        let dir = unique_test_dir("atomic_write")?;
        let path = dir.join("vk.json");

        atomic_write(&path, b"first")?;
        atomic_write(&path, b"second")?;

        let contents = fs::read(&path)?;
        assert_eq!(contents, b"second");

        let names = list_file_names(&dir)?;
        assert_eq!(names, vec!["vk.json".to_string()]);

        fs::remove_dir_all(&dir)?;
        Ok(())
    }
}

#[cfg(test)]
mod committed_keys {
    use super::*;
    use std::path::PathBuf;
    use zk_primitives::{Bn254, Curve, ProvingCurve, with_curve};

    /// Verifying keys under `deployments/<network>/circuit_keys/<curve>`, as
    /// `(curve, dir, stem)` with the file being `<stem>_vk.json`.
    fn committed_vks() -> Result<Vec<(Curve, PathBuf, String)>> {
        let deployments = Path::new(env!("CARGO_MANIFEST_DIR")).join("../deployments");
        let mut vks = Vec::new();
        for network in fs::read_dir(&deployments)? {
            let network = network?.path();
            for curve in Curve::ALL {
                let dir = network.join("circuit_keys").join(curve.name());
                let Ok(files) = fs::read_dir(&dir) else {
                    continue;
                };
                for file in files {
                    let name = file?.file_name().to_string_lossy().into_owned();
                    if let Some(stem) = name.strip_suffix("_vk.json") {
                        vks.push((curve, dir.clone(), stem.to_owned()));
                    }
                }
            }
        }
        if vks.is_empty() {
            bail!("no committed verifying keys found");
        }
        Ok(vks)
    }

    fn read(dir: &Path, file: &str) -> Result<Vec<u8>> {
        let path = dir.join(file);
        fs::read(&path).with_context(|| format!("read {}", path.display()))
    }

    fn reproduce<C: ProvingCurve>(dir: &Path, stem: &str) -> Result<()> {
        let json: Value = serde_json::from_slice(&read(dir, &format!("{stem}_vk.json"))?)?;
        let vk = vk_from_snarkjs_json::<C>(&json)?;

        assert_eq!(vk_to_snarkjs_json::<C>(&vk), json, "{stem}_vk.json");
        assert_eq!(
            vk_rust_const::<C>(&vk).into_bytes(),
            read(dir, &format!("{stem}_vk_const.rs"))?,
            "{stem}_vk_const.rs"
        );

        let soroban_bin = std::env::temp_dir().join(format!(
            "circuit_keys_{}_{stem}_{}_vk_soroban.bin",
            C::ID.name(),
            std::process::id()
        ));
        write_vk_soroban_bin::<C>(&vk, &soroban_bin)?;
        let written = fs::read(&soroban_bin)?;
        fs::remove_file(&soroban_bin)?;
        assert_eq!(
            written,
            read(dir, &format!("{stem}_vk_soroban.bin"))?,
            "{stem}_vk_soroban.bin"
        );
        Ok(())
    }

    #[cfg_attr(miri, ignore = "Filesystem I/O not supported under Miri isolation")]
    #[test]
    fn encodings_reproduce_the_committed_files() -> Result<()> {
        for (curve, dir, stem) in committed_vks()? {
            with_curve!(curve, C => reproduce::<C>(&dir, &stem))?;
        }
        Ok(())
    }

    #[cfg_attr(miri, ignore = "Filesystem I/O not supported under Miri isolation")]
    #[test]
    fn rejects_another_curve_and_points_off_the_curve() -> Result<()> {
        let (_, dir, stem) = committed_vks()?
            .into_iter()
            .find(|(curve, ..)| *curve == Curve::Bn254)
            .context("no committed BN254 verifying key")?;
        let json: Value = serde_json::from_slice(&read(&dir, &format!("{stem}_vk.json"))?)?;

        let mut other = json.clone();
        other["curve"] = json!("bls12381");
        assert!(vk_from_snarkjs_json::<Bn254>(&other).is_err());

        let mut off_curve = json;
        off_curve["vk_alpha_1"][1] = json!("1");
        assert!(vk_from_snarkjs_json::<Bn254>(&off_curve).is_err());
        Ok(())
    }
}
