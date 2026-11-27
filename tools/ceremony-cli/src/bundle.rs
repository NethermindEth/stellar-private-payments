//! Batch ceremony bundles: one tar per round holding a zkey for every circuit
//! in the lock plus a `ceremony.json` manifest.

use crate::lock::CircuitLock;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};
use tar::{Builder, EntryType, Header, HeaderMode};

/// Name of the manifest inside a bundle.
pub(crate) const MANIFEST_NAME: &str = "ceremony.json";

/// Round metadata stored in every bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    /// 0 for the initial setup, incremented by every contribution.
    pub(crate) round: u32,
    /// Contributor name, `None` for the initial setup.
    pub(crate) name: Option<String>,
    /// sha256 of the previous round's manifest.
    pub(crate) previous: Option<String>,
    pub(crate) circuits: BTreeMap<String, CircuitEntry>,
}

/// Hashes binding one circuit's zkey to its `.r1cs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CircuitEntry {
    pub(crate) r1cs: String,
    pub(crate) zkey: String,
}

/// File name of a circuit's zkey inside a bundle or work directory.
pub(crate) fn zkey_name(stem: &str) -> String {
    format!("{stem}.zkey")
}

/// Returns true when `path` names a bundle rather than a single zkey.
pub(crate) fn is_bundle(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tar"))
}

/// Hex-encoded sha256 of a file.
pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// Appends `suffix` to the full file name of `path`.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(suffix);
    PathBuf::from(name)
}

/// Writes the manifest and every circuit's zkey from `zkeys` into the tar at
/// `output`, and returns the manifest sha256. The tar is built under a
/// temporary name and renamed once complete.
pub(crate) fn write_bundle(output: &Path, manifest: &Manifest, zkeys: &Path) -> Result<String> {
    let mut json = serde_json::to_vec_pretty(manifest).context("failed to encode manifest")?;
    json.push(b'\n');
    let manifest_hash = hex::encode(Sha256::digest(&json));

    let partial = with_suffix(output, ".partial");
    let result = build_tar(&partial, &json, manifest, zkeys).and_then(|()| {
        fs::rename(&partial, output)
            .with_context(|| format!("failed to move bundle to {}", output.display()))
    });
    if result.is_err() {
        fs::remove_file(&partial).ok();
    }
    result.map(|()| manifest_hash)
}

fn build_tar(path: &Path, json: &[u8], manifest: &Manifest, zkeys: &Path) -> Result<()> {
    let file =
        fs::File::create(path).with_context(|| format!("failed to create {}", path.display()))?;
    let mut builder = Builder::new(file);
    builder.mode(HeaderMode::Deterministic);

    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(u64::try_from(json.len()).context("manifest too large")?);
    builder
        .append_data(&mut header, MANIFEST_NAME, json)
        .context("failed to add manifest to bundle")?;

    for stem in manifest.circuits.keys() {
        let name = zkey_name(stem);
        builder
            .append_path_with_name(zkeys.join(&name), &name)
            .with_context(|| format!("failed to add {name} to bundle"))?;
    }

    let file = builder
        .into_inner()
        .with_context(|| format!("failed to write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to flush {}", path.display()))
}

/// Describes the inputs of a batch run, so a work directory is only resumed
/// by a run over the same input, ptau and circuits.
pub(crate) fn run_source(input: &str, ptau: &Path, lock: &CircuitLock) -> Result<String> {
    let ptau = fs::canonicalize(ptau)
        .with_context(|| format!("failed to resolve ptau path {}", ptau.display()))?;
    let mut source = format!("input {input}\nptau {}\n", ptau.display());
    for stem in lock.stems() {
        source.push_str(&format!("{stem} {}\n", lock.r1cs_hash(stem)?));
    }
    Ok(source)
}

/// Directory next to a bundle's output where per-circuit zkeys are produced.
/// A zkey only appears in `output/` once verified, so a rerun of the same
/// batch skips circuits that are already there.
pub(crate) struct WorkDir {
    root: PathBuf,
}

impl WorkDir {
    /// Opens the work directory for `output`, resuming it if a previous run
    /// with the same `source` left it behind.
    pub(crate) fn open(output: &Path, source: &str) -> Result<Self> {
        let root = output.with_extension("work");
        let marker = root.join("source");
        if root.exists() {
            let existing = fs::read_to_string(&marker)
                .with_context(|| format!("failed to read {}", marker.display()))?;
            if existing != source {
                bail!(
                    "work directory {} was left by a run with different inputs; \
                     remove it to start over",
                    root.display()
                );
            }
            println!("[info] resuming from {}", root.display());
        } else {
            fs::create_dir_all(root.join("output"))
                .with_context(|| format!("failed to create {}", root.display()))?;
            fs::write(&marker, source)
                .with_context(|| format!("failed to write {}", marker.display()))?;
        }
        Ok(Self { root })
    }

    /// Directory holding verified per-circuit zkeys.
    pub(crate) fn output(&self) -> PathBuf {
        self.root.join("output")
    }

    /// Deletes the work directory once its bundle is written.
    pub(crate) fn remove(self) -> Result<()> {
        fs::remove_dir_all(&self.root)
            .with_context(|| format!("failed to remove {}", self.root.display()))
    }
}
