//! Circuit lock (`circuits.json`) pinning the `.r1cs` sha256 of every circuit.

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

/// Expected `.r1cs` sha256 for each circuit stem in the lock.
pub(crate) struct CircuitLock {
    path: PathBuf,
    r1cs: BTreeMap<String, String>,
}

impl CircuitLock {
    /// Reads the lock. Entries without an `r1cs` hash, such as `version` and
    /// `meta`, are ignored.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let json = fs::read_to_string(path)
            .with_context(|| format!("failed to read circuit lock {}", path.display()))?;
        let entries: serde_json::Value = serde_json::from_str(&json)
            .with_context(|| format!("failed to parse circuit lock {}", path.display()))?;
        let entries = entries
            .as_object()
            .ok_or_else(|| anyhow!("circuit lock {} is not a JSON object", path.display()))?;
        let r1cs = entries
            .iter()
            .filter_map(|(stem, entry)| {
                let hash = entry.get("r1cs")?.as_str()?;
                Some((stem.clone(), hash.to_owned()))
            })
            .collect();
        Ok(Self {
            path: path.to_path_buf(),
            r1cs,
        })
    }

    /// Circuit stems in the lock, in sorted order.
    pub(crate) fn stems(&self) -> impl Iterator<Item = &str> {
        self.r1cs.keys().map(String::as_str)
    }

    /// Returns the r1cs sha256 the lock records for `stem`.
    pub(crate) fn r1cs_hash(&self, stem: &str) -> Result<&str> {
        self.r1cs.get(stem).map(String::as_str).ok_or_else(|| {
            anyhow!(
                "circuit lock {} has no r1cs hash for `{stem}`",
                self.path.display()
            )
        })
    }

    /// Checks that the `.r1cs` sha256 matches the hash recorded for its file
    /// stem.
    pub(crate) fn check(&self, r1cs: &Path) -> Result<()> {
        let stem = r1cs
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("invalid circuit file name: {}", r1cs.display()))?;
        let want = self.r1cs_hash(stem)?;

        let bytes =
            fs::read(r1cs).with_context(|| format!("failed to read circuit {}", r1cs.display()))?;
        let got = hex::encode(Sha256::digest(&bytes));
        if got != want {
            bail!(
                "circuit {} does not match {}: expected sha256 {want}, got {got}",
                r1cs.display(),
                self.path.display()
            );
        }
        Ok(())
    }
}
