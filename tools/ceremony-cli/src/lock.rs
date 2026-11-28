//! Circuit lock (`circuits.json`) pinning the `.r1cs` sha256 of every circuit.

use crate::sha256_file;
use anyhow::{Context, Result, anyhow, bail};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

pub(crate) struct CircuitLock {
    path: PathBuf,
    r1cs: BTreeMap<String, String>,
}

impl CircuitLock {
    /// Entries without an `r1cs` hash, such as `version` and `meta`, are
    /// ignored.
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

    pub(crate) fn stems(&self) -> impl Iterator<Item = &str> {
        self.r1cs.keys().map(String::as_str)
    }

    pub(crate) fn r1cs_hash(&self, stem: &str) -> Result<&str> {
        self.r1cs.get(stem).map(String::as_str).ok_or_else(|| {
            anyhow!(
                "circuit lock {} has no r1cs hash for `{stem}`",
                self.path.display()
            )
        })
    }

    /// Checks the `.r1cs` against the hash recorded for its file stem.
    pub(crate) fn check(&self, r1cs: &Path) -> Result<()> {
        let stem = r1cs
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("invalid circuit file name: {}", r1cs.display()))?;
        let want = self.r1cs_hash(stem)?;

        let got = sha256_file(r1cs)?;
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sha256_hex;

    /// Pins each stem to the sha256 of its own name, which tests use as the
    /// `.r1cs` content, next to non-circuit `version` and `meta` entries.
    pub(crate) fn write_lock(path: &Path, stems: &[&str]) -> Result<()> {
        let mut entries = vec![
            String::from(r#""version": "0.7""#),
            String::from(r#""meta": {"commit": "abc"}"#),
        ];
        for stem in stems {
            let hash = sha256_hex(stem.as_bytes());
            entries.push(format!(
                r#""{stem}": {{"setup": "local", "r1cs": "{hash}"}}"#
            ));
        }
        fs::write(path, format!("{{{}}}", entries.join(", ")))?;
        Ok(())
    }
}
