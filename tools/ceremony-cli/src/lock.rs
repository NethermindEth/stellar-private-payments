//! Circuit lock (`circuits.json`) pinning the `.r1cs` sha256 of every circuit,
//! per curve.

use crate::{circuit_stem, sha256_file};
use anyhow::{Context, Result, anyhow, bail};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use zk_primitives::Curve;

pub(crate) struct CircuitLock {
    path: PathBuf,
    r1cs: BTreeMap<String, String>,
}

impl CircuitLock {
    /// Reads the circuits of `curve`.
    pub(crate) fn load(path: &Path, curve: Curve) -> Result<Self> {
        let json = fs::read_to_string(path)
            .with_context(|| format!("failed to read circuit lock {}", path.display()))?;
        let lock: serde_json::Value = serde_json::from_str(&json)
            .with_context(|| format!("failed to parse circuit lock {}", path.display()))?;
        let entries = lock
            .get("curves")
            .and_then(|curves| curves.get(curve.name()))
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                anyhow!(
                    "circuit lock {} has no {} circuits",
                    path.display(),
                    curve.name()
                )
            })?;
        let r1cs = entries
            .iter()
            .map(|(stem, entry)| {
                let hash = entry
                    .get("r1cs")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        anyhow!(
                            "circuit lock {} has no r1cs hash for `{stem}`",
                            path.display()
                        )
                    })?;
                Ok((stem.clone(), hash.to_owned()))
            })
            .collect::<Result<_>>()?;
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
        let want = self.r1cs_hash(circuit_stem(r1cs)?)?;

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

    /// Pins each BN254 stem to the sha256 of its own name, which tests use as
    /// the `.r1cs` content.
    pub(crate) fn write_lock(path: &Path, stems: &[&str]) -> Result<()> {
        let circuits: serde_json::Map<_, _> = stems
            .iter()
            .map(|stem| {
                let entry = serde_json::json!({
                    "setup": "local",
                    "r1cs": sha256_hex(stem.as_bytes()),
                });
                ((*stem).to_owned(), entry)
            })
            .collect();
        let lock = serde_json::json!({
            "version": "0.9",
            "meta": { "commit": "abc" },
            "curves": { "bn254": circuits },
        });
        fs::write(path, lock.to_string())?;
        Ok(())
    }

    #[test]
    fn load_reads_only_the_curve_section() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("circuits.json");
        write_lock(&path, &["alpha"])?;
        let lock = CircuitLock::load(&path, Curve::Bn254)?;
        assert_eq!(lock.stems().collect::<Vec<_>>(), ["alpha"]);

        fs::write(&path, r#"{"version": "0.9", "curves": {}}"#)?;
        let err = CircuitLock::load(&path, Curve::Bn254)
            .err()
            .context("lock without a bn254 section")?;
        assert!(err.to_string().ends_with("has no bn254 circuits"), "{err}");
        Ok(())
    }
}
