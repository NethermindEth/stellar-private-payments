//! Batch ceremony bundles: one tar per round holding a zkey for every circuit
//! in the lock plus a `ceremony.json` manifest.

use crate::lock::CircuitLock;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{BufReader, Read as _},
    path::{Path, PathBuf},
};
use tar::{Archive, Builder, EntryType, Header, HeaderMode};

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
    /// Beacon applied by `finalize`, absent from contribution rounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) beacon: Option<Beacon>,
}

/// Public beacon parameters of the final round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Beacon {
    pub(crate) hash: String,
    pub(crate) power: u32,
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
    let mut file =
        fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 1 << 20];
    loop {
        let read = file
            .read(&mut buf)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let Some(chunk) = buf.get(..read).filter(|chunk| !chunk.is_empty()) else {
            break;
        };
        hasher.update(chunk);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Appends `suffix` to the full file name of `path`.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(suffix);
    PathBuf::from(name)
}

/// Encodes a manifest as it is stored on disk, returning the bytes and their
/// sha256.
pub(crate) fn encode_manifest(manifest: &Manifest) -> Result<(Vec<u8>, String)> {
    let mut json = serde_json::to_vec_pretty(manifest).context("failed to encode manifest")?;
    json.push(b'\n');
    let hash = hex::encode(Sha256::digest(&json));
    Ok((json, hash))
}

/// Writes the manifest and every circuit's zkey from `zkeys` into the tar at
/// `output`, and returns the manifest sha256. The tar is built under a
/// temporary name and renamed once complete.
pub(crate) fn write_bundle(output: &Path, manifest: &Manifest, zkeys: &Path) -> Result<String> {
    let (json, manifest_hash) = encode_manifest(manifest)?;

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

/// A bundle read from disk.
pub(crate) struct Bundle {
    pub(crate) manifest: Manifest,
    /// sha256 of the manifest, recorded as `previous` by the next round.
    pub(crate) manifest_hash: String,
}

/// Extracts the bundle at `path` into `dest` and checks it against the lock.
///
/// The bundle comes from another participant, so it must hold exactly the
/// manifest and one zkey per circuit in the lock, as regular files with
/// plain names. Its manifest must list the same circuits as the lock, with
/// the lock's r1cs hashes and the hashes of the zkeys next to it.
pub(crate) fn read_bundle(path: &Path, lock: &CircuitLock, dest: &Path) -> Result<Bundle> {
    let mut expected: BTreeSet<String> = lock.stems().map(zkey_name).collect();
    expected.insert(MANIFEST_NAME.to_owned());

    let file =
        fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut archive = Archive::new(BufReader::new(file));
    let entries = archive
        .entries()
        .with_context(|| format!("failed to read bundle {}", path.display()))?;
    let mut seen = BTreeSet::new();
    for entry in entries {
        let mut entry =
            entry.with_context(|| format!("failed to read bundle {}", path.display()))?;
        let name = entry
            .path()
            .context("invalid bundle entry name")?
            .to_str()
            .map(str::to_owned)
            .context("bundle entry name is not UTF-8")?;
        if !expected.contains(&name) {
            bail!("unexpected bundle entry `{name}`");
        }
        if !entry.header().entry_type().is_file() {
            bail!("bundle entry `{name}` is not a regular file");
        }
        if !seen.insert(name.clone()) {
            bail!("duplicate bundle entry `{name}`");
        }
        let out = dest.join(&name);
        let mut file = fs::File::create(&out)
            .with_context(|| format!("failed to create {}", out.display()))?;
        std::io::copy(&mut entry, &mut file)
            .with_context(|| format!("failed to extract `{name}`"))?;
    }
    if let Some(missing) = expected.difference(&seen).next() {
        bail!("bundle {} has no `{missing}`", path.display());
    }

    let (manifest, manifest_hash) = load_manifest(&dest.join(MANIFEST_NAME))?;
    check_manifest(&manifest, lock, |stem| dest.join(zkey_name(stem)))?;
    Ok(Bundle {
        manifest,
        manifest_hash,
    })
}

/// Reads a manifest, returning it with its sha256.
pub(crate) fn load_manifest(path: &Path) -> Result<(Manifest, String)> {
    let json = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let manifest = serde_json::from_slice(&json)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    Ok((manifest, hex::encode(Sha256::digest(&json))))
}

/// Checks that the manifest lists exactly the circuits in the lock with the
/// lock's r1cs hashes, and that each zkey, found with `zkey_path`, has the
/// hash the manifest records.
pub(crate) fn check_manifest(
    manifest: &Manifest,
    lock: &CircuitLock,
    zkey_path: impl Fn(&str) -> PathBuf,
) -> Result<()> {
    if !manifest
        .circuits
        .keys()
        .map(String::as_str)
        .eq(lock.stems())
    {
        bail!("manifest does not list the circuits in the lock");
    }
    for (stem, entry) in &manifest.circuits {
        let want = lock.r1cs_hash(stem)?;
        if entry.r1cs != want {
            bail!(
                "manifest records r1cs {} for `{stem}`, the lock has {want}",
                entry.r1cs
            );
        }
        let zkey = zkey_path(stem);
        let got = sha256_file(&zkey)?;
        if got != entry.zkey {
            bail!(
                "{} has sha256 {got}, the manifest records {}",
                zkey.display(),
                entry.zkey
            );
        }
    }
    Ok(())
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

/// Directory where a batch produces its per-circuit zkeys. A zkey only
/// appears in `output/` once verified, so a rerun of the same batch skips
/// circuits that are already there.
pub(crate) struct WorkDir {
    root: PathBuf,
}

impl WorkDir {
    /// Opens the work directory at `root`, resuming it if a previous run with
    /// the same `source` left it behind.
    pub(crate) fn open(root: PathBuf, source: &str) -> Result<Self> {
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
            for dir in ["input", "output"] {
                fs::create_dir_all(root.join(dir))
                    .with_context(|| format!("failed to create {}", root.display()))?;
            }
            fs::write(&marker, source)
                .with_context(|| format!("failed to write {}", marker.display()))?;
        }
        Ok(Self { root })
    }

    /// Directory the input bundle is extracted into.
    pub(crate) fn input(&self) -> PathBuf {
        self.root.join("input")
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use anyhow::anyhow;

    const FILE: EntryType = EntryType::Regular;

    /// Builds a tar from raw entries. Names go straight into the header, so
    /// names the `tar` builder refuses, like `../x`, can be written.
    pub(crate) fn raw_tar(path: &Path, entries: &[(&str, EntryType, &[u8])]) -> Result<()> {
        let mut builder = Builder::new(fs::File::create(path)?);
        for (name, kind, data) in entries {
            let mut header = Header::new_gnu();
            let gnu = header
                .as_gnu_mut()
                .ok_or_else(|| anyhow!("not a GNU header"))?;
            gnu.name
                .get_mut(..name.len())
                .ok_or_else(|| anyhow!("entry name too long"))?
                .copy_from_slice(name.as_bytes());
            header.set_entry_type(*kind);
            header.set_mode(0o644);
            header.set_size(u64::try_from(data.len())?);
            header.set_cksum();
            builder.append(&header, *data)?;
        }
        builder.into_inner()?;
        Ok(())
    }

    fn hash(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    /// Manifest for circuits `alpha` and `beta` with the given zkeys.
    fn manifest(alpha: &[u8], beta: &[u8]) -> Manifest {
        let circuits = [("alpha", alpha), ("beta", beta)]
            .into_iter()
            .map(|(stem, zkey)| {
                let entry = CircuitEntry {
                    r1cs: hash(stem.as_bytes()),
                    zkey: hash(zkey),
                };
                (stem.to_owned(), entry)
            })
            .collect();
        Manifest {
            round: 0,
            name: None,
            previous: None,
            circuits,
            beacon: None,
        }
    }

    fn json(manifest: &Manifest) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(manifest)?)
    }

    /// Writes `entries` as a tar and reads it against a lock pinning `alpha`
    /// and `beta`. Returns the temp dir so callers can inspect it.
    fn read(entries: &[(&str, EntryType, &[u8])]) -> Result<(tempfile::TempDir, Result<Bundle>)> {
        let dir = tempfile::tempdir()?;
        let lock = dir.path().join("circuits.json");
        fs::write(
            &lock,
            format!(
                r#"{{"version": "0.7", "alpha": {{"r1cs": "{}"}}, "beta": {{"r1cs": "{}"}}}}"#,
                hash(b"alpha"),
                hash(b"beta")
            ),
        )?;
        let lock = CircuitLock::load(&lock)?;
        let dest = dir.path().join("dest");
        fs::create_dir(&dest)?;
        let tar = dir.path().join("bundle.tar");
        raw_tar(&tar, entries)?;
        let result = read_bundle(&tar, &lock, &dest);
        Ok((dir, result))
    }

    fn rejection(entries: &[(&str, EntryType, &[u8])]) -> Result<String> {
        let (_dir, result) = read(entries)?;
        result
            .err()
            .map(|e| format!("{e:#}"))
            .ok_or_else(|| anyhow!("expected the bundle to be rejected"))
    }

    #[test]
    fn reads_valid_bundle() -> Result<()> {
        let m = json(&manifest(b"za", b"zb"))?;
        let (dir, result) = read(&[
            (MANIFEST_NAME, FILE, &m),
            ("alpha.zkey", FILE, b"za"),
            ("beta.zkey", FILE, b"zb"),
        ])?;

        let bundle = result?;
        assert_eq!(bundle.manifest, manifest(b"za", b"zb"));
        assert_eq!(bundle.manifest_hash, hash(&m));
        assert_eq!(fs::read(dir.path().join("dest/beta.zkey"))?, b"zb");
        Ok(())
    }

    #[test]
    fn reads_back_written_bundle() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let zkeys = dir.path().join("zkeys");
        fs::create_dir(&zkeys)?;
        fs::write(zkeys.join("alpha.zkey"), "za")?;
        fs::write(zkeys.join("beta.zkey"), "zb")?;
        let written = manifest(b"za", b"zb");
        let tar = dir.path().join("round.tar");
        let manifest_hash = write_bundle(&tar, &written, &zkeys)?;

        let lock = dir.path().join("circuits.json");
        fs::write(
            &lock,
            format!(
                r#"{{"alpha": {{"r1cs": "{}"}}, "beta": {{"r1cs": "{}"}}}}"#,
                hash(b"alpha"),
                hash(b"beta")
            ),
        )?;
        let dest = dir.path().join("dest");
        fs::create_dir(&dest)?;
        let bundle = read_bundle(&tar, &CircuitLock::load(&lock)?, &dest)?;

        assert_eq!(bundle.manifest, written);
        assert_eq!(bundle.manifest_hash, manifest_hash);
        assert!(!dir.path().join("round.tar.partial").exists());
        Ok(())
    }

    #[test]
    fn rejects_unknown_entry() -> Result<()> {
        let m = json(&manifest(b"za", b"zb"))?;
        let err = rejection(&[
            (MANIFEST_NAME, FILE, &m),
            ("alpha.zkey", FILE, b"za"),
            ("beta.zkey", FILE, b"zb"),
            ("gamma.zkey", FILE, b"zc"),
        ])?;
        assert!(
            err.contains("unexpected bundle entry `gamma.zkey`"),
            "{err}"
        );
        Ok(())
    }

    #[test]
    fn rejects_path_outside_bundle() -> Result<()> {
        let m = json(&manifest(b"za", b"zb"))?;
        let (dir, result) = read(&[
            (MANIFEST_NAME, FILE, &m),
            ("../alpha.zkey", FILE, b"za"),
            ("beta.zkey", FILE, b"zb"),
        ])?;

        let err = result
            .err()
            .ok_or_else(|| anyhow!("expected the bundle to be rejected"))?;
        assert!(err.to_string().contains("unexpected bundle entry"), "{err}");
        assert!(!dir.path().join("alpha.zkey").exists());
        Ok(())
    }

    #[test]
    fn rejects_symlink_entry() -> Result<()> {
        let m = json(&manifest(b"za", b"zb"))?;
        let err = rejection(&[
            (MANIFEST_NAME, FILE, &m),
            ("alpha.zkey", EntryType::Symlink, b""),
            ("beta.zkey", FILE, b"zb"),
        ])?;
        assert!(err.contains("`alpha.zkey` is not a regular file"), "{err}");
        Ok(())
    }

    #[test]
    fn rejects_duplicate_entry() -> Result<()> {
        let m = json(&manifest(b"za", b"zb"))?;
        let err = rejection(&[
            (MANIFEST_NAME, FILE, &m),
            ("alpha.zkey", FILE, b"za"),
            ("beta.zkey", FILE, b"zb"),
            ("alpha.zkey", FILE, b"other"),
        ])?;
        assert!(err.contains("duplicate bundle entry `alpha.zkey`"), "{err}");
        Ok(())
    }

    #[test]
    fn rejects_missing_zkey() -> Result<()> {
        let m = json(&manifest(b"za", b"zb"))?;
        let err = rejection(&[(MANIFEST_NAME, FILE, &m), ("alpha.zkey", FILE, b"za")])?;
        assert!(err.contains("has no `beta.zkey`"), "{err}");
        Ok(())
    }

    #[test]
    fn rejects_zkey_not_matching_manifest() -> Result<()> {
        let m = json(&manifest(b"za", b"zb"))?;
        let err = rejection(&[
            (MANIFEST_NAME, FILE, &m),
            ("alpha.zkey", FILE, b"za"),
            ("beta.zkey", FILE, b"tampered"),
        ])?;
        assert!(err.contains("the manifest records"), "{err}");
        Ok(())
    }

    #[test]
    fn rejects_manifest_r1cs_not_matching_lock() -> Result<()> {
        let mut other = manifest(b"za", b"zb");
        if let Some(entry) = other.circuits.get_mut("beta") {
            entry.r1cs = hash(b"other circuit");
        }
        let m = json(&other)?;
        let err = rejection(&[
            (MANIFEST_NAME, FILE, &m),
            ("alpha.zkey", FILE, b"za"),
            ("beta.zkey", FILE, b"zb"),
        ])?;
        assert!(err.contains("for `beta`, the lock has"), "{err}");
        Ok(())
    }

    #[test]
    fn rejects_manifest_with_other_circuits() -> Result<()> {
        let mut other = manifest(b"za", b"zb");
        other.circuits.insert(
            String::from("gamma"),
            CircuitEntry {
                r1cs: hash(b"gamma"),
                zkey: hash(b"zc"),
            },
        );
        let m = json(&other)?;
        let err = rejection(&[
            (MANIFEST_NAME, FILE, &m),
            ("alpha.zkey", FILE, b"za"),
            ("beta.zkey", FILE, b"zb"),
        ])?;
        assert!(
            err.contains("does not list the circuits in the lock"),
            "{err}"
        );
        Ok(())
    }
}
