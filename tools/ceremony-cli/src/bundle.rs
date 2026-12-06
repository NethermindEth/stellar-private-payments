//! Batch ceremony bundles: one tar per round holding a zkey for every circuit
//! in the lock plus a `ceremony.json` manifest.

use crate::{lock::CircuitLock, sha256_file, sha256_hex, write_then_rename};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fmt::Write as _,
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
};
use tar::{Archive, Builder, EntryType, Header, HeaderMode};

pub(crate) const MANIFEST_NAME: &str = "ceremony.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    /// 0 for the initial setup, incremented by every later round.
    pub(crate) round: u32,
    pub(crate) name: Option<String>,
    /// sha256 of the previous round's manifest.
    pub(crate) previous: Option<String>,
    pub(crate) circuits: BTreeMap<String, CircuitEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) beacon: Option<Beacon>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Beacon {
    pub(crate) hash: String,
    pub(crate) power: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CircuitEntry {
    pub(crate) r1cs: String,
    pub(crate) zkey: String,
}

pub(crate) fn zkey_name(stem: &str) -> String {
    format!("{stem}.zkey")
}

/// Frame magic number at the start of every zstd stream.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// zstd level for `.tar.zst` bundles. On a 17 circuit bundle level 19 is
/// only 5% smaller and takes over a hundred times longer.
const ZSTD_LEVEL: i32 = 3;

/// Largest bundle entry accepted. A compressed bundle can declare far more
/// data than it holds, and the largest zkey today is under 30 MiB.
const MAX_ENTRY_BYTES: u64 = 1 << 30;

/// A `.tar` bundle, or a `.tar.zst` one written compressed with zstd.
pub(crate) fn is_bundle(path: &Path) -> bool {
    is_compressed(path) || has_extension(path, "tar")
}

fn is_compressed(path: &Path) -> bool {
    has_extension(path, "zst") && has_extension(&path.with_extension(""), "tar")
}

fn has_extension(path: &Path, want: &str) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case(want))
}

/// Work directory of a batch writing the bundle at `output`, `round_0001.work`
/// for both `round_0001.tar` and `round_0001.tar.zst`.
pub(crate) fn work_dir(output: &Path) -> PathBuf {
    let tar = if is_compressed(output) {
        output.with_extension("")
    } else {
        output.to_path_buf()
    };
    tar.with_extension("work")
}

/// Opens the tar at `path`, decompressing it if it is a zstd stream whatever
/// its name.
pub(crate) fn open_archive(path: &Path) -> Result<Archive<Box<dyn Read>>> {
    let file =
        fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let head = reader
        .fill_buf()
        .with_context(|| format!("failed to read {}", path.display()))?;
    let reader: Box<dyn Read> = if head.starts_with(&ZSTD_MAGIC) {
        Box::new(
            zstd::Decoder::with_buffer(reader)
                .with_context(|| format!("failed to decompress {}", path.display()))?,
        )
    } else {
        Box::new(reader)
    };
    Ok(Archive::new(reader))
}

/// Returns the manifest as stored on disk with its sha256.
pub(crate) fn encode_manifest(manifest: &Manifest) -> Result<(Vec<u8>, String)> {
    let mut json = serde_json::to_vec_pretty(manifest).context("failed to encode manifest")?;
    json.push(b'\n');
    let hash = sha256_hex(&json);
    Ok((json, hash))
}

/// Writes the manifest and the zkeys in `zkeys` to the tar at `output` and
/// returns the manifest sha256.
pub(crate) fn write_bundle(output: &Path, manifest: &Manifest, zkeys: &Path) -> Result<String> {
    let (json, manifest_hash) = encode_manifest(manifest)?;
    let mut tmp = OsString::from(output);
    tmp.push(".partial");
    write_then_rename(Path::new(&tmp), output, |tmp| {
        let file =
            fs::File::create(tmp).with_context(|| format!("failed to create {}", tmp.display()))?;
        let file = if is_compressed(output) {
            let encoder =
                zstd::Encoder::new(file, ZSTD_LEVEL).context("failed to start compression")?;
            build_tar(encoder, &json, manifest, zkeys)?
                .finish()
                .context("failed to finish compression")?
        } else {
            build_tar(file, &json, manifest, zkeys)?
        };
        file.sync_all()
            .with_context(|| format!("failed to flush {}", tmp.display()))
    })?;
    Ok(manifest_hash)
}

fn build_tar<W: Write>(writer: W, json: &[u8], manifest: &Manifest, zkeys: &Path) -> Result<W> {
    let mut builder = Builder::new(writer);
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

    builder.into_inner().context("failed to write bundle")
}

pub(crate) struct Bundle {
    pub(crate) manifest: Manifest,
    pub(crate) manifest_hash: String,
}

impl Bundle {
    /// Manifest of the round following this one.
    pub(crate) fn next(
        &self,
        name: Option<String>,
        circuits: BTreeMap<String, CircuitEntry>,
        beacon: Option<Beacon>,
    ) -> Result<Manifest> {
        Ok(Manifest {
            round: self
                .manifest
                .round
                .checked_add(1)
                .context("bundle round number overflows")?,
            name,
            previous: Some(self.manifest_hash.clone()),
            circuits,
            beacon,
        })
    }
}

/// Extracts the bundle at `path` into `dest` and checks it against the lock.
///
/// Entries are copied one by one rather than unpacked, so anything but the
/// manifest and one regular `<stem>.zkey` per locked circuit is rejected,
/// including path traversal, links and duplicates.
pub(crate) fn read_bundle(path: &Path, lock: &CircuitLock, dest: &Path) -> Result<Bundle> {
    let mut expected: BTreeSet<String> = lock.stems().map(zkey_name).collect();
    expected.insert(MANIFEST_NAME.to_owned());

    let mut archive = open_archive(path)?;
    let entries = archive
        .entries()
        .with_context(|| format!("failed to read bundle {}", path.display()))?;
    let mut seen = BTreeSet::new();
    for entry in entries {
        let mut entry =
            entry.with_context(|| format!("{} is not a valid ceremony bundle", path.display()))?;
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
        let size = entry.header().size().context("invalid bundle entry size")?;
        if size > MAX_ENTRY_BYTES {
            bail!("bundle entry `{name}` is {size} bytes, over the {MAX_ENTRY_BYTES} byte limit");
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

    let bundle = load_manifest(&dest.join(MANIFEST_NAME))?;
    check_manifest(&bundle.manifest, lock, |stem| dest.join(zkey_name(stem)))?;
    Ok(bundle)
}

pub(crate) fn load_manifest(path: &Path) -> Result<Bundle> {
    let json = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let manifest = serde_json::from_slice(&json)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    Ok(Bundle {
        manifest,
        manifest_hash: sha256_hex(&json),
    })
}

/// Checks the manifest against the lock and the zkeys found by `zkey_path`.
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

/// Opens the work directory of a batch reading the bundle at `input`, and
/// extracts the bundle into it.
pub(crate) fn open_round(
    input: &Path,
    root: PathBuf,
    tag: &str,
    ptau: &Path,
    lock: &CircuitLock,
) -> Result<(WorkDir, Bundle)> {
    let source = format!("{} {tag}", sha256_file(input)?);
    let resuming = root.exists();
    let work = WorkDir::open(root, &source, ptau, lock)?;
    match read_bundle(input, lock, &work.input) {
        Ok(bundle) => Ok((work, bundle)),
        Err(err) if resuming => Err(err),
        Err(err) => {
            work.remove()?;
            Err(err)
        }
    }
}

/// A zkey only appears in `output` once verified, so a rerun over the same
/// inputs skips circuits already there.
pub(crate) struct WorkDir {
    root: PathBuf,
    pub(crate) input: PathBuf,
    pub(crate) output: PathBuf,
}

impl WorkDir {
    /// Opens `root`, resuming it only if it was left by a run over the same
    /// `input`, ptau and locked circuits.
    pub(crate) fn open(
        root: PathBuf,
        input: &str,
        ptau: &Path,
        lock: &CircuitLock,
    ) -> Result<Self> {
        let ptau = fs::canonicalize(ptau)
            .with_context(|| format!("failed to resolve ptau path {}", ptau.display()))?;
        let mut source = format!("input {input}\nptau {}\n", ptau.display());
        for stem in lock.stems() {
            writeln!(source, "{stem} {}", lock.r1cs_hash(stem)?)?;
        }

        let work = Self {
            input: root.join("input"),
            output: root.join("output"),
            root,
        };
        let marker = work.root.join("source");
        if work.root.exists() {
            let existing = fs::read_to_string(&marker)
                .with_context(|| format!("failed to read {}", marker.display()))?;
            if existing != source {
                bail!(
                    "work directory {} was left by a run with different inputs; \
                     remove it to start over",
                    work.root.display()
                );
            }
            println!("[info] resuming from {}", work.root.display());
        } else {
            for dir in [&work.input, &work.output] {
                fs::create_dir_all(dir)
                    .with_context(|| format!("failed to create {}", dir.display()))?;
            }
            fs::write(&marker, source)
                .with_context(|| format!("failed to write {}", marker.display()))?;
        }
        Ok(work)
    }

    pub(crate) fn remove(self) -> Result<()> {
        fs::remove_dir_all(&self.root)
            .with_context(|| format!("failed to remove {}", self.root.display()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::lock::tests::write_lock;
    use anyhow::anyhow;

    pub(crate) const FILE: EntryType = EntryType::Regular;

    /// Names go straight into the header, so names the `tar` builder refuses,
    /// like `../x`, can be written.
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

    /// Round 0 manifest for circuits `alpha` and `beta` with the given zkeys.
    pub(crate) fn manifest(alpha: &[u8], beta: &[u8]) -> Manifest {
        let circuits = [("alpha", alpha), ("beta", beta)]
            .into_iter()
            .map(|(stem, zkey)| {
                let entry = CircuitEntry {
                    r1cs: sha256_hex(stem.as_bytes()),
                    zkey: sha256_hex(zkey),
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

    fn alpha_beta_lock(dir: &Path) -> Result<CircuitLock> {
        let path = dir.join("circuits.json");
        write_lock(&path, &["alpha", "beta"])?;
        CircuitLock::load(&path)
    }

    /// Reads `entries` as a bundle; the temp dir is returned for inspection.
    fn read(entries: &[(&str, EntryType, &[u8])]) -> Result<(tempfile::TempDir, Result<Bundle>)> {
        let dir = tempfile::tempdir()?;
        let lock = alpha_beta_lock(dir.path())?;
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
        assert_eq!(bundle.manifest_hash, sha256_hex(&m));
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

        let dest = dir.path().join("dest");
        fs::create_dir(&dest)?;
        let bundle = read_bundle(&tar, &alpha_beta_lock(dir.path())?, &dest)?;

        assert_eq!(bundle.manifest, written);
        assert_eq!(bundle.manifest_hash, manifest_hash);
        assert!(!dir.path().join("round.tar.partial").exists());
        Ok(())
    }

    #[test]
    fn reads_back_compressed_bundle() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let zkeys = dir.path().join("zkeys");
        fs::create_dir(&zkeys)?;
        fs::write(zkeys.join("alpha.zkey"), "za".repeat(4096))?;
        fs::write(zkeys.join("beta.zkey"), "zb".repeat(4096))?;
        let written = manifest("za".repeat(4096).as_bytes(), "zb".repeat(4096).as_bytes());
        let tar = dir.path().join("round.tar");
        let zst = dir.path().join("round.tar.zst");
        let plain_hash = write_bundle(&tar, &written, &zkeys)?;
        let manifest_hash = write_bundle(&zst, &written, &zkeys)?;

        assert!(fs::read(&zst)?.starts_with(&ZSTD_MAGIC));
        assert!(fs::metadata(&zst)?.len() < fs::metadata(&tar)?.len());
        assert_eq!(manifest_hash, plain_hash);
        let dest = dir.path().join("dest");
        fs::create_dir(&dest)?;
        let bundle = read_bundle(&zst, &alpha_beta_lock(dir.path())?, &dest)?;
        assert_eq!(bundle.manifest, written);
        assert_eq!(bundle.manifest_hash, manifest_hash);
        assert!(!dir.path().join("round.tar.zst.partial").exists());

        // Compression is detected from the content, not the name.
        let renamed = dir.path().join("renamed.tar");
        fs::copy(&zst, &renamed)?;
        let dest = dir.path().join("renamed");
        fs::create_dir(&dest)?;
        let bundle = read_bundle(&renamed, &alpha_beta_lock(dir.path())?, &dest)?;
        assert_eq!(bundle.manifest_hash, manifest_hash);
        Ok(())
    }

    #[test]
    fn names_bundles_and_work_dirs() {
        for name in ["r.tar", "r.TAR", "r.tar.zst", "r.Tar.ZST"] {
            assert!(is_bundle(Path::new(name)), "{name}");
        }
        for name in ["r.zkey", "r.zst", "r.tar.gz", "tar"] {
            assert!(!is_bundle(Path::new(name)), "{name}");
        }
        assert_eq!(work_dir(Path::new("d/r.tar")), Path::new("d/r.work"));
        assert_eq!(work_dir(Path::new("d/r.tar.zst")), Path::new("d/r.work"));
    }

    #[test]
    fn rejects_oversized_entry() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let lock = alpha_beta_lock(dir.path())?;
        let mut header = Header::new_gnu();
        header.set_path("alpha.zkey")?;
        header.set_entry_type(FILE);
        header.set_mode(0o644);
        header.set_size(MAX_ENTRY_BYTES + 1);
        header.set_cksum();
        let tar = dir.path().join("bundle.tar");
        // Only the header: the size is checked before any data is read.
        fs::write(&tar, header.as_bytes())?;

        let err = read_bundle(&tar, &lock, dir.path())
            .err()
            .ok_or_else(|| anyhow!("expected the bundle to be rejected"))?;
        assert!(format!("{err:#}").contains("byte limit"), "{err:#}");
        assert!(!dir.path().join("alpha.zkey").exists());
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
            entry.r1cs = sha256_hex(b"other circuit");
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
                r1cs: sha256_hex(b"gamma"),
                zkey: sha256_hex(b"zc"),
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
