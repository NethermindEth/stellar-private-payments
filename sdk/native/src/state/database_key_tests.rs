use super::*;
use crate::{LocalStorage, Storage as StorageTrait, state::SqliteStorage};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Result<Self> {
        let mut suffix = [0; 16];
        getrandom::getrandom(&mut suffix)?;
        let dir = std::env::temp_dir().join(format!("spp-encrypted-test-{}", hex::encode(suffix)));
        fs::create_dir(&dir)?;
        Ok(Self(dir))
    }

    fn db(&self) -> PathBuf {
        self.0.join("state.db")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Only this test's exclusively created synthetic directory is removed.
        let _ = fs::remove_dir_all(&self.0);
    }
}

const MARKER: &str = "ENCRYPTED_STORAGE_TEST_PROTECTED_1ce596";

#[test]
fn encrypted_filenames_remain_literal() -> Result<()> {
    let f = Fixture::new()?;
    let key = DatabaseKey::generate()?;
    let names = [
        "spaces #percent%.db",
        "unicode-ć.db",
        #[cfg(unix)]
        "spaces #percent%?mode=memory.db",
        #[cfg(unix)]
        "file:literal.db",
    ];
    for name in names {
        let path = f.0.join(name);
        seed(&path, &key)?;
        let before = fs::read(&path)?;
        assert!(
            SqliteStorage::connect_encrypted(
                &path,
                &DatabaseKey::generate()?,
                OpenPurpose::OpenExisting
            )
            .is_err()
        );
        assert_eq!(fs::read(&path)?, before);
        assert_eq!(
            SqliteStorage::connect_encrypted(&path, &key, OpenPurpose::OpenExisting)?
                .get_setting_json::<String>("protected")?
                .as_deref(),
            Some(MARKER)
        );
    }
    Ok(())
}

fn seed(path: &Path, key: &DatabaseKey) -> Result<()> {
    let mut storage = SqliteStorage::connect_encrypted(path, key, OpenPurpose::CreateNew)?;
    storage.set_setting_json("protected", &MARKER)?;
    for i in 0..32 {
        storage.set_setting_json(&format!("large-{i}"), &MARKER.repeat(150))?;
    }
    Ok(())
}

fn snapshot(path: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>> {
    let mut entries = vec![];
    let parent = path.parent().expect("fixture parent");
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            entries.push((entry.path(), fs::read(entry.path())?));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

#[test]
fn encrypted_create_reopen_preserves_schema_and_hides_contents() -> Result<()> {
    let f = Fixture::new()?;
    let key = DatabaseKey::generate()?;
    seed(&f.db(), &key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(f.db())?.permissions().mode() & 0o777, 0o600);
    }
    let bytes = fs::read(f.db())?;
    assert!(!bytes.starts_with(b"SQLite format 3"));
    assert!(!bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));
    assert!(!bytes.windows(32).any(|w| w == key.as_ref()));
    let reopened = SqliteStorage::connect_encrypted(f.db(), &key, OpenPurpose::OpenExisting)?;
    assert_eq!(
        reopened.get_setting_json::<String>("protected")?.as_deref(),
        Some(MARKER)
    );
    drop(reopened);
    let conn = open(&f.db(), &key, OpenPurpose::OpenExisting)?;
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))?,
        1
    );
    assert_eq!(
        conn.pragma_query_value(None, "temp_store", |r| r.get::<_, i64>(0))?,
        2
    );
    assert_eq!(
        conn.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))?,
        "ok"
    );
    assert!(conn.query_row(
        "SELECT sqlite_compileoption_used('TEMP_STORE=3')",
        [],
        |r| r.get::<_, bool>(0)
    )?);
    Ok(())
}

#[test]
fn wrong_or_missing_key_preserves_clean_and_hot_database() -> Result<()> {
    for hot in [false, true] {
        let f = Fixture::new()?;
        let key = DatabaseKey::generate()?;
        seed(&f.db(), &key)?;
        if hot {
            let mut child = Command::new(std::env::current_exe()?)
                .args([
                    "--ignored",
                    "--exact",
                    "state::database_key::tests::crash_writer",
                    "--nocapture",
                ])
                .env("SPP_TEST_CRASH_DB", f.db())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            child
                .stdin
                .as_mut()
                .expect("child stdin")
                .write_all(key.as_ref())?;
            let mut output = BufReader::new(child.stdout.take().expect("child stdout"));
            let mut ready = false;
            for line in (&mut output).lines() {
                if line?.ends_with("crash-ready") {
                    ready = true;
                    break;
                }
            }
            // Kill only the child spawned above to leave its synthetic hot
            // journal.
            let _ = child.kill();
            child.wait()?;
            assert!(ready, "crash writer failed before opening its transaction");
            assert!(f.0.join("state.db-journal").exists());
        }
        let before = snapshot(&f.db())?;
        assert!(
            SqliteStorage::connect_encrypted(
                f.db(),
                &DatabaseKey::generate()?,
                OpenPurpose::OpenExisting
            )
            .is_err()
        );
        assert_eq!(before, snapshot(&f.db())?);
        #[cfg(feature = "unencrypted-storage")]
        {
            assert!(SqliteStorage::connect_file(f.db()).is_err());
            assert!(SqliteStorage::connect_existing_plaintext(f.db()).is_err());
            assert!(LocalStorage::open(f.db().to_str().expect("UTF-8 path")).is_err());
            assert_eq!(before, snapshot(&f.db())?);
        }
        let recovered = SqliteStorage::connect_encrypted(f.db(), &key, OpenPurpose::OpenExisting)?;
        assert_eq!(
            recovered.get_setting_json::<String>("large-0")?,
            Some(MARKER.repeat(150))
        );
    }
    Ok(())
}

#[test]
#[ignore = "child process helper for a deliberate interrupted transaction"]
fn crash_writer() -> Result<()> {
    // `cargo test -- --ignored` also runs this helper directly; only the
    // parent test sets the database path.
    let Some(path) = std::env::var_os("SPP_TEST_CRASH_DB") else {
        return Ok(());
    };
    let path = PathBuf::from(path);
    let mut key = DatabaseKey::new([0; 32]);
    std::io::stdin().read_exact(&mut key[..])?;
    let conn = open(&path, &key, OpenPurpose::OpenExisting)?;
    conn.execute_batch("PRAGMA cache_size=5; BEGIN IMMEDIATE; UPDATE app_settings SET value=json_object('pending',hex(zeroblob(4096))) WHERE key LIKE 'large-%'")?;
    println!("crash-ready");
    std::io::stdout().flush()?;
    std::io::stdin().read_exact(&mut [0; 1])?;
    anyhow::bail!("crash helper must be killed with an uncommitted transaction")
}

#[test]
fn create_and_open_purposes_are_exclusive() -> Result<()> {
    let f = Fixture::new()?;
    let key = DatabaseKey::generate()?;
    assert!(SqliteStorage::connect_encrypted(f.db(), &key, OpenPurpose::OpenExisting).is_err());
    assert!(!f.db().exists());
    seed(&f.db(), &key)?;
    let before = snapshot(&f.db())?;
    assert!(SqliteStorage::connect_encrypted(f.db(), &key, OpenPurpose::CreateNew).is_err());
    assert_eq!(before, snapshot(&f.db())?);
    Ok(())
}

#[test]
fn empty_creation_reservations_can_be_retried() -> Result<()> {
    let f = Fixture::new()?;
    let key = DatabaseKey::generate()?;
    fs::write(f.db(), [])?;
    // An empty file is not an existing encrypted database, but must not block
    // a retry of the interrupted creation.
    assert!(SqliteStorage::connect_encrypted(f.db(), &key, OpenPurpose::OpenExisting).is_err());
    assert_eq!(fs::metadata(f.db())?.len(), 0);
    seed(&f.db(), &key)?;
    let storage = SqliteStorage::connect_encrypted(f.db(), &key, OpenPurpose::OpenExisting)?;
    assert_eq!(
        storage.get_setting_json::<String>("protected")?.as_deref(),
        Some(MARKER)
    );
    Ok(())
}

#[test]
fn interrupted_before_schema_creation_can_be_retried() -> Result<()> {
    let f = Fixture::new()?;
    let key = DatabaseKey::generate()?;
    // Opening the raw connection reserves a file, but schema creation has not
    // happened yet. Dropping it reproduces interruption at that boundary.
    drop(open(&f.db(), &key, OpenPurpose::CreateNew)?);
    assert_eq!(fs::metadata(f.db())?.len(), 0);
    seed(&f.db(), &key)?;
    assert!(fs::metadata(f.db())?.len() > 0);
    Ok(())
}

#[test]
fn creation_retry_preserves_nonempty_files_and_serializes_creators() -> Result<()> {
    let f = Fixture::new()?;
    let key = DatabaseKey::generate()?;
    fs::write(f.db(), b"existing data")?;
    let before = snapshot(&f.db())?;
    assert!(open(&f.db(), &key, OpenPurpose::CreateNew).is_err());
    assert_eq!(snapshot(&f.db())?, before);
    let target = f.0.join("empty-target.db");
    fs::write(&target, [])?;
    // A creator holding the empty reservation blocks another creation attempt.
    let reservation = reserve_creation(&target)?;
    assert!(open(&target, &key, OpenPurpose::CreateNew).is_err());
    assert_eq!(fs::metadata(&target)?.len(), 0);
    drop(reservation);
    seed(&target, &key)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn creation_retry_rejects_symlinks() -> Result<()> {
    let f = Fixture::new()?;
    let key = DatabaseKey::generate()?;
    let target = f.0.join("empty-target.db");
    fs::write(&target, [])?;
    let link = f.0.join("symlink.db");
    std::os::unix::fs::symlink(&target, &link)?;
    assert!(open(&link, &key, OpenPurpose::CreateNew).is_err());
    assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
    assert_eq!(fs::metadata(&target)?.len(), 0);
    Ok(())
}

#[test]
fn threaded_forks_retain_shared_key() -> Result<()> {
    let f = Fixture::new()?;
    let path = f.db();
    let path = path.to_str().expect("UTF-8 temp directory");
    let key = DatabaseKey::generate()?;
    let storage = LocalStorage::open_encrypted(path, key, OpenPurpose::CreateNew)?;
    storage
        .storage_mut()
        .set_setting_json("protected", &MARKER)?;
    let fork = storage.fork_local()?;
    let shared_fork = StorageTrait::fork(&storage)?;
    drop(storage);
    let value = std::thread::spawn(move || fork.storage().get_setting_json::<String>("protected"))
        .join()
        .expect("fork thread")?;
    assert_eq!(value.as_deref(), Some(MARKER));
    assert!(!futures::executor::block_on(
        shared_fork.privacy_keys_exist(
            "GTESTACCOUNTWITHNOSTOREDKEYS",
            "test",
            crate::types::Curve::Bn254
        )
    )?);
    Ok(())
}

#[test]
fn forks_open_while_another_fork_commits() -> Result<()> {
    let f = Fixture::new()?;
    let path = f.db();
    let path = path.to_str().expect("UTF-8 temp directory");
    let key = DatabaseKey::generate()?;
    let storage = LocalStorage::open_encrypted(path, key, OpenPurpose::CreateNew)?;
    let writer = storage.fork_local()?;
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writing = done.clone();
    let handle = std::thread::spawn(move || -> Result<()> {
        let mut i = 0u32;
        while !writing.load(std::sync::atomic::Ordering::Relaxed) {
            writer
                .storage_mut()
                .set_setting_json(&format!("large-{}", i % 8), &MARKER.repeat(400))?;
            i = i.wrapping_add(1);
        }
        Ok(())
    });
    let forked = (0..300).try_for_each(|_| storage.fork_local().map(drop));
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    handle.join().expect("writer thread")?;
    forked?;
    Ok(())
}

#[cfg(feature = "unencrypted-storage")]
#[test]
fn plaintext_forks_open_while_another_fork_commits() -> Result<()> {
    let f = Fixture::new()?;
    let path = f.db();
    let storage = LocalStorage::open(path.to_str().expect("UTF-8 temp directory"))?;
    let writer = storage.fork_local()?;
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writing = done.clone();
    let handle = std::thread::spawn(move || -> Result<()> {
        let mut i = 0u32;
        while !writing.load(std::sync::atomic::Ordering::Relaxed) {
            writer
                .storage_mut()
                .set_setting_json(&format!("large-{}", i % 8), &MARKER.repeat(400))?;
            i = i.wrapping_add(1);
        }
        Ok(())
    });
    let forked = (0..300).try_for_each(|_| storage.fork_local().map(drop));
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    handle.join().expect("writer thread")?;
    forked?;
    assert!(fs::read(&path)?.starts_with(b"SQLite format 3"));
    Ok(())
}

#[test]
fn corrupt_ciphertext_is_rejected_without_changes() -> Result<()> {
    let f = Fixture::new()?;
    let key = DatabaseKey::generate()?;
    seed(&f.db(), &key)?;
    let mut bytes = fs::read(f.db())?;
    bytes[100] ^= 0x80;
    fs::write(f.db(), &bytes)?;
    assert!(SqliteStorage::connect_encrypted(f.db(), &key, OpenPurpose::OpenExisting).is_err());
    assert_eq!(fs::read(f.db())?, bytes);
    Ok(())
}

#[test]
fn encrypted_open_rejects_plaintext_files_without_changes() -> Result<()> {
    let key = DatabaseKey::generate()?;
    assert_eq!(format!("{key:?}"), "DatabaseKey([REDACTED])");
    assert_ne!(*key, [0; 32]);
    let f = Fixture::new()?;
    let conn = rusqlite::Connection::open(f.db())?;
    conn.execute_batch(
        "CREATE TABLE legacy(value TEXT); INSERT INTO legacy VALUES ('preserved');",
    )?;
    drop(conn);
    let before = snapshot(&f.db())?;
    assert!(SqliteStorage::connect_encrypted(f.db(), &key, OpenPurpose::OpenExisting).is_err());
    assert_eq!(before, snapshot(&f.db())?);
    Ok(())
}

const FIXTURE_KEY: [u8; 32] = [0x42; 32];

/// Writes the committed fixture once. Run by hand when the format is changed
/// on purpose (and then a migration is needed for existing wallets):
/// `SPP_WRITE_DB_FIXTURE=1 cargo test -p stellar-private-payments --lib
/// write_the_encrypted_fixture`
#[test]
fn write_the_encrypted_fixture() -> Result<()> {
    if std::env::var_os("SPP_WRITE_DB_FIXTURE").is_none() {
        return Ok(());
    }
    let path = std::path::absolute("src/state/testdata/encrypted_v1.db")?;
    let _ = fs::remove_file(&path);
    let mut storage = SqliteStorage::connect_encrypted(
        &path,
        &DatabaseKey::new(FIXTURE_KEY),
        OpenPurpose::CreateNew,
    )?;
    storage.set_setting_json("fixture", &"encrypted-v1")?;
    Ok(())
}

/// A database file written once by an earlier build must keep opening with its
/// key. A SQLite3MC upgrade or a change to the cipher settings in `configure`
/// (cipher, `kdf_iter`, HMAC, header) would otherwise make every existing
/// wallet unreadable.
#[test]
fn a_committed_encrypted_database_still_opens() -> Result<()> {
    let f = Fixture::new()?;
    let copy = f.db();
    fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/state/testdata/encrypted_v1.db"
        ),
        &copy,
    )?;
    let storage = SqliteStorage::connect_encrypted(
        &copy,
        &DatabaseKey::new(FIXTURE_KEY),
        OpenPurpose::OpenExisting,
    )?;
    let value: Option<String> = storage.get_setting_json("fixture")?;
    assert_eq!(value.as_deref(), Some("encrypted-v1"));
    // The wrong key must not open it.
    assert!(
        SqliteStorage::connect_encrypted(
            &copy,
            &DatabaseKey::new([0x43; 32]),
            OpenPurpose::OpenExisting
        )
        .is_err()
    );
    Ok(())
}
