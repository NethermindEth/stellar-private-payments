use crate::{
    telemetry::WorkerTelemetryConfig,
    workers::{CorrelatedRequest, StorageHandle},
};
use anyhow::{Result, anyhow};
use futures::{FutureExt, channel::mpsc, stream::StreamExt};
use gloo_timers::future::TimeoutFuture;
use gloo_worker::{
    Registrable,
    oneshot::{OneshotBridge, oneshot},
};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use stellar_private_payments::{
    Error, Storage,
    chain::{ContractDataStorage, EventChain, EventChainCheck},
    disclosure::{
        BuildDisclosureInputs, DisclosureInputs, DisclosureInputsRequest, build_disclosure_inputs,
    },
    gvk::GvkEvent,
    planner::SpendableNote,
    registration::{RegistrationInputs, RegistrationRequest, build_registration_inputs},
    state::{SqliteStorage, process_local_state_batch},
    transact::{BuildTransactParams, TransactRequest, build_transact_params},
    types::{
        AspMembershipSync, ContractConfig, ContractsEventData, Curve, EncryptionKeyPair,
        EncryptionPublicKey, Field, NoteKeyOwnerLookup, NoteKeyPair, NotePublicKey,
        OperationalFeedItem, PortfolioBalance, PortfolioPoolEntry, RecipientLookup, Sensitive,
        SyncMetadata, UserNoteSummary, UserOperation,
    },
    zk::{crypto::asp_membership_leaf, flows::TransactParams},
};
use tracing::Instrument;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::spawn_local;

#[cfg(target_arch = "wasm32")]
use gloo_worker::Spawnable;

// TODO for now it is a mix of async (because we want an async bridge for the
// main thread) and sync (blocking) code in the future we should refactor to use
// wasm threads?

const WORKER_NAME: &str = "WORKER-STORAGE";

/// Owned worker-message copy. Debug never exposes key bytes; this Rust copy is
/// zeroized on drop. Browser message serialization can still create other
/// copies.
#[cfg(feature = "encrypted-storage")]
#[derive(Serialize, Deserialize)]
pub(crate) struct DatabaseKeyTransport(pub Vec<u8>);

#[cfg(feature = "encrypted-storage")]
impl std::fmt::Debug for DatabaseKeyTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DatabaseKey([REDACTED])")
    }
}

#[cfg(feature = "encrypted-storage")]
impl Drop for DatabaseKeyTransport {
    fn drop(&mut self) {
        stellar_private_payments::state::database_key::clear_transport(&mut self.0);
    }
}

type Address = String;
type KdfDomain = String;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PublicNoteKeyPair {
    public: NotePublicKey,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PublicEncryptionKeyPair {
    public: EncryptionPublicKey,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PrivacyKeys {
    note_keypair: PublicNoteKeyPair,
    encryption_keypair: PublicEncryptionKeyPair,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AspSecret {
    membership_blinding: Field,
}

/// The blinding is secret and `Field` prints its value.
impl std::fmt::Debug for AspSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AspSecret(<redacted>)")
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DisclaimerStatePayload {
    disclaimer_text_md: String,
    disclaimer_hash_hex: String,
    accepted: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AdminASPRequest {
    curve: Curve,
    membership_blinding: Field,
    pubkey: NotePublicKey,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum StorageWorkerRequest {
    #[cfg(feature = "unencrypted-storage")]
    OpenPlaintext,
    #[cfg(feature = "encrypted-storage")]
    OpenEncrypted {
        key: DatabaseKeyTransport,
        create_new: bool,
        #[serde(default)]
        directory: Option<String>,
    },
    CheckIntegrity,
    Ping,
    Pause,
    SyncState,
    ProcessPendingState,
    SaveEvents(ContractsEventData),
    SaveSyncProgress {
        metadata: Vec<SyncMetadata>,
        fully_indexed: bool,
    },
    ClearIndexingCursors,
    ClampLastFullyIndexedLedger(u32),
    SavePrivateKeys(
        Address,
        KdfDomain,
        Curve,
        NoteKeyPair,
        EncryptionKeyPair,
        Field,
    ),
    DisclaimerState(Address),
    AcceptDisclaimer(Address, String),
    GetSetting(String),
    SetSetting {
        key: String,
        value_json: String,
    },
    PrivacyKeys(Address, KdfDomain, Curve),
    AspSecret(Address, KdfDomain, Curve),
    UserNotes(Address, KdfDomain, Curve, u32),
    PortfolioBalances {
        address: Address,
        kdf_domain: KdfDomain,
        curve: Curve,
        enabled_pools: Vec<PortfolioPoolEntry>,
    },
    RecordOperation {
        address: Address,
        pool_contract_id: String,
        op_type: String,
        amount: String,
        direction: String,
        counterparty: Option<String>,
        tx_hash: Option<String>,
    },
    ListOperations {
        address: Address,
        pool_contract_id: String,
        limit: u32,
    },
    UnspentUserNotes {
        user_address: Address,
        kdf_domain: KdfDomain,
        curve: Curve,
        pool_contract_id: Address,
    },
    PoolUserNotes {
        user_address: Address,
        kdf_domain: KdfDomain,
        curve: Curve,
        pool_contract_id: Address,
    },
    RecipientLookup {
        address: Address,
        public_key_registry_contract_id: String,
    },
    NoteKeyOwnerLookup {
        note_keys: Vec<Field>,
        public_key_registry_contract_id: String,
    },
    OperationalFeed {
        limit: u32,
        asp_membership_contract_id: String,
        public_key_registry_contract_id: String,
    },
    DisclosureInputs(DisclosureInputsRequest),
    Transact(TransactRequest),
    Registration(RegistrationRequest),
    DeriveASPleaf(AdminASPRequest),
    ConfigureTelemetry(WorkerTelemetryConfig),
    DumpLogs,
    ListPoolGvkEvents {
        pool_contract_id: String,
        after: Option<(u32, String)>,
        limit: u32,
    },
    PoolHasCommitments {
        pool_contract_id: String,
        commitments: Vec<Field>,
    },
    CheckEventChain {
        contract_id: String,
        published: EventChain,
    },
    ForgetContractHistory(String),
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum StorageWorkerResponse {
    Pong,
    SyncState(Vec<SyncMetadata>),
    Saved,
    Error(String),
    DisclaimerState(DisclaimerStatePayload),
    Setting(Option<String>),
    PrivacyKeys(Option<PrivacyKeys>),
    AspSecret(Option<AspSecret>),
    UserNotes(Vec<UserNoteSummary>),
    PortfolioBalances(Vec<PortfolioBalance>),
    Operations(Vec<UserOperation>),
    RecipientLookup(RecipientLookup),
    NoteKeyOwnerLookup(NoteKeyOwnerLookup),
    OperationalFeed(Vec<OperationalFeedItem>),
    AspMembershipSync(AspMembershipSync),
    DisclosureNotes(Vec<DisclosureInputs>),
    TransactParams(TransactParams),
    RegistrationInputs(RegistrationInputs),
    DeriveASPleaf(Field),
    Logs(String),
    PoolGvkEvents(Vec<GvkEvent>),
    PoolHasCommitments(Vec<Field>),
    EventChainCheck(EventChainCheck),
}

#[derive(Clone, Debug)]
enum InitState {
    Locked,
    Pending,
    Ready,
    Failed(String),
}

enum OpenRequest {
    #[cfg(feature = "unencrypted-storage")]
    Plaintext,
    #[cfg(feature = "encrypted-storage")]
    Encrypted {
        key: stellar_private_payments::state::database_key::DatabaseKey,
        purpose: stellar_private_payments::state::database_key::OpenPurpose,
        directory: String,
    },
}

#[cfg(target_arch = "wasm32")]
fn is_opfs_locked_error(err: &sqlite_wasm_vfs::sahpool::OpfsSAHError) -> bool {
    // Inspect the original DOMException to distinguish another tab's OPFS
    // lock from other failures to acquire a sync access handle.
    let sqlite_wasm_vfs::sahpool::OpfsSAHError::Opfs { value: js_err, .. } = err else {
        return false;
    };
    js_err
        .dyn_ref::<web_sys::DomException>()
        .is_some_and(|e| e.name() == "NoModificationAllowedError")
}

thread_local! {
    static STORAGE: RefCell<Option<SqliteStorage>> = const { RefCell::new(None) };
    static PROCESSOR_TX: RefCell<Option<mpsc::Sender<()>>> = const { RefCell::new(None) };
    static INIT_STATE: RefCell<InitState> = const { RefCell::new(InitState::Locked) };
    #[cfg(target_arch = "wasm32")]
    static SAH_POOL: RefCell<Option<sqlite_wasm_vfs::sahpool::OpfsSAHPoolUtil>> = const { RefCell::new(None) };
}

macro_rules! with_storage {
    ($storage:ident => $body:expr) => {
        STORAGE.with(|s| {
            let borrow = s.borrow();
            // We must return the Result from the closure
            let $storage = borrow
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("storage is not initialized"))?;

            // This ensures the body expression's Result is returned by the closure
            Ok::<_, anyhow::Error>($body)
        })
    };
}

macro_rules! with_storage_mut {
    ($storage:ident => $body:expr) => {
        STORAGE.with(|s| {
            let mut borrow = s.borrow_mut();
            let $storage = borrow
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("storage is not initialized"))?;

            Ok::<_, anyhow::Error>($body)
        })
    };
}

pub fn worker_main() {
    let worker_span = tracing::info_span!("worker", worker = WORKER_NAME);
    {
        let _guard = worker_span.enter();
        crate::telemetry::init_telemetry(None);
        crate::telemetry::install_panic_hook();
        tracing::debug!("[{WORKER_NAME}] starting...");
    }
    StorageWorker::registrar().register();
}

// A prior page's worker still releases its OPFS sync access handles
// asynchronously after termination, so a fresh worker started right after a
// navigation can transiently race that teardown. Retry for a bit before
// treating the lock as held by a genuinely separate tab/window.
#[cfg(target_arch = "wasm32")]
const OPFS_LOCK_RETRY_ATTEMPTS: u32 = 10;
#[cfg(target_arch = "wasm32")]
const OPFS_LOCK_RETRY_DELAY_MS: u32 = 200;

async fn init(opening: OpenRequest) -> Result<(), JsError> {
    let directory = match &opening {
        #[cfg(feature = "unencrypted-storage")]
        // Separate from the encrypted storage directories.
        OpenRequest::Plaintext => ".opfs-sahpool-plaintext",
        #[cfg(feature = "encrypted-storage")]
        OpenRequest::Encrypted { directory, .. } => {
            if directory != ".opfs-sahpool-encrypted"
                && !directory
                    .strip_prefix(".opfs-sahpool-encrypted-")
                    .is_some_and(|suffix| {
                        suffix.len() == 36
                            && suffix.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
                    })
            {
                return Err(JsError::new("Invalid encrypted storage directory"));
            }
            directory.as_str()
        }
    };
    INIT_STATE.with(|s| *s.borrow_mut() = InitState::Pending);

    #[cfg(target_arch = "wasm32")]
    {
        let cfg = sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfgBuilder::new()
            .directory(directory)
            .build();
        let mut attempt = 0;
        loop {
            match sqlite_wasm_vfs::sahpool::install::<sqlite_wasm_rs::WasmOsCallback>(&cfg, true)
                .await
            {
                Ok(util) => {
                    SAH_POOL.with(|s| *s.borrow_mut() = Some(util));
                    break;
                }
                Err(e) if is_opfs_locked_error(&e) && attempt < OPFS_LOCK_RETRY_ATTEMPTS => {
                    attempt = attempt.saturating_add(1);
                    tracing::debug!(
                        attempt,
                        "[{WORKER_NAME}] OPFS SAH pool still locked by a previous worker, retrying"
                    );
                    TimeoutFuture::new(OPFS_LOCK_RETRY_DELAY_MS).await;
                }
                Err(e) => {
                    let error_details = format!("{e:?}");

                    let msg = if is_opfs_locked_error(&e) {
                        "Another tab or window is using this app's local database. Please close other tabs/windows running this app, then reload this page.".to_string()
                    } else {
                        "Failed to initialize local database storage.".to_string()
                    };

                    tracing::error!(details = %error_details, "[{WORKER_NAME}] fatal error installing OPFS Sqlite VFS");
                    INIT_STATE.with(|s| *s.borrow_mut() = InitState::Failed(msg.clone()));
                    return Err(JsError::new(&msg));
                }
            }
        }
    }

    // SAH installation replaces the default VFS. Attach MC's codec wrapper only
    // after it exists, before opening encrypted storage.
    #[cfg(all(target_arch = "wasm32", feature = "encrypted-storage"))]
    #[allow(unsafe_code)]
    {
        // SAFETY: the named VFS has just been registered in this worker. SQLite
        // owns the wrapper until all connections close and pause destroys it.
        let rc = unsafe { sqlite_wasm_rs::sqlite3mc_vfs_create(c"opfs-sahpool".as_ptr(), 1) };
        if rc != sqlite_wasm_rs::SQLITE_OK {
            let msg = "Failed to register encrypted OPFS storage".to_string();
            tracing::error!(rc, "[{WORKER_NAME}] failed to register SQLite3MC OPFS VFS");
            INIT_STATE.with(|s| *s.borrow_mut() = InitState::Failed(msg.clone()));
            return Err(JsError::new(&msg));
        }
    }

    let opened = open_database(opening);
    let storage = match opened {
        Ok(storage) => storage,
        Err(e) => {
            let msg = format!("Failed to open local database: {e}");
            INIT_STATE.with(|s| *s.borrow_mut() = InitState::Failed(msg.clone()));
            return Err(JsError::new(&msg));
        }
    };

    STORAGE.with(|s| {
        *s.borrow_mut() = Some(storage);
    });

    let (tx, rx) = mpsc::channel::<()>(1);

    PROCESSOR_TX.with(|cell| {
        *cell.borrow_mut() = Some(tx);
    });

    spawn_local(async move {
        run_processor_loop(rx).await;
    });

    INIT_STATE.with(|s| *s.borrow_mut() = InitState::Ready);
    tracing::debug!("[{WORKER_NAME}] initialized");

    Ok(())
}

/// Open the database `opening` asks for, once the OPFS pool is installed.
fn open_database(opening: OpenRequest) -> anyhow::Result<SqliteStorage> {
    match opening {
        #[cfg(feature = "unencrypted-storage")]
        OpenRequest::Plaintext => {
            #[cfg(target_arch = "wasm32")]
            if main_file("spp.db")? == MainFile::Present {
                return SqliteStorage::connect_existing_plaintext("spp.db");
            }
            SqliteStorage::connect()
        }
        #[cfg(feature = "encrypted-storage")]
        OpenRequest::Encrypted { key, purpose, .. } => open_encrypted_database(&key, purpose),
    }
}

#[cfg(feature = "encrypted-storage")]
fn open_encrypted_database(
    key: &stellar_private_payments::state::database_key::DatabaseKey,
    purpose: stellar_private_payments::state::database_key::OpenPurpose,
) -> anyhow::Result<SqliteStorage> {
    #[cfg(target_arch = "wasm32")]
    let purpose = {
        let (exists, purpose) = match main_file("spp.encrypted.db")? {
            MainFile::Missing => (false, purpose),
            MainFile::Removed => (
                false,
                stellar_private_payments::state::database_key::OpenPurpose::CreateNew,
            ),
            MainFile::Present => (true, purpose),
        };
        anyhow::ensure!(
            exists
                == matches!(
                    purpose,
                    stellar_private_payments::state::database_key::OpenPurpose::OpenExisting
                ),
            "database create/open purpose does not match existing file"
        );
        purpose
    };
    SqliteStorage::connect_encrypted("spp.encrypted.db", key, purpose)
}

#[cfg(target_arch = "wasm32")]
#[derive(Debug, PartialEq, Eq)]
enum MainFile {
    Missing,
    /// A zero-byte main file was removed so it can be recreated.
    Removed,
    Present,
}

/// Find the database file `name` in the OPFS pool, removing it when it is
/// empty.
///
/// The pool's errors are turned into messages rather than converted with `?`:
/// they hold a `JsValue`, which is not `Send + Sync` in builds with atomics
/// (the threaded prover worker links this module too), so they cannot become
/// `anyhow::Error` there.
#[cfg(target_arch = "wasm32")]
fn main_file(name: &str) -> anyhow::Result<MainFile> {
    SAH_POOL.with(|p| {
        use sqlite_wasm_rs::vfs::VfsFilesManager;
        let pool = p.borrow();
        let pool = pool.as_ref().ok_or_else(|| anyhow!("OPFS unavailable"))?;
        let contains = |file: &str| pool.contains(file).map_err(|e| anyhow!("{e}"));
        if !contains(name)? {
            return Ok(MainFile::Missing);
        }
        if !database_is_empty(name)? {
            return Ok(MainFile::Present);
        }
        // The pool owns exclusive OPFS handles and no database connection is
        // open yet. Only a zero-byte main file without recovery sidecars is
        // safe to recreate.
        anyhow::ensure!(
            !contains(&format!("{name}-journal"))? && !contains(&format!("{name}-wal"))?,
            "empty database has recovery files; existing data has been preserved"
        );
        pool.remove(name).map_err(|e| anyhow!("{e}"))?;
        Ok(MainFile::Removed)
    })
}

/// Read the logical main-file size without reading schema or copying its data.
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
fn database_is_empty(name: &str) -> anyhow::Result<bool> {
    use sqlite_wasm_rs as ffi;
    let name = std::ffi::CString::new(name)?;
    // SAFETY: SQLite owns the connection and file pointers below. The raw OPFS
    // VFS opens an existing file read-only; no SQL or codec operation is run.
    // The file pointer remains valid until the connection closes, on every
    // path.
    unsafe {
        let mut db = std::ptr::null_mut();
        let rc = ffi::sqlite3_open_v2(
            name.as_ptr(),
            &mut db,
            ffi::SQLITE_OPEN_READONLY | ffi::SQLITE_OPEN_NOMUTEX,
            c"opfs-sahpool".as_ptr(),
        );
        let result = (|| {
            anyhow::ensure!(
                rc == ffi::SQLITE_OK,
                "failed to inspect existing database size ({rc})"
            );
            let mut file = std::mem::MaybeUninit::<*mut ffi::sqlite3_file>::zeroed();
            let rc = ffi::sqlite3_file_control(
                db,
                c"main".as_ptr(),
                ffi::SQLITE_FCNTL_FILE_POINTER,
                file.as_mut_ptr().cast(),
            );
            anyhow::ensure!(
                rc == ffi::SQLITE_OK,
                "failed to inspect existing database file ({rc})"
            );
            let file_ptr = file.assume_init();
            let file_ref = file_ptr
                .as_ref()
                .ok_or_else(|| anyhow!("failed to inspect existing database file ({rc})"))?;
            let methods = file_ref
                .pMethods
                .as_ref()
                .ok_or_else(|| anyhow!("existing database file has no VFS methods"))?;
            let size = methods
                .xFileSize
                .ok_or_else(|| anyhow!("VFS cannot inspect database size"))?;
            let mut bytes = 0;
            let rc = size(file_ptr, &mut bytes);
            anyhow::ensure!(
                rc == ffi::SQLITE_OK && bytes >= 0,
                "failed to read existing database size ({rc})"
            );
            Ok(bytes == 0)
        })();
        if !db.is_null() {
            ffi::sqlite3_close(db);
        }
        result
    }
}

fn close_storage() {
    INIT_STATE
        .with(|s| *s.borrow_mut() = InitState::Failed("storage closed; open a new worker".into()));
    PROCESSOR_TX.with(|s| s.borrow_mut().take());
    STORAGE.with(|s| s.borrow_mut().take());
    #[cfg(all(target_arch = "wasm32", feature = "encrypted-storage"))]
    #[allow(unsafe_code)]
    unsafe {
        // SAFETY: this worker's sole SQLite connection has been dropped above.
        sqlite_wasm_rs::sqlite3mc_vfs_destroy(c"multipleciphers-opfs-sahpool".as_ptr());
    }
    #[cfg(target_arch = "wasm32")]
    SAH_POOL.with(|s| {
        if let Some(pool) = s.borrow().as_ref()
            && let Err(e) = pool.pause()
        {
            tracing::debug!("[{WORKER_NAME}] pause failed: {e:#}");
        }
    });
}

async fn open_requested(request: OpenRequest) -> Result<StorageWorkerResponse> {
    anyhow::ensure!(
        INIT_STATE.with(|s| matches!(*s.borrow(), InitState::Locked)),
        "worker is already opening, open or closed"
    );
    if init(request).await.is_err() {
        // Keep init's reason: the app recognizes "another tab" by its text,
        // and close_storage overwrites the recorded state.
        let reason = INIT_STATE.with(|s| match &*s.borrow() {
            InitState::Failed(msg) => Some(msg.clone()),
            _ => None,
        });
        close_storage();
        anyhow::bail!(reason.unwrap_or_else(|| {
            "database could not be opened; check its key and create/open policy".into()
        }));
    }
    Ok(StorageWorkerResponse::Saved)
}

#[oneshot]
pub(crate) async fn StorageWorker(
    req: CorrelatedRequest<StorageWorkerRequest>,
) -> StorageWorkerResponse {
    let correlation_id = req.correlation_id;
    let worker_span = tracing::info_span!(
        "worker_request",
        worker = WORKER_NAME,
        correlation_id = correlation_id.as_str()
    );
    async move {
        match router(req.payload).await {
            Ok(r) => r,
            Err(e) => StorageWorkerResponse::Error(e.to_string()),
        }
    }
    .instrument(worker_span)
    .await
}

// Main router of worker requests
pub(crate) async fn router(req: StorageWorkerRequest) -> Result<StorageWorkerResponse> {
    let resp = match req {
        #[cfg(feature = "unencrypted-storage")]
        StorageWorkerRequest::OpenPlaintext => {
            return open_requested(OpenRequest::Plaintext).await;
        }
        #[cfg(feature = "encrypted-storage")]
        StorageWorkerRequest::OpenEncrypted {
            key,
            create_new,
            directory,
        } => {
            use stellar_private_payments::state::database_key::{DatabaseKey, OpenPurpose};
            anyhow::ensure!(key.0.len() == 32, "database key must contain 32 bytes");
            let mut owned = DatabaseKey::new([0; 32]);
            owned.copy_from_slice(&key.0);
            drop(key);
            return open_requested(OpenRequest::Encrypted {
                key: owned,
                directory: directory.unwrap_or_else(|| ".opfs-sahpool-encrypted".into()),
                purpose: if create_new {
                    OpenPurpose::CreateNew
                } else {
                    OpenPurpose::OpenExisting
                },
            })
            .await;
        }
        StorageWorkerRequest::Pause => {
            tracing::debug!("[{WORKER_NAME}] pausing OPFS SAH pool ahead of page unload");
            // `pause` refuses to release handles while SQLite still has
            // files open on this VFS, so the live connection must be closed
            // first — this worker is about to be torn down by the browser
            // anyway, and any in-flight request will simply fail from here on.
            close_storage();
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::CheckIntegrity => {
            with_storage!(storage => storage.check_integrity())??;
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::Ping => {
            tracing::trace!("[{WORKER_NAME}] ping");
            loop {
                let state = INIT_STATE.with(|s| s.borrow().clone());
                match state {
                    InitState::Ready => {
                        tracing::trace!("[{WORKER_NAME}] pong");
                        kick_processor();
                        return Ok(StorageWorkerResponse::Pong);
                    }
                    InitState::Failed(msg) => {
                        tracing::debug!("[{WORKER_NAME}] ping -> init failed");
                        return Ok(StorageWorkerResponse::Error(msg));
                    }
                    InitState::Pending => {}
                    InitState::Locked => return Err(anyhow!("storage has not been opened")),
                }

                TimeoutFuture::new(50).await;
            }
        }
        StorageWorkerRequest::SyncState => {
            tracing::trace!("[{WORKER_NAME}] get current sync");
            let state = with_storage!(s => s.get_sync_metadata()?)?;
            let resp = StorageWorkerResponse::SyncState(state);
            tracing::trace!("[{WORKER_NAME}] sending current sync");
            resp
        }
        StorageWorkerRequest::ProcessPendingState => {
            tracing::trace!("[{WORKER_NAME}] processing pending state");
            process_until_empty().await?;
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::SaveEvents(events_data) => {
            tracing::trace!(
                "[{WORKER_NAME}] saving {} raw contract events",
                events_data.events.len()
            );
            with_storage_mut!(s => s.save_events_batch(&events_data)?)?;
            tracing::trace!(
                "[{WORKER_NAME}] sending {} raw contract events to process",
                events_data.events.len()
            );
            kick_processor();
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::SaveSyncProgress {
            metadata,
            fully_indexed,
        } => {
            tracing::trace!(
                "[{WORKER_NAME}] saving bulk sync progress for {} contracts (fully_indexed={fully_indexed})",
                metadata.len()
            );
            with_storage_mut!(s => s.save_sync_progress(&metadata, fully_indexed)?)?;
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::ClearIndexingCursors => {
            tracing::trace!("[{WORKER_NAME}] clearing indexing cursors for RPC handoff");
            with_storage_mut!(s => s.clear_indexing_cursors()?)?;
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::ClampLastFullyIndexedLedger(max_ledger) => {
            tracing::trace!("[{WORKER_NAME}] clamping last_fully_indexed_ledger to {max_ledger}");
            with_storage_mut!(s => s.clamp_last_fully_indexed_ledger(max_ledger)?)?;
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::SavePrivateKeys(
            address,
            kdf_domain,
            curve,
            note_keypair,
            encryption_keypair,
            membership_blinding,
        ) => {
            tracing::trace!(
                "[{WORKER_NAME}] saving private keys for the account {}",
                Sensitive(&address)
            );
            with_storage_mut!(s => s.save_encryption_and_note_keypairs(&address, &kdf_domain, curve, &note_keypair, &encryption_keypair, &membership_blinding)?)?;
            tracing::trace!(
                "[{WORKER_NAME}] saved notes, encryption keys, and ASP secret for the account {}",
                Sensitive(&address)
            );
            kick_processor();
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::DisclaimerState(address) => {
            tracing::trace!(
                "[{WORKER_NAME}] disclaimer state for account {}",
                Sensitive(&address)
            );
            let state = with_storage_mut!(s => s.get_disclaimer_state(&address)?)?;
            StorageWorkerResponse::DisclaimerState(DisclaimerStatePayload {
                disclaimer_text_md: state.disclaimer_text_md,
                disclaimer_hash_hex: state.disclaimer_hash_hex,
                accepted: state.accepted,
            })
        }
        StorageWorkerRequest::AcceptDisclaimer(address, disclaimer_hash_hex) => {
            tracing::trace!(
                "[{WORKER_NAME}] accept disclaimer for account {}",
                Sensitive(&address)
            );
            with_storage_mut!(s => s.accept_current_disclaimer(&address, &disclaimer_hash_hex)?)?;
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::GetSetting(key) => {
            tracing::trace!("[{WORKER_NAME}] fetch setting {key}");
            let value_json = with_storage!(s => s.get_setting_json::<serde_json::Value>(&key)?)?
                .map(|value| value.to_string());
            StorageWorkerResponse::Setting(value_json)
        }
        StorageWorkerRequest::SetSetting { key, value_json } => {
            tracing::trace!("[{WORKER_NAME}] set setting {key}");
            let value: serde_json::Value = serde_json::from_str(&value_json)?;
            with_storage_mut!(s => s.set_setting_json(&key, &value)?)?;
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::PrivacyKeys(address, kdf_domain, curve) => {
            tracing::trace!(
                "[{WORKER_NAME}] fetch privacy keys for the account {}",
                Sensitive(&address)
            );
            let opt = with_storage!(s => s.get_private_keys(&address, &kdf_domain, curve)?)?;
            if opt.is_some() {
                tracing::trace!(
                    "[{WORKER_NAME}] fetched notes and encryption keys for the account {}",
                    Sensitive(&address)
                );
            } else {
                tracing::trace!(
                    "[{WORKER_NAME}] not found notes and encryption keys for the account {}",
                    Sensitive(&address)
                );
            }
            StorageWorkerResponse::PrivacyKeys(opt.map(|keys| PrivacyKeys {
                note_keypair: PublicNoteKeyPair {
                    public: keys.note_keypair.public,
                },
                encryption_keypair: PublicEncryptionKeyPair {
                    public: keys.encryption_keypair.public,
                },
            }))
        }
        StorageWorkerRequest::AspSecret(address, kdf_domain, curve) => {
            tracing::trace!(
                "[{WORKER_NAME}] fetch ASP secret for the account {}",
                Sensitive(&address)
            );
            let opt = with_storage!(s => s.get_private_keys(&address, &kdf_domain, curve)?)?;
            StorageWorkerResponse::AspSecret(opt.map(|keys| AspSecret {
                membership_blinding: keys.membership_blinding,
            }))
        }
        StorageWorkerRequest::UserNotes(address, kdf_domain, curve, limit) => {
            tracing::trace!(
                "[{WORKER_NAME}] list user notes for the account {}",
                Sensitive(&address)
            );
            let list = with_storage!(s => s.list_user_notes(&address, &kdf_domain, curve, limit)?)?;
            tracing::trace!(
                "[{WORKER_NAME}] fetched {} notes for the account {}",
                list.len(),
                Sensitive(&address)
            );
            StorageWorkerResponse::UserNotes(list)
        }
        StorageWorkerRequest::PortfolioBalances {
            address,
            kdf_domain,
            curve,
            enabled_pools,
        } => {
            tracing::trace!(
                "[{WORKER_NAME}] list portfolio balances for the account {}",
                Sensitive(&address)
            );
            let list = with_storage!(s => s.list_portfolio_balances(&address, &kdf_domain, curve, &enabled_pools)?)?;
            StorageWorkerResponse::PortfolioBalances(list)
        }
        StorageWorkerRequest::RecordOperation {
            address,
            pool_contract_id,
            op_type,
            amount,
            direction,
            counterparty,
            tx_hash,
        } => {
            with_storage!(s => s.insert_operation(
                &address,
                &pool_contract_id,
                &op_type,
                &amount,
                &direction,
                counterparty.as_deref(),
                tx_hash.as_deref(),
            )?)?;
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::ListOperations {
            address,
            pool_contract_id,
            limit,
        } => {
            let list = with_storage!(s => s.list_operations(&address, &pool_contract_id, limit)?)?;
            StorageWorkerResponse::Operations(list)
        }
        StorageWorkerRequest::UnspentUserNotes {
            user_address,
            kdf_domain,
            curve,
            pool_contract_id,
        } => {
            tracing::trace!(
                "[{WORKER_NAME}] list all unspent notes for the account {} in pool {pool_contract_id}",
                Sensitive(&user_address)
            );
            let list = with_storage!(s =>
                s.list_unspent_user_notes(&pool_contract_id, &user_address, &kdf_domain, curve)?
            )?;
            tracing::trace!(
                "[{WORKER_NAME}] fetched {} unspent notes for the account {}",
                list.len(),
                Sensitive(&user_address)
            );
            StorageWorkerResponse::UserNotes(list)
        }
        StorageWorkerRequest::PoolUserNotes {
            user_address,
            kdf_domain,
            curve,
            pool_contract_id,
        } => {
            tracing::trace!(
                "[{WORKER_NAME}] list all notes for the account {} in pool {pool_contract_id}",
                Sensitive(&user_address)
            );
            let list = with_storage!(s =>
                s.list_pool_user_notes(&pool_contract_id, &user_address, &kdf_domain, curve)?
            )?;
            tracing::trace!(
                "[{WORKER_NAME}] fetched {} notes for the account {}",
                list.len(),
                Sensitive(&user_address)
            );
            StorageWorkerResponse::UserNotes(list)
        }
        StorageWorkerRequest::RecipientLookup {
            address,
            public_key_registry_contract_id,
        } => {
            tracing::trace!(
                "[{WORKER_NAME}] lookup public keys for {}",
                Sensitive(&address)
            );
            let lookup = with_storage!(s =>
                s.recipient_lookup(&address, &public_key_registry_contract_id)?
            )?;
            StorageWorkerResponse::RecipientLookup(lookup)
        }
        StorageWorkerRequest::NoteKeyOwnerLookup {
            note_keys,
            public_key_registry_contract_id,
        } => {
            tracing::trace!(
                "[{WORKER_NAME}] lookup registered owners of {} note key(s)",
                note_keys.len()
            );
            let lookup = with_storage!(s =>
                s.note_key_owner_lookup(&note_keys, &public_key_registry_contract_id)?
            )?;
            StorageWorkerResponse::NoteKeyOwnerLookup(lookup)
        }
        StorageWorkerRequest::OperationalFeed {
            limit,
            asp_membership_contract_id,
            public_key_registry_contract_id,
        } => {
            tracing::trace!("[{WORKER_NAME}] fetch operational feed");
            let list = with_storage!(s =>
                s.get_operational_feed(
                    limit,
                    &asp_membership_contract_id,
                    &public_key_registry_contract_id,
                )?
            )?;
            StorageWorkerResponse::OperationalFeed(list)
        }
        StorageWorkerRequest::DisclosureInputs(req) => {
            tracing::trace!(
                "[{WORKER_NAME}] build selective disclosure inputs for {}",
                Sensitive(&req.user_address)
            );

            with_storage_mut!(storage => match build_disclosure_inputs(storage, &req)? {
                BuildDisclosureInputs::Ready(notes) => {
                    StorageWorkerResponse::DisclosureNotes(notes)
                }
                BuildDisclosureInputs::MembershipSync(status) => {
                    StorageWorkerResponse::AspMembershipSync(status)
                }
            })?
        }
        StorageWorkerRequest::DeriveASPleaf(AdminASPRequest {
            curve,
            membership_blinding,
            pubkey,
        }) => {
            tracing::trace!("[{WORKER_NAME}] derive user leaf from the pubkey for the admin");
            let user_leaf = asp_membership_leaf(curve, &pubkey, &membership_blinding)?;
            tracing::trace!("[{WORKER_NAME}] derived user leaf from the pubkey for the admin");
            StorageWorkerResponse::DeriveASPleaf(user_leaf)
        }
        StorageWorkerRequest::ConfigureTelemetry(config) => {
            let _ = crate::telemetry::set_log_level(&config.level);
            stellar_private_payments::types::set_reveal_sensitive(config.reveal_sensitive);
            StorageWorkerResponse::Saved
        }
        StorageWorkerRequest::DumpLogs => {
            StorageWorkerResponse::Logs(crate::telemetry::dump_recent_logs())
        }
        StorageWorkerRequest::Transact(req) => {
            tracing::trace!("[{WORKER_NAME}] transact");
            with_storage_mut!(storage => match build_transact_params(storage, &req)? {
                BuildTransactParams::Ready(params) => StorageWorkerResponse::TransactParams(*params),
                BuildTransactParams::MembershipSync(status) => {
                    StorageWorkerResponse::AspMembershipSync(status)
                }
            })?
        }
        StorageWorkerRequest::Registration(req) => {
            tracing::trace!(
                "[{WORKER_NAME}] build registration inputs for {}",
                Sensitive(&req.user_address)
            );
            let inputs = with_storage!(s => build_registration_inputs(s, &req)?)?;
            StorageWorkerResponse::RegistrationInputs(inputs)
        }
        StorageWorkerRequest::ListPoolGvkEvents {
            pool_contract_id,
            after,
            limit,
        } => {
            tracing::trace!("[{WORKER_NAME}] list pool gvk events for {pool_contract_id}");
            let events =
                with_storage!(s => s.list_pool_gvk_events(&pool_contract_id, after, limit)?)?;
            StorageWorkerResponse::PoolGvkEvents(events)
        }
        StorageWorkerRequest::PoolHasCommitments {
            pool_contract_id,
            commitments,
        } => {
            tracing::trace!(
                "[{WORKER_NAME}] verify {} pool commitment(s) for {pool_contract_id}",
                commitments.len()
            );
            let found = with_storage!(s =>
                s.pool_has_commitments(&pool_contract_id, &commitments)?
            )?;
            StorageWorkerResponse::PoolHasCommitments(found.into_iter().collect())
        }
        StorageWorkerRequest::CheckEventChain {
            contract_id,
            published,
        } => {
            tracing::trace!("[{WORKER_NAME}] check the event chain of {contract_id}");
            let check = with_storage!(s => s.check_event_chain(&contract_id, &published)?)?;
            StorageWorkerResponse::EventChainCheck(check)
        }
        StorageWorkerRequest::ForgetContractHistory(contract_id) => {
            tracing::info!("[{WORKER_NAME}] forget the synced history of {contract_id}");
            with_storage_mut!(s => s.forget_contract_history(&contract_id)?)?;
            StorageWorkerResponse::Saved
        }
    };
    Ok(resp)
}

fn kick_processor() {
    PROCESSOR_TX.with(|cell| {
        if let Some(tx) = cell.borrow_mut().as_mut() {
            let _ = tx.try_send(());
        }
    });
}

async fn run_processor_loop(mut rx: mpsc::Receiver<()>) {
    while let Some(()) = rx.next().await {
        if let Err(e) = process_until_empty().await {
            tracing::error!("[{WORKER_NAME}] events processing failed: {e:#}");
        }
    }
}

async fn process_until_empty() -> anyhow::Result<()> {
    loop {
        let did_work = with_storage_mut!(storage => process_local_state_batch(storage)?)?;
        if !did_work {
            break;
        }
        TimeoutFuture::new(0).await;
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
pub(crate) const DEFAULT_STORAGE_WORKER_URL: &str = "./workers/storage-worker.js";
#[cfg(target_arch = "wasm32")]
const DEFAULT_CALL_TIMEOUT_MS: u32 = 5_000;
/// Cold wasm compile + OPFS/SQLite init can exceed the default RPC timeout.
#[cfg(target_arch = "wasm32")]
const STORAGE_OPEN_PING_TIMEOUT_MS: u32 = 15_000;

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OpenOptions {
    worker_url: Option<String>,
    directory: Option<String>,
    #[cfg(feature = "encrypted-storage")]
    key: Option<DatabaseKeyTransport>,
    /// Only checked for presence, so no key bytes are copied.
    #[cfg(not(feature = "encrypted-storage"))]
    key: Option<serde::de::IgnoredAny>,
    create_new: Option<bool>,
}

/// Storage worker bridge — main-thread ↔ worker I/O for local persistence.
/// Open once per page, [`StorageBridge::fork`] for extra handles.
#[wasm_bindgen(js_name = Storage)]
#[cfg(target_arch = "wasm32")]
pub struct StorageBridge {
    bridge: OneshotBridge<StorageWorker>,
}

#[cfg(target_arch = "wasm32")]
impl Clone for StorageBridge {
    fn clone(&self) -> Self {
        Self {
            bridge: self.bridge.fork(),
        }
    }
}

#[wasm_bindgen(js_class = Storage)]
#[cfg(target_arch = "wasm32")]
impl StorageBridge {
    /// Spawn the storage worker and verify it is ready.
    ///
    /// Call once per page session. Use [`StorageBridge::fork`] for additional
    /// handles (e.g. app code alongside [`crate::Client`]).
    ///
    /// Opens encrypted storage with a 32-byte `key`. A build with only the
    /// `unencrypted-storage` feature opens plaintext storage instead and
    /// rejects a `key`.
    #[wasm_bindgen(js_name = open)]
    pub async fn open(options: JsValue) -> Result<StorageBridge, JsError> {
        let opts: OpenOptions = if options.is_undefined() || options.is_null() {
            OpenOptions::default()
        } else {
            serde_wasm_bindgen::from_value(options)
                .map_err(|_| JsError::new("invalid storage open options"))?
        };
        let worker_url = opts
            .worker_url
            .unwrap_or_else(|| DEFAULT_STORAGE_WORKER_URL.to_string());
        #[cfg(feature = "encrypted-storage")]
        {
            let key = opts.key.ok_or_else(|| {
                JsError::new("storage encryption is mandatory; supply a 32-byte key")
            })?;
            if key.0.len() != 32 {
                return Err(JsError::new("database key must contain 32 bytes"));
            }
            Self::open_internal(
                worker_url,
                key,
                opts.create_new.unwrap_or(false),
                opts.directory,
            )
            .await
        }
        #[cfg(not(feature = "encrypted-storage"))]
        {
            if opts.key.is_some() || opts.directory.is_some() || opts.create_new.is_some() {
                return Err(JsError::new(
                    "Encrypted storage requires a build with the encrypted-storage feature",
                ));
            }
            Self::open_plaintext(Some(worker_url)).await
        }
    }

    /// Whether this build was compiled with the `encrypted-storage` feature.
    #[wasm_bindgen(js_name = encryptedStorageEnabled)]
    pub fn encrypted_storage_enabled() -> bool {
        cfg!(feature = "encrypted-storage")
    }

    /// Spawn the storage worker over plaintext `spp.db` and verify it is
    /// ready. Only in builds with the `unencrypted-storage` feature.
    #[cfg(feature = "unencrypted-storage")]
    #[wasm_bindgen(js_name = openPlaintext)]
    pub async fn open_plaintext(worker_url: Option<String>) -> Result<StorageBridge, JsError> {
        let storage =
            Self::spawn(&worker_url.unwrap_or_else(|| DEFAULT_STORAGE_WORKER_URL.to_string()));
        storage
            .open_worker(StorageWorkerRequest::OpenPlaintext)
            .await?;
        Ok(storage)
    }

    /// Close storage and all forks before releasing OPFS handles.
    pub async fn close(&self) -> Result<(), JsError> {
        self.call(StorageWorkerRequest::Pause, STORAGE_OPEN_PING_TIMEOUT_MS)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(())
    }

    /// New handle to the same storage worker (shared database).
    #[wasm_bindgen(js_name = fork)]
    pub fn fork_js(&self) -> StorageBridge {
        self.clone()
    }

    /// Forks and pings before converting to a [`StorageHandle`].
    #[wasm_bindgen(js_name = toHandle)]
    pub async fn to_handle(&self) -> Result<StorageHandle, JsError> {
        let bridge = self.clone();
        bridge
            .ping()
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(StorageHandle::new(bridge.into()))
    }

    /// Raw storage-worker RPC. Request/response shapes match the worker
    /// protocol (externally tagged enums, e.g. `{ "DisclaimerState": "G..."
    /// }`).
    #[wasm_bindgen(js_name = call)]
    pub async fn call_js(
        &self,
        request: JsValue,
        timeout_ms: Option<u32>,
    ) -> Result<JsValue, JsError> {
        let req: StorageWorkerRequest = serde_wasm_bindgen::from_value(request)?;
        let timeout = timeout_ms.unwrap_or(DEFAULT_CALL_TIMEOUT_MS);
        let resp = self
            .call(req, timeout)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(serde_wasm_bindgen::to_value(&resp)?)
    }
}

#[cfg(target_arch = "wasm32")]
impl StorageBridge {
    pub(crate) fn new(bridge: OneshotBridge<StorageWorker>) -> Self {
        Self { bridge }
    }

    /// Open encrypted worker-backed storage directly from Rust.
    #[cfg(feature = "encrypted-storage")]
    pub async fn open_encrypted(
        worker_url: String,
        key: Vec<u8>,
        create_new: bool,
    ) -> Result<StorageBridge, JsError> {
        let key = DatabaseKeyTransport(key);
        if key.0.len() != 32 {
            return Err(JsError::new("database key must contain 32 bytes"));
        }
        Self::open_internal(worker_url, key, create_new, None).await
    }

    #[cfg(feature = "encrypted-storage")]
    async fn open_internal(
        worker_url: String,
        key: DatabaseKeyTransport,
        create_new: bool,
        directory: Option<String>,
    ) -> Result<Self, JsError> {
        let storage = Self::spawn(&worker_url);
        storage
            .open_worker(StorageWorkerRequest::OpenEncrypted {
                key,
                create_new,
                directory,
            })
            .await?;
        Ok(storage)
    }

    fn spawn(worker_url: &str) -> Self {
        crate::wasm_start();

        Self::new(
            StorageWorker::spawner()
                .with_loader(true)
                .as_module(true)
                .spawn(worker_url),
        )
    }

    /// Send the worker its open request and wait until it is ready.
    async fn open_worker(&self, request: StorageWorkerRequest) -> Result<(), JsError> {
        self.call(request, STORAGE_OPEN_PING_TIMEOUT_MS)
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;

        self.ping_ms(STORAGE_OPEN_PING_TIMEOUT_MS)
            .await
            .map_err(|e| JsError::new(&e.to_string()))
    }

    pub(crate) async fn call(
        &self,
        req: StorageWorkerRequest,
        timeout_ms: u32,
    ) -> anyhow::Result<StorageWorkerResponse> {
        let correlated_req = CorrelatedRequest {
            correlation_id: crate::correlation::current_correlation_id()
                .unwrap_or_else(|| "-".to_string()),
            payload: req,
        };
        let mut bridge = self.bridge.fork();
        let fut = bridge.run(correlated_req).fuse();
        let timeout = TimeoutFuture::new(timeout_ms).fuse();

        futures::pin_mut!(fut, timeout);

        let resp = futures::select! {
            value = fut => value,
            _ = timeout => {
                return Err(anyhow!("operation timed out after {timeout_ms} ms"));
            }
        };

        match resp {
            StorageWorkerResponse::Error(e) => Err(anyhow!(e)),
            other => Ok(other),
        }
    }

    pub(crate) async fn ping(&self) -> anyhow::Result<()> {
        self.ping_ms(5_000).await
    }

    pub(crate) async fn ping_ms(&self, timeout_ms: u32) -> anyhow::Result<()> {
        match self.call(StorageWorkerRequest::Ping, timeout_ms).await? {
            StorageWorkerResponse::Pong => Ok(()),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }
}

#[cfg(target_arch = "wasm32")]
#[async_trait::async_trait(?Send)]
impl ContractDataStorage for StorageBridge {
    async fn get_sync_state(&self) -> anyhow::Result<Vec<SyncMetadata>> {
        match self.call(StorageWorkerRequest::SyncState, 5_000).await? {
            StorageWorkerResponse::SyncState(state) => Ok(state),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    async fn save_events_batch(&self, data: ContractsEventData) -> anyhow::Result<()> {
        match self
            .call(StorageWorkerRequest::SaveEvents(data), 10_000)
            .await?
        {
            StorageWorkerResponse::Saved => Ok(()),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    async fn save_sync_progress(
        &self,
        metadata: Vec<SyncMetadata>,
        fully_indexed: bool,
    ) -> anyhow::Result<()> {
        match self
            .call(
                StorageWorkerRequest::SaveSyncProgress {
                    metadata,
                    fully_indexed,
                },
                10_000,
            )
            .await?
        {
            StorageWorkerResponse::Saved => Ok(()),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }
}

#[cfg(target_arch = "wasm32")]
#[async_trait::async_trait(?Send)]
impl Storage for StorageBridge {
    fn fork(&self) -> Result<stellar_private_payments::StorageHandle, Error> {
        let forked = Self {
            bridge: self.bridge.fork(),
        };
        Ok(forked.into())
    }

    async fn process_pending_state(&self) -> Result<(), Error> {
        match self
            .call(StorageWorkerRequest::ProcessPendingState, 30_000)
            .await
        {
            Ok(StorageWorkerResponse::Saved) => Ok(()),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected process_pending_state response: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn clear_indexing_cursors(&self) -> Result<(), Error> {
        match self
            .call(StorageWorkerRequest::ClearIndexingCursors, 2_000)
            .await?
        {
            StorageWorkerResponse::Saved => Ok(()),
            other => Err(Error::Other(anyhow::anyhow!(
                "unexpected response: {other:?}"
            ))),
        }
    }

    async fn clamp_last_fully_indexed_ledger(&self, max_ledger: u32) -> Result<(), Error> {
        match self
            .call(
                StorageWorkerRequest::ClampLastFullyIndexedLedger(max_ledger),
                2_000,
            )
            .await?
        {
            StorageWorkerResponse::Saved => Ok(()),
            other => Err(Error::Other(anyhow::anyhow!(
                "unexpected response: {other:?}"
            ))),
        }
    }

    async fn ensure_ready(&self) -> Result<(), Error> {
        Ok(self.ping().await?)
    }

    async fn spendable_notes(
        &self,
        pool_contract_id: &str,
        user_address: &str,
        kdf_domain: &str,
        curve: Curve,
    ) -> Result<Vec<SpendableNote>, Error> {
        match self
            .call(
                StorageWorkerRequest::UnspentUserNotes {
                    user_address: user_address.to_string(),
                    kdf_domain: kdf_domain.to_string(),
                    curve,
                    pool_contract_id: pool_contract_id.to_string(),
                },
                5_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::UserNotes(notes)) => Ok(notes
                .into_iter()
                .map(|n| SpendableNote {
                    commitment: n.id,
                    amount: n.amount,
                })
                .collect()),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response loading spendable notes: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn notes(
        &self,
        pool_contract_id: &str,
        user_address: &str,
        kdf_domain: &str,
        curve: Curve,
    ) -> Result<Vec<UserNoteSummary>, Error> {
        match self
            .call(
                StorageWorkerRequest::PoolUserNotes {
                    user_address: user_address.to_string(),
                    kdf_domain: kdf_domain.to_string(),
                    curve,
                    pool_contract_id: pool_contract_id.to_string(),
                },
                5_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::UserNotes(notes)) => Ok(notes),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response loading notes: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn list_portfolio_balances(
        &self,
        user_address: &str,
        kdf_domain: &str,
        curve: Curve,
        enabled_pools: &[PortfolioPoolEntry],
    ) -> Result<Vec<PortfolioBalance>, Error> {
        match self
            .call(
                StorageWorkerRequest::PortfolioBalances {
                    address: user_address.to_string(),
                    kdf_domain: kdf_domain.to_string(),
                    curve,
                    enabled_pools: enabled_pools.to_vec(),
                },
                5_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::PortfolioBalances(balances)) => Ok(balances),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response loading portfolio balances: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn list_user_notes(
        &self,
        user_address: &str,
        kdf_domain: &str,
        curve: Curve,
        limit: u32,
    ) -> Result<Vec<UserNoteSummary>, Error> {
        match self
            .call(
                StorageWorkerRequest::UserNotes(
                    user_address.to_string(),
                    kdf_domain.to_string(),
                    curve,
                    limit,
                ),
                5_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::UserNotes(notes)) => Ok(notes),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response loading user notes: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn operational_feed(
        &self,
        limit: u32,
        config: &ContractConfig,
    ) -> Result<Vec<OperationalFeedItem>, Error> {
        match self
            .call(
                StorageWorkerRequest::OperationalFeed {
                    limit,
                    asp_membership_contract_id: config.asp_membership.clone(),
                    public_key_registry_contract_id: config.public_key_registry.clone(),
                },
                5_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::OperationalFeed(list)) => Ok(list),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response loading operational feed: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn recipient_lookup(
        &self,
        address: &str,
        config: &ContractConfig,
    ) -> Result<RecipientLookup, Error> {
        match self
            .call(
                StorageWorkerRequest::RecipientLookup {
                    address: address.to_string(),
                    public_key_registry_contract_id: config.public_key_registry.clone(),
                },
                2_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::RecipientLookup(lookup)) => Ok(lookup),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response looking up recipient: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn note_key_owner_lookup(
        &self,
        note_keys: &[Field],
        config: &ContractConfig,
    ) -> Result<NoteKeyOwnerLookup, Error> {
        match self
            .call(
                StorageWorkerRequest::NoteKeyOwnerLookup {
                    note_keys: note_keys.to_vec(),
                    public_key_registry_contract_id: config.public_key_registry.clone(),
                },
                2_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::NoteKeyOwnerLookup(lookup)) => Ok(lookup),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response looking up note key owners: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn build_transact_params(&self, req: &TransactRequest) -> Result<TransactParams, Error> {
        match self
            .call(StorageWorkerRequest::Transact(req.clone()), 5_000)
            .await
        {
            Ok(StorageWorkerResponse::TransactParams(params)) => Ok(params),
            Ok(StorageWorkerResponse::AspMembershipSync(status)) => {
                Err(Error::MembershipSync(status))
            }
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response building transact params: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn build_disclosure_inputs(
        &self,
        req: &DisclosureInputsRequest,
    ) -> Result<Vec<DisclosureInputs>, Error> {
        match self
            .call(StorageWorkerRequest::DisclosureInputs(req.clone()), 5_000)
            .await
        {
            Ok(StorageWorkerResponse::DisclosureNotes(notes)) => Ok(notes),
            Ok(StorageWorkerResponse::AspMembershipSync(status)) => {
                Err(Error::MembershipSync(status))
            }
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response building disclosure inputs: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn build_registration_inputs(
        &self,
        req: &RegistrationRequest,
    ) -> Result<RegistrationInputs, Error> {
        match self
            .call(StorageWorkerRequest::Registration(req.clone()), 5_000)
            .await
        {
            Ok(StorageWorkerResponse::RegistrationInputs(inputs)) => Ok(inputs),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response building registration inputs: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn privacy_keys_exist(
        &self,
        user_address: &str,
        kdf_domain: &str,
        curve: Curve,
    ) -> Result<bool, Error> {
        match self
            .call(
                StorageWorkerRequest::PrivacyKeys(
                    user_address.to_string(),
                    kdf_domain.to_string(),
                    curve,
                ),
                1_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::PrivacyKeys(keys)) => Ok(keys.is_some()),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response checking user keys: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn save_private_keys(
        &self,
        user_address: &str,
        kdf_domain: &str,
        curve: Curve,
        note_keypair: &NoteKeyPair,
        encryption_keypair: &EncryptionKeyPair,
        membership_blinding: &Field,
    ) -> Result<(), Error> {
        match self
            .call(
                StorageWorkerRequest::SavePrivateKeys(
                    user_address.to_string(),
                    kdf_domain.to_string(),
                    curve,
                    note_keypair.clone(),
                    encryption_keypair.clone(),
                    *membership_blinding,
                ),
                5_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::Saved) => Ok(()),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response saving user keys: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn asp_secret(
        &self,
        user_address: &str,
        kdf_domain: &str,
        curve: Curve,
    ) -> Result<Field, Error> {
        match self
            .call(
                StorageWorkerRequest::AspSecret(
                    user_address.to_string(),
                    kdf_domain.to_string(),
                    curve,
                ),
                1_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::AspSecret(secret)) => secret
                .ok_or_else(|| {
                    Error::Other(anyhow::anyhow!("ASP secret not found in worker storage"))
                })
                .map(|asp| asp.membership_blinding),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response loading ASP secret: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn privacy_keys(
        &self,
        user_address: &str,
        kdf_domain: &str,
        curve: Curve,
    ) -> Result<(NotePublicKey, EncryptionPublicKey), Error> {
        match self
            .call(
                StorageWorkerRequest::PrivacyKeys(
                    user_address.to_string(),
                    kdf_domain.to_string(),
                    curve,
                ),
                1_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::PrivacyKeys(keys)) => {
                let keys = keys.ok_or_else(|| Error::PrivacyKeysNotFound {
                    user_address: user_address.to_string(),
                })?;
                Ok((keys.note_keypair.public, keys.encryption_keypair.public))
            }
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response loading privacy keys: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn user_note_pubkey(
        &self,
        user_address: &str,
        kdf_domain: &str,
        curve: Curve,
    ) -> Result<NotePublicKey, Error> {
        Ok(self.privacy_keys(user_address, kdf_domain, curve).await?.0)
    }

    async fn registered_privacy_keys(
        &self,
        address: &str,
        public_key_registry_contract_id: &str,
    ) -> Result<(NotePublicKey, EncryptionPublicKey), Error> {
        match self
            .call(
                StorageWorkerRequest::RecipientLookup {
                    address: address.to_string(),
                    public_key_registry_contract_id: public_key_registry_contract_id.to_string(),
                },
                2_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::RecipientLookup(lookup)) => {
                let entry = lookup.entry.ok_or_else(|| {
                    Error::Other(anyhow::anyhow!(
                        "recipient {address} not found in the public key registry; \
                         they must register keys on-chain"
                    ))
                })?;
                Ok((entry.note_key, entry.encryption_key))
            }
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response looking up recipient: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn list_pool_gvk_events(
        &self,
        pool_contract_id: &str,
        after: Option<(u32, String)>,
        limit: u32,
    ) -> Result<Vec<stellar_private_payments::gvk::GvkEvent>, Error> {
        match self
            .call(
                StorageWorkerRequest::ListPoolGvkEvents {
                    pool_contract_id: pool_contract_id.to_string(),
                    after,
                    limit,
                },
                30_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::PoolGvkEvents(events)) => Ok(events),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response listing pool gvk events: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn pool_has_commitments(
        &self,
        pool_contract_id: &str,
        commitments: &[stellar_private_payments::types::Field],
    ) -> Result<std::collections::HashSet<stellar_private_payments::types::Field>, Error> {
        match self
            .call(
                StorageWorkerRequest::PoolHasCommitments {
                    pool_contract_id: pool_contract_id.to_string(),
                    commitments: commitments.to_vec(),
                },
                30_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::PoolHasCommitments(found)) => Ok(found.into_iter().collect()),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response verifying pool commitments: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn check_event_chain(
        &self,
        contract_id: &str,
        published: EventChain,
    ) -> Result<EventChainCheck, Error> {
        match self
            .call(
                StorageWorkerRequest::CheckEventChain {
                    contract_id: contract_id.to_string(),
                    published,
                },
                2_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::EventChainCheck(check)) => Ok(check),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response checking an event chain: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn forget_contract_history(&self, contract_id: &str) -> Result<(), Error> {
        match self
            .call(
                StorageWorkerRequest::ForgetContractHistory(contract_id.to_string()),
                30_000,
            )
            .await
        {
            Ok(StorageWorkerResponse::Saved) => Ok(()),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected storage response forgetting a contract's history: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod tests {
    use super::*;
    use wasm_bindgen_test::*;

    #[cfg(feature = "encrypted-storage")]
    #[wasm_bindgen_test]
    async fn invalid_key_worker_request_is_rejected_while_storage_stays_locked() {
        let error = router(StorageWorkerRequest::OpenEncrypted {
            key: DatabaseKeyTransport(vec![0; 31]),
            create_new: true,
            directory: None,
        })
        .await
        .expect_err("short database key must not open storage");
        assert!(error.to_string().contains("32 bytes"));
        STORAGE.with(|storage| assert!(storage.borrow().is_none()));
        INIT_STATE.with(|state| assert!(matches!(*state.borrow(), InitState::Locked)));
    }

    #[wasm_bindgen_test]
    async fn dump_logs_returns_ring_buffer_contents() {
        crate::telemetry::init_telemetry(None);
        let resp = router(StorageWorkerRequest::DumpLogs)
            .await
            .expect("dump logs succeeds");
        let StorageWorkerResponse::Logs(_) = resp else {
            panic!("expected Logs response, got: {resp:?}");
        };
    }
}
