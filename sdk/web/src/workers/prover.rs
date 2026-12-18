use crate::{
    circuits::{
        circuit_curve, fetch_circuit_artifact, get_or_derive_uncompressed,
        has_configured_uncompressed, has_uncompressed,
    },
    telemetry::WorkerTelemetryConfig,
    workers::{CorrelatedRequest, ProverHandle},
};
use anyhow::{Context as _, Result, anyhow};
use futures::{FutureExt, try_join};
use gloo_timers::future::TimeoutFuture;
use gloo_worker::{
    Registrable, Spawnable,
    oneshot::{OneshotBridge, oneshot},
};
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    fmt::Write as _,
    rc::Rc,
};
use stellar_private_payments::{
    CircuitLockfile, Error, Prover, disclosure,
    prover::ProverEngine,
    transact::PreparedProverTx,
    types::{
        Curve, DISCLOSURE_RECEIPT_VERSION, DisclosureCircuitMetadata, DisclosurePublicInputs,
        DisclosureReceipt, KEY_OWNERSHIP_CIRCUIT, SELECTIVE_DISCLOSURE_1_CIRCUIT,
        SELECTIVE_DISCLOSURE_1_LEVELS, SELECTIVE_DISCLOSURE_1_N_NOTES,
        SELECTIVE_DISCLOSURE_2_CIRCUIT, SELECTIVE_DISCLOSURE_2_LEVELS,
        SELECTIVE_DISCLOSURE_2_N_NOTES, SELECTIVE_DISCLOSURE_3_CIRCUIT,
        SELECTIVE_DISCLOSURE_3_LEVELS, SELECTIVE_DISCLOSURE_3_N_NOTES,
        SELECTIVE_DISCLOSURE_4_CIRCUIT, SELECTIVE_DISCLOSURE_4_LEVELS,
        SELECTIVE_DISCLOSURE_4_N_NOTES,
    },
    zk::{
        flows::{
            DisclosureNote, KeyOwnershipParams, SelectiveDisclosureParams, TransactParams,
            selective_disclosure,
        },
        prover::Groth16Prover,
        witness::WitnessCalculator,
    },
};
use tracing::Instrument;
use wasm_bindgen::prelude::*;

const WORKER_NAME: &str = "WORKER-PROVER";

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum ProverWorkerRequest {
    Ping,
    Transact(TransactParams),
    Disclosure(disclosure::DisclosureProveParams),
    VerifyDisclosureProof(DisclosureReceipt, String),
    KeyOwnership(KeyOwnershipParams),
    ConfigureCircuitsBase(String, String, Curve),
    ConfigureTelemetry(WorkerTelemetryConfig),
    DumpLogs,
    PrepareCircuit(String),
    /// Size of the threaded prover worker's thread pool, sent before the first
    /// proof. The serial worker answers with an error.
    ConfigureThreads(u32),
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum ProverWorkerResponse {
    Pong,
    Saved,
    Error(String),
    TransactPrepared(PreparedProverTx),
    Disclosure(DisclosureReceipt),
    DisclosureProofVerified(bool),
    KeyOwnershipProof(Vec<u8>),
    Logs(String),
    /// Pool size the threaded prover worker will use, after clamping.
    ThreadsConfigured(u32),
}

fn parse_curve(curve: &str) -> Result<Curve, JsError> {
    curve
        .parse()
        .map_err(|e| JsError::new(&format!("{e}: {curve:?}")))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().wrapping_mul(2));
    for b in bytes {
        write!(&mut out, "{:02x}", b).expect("writing to String should not fail");
    }
    out
}

// TODO for now it is a mix of async (because we want an async bridge for the
// main thread) and sync (blocking) code in the future we should refactor to use
// wasm threads?

thread_local! {
    /// Transact and `keyOwnership` provers, keyed by circuit stem.
    static PROVERS: RefCell<HashMap<String, ProverEngine>> =
        RefCell::new(HashMap::new());
    static DISCLOSURE_WITNESS_CALCS: RefCell<[Option<WitnessCalculator>; 4]> =
        const { RefCell::new([None, None, None, None]) };
    static DISCLOSURE_PROVERS: RefCell<[Option<Groth16Prover>; 4]> =
        const { RefCell::new([None, None, None, None]) };
}

fn circuit_err(error: Error) -> JsError {
    JsError::new(&error.to_string())
}

fn init_prover(
    stem: &str,
    proving_key: &[u8],
    graph_bytes: &[u8],
    r1cs_bytes: &[u8],
) -> Result<ProverEngine, JsError> {
    ProverEngine::new(circuit_curve()?, proving_key, graph_bytes, r1cs_bytes)
        .map_err(|e| JsError::new(&format!("failed to init {stem} prover: {e:#}")))
}

fn disclosure_stem(n_notes: usize) -> Result<&'static str, JsError> {
    match n_notes {
        1 => Ok(SELECTIVE_DISCLOSURE_1_CIRCUIT),
        2 => Ok(SELECTIVE_DISCLOSURE_2_CIRCUIT),
        3 => Ok(SELECTIVE_DISCLOSURE_3_CIRCUIT),
        4 => Ok(SELECTIVE_DISCLOSURE_4_CIRCUIT),
        _ => Err(JsError::new("selective disclosure supports 1..=4 notes")),
    }
}

fn disclosure_index(n_notes: usize) -> Result<usize, JsError> {
    if n_notes == 0 || n_notes > 4 {
        return Err(JsError::new("selective disclosure supports 1..=4 notes"));
    }
    n_notes
        .checked_sub(1)
        .ok_or_else(|| JsError::new("selective disclosure supports 1..=4 notes"))
}

async fn ensure_disclosure_prover(n_notes: usize) -> Result<(), JsError> {
    let idx = disclosure_index(n_notes)?;
    let is_ready = DISCLOSURE_PROVERS.with(|s| s.borrow()[idx].is_some())
        && DISCLOSURE_WITNESS_CALCS.with(|s| s.borrow()[idx].is_some());

    if is_ready {
        return Ok(());
    }

    let stem = disclosure_stem(n_notes)?;
    let curve = circuit_curve()?;

    let (graph_bytes, r1cs_bytes) = try_join!(
        fetch_circuit_artifact(stem, "graph.bin"),
        fetch_circuit_artifact(stem, "r1cs")
    )?;

    let witness_calc = WitnessCalculator::from_graph(curve, &graph_bytes).map_err(|e| {
        JsError::new(&format!(
            "failed to init selectiveDisclosure_{n_notes} witness calculator: {e:#}"
        ))
    })?;

    let prover = match uncompressed_pk_bytes(stem, &r1cs_bytes).await {
        Ok(uncompressed_pk) => {
            match Groth16Prover::new_from_uncompressed_pk(curve, &uncompressed_pk, &r1cs_bytes) {
                Ok(prover) => prover,
                Err(e) => {
                    tracing::warn!(
                        "[{WORKER_NAME}] uncompressed disclosure({n_notes}) prover build failed ({e:#}), falling back to compressed"
                    );
                    build_disclosure_from_compressed(stem, &r1cs_bytes).await?
                }
            }
        }
        Err(e) => {
            tracing::warn!(
                "[{WORKER_NAME}] uncompressed disclosure({n_notes}) proving key unavailable ({e:?}), falling back to compressed"
            );
            build_disclosure_from_compressed(stem, &r1cs_bytes).await?
        }
    };

    DISCLOSURE_WITNESS_CALCS.with(|cell| {
        cell.borrow_mut()[idx] = Some(witness_calc);
    });
    DISCLOSURE_PROVERS.with(|cell| {
        cell.borrow_mut()[idx] = Some(prover);
    });

    Ok(())
}

async fn build_disclosure_from_compressed(
    stem: &str,
    r1cs_bytes: &[u8],
) -> Result<Groth16Prover, JsError> {
    let compressed = fetch_circuit_artifact(stem, "proving_key.bin").await?;
    Groth16Prover::new(circuit_curve()?, &compressed, r1cs_bytes)
        .map_err(|e| JsError::new(&format!("failed to init disclosure prover: {e:#}")))
}

async fn build_prover_from_compressed(
    stem: &str,
    graph_bytes: &[u8],
    r1cs_bytes: &[u8],
) -> Result<ProverEngine, JsError> {
    let compressed = fetch_circuit_artifact(stem, "proving_key.bin").await?;
    init_prover(stem, &compressed, graph_bytes, r1cs_bytes)
}

/// File name and expected SHA-256 of `stem`'s compressed proving key, which
/// identify its uncompressed copy in the cache.
fn proving_key_id(stem: &str) -> Result<(String, [u8; 32]), JsError> {
    let lock = crate::circuits::circuit_lock()?;
    let pk_sha256 = lock
        .artifact_sha256(stem, "proving_key.bin")
        .map_err(circuit_err)?;
    Ok((
        CircuitLockfile::artifact_file_name(stem, "proving_key.bin"),
        pk_sha256,
    ))
}

/// Fetch `stem`'s compressed proving key and export it uncompressed. This is
/// the slow step: it decompresses every curve point of the key.
async fn decompress_proving_key(stem: &str, r1cs_bytes: &[u8]) -> Result<Vec<u8>, JsError> {
    let pk_name = CircuitLockfile::artifact_file_name(stem, "proving_key.bin");
    let compressed = fetch_circuit_artifact(stem, "proving_key.bin").await?;
    let tmp = Groth16Prover::new(circuit_curve()?, &compressed, r1cs_bytes).map_err(|e| {
        JsError::new(&format!(
            "failed to build prover for uncompressed export ({pk_name}): {e:#}"
        ))
    })?;
    tmp.get_uncompressed_proving_key().map_err(|e| {
        JsError::new(&format!(
            "failed to export uncompressed proving key ({pk_name}): {e:#}"
        ))
    })
}

async fn uncompressed_pk_bytes(stem: &str, r1cs_bytes: &[u8]) -> Result<Vec<u8>, JsError> {
    let (pk_name, pk_sha256) = proving_key_id(stem)?;
    get_or_derive_uncompressed(&pk_name, pk_sha256, || {
        decompress_proving_key(stem, r1cs_bytes)
    })
    .await
}

/// Make sure the cache holds `stem`'s uncompressed proving key, decompressing
/// it if it is missing. The R1CS is fetched only then.
async fn prepare_circuit(stem: &str) -> Result<(), JsError> {
    let (pk_name, pk_sha256) = proving_key_id(stem)?;
    if has_configured_uncompressed(&pk_name, pk_sha256).await {
        return Ok(());
    }
    get_or_derive_uncompressed(&pk_name, pk_sha256, || async move {
        let r1cs_bytes = fetch_circuit_artifact(stem, "r1cs").await?;
        decompress_proving_key(stem, &r1cs_bytes).await
    })
    .await
    .map(drop)
}

async fn ensure_prover(stem: &str) -> Result<(), JsError> {
    if PROVERS.with(|s| s.borrow().contains_key(stem)) {
        return Ok(());
    }

    let (graph_bytes, r1cs_bytes) = try_join!(
        fetch_circuit_artifact(stem, "graph.bin"),
        fetch_circuit_artifact(stem, "r1cs")
    )?;

    let engine = build_prover(stem, &graph_bytes, &r1cs_bytes).await?;

    PROVERS.with(|cell| {
        cell.borrow_mut().insert(stem.to_owned(), engine);
    });

    Ok(())
}

async fn build_prover(
    stem: &str,
    graph_bytes: &[u8],
    r1cs_bytes: &[u8],
) -> Result<ProverEngine, JsError> {
    let graph_bytes = graph_bytes.to_vec();
    let pk_name_for_log = CircuitLockfile::artifact_file_name(stem, "proving_key.bin");

    match uncompressed_pk_bytes(stem, r1cs_bytes).await {
        Ok(uncompressed_pk) => {
            match ProverEngine::new_from_uncompressed_pk(
                circuit_curve()?,
                &uncompressed_pk,
                &graph_bytes,
                r1cs_bytes,
            ) {
                Ok(engine) => return Ok(engine),
                Err(e) => {
                    tracing::warn!(
                        "[{WORKER_NAME}] uncompressed {pk_name_for_log} prover build failed ({e:#}), falling back to compressed"
                    );
                }
            }
        }
        Err(e) => {
            tracing::warn!(
                "[{WORKER_NAME}] uncompressed {pk_name_for_log} proving key unavailable ({e:?}), falling back to compressed"
            );
        }
    }

    build_prover_from_compressed(stem, &graph_bytes, r1cs_bytes).await
}

pub fn worker_main() {
    let worker_span = tracing::info_span!("worker", worker = "prover");
    {
        let _guard = worker_span.enter();
        crate::telemetry::init_telemetry(None);
        crate::telemetry::install_panic_hook();
        tracing::debug!("[{WORKER_NAME}] ready");
    }
    ProverWorker::registrar().register();
}

#[oneshot]
pub(crate) async fn ProverWorker(
    req: CorrelatedRequest<ProverWorkerRequest>,
) -> ProverWorkerResponse {
    let correlation_id = req.correlation_id;
    let worker_span = tracing::info_span!(
        "worker_request",
        worker = "prover",
        correlation_id = correlation_id.as_str()
    );
    async move {
        match router(req.payload).await {
            Ok(r) => r,
            Err(e) => ProverWorkerResponse::Error(e.to_string()),
        }
    }
    .instrument(worker_span)
    .await
}

// Main router of worker requests
pub(crate) async fn router(req: ProverWorkerRequest) -> Result<ProverWorkerResponse> {
    let resp = match req {
        ProverWorkerRequest::Ping => {
            tracing::trace!("[{WORKER_NAME}] ping/pong");
            ProverWorkerResponse::Pong
        }
        ProverWorkerRequest::ConfigureCircuitsBase(base_url, lock_json, curve) => {
            crate::circuits::configure_circuits(base_url, &lock_json, curve)?;
            ProverWorkerResponse::Saved
        }
        ProverWorkerRequest::PrepareCircuit(stem) => {
            tracing::debug!("[{WORKER_NAME}] prepare {stem}");
            prepare_circuit(&stem)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            ProverWorkerResponse::Saved
        }
        ProverWorkerRequest::Transact(params) => {
            tracing::debug!("[{WORKER_NAME}] transact");
            let stem = stellar_private_payments::types::CircuitStem::transact(
                params.policy_flags,
                params.gvk_mode,
            )
            .to_string();
            ensure_prover(&stem)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            let prepared = PROVERS.with(|cell| {
                let borrow = cell.borrow();
                let engine = borrow.get(&stem).ok_or_else(|| {
                    anyhow::anyhow!("transact prover for {stem} is not initialized")
                })?;
                engine.prove_transact(params)
            })?;
            ProverWorkerResponse::TransactPrepared(prepared)
        }
        ProverWorkerRequest::Disclosure(req) => {
            tracing::debug!("[{WORKER_NAME}] disclosure");

            let curve = circuit_curve().map_err(|e| anyhow::anyhow!("{e:?}"))?;
            stellar_private_payments::prover::check_curve(curve, req.curve)?;
            let context = req.context;
            let ext_context_hash = disclosure::derive_ext_context_hash(curve, &context)?;

            let n_notes = req.notes.len();
            ensure_disclosure_prover(n_notes)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            let idx = disclosure_index(n_notes).map_err(|e| anyhow::anyhow!("{e:?}"))?;

            let roots: Vec<_> = req.notes.iter().map(|input| input.root).collect();
            let note_commitments: Vec<_> = req
                .notes
                .iter()
                .map(|input| input.note_commitment)
                .collect();

            let notes: Vec<DisclosureNote> = req
                .notes
                .into_iter()
                .map(|input| DisclosureNote {
                    root: input.root,
                    note_commitment: input.note_commitment,
                    note_amount: input.note_amount,
                    note_private_key: input.note_private_key,
                    note_blinding: input.note_blinding,
                    merkle_path_indices: input.merkle_path_indices,
                    merkle_path_elements: input.merkle_path_elements,
                })
                .collect();

            let params = SelectiveDisclosureParams {
                notes,
                ext_context_hash,
                curve,
            };

            let artifacts = selective_disclosure(params)?;
            let nullifiers = artifacts.nullifiers.clone();
            let amounts = artifacts.amounts.clone();
            let circuit_inputs_json = serde_json::to_string(&artifacts.circuit_inputs)?;

            let witness_bytes = DISCLOSURE_WITNESS_CALCS.with(|cell| {
                let borrow = cell.borrow();
                let calc = borrow[idx].as_ref().ok_or_else(|| {
                    anyhow::anyhow!("disclosure witness calculator is not initialized")
                })?;
                calc.compute_witness(&circuit_inputs_json)
                    .context("disclosure witness calculation failed")
            })?;

            let (proof_compressed, vk_hash_hex) = DISCLOSURE_PROVERS.with(|cell| {
                let borrow = cell.borrow();
                let prover = borrow[idx]
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("disclosure prover is not initialized"))?;
                let proved = disclosure::prove_receipt_proof_with_prover(prover, &witness_bytes)?;

                let vk_bytes = prover.get_verifying_key()?;
                let vk_hash_hex = disclosure::vk_hash_hex(&vk_bytes);

                Ok::<_, anyhow::Error>((proved.proof_compressed, vk_hash_hex))
            })?;

            let proof_compressed_hex = format!("0x{}", to_hex(&proof_compressed));

            let (circuit_name, levels, n_notes_const) = match n_notes {
                1 => (
                    SELECTIVE_DISCLOSURE_1_CIRCUIT,
                    SELECTIVE_DISCLOSURE_1_LEVELS,
                    SELECTIVE_DISCLOSURE_1_N_NOTES,
                ),
                2 => (
                    SELECTIVE_DISCLOSURE_2_CIRCUIT,
                    SELECTIVE_DISCLOSURE_2_LEVELS,
                    SELECTIVE_DISCLOSURE_2_N_NOTES,
                ),
                3 => (
                    SELECTIVE_DISCLOSURE_3_CIRCUIT,
                    SELECTIVE_DISCLOSURE_3_LEVELS,
                    SELECTIVE_DISCLOSURE_3_N_NOTES,
                ),
                4 => (
                    SELECTIVE_DISCLOSURE_4_CIRCUIT,
                    SELECTIVE_DISCLOSURE_4_LEVELS,
                    SELECTIVE_DISCLOSURE_4_N_NOTES,
                ),
                _ => anyhow::bail!("unsupported disclosure note count: {n_notes}"),
            };

            let receipt = DisclosureReceipt {
                version: DISCLOSURE_RECEIPT_VERSION,
                circuit: DisclosureCircuitMetadata {
                    name: circuit_name.to_string(),
                    curve,
                    levels,
                    n_notes: n_notes_const,
                    vk_hash: vk_hash_hex,
                },
                context,
                public_inputs: DisclosurePublicInputs {
                    roots,
                    note_commitments,
                    ext_context_hash,
                    nullifiers,
                    amounts,
                },
                proof_compressed_hex,
                issued_at: disclosure::current_issued_at()?,
            };

            ProverWorkerResponse::Disclosure(receipt)
        }
        ProverWorkerRequest::ConfigureTelemetry(config) => {
            let _ = crate::telemetry::set_log_level(&config.level);
            stellar_private_payments::types::set_reveal_sensitive(config.reveal_sensitive);
            ProverWorkerResponse::Pong
        }
        ProverWorkerRequest::DumpLogs => {
            ProverWorkerResponse::Logs(crate::telemetry::dump_recent_logs())
        }
        ProverWorkerRequest::ConfigureThreads(_) => {
            anyhow::bail!("this prover worker proves on one thread and has no thread pool")
        }
        ProverWorkerRequest::VerifyDisclosureProof(receipt, expected_vk_hash) => {
            tracing::debug!("[{WORKER_NAME}] verify disclosure proof");

            let curve = circuit_curve().map_err(|e| anyhow::anyhow!("{e:?}"))?;
            disclosure::validate_registered_receipt(&receipt, curve, &expected_vk_hash)?;

            let n_notes = usize::try_from(receipt.circuit.n_notes)
                .map_err(|e| anyhow::anyhow!("invalid n_notes: {e}"))?;
            ensure_disclosure_prover(n_notes)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            let idx = disclosure_index(n_notes).map_err(|e| anyhow::anyhow!("{e:?}"))?;

            let proof_verified = DISCLOSURE_PROVERS.with(|cell| {
                let borrow = cell.borrow();
                let prover = borrow[idx]
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("disclosure prover is not initialized"))?;

                let vk_bytes = prover.get_verifying_key()?;
                disclosure::verify_receipt_proof(
                    prover.curve(),
                    &receipt,
                    &vk_bytes,
                    &expected_vk_hash,
                )
            })?;

            ProverWorkerResponse::DisclosureProofVerified(proof_verified)
        }
        ProverWorkerRequest::KeyOwnership(params) => {
            tracing::debug!("[{WORKER_NAME}] key ownership");
            ensure_prover(KEY_OWNERSHIP_CIRCUIT)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            let proof = PROVERS.with(|cell| {
                cell.borrow()
                    .get(KEY_OWNERSHIP_CIRCUIT)
                    .ok_or_else(|| anyhow::anyhow!("key ownership prover is not initialized"))?
                    .prove_key_ownership(params)
            })?;
            ProverWorkerResponse::KeyOwnershipProof(proof)
        }
    };
    Ok(resp)
}

/// Circuits of the deployment's enabled pools and of key registration whose
/// proving keys are not yet decompressed in the cache. Runs on the page, so
/// `prepareProvers` starts no worker when there is nothing to do.
#[wasm_bindgen(js_name = circuitsToPrepare)]
pub async fn circuits_to_prepare(
    contract_config: JsValue,
    circuits_base_url: String,
    circuit_lock: String,
) -> Result<Vec<String>, JsError> {
    let config = crate::deployment::parse_contract_config(contract_config)?;
    let base = crate::deployment::require_circuits_base_url(circuits_base_url)?;
    let lock =
        stellar_private_payments::circuit_lock(&circuit_lock, config.curve).map_err(circuit_err)?;
    let stems = config
        .enabled_pool_circuits()
        .into_iter()
        .map(|stem| stem.to_string())
        .chain([KEY_OWNERSHIP_CIRCUIT.to_owned()]);
    let mut missing = Vec::new();
    for stem in stems {
        // A circuit the lock does not know is left to the worker, which
        // reports the error.
        let cached = match lock.artifact_sha256(&stem, "proving_key.bin") {
            Ok(sha) => {
                let name = CircuitLockfile::artifact_file_name(&stem, "proving_key.bin");
                has_uncompressed(&base, &name, sha).await
            }
            Err(_) => false,
        };
        if !cached {
            missing.push(stem);
        }
    }
    Ok(missing)
}

const PROVE_TIMEOUT_MS: u32 = 30_000;
const PREPARE_TIMEOUT_MS: u32 = 60_000;
/// `ConfigureThreads` is the first request a threaded worker answers, so this
/// also covers downloading and compiling its wasm, and starting its pool (up
/// to 10 s).
const CONFIGURE_THREADS_TIMEOUT_MS: u32 = 40_000;
const CONFIGURE_CIRCUITS_TIMEOUT_MS: u32 = 5_000;

/// The serial prover worker that replaces a threaded one whose request timed
/// out, and the circuits to configure it with.
struct SerialFallback {
    worker_url: String,
    circuits_base_url: String,
    lock_json: String,
    curve: Curve,
}

/// Prover worker bridge — main-thread ↔ worker I/O for Groth16 proving.
///
/// Every fork shares the worker, so a fallback to the serial worker applies to
/// all of them.
#[wasm_bindgen]
pub struct ProverBridge {
    bridge: Rc<RefCell<OneshotBridge<ProverWorker>>>,
    fallback: Rc<RefCell<Option<SerialFallback>>>,
    fell_back: Rc<Cell<bool>>,
}

impl Clone for ProverBridge {
    fn clone(&self) -> Self {
        Self {
            bridge: Rc::clone(&self.bridge),
            fallback: Rc::clone(&self.fallback),
            fell_back: Rc::clone(&self.fell_back),
        }
    }
}

#[wasm_bindgen]
impl ProverBridge {
    #[wasm_bindgen(js_name = spawn)]
    pub fn spawn_js(prover_worker_url: String) -> ProverBridge {
        Self::new(
            ProverWorker::spawner()
                .with_loader(true)
                .as_module(true)
                .spawn(&prover_worker_url),
        )
    }

    /// Points the worker at the deployment's circuits: their base URL, lock
    /// and curve (the deployment config's `curve`).
    #[wasm_bindgen(js_name = configureCircuitsBase)]
    pub async fn configure_circuits_base_js(
        &self,
        base_url: String,
        lock_json: String,
        curve: String,
    ) -> Result<(), JsError> {
        let base_url = crate::deployment::require_circuits_base_url(base_url)?;
        self.configure_circuits_base(base_url, lock_json, parse_curve(&curve)?)
            .await
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Sizes and starts a threaded prover worker's thread pool, which clamps
    /// the size to `1..=hardwareConcurrency`, and resolves to the number of
    /// threads proofs will run on (1 if the pool did not start). Rejects on
    /// the serial worker and after the first proof.
    #[wasm_bindgen(js_name = configureThreads)]
    pub async fn configure_threads_js(&self, threads: u32) -> Result<u32, JsError> {
        self.configure_threads(threads)
            .await
            .map_err(|e| JsError::new(&e.to_string()))
    }

    /// Replace this (threaded) worker with the serial worker at `worker_url`,
    /// configured with these circuits, once a request to it times out. A pool
    /// thread that traps leaves its proof waiting forever; without this, every
    /// later proof would wait out its timeout too.
    #[wasm_bindgen(js_name = fallBackToSerialOnTimeout)]
    pub fn fall_back_to_serial_on_timeout(
        &self,
        worker_url: String,
        circuits_base_url: String,
        lock_json: String,
        curve: String,
    ) -> Result<(), JsError> {
        let circuits_base_url = crate::deployment::require_circuits_base_url(circuits_base_url)?;
        *self.fallback.borrow_mut() = Some(SerialFallback {
            worker_url,
            circuits_base_url,
            lock_json,
            curve: parse_curve(&curve)?,
        });
        Ok(())
    }

    /// Whether a timeout replaced this worker with the serial one.
    #[wasm_bindgen(js_name = fellBackToSerial)]
    pub fn fell_back_to_serial(&self) -> bool {
        self.fell_back.get()
    }

    #[wasm_bindgen(js_name = toHandle)]
    pub fn to_handle(&self) -> ProverHandle {
        ProverHandle::new(self.clone().into())
    }

    /// New handle to the same prover worker.
    pub fn fork(&self) -> ProverBridge {
        self.clone()
    }

    #[wasm_bindgen(js_name = ping)]
    pub async fn ping_js(&self) -> Result<(), JsError> {
        self.ping().await.map_err(|e| JsError::new(&e.to_string()))
    }

    /// Decompress the proving keys of `stems` into the shared cache, one
    /// circuit at a time. A failed circuit does not stop the others; the error
    /// names every circuit that failed and why.
    #[wasm_bindgen(js_name = prepareCircuits)]
    pub async fn prepare_circuits_js(&self, stems: Vec<String>) -> Result<(), JsError> {
        let mut failed = Vec::new();
        for stem in stems {
            if let Err(e) = self.prepare_circuit(stem.clone()).await {
                tracing::warn!("[{WORKER_NAME}] preparing {stem} failed: {e:#}");
                failed.push(format!("{stem}: {e:#}"));
            }
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(JsError::new(&format!(
                "failed to prepare circuits: {}",
                failed.join("; ")
            )))
        }
    }
}

impl ProverBridge {
    pub(crate) fn new(bridge: OneshotBridge<ProverWorker>) -> Self {
        Self {
            bridge: Rc::new(RefCell::new(bridge)),
            fallback: Rc::new(RefCell::new(None)),
            fell_back: Rc::new(Cell::new(false)),
        }
    }

    /// Send `req` to `bridge` and wait at most `timeout_ms` for the answer.
    async fn run(
        bridge: &OneshotBridge<ProverWorker>,
        req: ProverWorkerRequest,
        timeout_ms: u32,
    ) -> Option<ProverWorkerResponse> {
        let correlated_req = CorrelatedRequest {
            correlation_id: crate::correlation::current_correlation_id()
                .unwrap_or_else(|| "-".to_string()),
            payload: req,
        };
        let mut bridge = bridge.fork();
        let fut = bridge.run(correlated_req).fuse();
        let timeout = TimeoutFuture::new(timeout_ms).fuse();
        futures::pin_mut!(fut, timeout);
        futures::select! {
            value = fut => Some(value),
            _ = timeout => None,
        }
    }

    /// If a serial fallback is set, replace the worker with it. Dropping the
    /// last bridge to the old worker terminates it and its pool threads.
    async fn fall_back_to_serial(&self) {
        let Some(fallback) = self.fallback.borrow_mut().take() else {
            return;
        };
        tracing::warn!(
            "[{WORKER_NAME}] threaded prover worker timed out, switching to the serial worker"
        );
        let serial = ProverWorker::spawner()
            .with_loader(true)
            .as_module(true)
            .spawn(&fallback.worker_url);
        let configured = Self::run(
            &serial,
            ProverWorkerRequest::ConfigureCircuitsBase(
                fallback.circuits_base_url,
                fallback.lock_json,
                fallback.curve,
            ),
            PROVE_TIMEOUT_MS,
        )
        .await;
        if !matches!(configured, Some(ProverWorkerResponse::Saved)) {
            tracing::warn!(
                "[{WORKER_NAME}] serial prover worker did not configure its circuits: {configured:?}"
            );
        }
        let _ = Self::run(
            &serial,
            ProverWorkerRequest::ConfigureTelemetry(crate::telemetry::current_worker_config()),
            CONFIGURE_CIRCUITS_TIMEOUT_MS,
        )
        .await;
        *self.bridge.borrow_mut() = serial;
        self.fell_back.set(true);
    }

    pub(crate) async fn call(
        &self,
        req: ProverWorkerRequest,
        timeout_ms: u32,
    ) -> anyhow::Result<ProverWorkerResponse> {
        let bridge = self.bridge.borrow().fork();
        let Some(resp) = Self::run(&bridge, req, timeout_ms).await else {
            drop(bridge);
            self.fall_back_to_serial().await;
            return Err(anyhow!("operation timed out after {timeout_ms} ms"));
        };

        match resp {
            ProverWorkerResponse::Error(e) => Err(anyhow!(e)),
            other => Ok(other),
        }
    }

    pub(crate) async fn ping(&self) -> anyhow::Result<()> {
        match self
            .call(ProverWorkerRequest::Ping, PROVE_TIMEOUT_MS)
            .await?
        {
            ProverWorkerResponse::Pong => Ok(()),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    pub(crate) async fn prepare_circuit(&self, stem: String) -> anyhow::Result<()> {
        match self
            .call(
                ProverWorkerRequest::PrepareCircuit(stem),
                PREPARE_TIMEOUT_MS,
            )
            .await?
        {
            ProverWorkerResponse::Saved => Ok(()),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    pub(crate) async fn configure_circuits_base(
        &self,
        base_url: String,
        lock_json: String,
        curve: Curve,
    ) -> anyhow::Result<()> {
        match self
            .call(
                ProverWorkerRequest::ConfigureCircuitsBase(base_url, lock_json, curve),
                CONFIGURE_CIRCUITS_TIMEOUT_MS,
            )
            .await?
        {
            ProverWorkerResponse::Saved => Ok(()),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }

    /// Sizes and starts the threaded prover worker's thread pool, and returns
    /// the number of threads proofs will run on: `threads` clamped to
    /// `1..=hardwareConcurrency`, or 1 if the pool did not start. The pool
    /// cannot be resized, so this has to come before the first proof;
    /// afterwards, and from the serial prover worker, the answer is an error.
    pub async fn configure_threads(&self, threads: u32) -> anyhow::Result<u32> {
        match self
            .call(
                ProverWorkerRequest::ConfigureThreads(threads),
                CONFIGURE_THREADS_TIMEOUT_MS,
            )
            .await?
        {
            ProverWorkerResponse::ThreadsConfigured(threads) => Ok(threads),
            other => Err(anyhow!("unexpected response: {other:?}")),
        }
    }
}

#[async_trait::async_trait(?Send)]
impl Prover for ProverBridge {
    async fn prove_transact(&self, params: TransactParams) -> Result<PreparedProverTx, Error> {
        match self
            .call(ProverWorkerRequest::Transact(params), PROVE_TIMEOUT_MS)
            .await
        {
            Ok(ProverWorkerResponse::TransactPrepared(prepared)) => Ok(prepared),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected prover worker response: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn prove_disclosure(
        &self,
        params: stellar_private_payments::disclosure::DisclosureProveParams,
    ) -> Result<DisclosureReceipt, Error> {
        match self
            .call(ProverWorkerRequest::Disclosure(params), PROVE_TIMEOUT_MS)
            .await
        {
            Ok(ProverWorkerResponse::Disclosure(receipt)) => Ok(receipt),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected prover worker response: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn verify_disclosure_proof(
        &self,
        receipt: &DisclosureReceipt,
        expected_vk_hash: &str,
    ) -> Result<bool, Error> {
        match self
            .call(
                ProverWorkerRequest::VerifyDisclosureProof(
                    receipt.clone(),
                    expected_vk_hash.to_string(),
                ),
                PROVE_TIMEOUT_MS,
            )
            .await
        {
            Ok(ProverWorkerResponse::DisclosureProofVerified(v)) => Ok(v),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected prover worker response: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }

    async fn prove_key_ownership(&self, params: KeyOwnershipParams) -> Result<Vec<u8>, Error> {
        match self
            .call(ProverWorkerRequest::KeyOwnership(params), PROVE_TIMEOUT_MS)
            .await
        {
            Ok(ProverWorkerResponse::KeyOwnershipProof(proof)) => Ok(proof),
            Ok(other) => Err(Error::Other(anyhow::anyhow!(
                "unexpected prover worker response: {other:?}"
            ))),
            Err(e) => Err(Error::Other(e)),
        }
    }
}
