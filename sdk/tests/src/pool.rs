//! Test fixtures for [`stellar_private_payments::blocking::PrivatePool`].

use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use stellar_private_payments::{
    LocalProver, LocalSigner, LocalStorage, ProverHandle, SignerHandle,
    blocking::{Account, Client, PrivatePool},
    types::{
        CircuitStem, ContractConfig, Curve, EncryptionPublicKey, Field, GvkMode, NoteAmount,
        NoteOwnerAddress, NotePublicKey, PolicyFlags, SignerAddress, TransferRecipient,
    },
};

use crate::seed::{self, POOL_MERKLE_LEVELS};

static NOTE_SALT: AtomicUsize = AtomicUsize::new(0);

const TEST_CONFIG_JSON: &str = r#"{
    "network": "test",
    "networkPassphrase": "Test SDF Network ; September 2015",
    "kdf_domain": "tests",
    "curve": "bn254",
    "deployer": "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
    "admin": "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
    "asp_membership": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
    "asp_non_membership": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
    "verifiers": {
        "AB": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
    },
    "public_key_registry": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
    "pools": [{
        "poolContractId": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
        "tokenContractId": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
        "deploymentLedger": 1,
        "enabled": true,
            "policyFlags": ["allowlist", "blocklist"],
        "asset": {"kind": "native"}
    }]
}"#;

const POOL_CONTRACT_ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";
const TOKEN_CONTRACT_ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";
const ASP_MEMBERSHIP_CONTRACT_ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";
const USER_ADDRESS: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
/// Ed25519 secret for `SigningKey::from_bytes(&[7u8; 32])` (stellar signer unit
/// tests).
const TEST_SIGNER_SECRET: &str = "SADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP54X";

pub use crate::seed::TEST_NETWORK;

pub fn test_account(curve: Curve, wallet: Option<&[u64]>) -> Result<Account> {
    Ok(test_client_and_account(curve, wallet)?.1)
}

pub fn test_pool(curve: Curve, wallet: Option<&[u64]>) -> Result<PrivatePool> {
    Ok(test_client_and_account(curve, wallet)?
        .1
        .pool(POOL_CONTRACT_ID)?)
}

fn test_client_and_account(curve: Curve, wallet: Option<&[u64]>) -> Result<(Client, Account)> {
    static RUN: AtomicUsize = AtomicUsize::new(0);
    let db_path = std::env::temp_dir().join(format!(
        "stellar-sdk-test-{}-{}.sqlite",
        std::process::id(),
        RUN.fetch_add(1, Ordering::Relaxed),
    ));
    let _ = std::fs::remove_file(&db_path);

    let amounts: Vec<u64> = wallet.unwrap_or_default().to_vec();
    seed::seed_prove_wallet(
        curve,
        &db_path,
        POOL_CONTRACT_ID,
        TOKEN_CONTRACT_ID,
        ASP_MEMBERSHIP_CONTRACT_ID,
        USER_ADDRESS,
        TEST_NETWORK,
        &amounts,
    )?;

    let storage_path = db_path.to_string_lossy().into_owned();
    let storage = LocalStorage::open_encrypted(
        &storage_path,
        seed::database_key(),
        stellar_private_payments::state::database_key::OpenPurpose::OpenExisting,
    )?;
    let artifacts = test_prover_artifacts(curve)?;
    let stem = CircuitStem::transact(
        PolicyFlags::ALLOWLIST | PolicyFlags::BLOCKLIST,
        GvkMode::Off,
    );
    let mut contract_config: ContractConfig = serde_json::from_str(TEST_CONFIG_JSON)?;
    contract_config.curve = curve;
    let prover = ProverHandle::from(LocalProver::from_artifacts(
        contract_config.curve,
        &[(stem, artifacts)],
    )?);
    let mut client = Client::init(
        "https://soroban-testnet.stellar.org",
        storage,
        prover,
        contract_config,
        None,
    )?;
    // Mode flip only — tests do not run the indexer loop.
    #[allow(unused_must_use)]
    {
        let _ = client.background_sync()?;
    }
    let account = client.account(NoteOwnerAddress::new(USER_ADDRESS), test_signer()?)?;

    Ok((client, account))
}

pub fn test_recipient() -> TransferRecipient {
    TransferRecipient::keys(
        NotePublicKey::parse("0x0000000000000000000000000000000000000000000000000000000000000001")
            .expect("note public key"),
        EncryptionPublicKey::parse(&format!("0x{}", "02".repeat(EncryptionPublicKey::LEN)))
            .expect("encryption public key"),
    )
}

fn test_signer() -> Result<SignerHandle> {
    Ok(SignerHandle::from(LocalSigner::new(
        TEST_SIGNER_SECRET,
        seed::TEST_NETWORK_PASSPHRASE,
        SignerAddress::new(USER_ADDRESS),
    )?))
}

/// The committed testnet keys of `curve` and the circuits `make circuits`
/// built for it, as `(keys, circuits)`.
pub fn artifact_dirs(curve: Curve) -> (std::path::PathBuf, std::path::PathBuf) {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    (
        repo.join("deployments/testnet/circuit_keys")
            .join(curve.name()),
        repo.join("target/circuits-artifacts").join(curve.name()),
    )
}

fn test_prover_artifacts(curve: Curve) -> Result<stellar_private_payments::types::ProverArtifacts> {
    let (keys, circuits) = artifact_dirs(curve);
    Ok(stellar_private_payments::types::ProverArtifacts {
        proving_key: std::fs::read(keys.join("policy_tx_2_2_AB_proving_key.bin"))?,
        circuit_graph: std::fs::read(keys.join("policy_tx_2_2_AB.graph.bin"))?,
        circuit_r1cs: std::fs::read(circuits.join("policy_tx_2_2_AB.r1cs"))?,
    })
}

#[allow(dead_code)]
fn test_note(amount: u64) -> (Field, NoteAmount) {
    let amount = NoteAmount::from(u128::from(amount));
    let salt = NOTE_SALT.fetch_add(1, Ordering::Relaxed);
    let commitment_value = u128::from(amount)
        .checked_add(1_000)
        .and_then(|base| base.checked_add(salt as u128))
        .expect("test note commitment value overflow");
    (Field::from(NoteAmount::from(commitment_value)), amount)
}

#[allow(dead_code)]
pub const TEST_POOL_MERKLE_LEVELS: u32 = POOL_MERKLE_LEVELS;
