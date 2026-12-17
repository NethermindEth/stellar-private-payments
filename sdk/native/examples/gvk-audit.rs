//! Demonstrates GVK admin audit: generate/load the authority key, sync, decrypt
//! pool events.
//!
//! No wallet secret is required. The example stores the admin scalar in the
//! local wallet database under the `gvk_authority` app setting.
//!
//! Run:
//!   cargo run --release --example gvk-audit
//!
//! With no GVK pool in deployment config, the example still generates (or
//! loads) the authority key and prints the public key JSON for `deploy.sh
//! --gvk-authority-pubkey`.
//!
//! Env vars:
//!   SPP_RPC_URL              default: https://soroban-testnet.stellar.org
//!   SPP_BOOTNODE_URL         default: https://bootnode.dev-nethermind.xyz
//!   SPP_WALLET_PATH          default: ./spp-example-wallet.sqlite
//!   SPP_STORAGE_ACCOUNT      optional `stellar keys` alias for wallet unlock
//!   STELLAR_SECRET_KEY       optional secret key for wallet unlock
//!   SPP_DEPLOYMENT_JSON      default: deployments/testnet/deployments.json
//!   SPP_POOL_CONTRACT_ID     optional; must be a pool-gvk deployment when set
//!
//! Each note is printed on one line (amount, commitment, pk). For traceable
//! pools, tx kind (deposit / transfer / withdraw) is shown when inputs are
//! visible; view-only pools omit it.

mod common;

use std::collections::{HashMap, VecDeque};

use stellar_private_payments::{
    gvk::{GvkAudit, GvkOutputSlot, GvkSpentInput, GvkTxAudit},
    types::{Field, GvkMode},
    zk::gvk::GvkAuditedNote,
};

const AUDIT_LIMIT: u32 = 20;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    common::init_tracing()?;

    let config = common::load_contract_config()?;
    let wallet_path = common::env_or("SPP_WALLET_PATH", common::default_wallet_path());
    let storage = common::open_storage()?;
    let created = storage.get_gvk_authority_setting()?.is_none();
    let authority = common::load_or_create_gvk_authority(&storage, config.curve)?;
    let pubkey_json = serde_json::to_string(&authority.public_key)
        .map_err(|e| format!("serialize GVK authority public key: {e}"))?;

    println!("Network:  {}", config.network);
    println!("Wallet:   {wallet_path}");
    if created {
        println!("GVK authority key generated and saved to app setting `gvk_authority`.");
    } else {
        println!("Loaded GVK authority key from app setting `gvk_authority`.");
    }
    println!("Public x: {}", authority.public_key.x);
    println!("Public y: {}", authority.public_key.y);
    println!();
    println!("Deploy with:");
    println!("  --gvk-authority-pubkey '{pubkey_json}'");
    println!("  # or save the JSON above and pass --gvk-authority-pubkey-file PATH");

    let pool = match common::select_gvk_pool(&config) {
        Ok(pool) => pool,
        Err(reason) => {
            println!();
            println!("No audit run: {reason}.");
            println!("Deploy a pool-gvk pool with the public key above, then re-run.");
            return Ok(());
        }
    };

    common::validate_gvk_authority_for_pool(&authority, pool)?;

    let pool_contract_id = pool.pool_contract_id.clone();
    let pool_gvk_mode = pool.gvk_mode;
    let curve = config.curve;

    println!();
    println!("Pool:     {pool_contract_id} ({pool_gvk_mode:?})");

    let client = common::build_readonly_client(storage, config)?;
    println!();
    println!("Syncing local storage...");
    match client.sync() {
        Ok(()) => println!("Sync complete."),
        Err(e) if common::is_retention_gap_error(&e) => {
            common::skip_on_retention_gap(&e);
        }
        Err(e) => return Err(Box::new(e)),
    }

    let d_priv = authority.private_key;

    let runtime = tokio::runtime::Runtime::new()?;
    let fee = runtime
        .block_on(
            client
                .state_fetcher()?
                .contracts_data_for_pool(&pool_contract_id),
        )
        .map_err(|e| format!("read pool fee: {e}"))?
        .pools
        .into_iter()
        .next()
        .map(|pool| u128::from(pool.fee))
        .ok_or("pool missing from contract state")?;
    runtime.block_on(run_audit(
        client
            .storage()
            .fork()
            .map_err(|e| format!("fork storage: {e}"))?,
        curve,
        &pool_contract_id,
        d_priv,
        pool_gvk_mode,
        fee,
        AUDIT_LIMIT,
    ))?;

    Ok(())
}

async fn run_audit(
    storage: stellar_private_payments::StorageHandle,
    curve: stellar_private_payments::types::Curve,
    pool_contract_id: &str,
    d_priv: stellar_private_payments::types::Field,
    gvk_mode: GvkMode,
    fee: u128,
    limit: u32,
) -> Result<(), String> {
    let mut audit = GvkAudit::new(storage, curve, pool_contract_id, d_priv);
    let mut count = 0u32;
    let mut origins: HashMap<Field, VecDeque<NoteOrigin>> = HashMap::new();

    println!();
    println!("Auditing pool transacts (limit {limit})...");
    while count < limit {
        let Some(tx) = audit
            .next_tx()
            .await
            .map_err(|e| format!("audit next tx: {e}"))?
        else {
            break;
        };

        count = count.saturating_add(1);
        let prefix = (gvk_mode == GvkMode::Traceable)
            .then(|| classify_tx(&tx, fee))
            .map(|kind| format!("{kind} — "))
            .unwrap_or_default();
        println!(
            "  tx {count}: {prefix}ledger {} — {} outputs, {} inputs",
            tx.ledger,
            tx.outputs.len(),
            tx.inputs.len(),
        );
        // Matched before this tx's outputs are queued: a tx cannot spend its
        // own outputs. The GVK ciphertext carries no leaf index, so guess the
        // oldest unspent copy: the SDK spends a wallet's oldest copy first.
        let spent_from: Vec<Option<NoteOrigin>> = tx
            .inputs
            .iter()
            .map(|slot| {
                slot.note
                    .as_ref()
                    .and_then(|note| origins.get_mut(&note.commitment)?.pop_front())
            })
            .collect();
        for (i, slot) in tx.outputs.iter().enumerate() {
            println!(
                "    output[{i}]: commitment={} | {}",
                truncate_hex(&slot.commitment),
                format_note_line(slot.note.as_ref()),
            );
            origins
                .entry(slot.commitment)
                .or_default()
                .push_back(NoteOrigin {
                    tx: count,
                    ledger: tx.ledger,
                    output_index: i,
                });
        }
        for ((i, slot), origin) in tx.inputs.iter().enumerate().zip(&spent_from) {
            println!(
                "    input[{i}]: nullifier={} | {} | {}",
                truncate_hex(&slot.nullifier),
                format_note_line(slot.note.as_ref()),
                format_spent_from(origin.as_ref()),
            );
        }
    }

    if count == 0 {
        println!("  (no audited transacts yet — pool may have no activity)");
    } else if count == limit {
        println!("  (limit reached)");
    }

    Ok(())
}

struct NoteOrigin {
    tx: u32,
    ledger: u32,
    output_index: usize,
}

fn sum_output_amounts(slots: &[GvkOutputSlot]) -> u128 {
    slots
        .iter()
        .filter_map(|slot| slot.note.as_ref())
        .filter_map(|note| note.note.amount().ok())
        .map(u128::from)
        .sum()
}

fn sum_input_amounts(slots: &[GvkSpentInput]) -> u128 {
    slots
        .iter()
        .filter_map(|slot| slot.note.as_ref())
        .filter_map(|note| note.note.amount().ok())
        .map(u128::from)
        .sum()
}

/// Deposit: no real inputs. Withdraw: inputs > outputs + the pool fee (public
/// exit). Otherwise transfer.
fn classify_tx(tx: &GvkTxAudit, fee: u128) -> &'static str {
    let has_real_input = tx.inputs.iter().any(|slot| slot.note.is_some());
    if !has_real_input {
        return "deposit";
    }

    let input_sum = sum_input_amounts(&tx.inputs);
    let output_sum = sum_output_amounts(&tx.outputs);
    if input_sum > output_sum.saturating_add(fee) {
        "withdraw"
    } else {
        "transfer"
    }
}

fn truncate_hex(field: &Field) -> String {
    let s = field.to_string();
    s.chars().take(9).collect()
}

fn format_note_line(note: Option<&GvkAuditedNote>) -> String {
    match note.and_then(|note| note.note.amount().ok().map(|amount| (note, amount))) {
        Some((note, amount)) => format!(
            "pk={} amount={amount} base units verified_commitment={}",
            truncate_hex(&note.note.pk),
            truncate_hex(&note.commitment),
        ),
        None => "note=undecryptable".to_string(),
    }
}

fn format_spent_from(origin: Option<&NoteOrigin>) -> String {
    match origin {
        Some(origin) => format!(
            "from=tx{} ledger{} output[{}]",
            origin.tx, origin.ledger, origin.output_index
        ),
        None => "from=unknown".to_string(),
    }
}
