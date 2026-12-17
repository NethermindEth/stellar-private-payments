//! Browser SDK — wasm-bindgen bindings over [`stellar_private_payments`].
//!
//! Connect with [`Client`], then [`Client::account`], then [`Account::pool`].

#[cfg(not(any(feature = "encrypted-storage", feature = "unencrypted-storage")))]
compile_error!("enable at least one of the `encrypted-storage` or `unencrypted-storage` features");

mod bootnode;
#[cfg(target_arch = "wasm32")]
mod circuits;
mod client;
mod correlation;
mod deployment;
mod models;
mod signer;
mod telemetry;
#[cfg(target_arch = "wasm32")]
mod wiping_alloc;
pub mod workers;

#[cfg(target_arch = "wasm32")]
#[global_allocator]
static ALLOCATOR: wiping_alloc::WipingAllocator = wiping_alloc::WipingAllocator;

pub use bootnode::bootnode_required_js as bootnode_required;
pub use client::{
    Account, AdminState, AllowlistOperator, BlocklistOperator, Client, GvkAudit, GvkAuthority,
    OperatorCall, PoolAdmin, PrivatePool, UnsignedOperatorCall,
    verify_selective_disclosure_standalone,
};
pub use models::PoolExecuteResult;
pub use signer::{SignerHandle, WalletSigner};
#[cfg(target_arch = "wasm32")]
pub use workers::{prover::ProverBridge, storage::StorageBridge};

use wasm_bindgen::prelude::*;

pub(crate) fn wasm_start() {
    crate::telemetry::init_telemetry(None);
    crate::telemetry::install_panic_hook();
}

/// Configure the SDK telemetry settings (log level, sink targets, buffer sizes,
/// etc.).
///
/// If telemetry has not been initialized yet, this function will initialize it
/// with the specified config (or defaults). If telemetry has already been
/// initialized, this will dynamically update runtime settings (log level and
/// sensitive log reveal).
///
/// TS signature:
/// ```typescript
/// export function configureTelemetry(config?: {
///   level?: string;
///   sink?: "console" | "ringBuffer" | "both";
///   ringBufferBytes?: number;
///   revealSensitive?: boolean;
/// }): void;
/// ```
#[wasm_bindgen(js_name = configureTelemetry)]
pub fn configure_telemetry(config: JsValue) -> Result<(), JsValue> {
    use stellar_private_payments::types::TelemetryConfig;

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct JsTelemetryConfig {
        level: Option<String>,
        sink: Option<stellar_private_payments::types::TelemetrySink>,
        ring_buffer_bytes: Option<usize>,
        reveal_sensitive: Option<bool>,
    }

    let defaults = crate::telemetry::resolve_default_config();

    let final_config = if config.is_undefined() || config.is_null() {
        defaults
    } else {
        let js_cfg: JsTelemetryConfig = serde_wasm_bindgen::from_value(config)?;
        TelemetryConfig {
            level: js_cfg.level.unwrap_or(defaults.level),
            sink: js_cfg.sink.unwrap_or(defaults.sink),
            ring_buffer_bytes: js_cfg
                .ring_buffer_bytes
                .unwrap_or(defaults.ring_buffer_bytes),
            reveal_sensitive: js_cfg.reveal_sensitive.unwrap_or(defaults.reveal_sensitive),
        }
    };

    let worker_config = crate::telemetry::WorkerTelemetryConfig {
        level: final_config.level.clone(),
        reveal_sensitive: final_config.reveal_sensitive,
    };

    if crate::telemetry::is_telemetry_initialized() {
        // Already initialized: dynamically update runtime settings.
        let _ = crate::telemetry::set_log_level(&final_config.level);
        stellar_private_payments::types::set_reveal_sensitive(final_config.reveal_sensitive);
    } else {
        crate::telemetry::init_telemetry(Some(final_config));
        crate::telemetry::install_panic_hook();
    }

    // Propagate to the storage/prover worker isolates.
    crate::telemetry::broadcast_config(worker_config);
    Ok(())
}

/// Replace the active log level filter with `level`.
///
/// `level` must be a bare level name such as `"info"`, `"debug"`, or
/// `"trace"` (target directives like `"crate=debug"` are not supported).
#[wasm_bindgen]
pub fn set_log_level(level: &str) -> Result<(), JsValue> {
    crate::telemetry::set_log_level(level).map_err(JsValue::from)?;
    // Propagate to the storage/prover worker isolates.
    crate::telemetry::broadcast_config(crate::telemetry::current_worker_config());
    Ok(())
}

/// Whether this build supports debug/trace logging and Tier-1 sensitive
/// reveal. Both are compiled out when `debug_assertions` is off (the
/// production `release` profile); the UI should hide or disable the
/// corresponding settings in that case.
#[wasm_bindgen(js_name = debugLogsEnabled)]
pub fn debug_logs_enabled() -> bool {
    cfg!(debug_assertions)
}

/// Return recent formatted log output aggregated from the in-memory ring
/// buffers of the main thread and the storage/prover worker isolates.
#[wasm_bindgen]
pub async fn dump_recent_logs() -> String {
    crate::telemetry::dump_all_logs().await
}

/// Register a storage and/or prover bridge as a telemetry sink. Consumes the
/// bridges — call `.toHandle()` first if you still need them afterward.
///
/// Returns a handle that owns the registration: call `.free()` on it (or let
/// it be garbage-collected) once the corresponding client is done, so the
/// sink is unregistered instead of lingering forever.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(js_name = registerTelemetrySinks)]
pub fn register_telemetry_sinks(
    storage: Option<workers::storage::StorageBridge>,
    prover: Option<workers::prover::ProverBridge>,
) -> crate::telemetry::SinkRegistration {
    crate::telemetry::register_worker_sinks(storage, prover)
}

/// Parse token units into unsigned base units without rounding.
#[wasm_bindgen(js_name = parseTokenAmount)]
pub fn parse_token_amount(value: &str, decimals: u32) -> Result<u128, JsError> {
    stellar_private_payments::types::NoteAmount::from_decimal(value, decimals)
        .map(u128::from)
        .map_err(|e| JsError::new(&e.to_string()))
}

/// Why a deployment on `curve` should not be used, if its curve is deprecated.
#[wasm_bindgen(js_name = curveWarning)]
pub fn curve_warning(curve: &str) -> Result<Option<String>, JsError> {
    Ok(parse_curve(curve)?.warning().map(str::to_owned))
}

pub(crate) fn parse_curve(curve: &str) -> Result<stellar_private_payments::types::Curve, JsError> {
    curve
        .parse()
        .map_err(|e| JsError::new(&format!("{e}: {curve:?}")))
}

/// Read token precision without opening a wallet session.
#[wasm_bindgen(js_name = readTokenDecimals)]
pub async fn read_token_decimals(rpc_url: String, token_contract: String) -> Result<u32, JsError> {
    let rpc = stellar_private_payments::chain::RpcClient::new(&rpc_url)
        .map_err(|e| JsError::new(&e.to_string()))?;
    rpc.get_token_decimals(
        &token_contract,
        "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
    )
    .await
    .map_err(|e| JsError::new(&e.to_string()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_init_telemetry_native() {
        let _guard = crate::telemetry::TEST_MUTEX
            .lock()
            .expect("test mutex poisoned");
        crate::telemetry::init_telemetry(None);
        assert!(crate::telemetry::is_telemetry_initialized());
    }
}
