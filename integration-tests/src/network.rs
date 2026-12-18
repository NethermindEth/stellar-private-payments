//! A real local Stellar network (`stellar/quickstart`), expected to already
//! be running (see `make integration-tests`), deployed to via the repo's
//! own `deploy.sh`.

use std::{path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use stellar_private_payments::{
    chain::RpcClient,
    types::{
        AssetDescriptor, ContractConfig, Curve, Field, GvkAuthoritySetting, GvkMode, NotePublicKey,
    },
};
use stellar_strkey::ed25519;
use tokio::process::Command;

use crate::{
    keypair::TestKeypair,
    pool::{PoolAsset, PoolOptions},
};

/// Network passphrase `stellar/quickstart --local` always uses.
pub const NETWORK_PASSPHRASE: &str = "Standalone Network ; February 2017";

const RPC_PORT: u16 = 8000;

/// The Stellar CLI's built-in `local` network alias resolves to
/// `http://localhost:8000`, matching the port `make integration-tests` maps.
const STELLAR_CLI_NETWORK: &str = "local";

const KDF_DOMAIN: &str = "tests";

/// Code of the classic asset the suite issues for its classic-asset pool.
pub const CLASSIC_ASSET_CODE: &str = "EURC";

/// Seed of the account that issues [`CLASSIC_ASSET_CODE`]. Fixed, so every
/// test process names the same asset and shares one pool deployment.
const CLASSIC_ISSUER_SEED: [u8; 32] = [0xE0; 32];

/// The suite's classic asset, with its Stellar asset contract deployed.
#[derive(Clone)]
pub struct ClassicAsset {
    issuer: TestKeypair,
    token_contract_id: String,
}

impl ClassicAsset {
    pub fn issuer(&self) -> String {
        self.issuer.address()
    }

    pub fn pool_asset(&self) -> PoolAsset {
        PoolAsset::Classic {
            code: CLASSIC_ASSET_CODE.to_string(),
            issuer: self.issuer(),
            token_contract_id: self.token_contract_id.clone(),
        }
    }

    pub fn descriptor(&self) -> AssetDescriptor {
        AssetDescriptor::Classic {
            code: CLASSIC_ASSET_CODE.to_string(),
            issuer: self.issuer(),
        }
    }
}

/// A `stellar/quickstart` local network, already running externally.
pub struct LocalNetwork {
    rpc_url: String,
    admin: TestKeypair,
    /// Curve of every contract this network deploys, and of its GVK
    /// authority key.
    curve: Curve,
    gvk_authority: GvkAuthoritySetting,
}

#[derive(Serialize, Deserialize)]
struct DeployCacheEntry {
    identity: DeploymentIdentity,
    config: ContractConfig,
}

/// The account a [`LocalNetwork::deploy`] call used, returned alongside its
/// [`ContractConfig`] for later admin-authorized calls.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeploymentIdentity {
    pub admin_secret: String,
    pub gvk_authority: Option<GvkAuthoritySetting>,
}

impl LocalNetwork {
    /// Connect to the local network, waiting until it reports healthy, and
    /// fund a fresh account for this instance's own bootstrap needs.
    pub async fn start() -> Result<Self> {
        let curve = Curve::default();
        let network = Self {
            rpc_url: format!("http://localhost:{RPC_PORT}/rpc"),
            admin: TestKeypair::generate(),
            curve,
            gvk_authority: GvkAuthoritySetting::generate(curve)?,
        };
        network.wait_healthy().await?;
        network.fund(&network.admin.address()).await?;
        deploy_native_asset(&network.admin.secret()).await?;
        Ok(network)
    }

    pub fn admin(&self) -> &TestKeypair {
        &self.admin
    }

    pub fn gvk_authority(&self) -> &GvkAuthoritySetting {
        &self.gvk_authority
    }

    pub fn rpc_url(&self) -> &str {
        &self.rpc_url
    }

    async fn wait_healthy(&self) -> Result<()> {
        const MAX_ATTEMPTS: u32 = 60;

        let client = reqwest::Client::new();
        for _ in 0..MAX_ATTEMPTS {
            if let Ok(resp) = client
                .post(&self.rpc_url)
                .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "getHealth"}))
                .send()
                .await
                && let Ok(body) = resp.json::<Value>().await
                && body["result"]["status"] == "healthy"
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        bail!("local network RPC did not become healthy within {MAX_ATTEMPTS}s");
    }

    /// Fund `address` via the container's friendbot.
    ///
    /// Retries: friendbot can still 502/503 for a few seconds after
    /// `getHealth` already reports healthy.
    pub async fn fund(&self, address: &str) -> Result<()> {
        const MAX_ATTEMPTS: u32 = 10;
        const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .context("build friendbot client")?;
        let url = format!("http://localhost:{RPC_PORT}/friendbot?addr={address}");
        let mut last_error = String::new();
        for _ in 0..MAX_ATTEMPTS {
            match client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => return Ok(()),
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    if body.contains("already funded") {
                        return Ok(());
                    }
                    last_error = format!("{status}: {body}");
                }
                Err(e) => last_error = e.to_string(),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        bail!("friendbot funding failed for {address} after {MAX_ATTEMPTS} attempts: {last_error}");
    }

    /// Deploy one pool per entry of `pools` via
    /// `deployments/scripts/deploy.sh`. Coordinated per configuration (see
    /// [`acquire_deploy_lock`]), so concurrent processes deploying the same
    /// pool set share one deployment.
    #[allow(clippy::too_many_arguments)]
    pub async fn deploy(
        &self,
        max_deposit: u128,
        fee: u128,
        min_deposit: u128,
        asp_levels: u32,
        pool_levels: u32,
        pools: &[PoolOptions],
        scope: Option<&str>,
    ) -> Result<(ContractConfig, DeploymentIdentity)> {
        let root = repo_root();

        let native_token_id = if pools.iter().any(|p| p.asset.is_native()) {
            Some(native_asset_contract_id().await?)
        } else {
            None
        };

        let pool_specs: Vec<String> = pools
            .iter()
            .map(|p| p.pool_spec(native_token_id.as_deref()))
            .collect();

        let mut key = format!(
            "{}-{max_deposit}-{fee}-{min_deposit}-{asp_levels}-{pool_levels}-{}",
            self.curve,
            pool_specs.join(",")
        );
        if let Some(scope) = scope {
            key = format!("{key}-{scope}");
        }
        let _guard = acquire_deploy_lock(&key).await?;

        if let Ok(cached) = std::fs::read(deploy_cache_path(&key))
            && let Ok(entry) = serde_json::from_slice::<DeployCacheEntry>(&cached)
        {
            return Ok((entry.config, entry.identity));
        }

        let deployer = TestKeypair::generate();
        self.fund(&deployer.address()).await?;
        let deployer_secret = deployer.secret();

        let needs_gvk = pools.iter().any(|p| p.gvk_mode != GvkMode::Off);

        let mut command = Command::new(root.join("deployments/scripts/deploy.sh"));
        command
            .arg(STELLAR_CLI_NETWORK)
            .args(["--deployer", &deployer_secret])
            .args(["--asp-levels", &asp_levels.to_string()])
            .args(["--pool-levels", &pool_levels.to_string()])
            .args(["--fee", &fee.to_string()])
            .args(["--min-deposit", &min_deposit.to_string()])
            .args(["--max-deposit", &max_deposit.to_string()])
            .args(["--kdf-domain", KDF_DOMAIN])
            .args(["--curve", self.curve.name()])
            .current_dir(&root);
        for spec in &pool_specs {
            command.args(["--pool", spec]);
        }

        if needs_gvk {
            let gvk_pubkey_path =
                repo_root().join(format!("target/integration-tests-gvk-authority-{key}.json"));
            std::fs::write(
                &gvk_pubkey_path,
                serde_json::to_vec(&self.gvk_authority.public_key)
                    .context("serialize GVK authority public key")?,
            )
            .context("write GVK authority public key file")?;
            command.args([
                "--gvk-authority-pubkey-file",
                gvk_pubkey_path
                    .to_str()
                    .context("GVK authority pubkey path is not UTF-8")?,
            ]);
        }

        // serialize deploy.sh runs across all keys, not just this one
        let _global_guard = acquire_deploy_lock("global").await?;
        let output = command
            .output()
            .await
            .context("run deployments/scripts/deploy.sh")?;

        if !output.status.success() {
            bail!(
                "deploy.sh failed ({}):\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }

        // deploy.sh writes diagnostics to stderr and only the deployment JSON
        // to stdout.
        let config: ContractConfig = serde_json::from_slice(&output.stdout).with_context(|| {
            format!(
                "parse deploy.sh output as ContractConfig: {}",
                String::from_utf8_lossy(&output.stdout)
            )
        })?;
        let identity = DeploymentIdentity {
            admin_secret: deployer_secret,
            gvk_authority: needs_gvk.then(|| self.gvk_authority.clone()),
        };

        let entry = DeployCacheEntry {
            identity: identity.clone(),
            config: config.clone(),
        };
        std::fs::write(
            deploy_cache_path(&key),
            serde_json::to_vec(&entry).context("serialize deploy cache entry")?,
        )
        .context("write deploy cache")?;
        Ok((config, identity))
    }

    pub async fn establish_trustline(&self, holder_secret: &str, code: &str) -> Result<()> {
        change_trust(holder_secret, code, &self.admin.address()).await
    }

    pub async fn send_classic_payment(
        &self,
        dest_addr: &str,
        code: &str,
        amount: u128,
    ) -> Result<()> {
        classic_payment(&self.admin, dest_addr, code, amount).await
    }

    pub async fn deploy_asset_sac(&self, code: &str) -> Result<String> {
        deploy_asset_contract(&self.admin, code).await
    }

    /// The suite's classic asset, issuing it and deploying its asset contract
    /// on first use.
    pub async fn classic_asset(&self) -> Result<ClassicAsset> {
        let issuer = TestKeypair::from_seed(CLASSIC_ISSUER_SEED);
        let key = format!("classic-asset-{CLASSIC_ASSET_CODE}");
        let _guard = acquire_deploy_lock(&key).await?;

        let token_contract_id = match std::fs::read_to_string(deploy_cache_path(&key)) {
            Ok(id) => id,
            Err(_) => {
                self.fund(&issuer.address()).await?;
                let id = deploy_asset_contract(&issuer, CLASSIC_ASSET_CODE).await?;
                std::fs::write(deploy_cache_path(&key), &id)
                    .context("write classic asset deploy marker")?;
                id
            }
        };
        Ok(ClassicAsset {
            issuer,
            token_contract_id,
        })
    }

    /// Opens a trustline for `asset` on the holder's account.
    pub async fn trust_classic_asset(
        &self,
        holder_secret: &str,
        asset: &ClassicAsset,
    ) -> Result<()> {
        change_trust(holder_secret, CLASSIC_ASSET_CODE, &asset.issuer()).await
    }

    /// Pays `amount` of `asset` from its issuer to `dest_addr`, which must
    /// hold a trustline for it.
    pub async fn pay_classic_asset(
        &self,
        asset: &ClassicAsset,
        dest_addr: &str,
        amount: u128,
    ) -> Result<()> {
        // Every test pays from the one issuer, whose sequence number two
        // payments at once would race for.
        let _guard = acquire_deploy_lock("classic-asset-issuer").await?;
        classic_payment(&asset.issuer, dest_addr, CLASSIC_ASSET_CODE, amount).await
    }

    /// Deploys an ASP membership contract that the deployer administers, and
    /// returns the contract id and the latest ledger before the deploy.
    pub async fn deploy_asp_membership(
        &self,
        deployer_secret: &str,
        levels: u32,
    ) -> Result<(String, u32)> {
        let ledger = RpcClient::new(&self.rpc_url)?
            .get_latest_ledger()
            .await?
            .sequence;
        let id = deploy_tree(
            self.curve,
            deployer_secret,
            "asp_membership",
            &["--levels", &levels.to_string()],
        )
        .await?;
        Ok((id, ledger))
    }

    /// Deploys an ASP non-membership contract that the deployer administers,
    /// and returns the contract id.
    pub async fn deploy_asp_non_membership(&self, deployer_secret: &str) -> Result<String> {
        deploy_tree(self.curve, deployer_secret, "asp_non_membership", &[]).await
    }

    pub async fn update_asp_membership(
        &self,
        pool_contract_id: &str,
        admin_secret: &str,
        asp_membership: &str,
    ) -> Result<()> {
        self.invoke_contract(
            pool_contract_id,
            admin_secret,
            &[
                "update_asp_membership",
                "--new_asp_membership",
                asp_membership,
            ],
        )
        .await
    }

    /// Pauses or unpauses deposits into a pool, as its admin.
    pub async fn set_deposits_paused(
        &self,
        pool_contract_id: &str,
        admin_secret: &str,
        paused: bool,
    ) -> Result<()> {
        let function = if paused {
            "pause_deposits"
        } else {
            "unpause_deposits"
        };
        self.invoke_contract(pool_contract_id, admin_secret, &[function])
            .await
    }

    pub async fn insert_asp_membership_leaf(
        &self,
        contract_id: &str,
        admin_secret: &str,
        leaf: Field,
    ) -> Result<()> {
        self.invoke_contract(
            contract_id,
            admin_secret,
            &["insert_leaf", "--leaf", &leaf.to_string()],
        )
        .await
    }

    pub async fn insert_asp_non_membership_leaf(
        &self,
        contract_id: &str,
        admin_secret: &str,
        note_public_key: NotePublicKey,
    ) -> Result<()> {
        let key = Field::try_from_le_bytes(*note_public_key.as_ref())?;
        self.invoke_contract(
            contract_id,
            admin_secret,
            &[
                "insert_leaf",
                "--key",
                &key.to_string(),
                "--value",
                &key.to_string(),
            ],
        )
        .await
    }

    pub async fn delete_asp_non_membership_leaf(
        &self,
        contract_id: &str,
        admin_secret: &str,
        note_public_key: NotePublicKey,
    ) -> Result<()> {
        let key = Field::try_from_le_bytes(*note_public_key.as_ref())?;
        self.invoke_contract(
            contract_id,
            admin_secret,
            &["delete_leaf", "--key", &key.to_string()],
        )
        .await
    }

    pub async fn update_asp_non_membership(
        &self,
        pool_contract_id: &str,
        admin_secret: &str,
        asp_non_membership: &str,
    ) -> Result<()> {
        self.invoke_contract(
            pool_contract_id,
            admin_secret,
            &[
                "update_asp_non_membership",
                "--new_asp_non_membership",
                asp_non_membership,
            ],
        )
        .await
    }

    /// Returns a pool's fees total, read by simulating `get_fees_total`.
    pub async fn fees_total(&self, pool_contract_id: &str, admin_secret: &str) -> Result<i128> {
        let total = self
            .stellar_invoke(
                pool_contract_id,
                admin_secret,
                &["--send=no"],
                &["get_fees_total"],
            )
            .await?;
        total
            .trim_matches('"')
            .parse()
            .with_context(|| format!("parse get_fees_total output: {total}"))
    }

    async fn invoke_contract(
        &self,
        contract_id: &str,
        admin_secret: &str,
        args: &[&str],
    ) -> Result<()> {
        self.stellar_invoke(contract_id, admin_secret, &[], args)
            .await
            .map(drop)
    }

    /// Runs `stellar contract invoke` with `flags` before `--` and returns its
    /// trimmed stdout.
    async fn stellar_invoke(
        &self,
        contract_id: &str,
        admin_secret: &str,
        flags: &[&str],
        args: &[&str],
    ) -> Result<String> {
        let output = Command::new("stellar")
            .args(["contract", "invoke", "--id", contract_id])
            .args(["--source-account", admin_secret])
            .args(["--network", STELLAR_CLI_NETWORK])
            .args(flags)
            .arg("--")
            .args(args)
            .output()
            .await
            .context("run stellar contract invoke")?;
        if !output.status.success() {
            bail!(
                "stellar contract invoke --id {contract_id} -- {} failed ({}):\n{}",
                args.join(" "),
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
}

/// Opens a trustline for `code:issuer` on the holder's account.
async fn change_trust(holder_secret: &str, code: &str, issuer: &str) -> Result<()> {
    let output = Command::new("stellar")
        .args(["tx", "new", "change-trust"])
        .args(["--source-account", holder_secret])
        .args(["--line", &format!("{code}:{issuer}")])
        .args(["--network", STELLAR_CLI_NETWORK])
        .output()
        .await
        .context("run stellar tx new change-trust")?;
    if !output.status.success() {
        bail!(
            "stellar tx new change-trust failed ({}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

/// Pays `amount` of the issuer's asset `code` to `dest_addr`.
async fn classic_payment(
    issuer: &TestKeypair,
    dest_addr: &str,
    code: &str,
    amount: u128,
) -> Result<()> {
    let output = Command::new("stellar")
        .args(["tx", "new", "payment"])
        .args(["--source-account", &issuer.secret()])
        .args(["--destination", dest_addr])
        .args(["--asset", &format!("{code}:{}", issuer.address())])
        .args(["--amount", &amount.to_string()])
        .args(["--network", STELLAR_CLI_NETWORK])
        .output()
        .await
        .context("run stellar tx new payment")?;
    if !output.status.success() {
        bail!(
            "stellar tx new payment failed ({}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

/// Deploys the Stellar asset contract of the issuer's asset `code`, and
/// returns the contract id.
async fn deploy_asset_contract(issuer: &TestKeypair, code: &str) -> Result<String> {
    let asset = format!("{code}:{}", issuer.address());
    let output = Command::new("stellar")
        .args(["contract", "asset", "deploy", "--asset", &asset])
        .args(["--source-account", &issuer.secret()])
        .args(["--network", STELLAR_CLI_NETWORK])
        .output()
        .await
        .context("run stellar contract asset deploy")?;
    if !output.status.success() {
        bail!(
            "stellar contract asset deploy --asset {asset} failed ({}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    extract_contract_id(&String::from_utf8_lossy(&output.stdout))
        .context("parse contract id from stellar contract asset deploy output")
}

/// Deploys `target/stellar/<name>.wasm` on `curve` with the deployer as its
/// admin and `args` after the curve, and returns the contract id.
async fn deploy_tree(
    curve: Curve,
    deployer_secret: &str,
    name: &str,
    args: &[&str],
) -> Result<String> {
    let admin =
        TestKeypair::from_seed(ed25519::PrivateKey::from_string(deployer_secret)?.0).address();
    let output = Command::new("stellar")
        .args(["contract", "deploy", "--wasm"])
        .arg(repo_root().join(format!("target/stellar/{name}.wasm")))
        .args(["--source-account", deployer_secret])
        .args(["--network", STELLAR_CLI_NETWORK])
        .args(["--", "--admin", &admin, "--curve", contract_curve(curve)])
        .args(args)
        .output()
        .await
        .context("run stellar contract deploy")?;
    if !output.status.success() {
        bail!(
            "stellar contract deploy {name}.wasm failed ({}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    extract_contract_id(&String::from_utf8_lossy(&output.stdout))
        .context("parse contract id from stellar contract deploy output")
}

/// The contracts' `Curve` variant for `curve`.
fn contract_curve(curve: Curve) -> &'static str {
    match curve {
        Curve::Bn254 => "Bn254",
        Curve::Bls12_381 => "Bls12_381",
    }
}

/// A fresh `--local` network never instantiates the native XLM SAC (unlike
/// testnet/pubnet), so deposits fail simulation until this runs once.
async fn deploy_native_asset(deployer_secret: &str) -> Result<()> {
    const KEY: &str = "native-asset";
    let _guard = acquire_deploy_lock(KEY).await?;

    if deploy_cache_path(KEY).exists() {
        return Ok(());
    }

    let output = Command::new("stellar")
        .args(["contract", "asset", "deploy", "--asset", "native"])
        .args(["--source-account", deployer_secret])
        .args(["--network", STELLAR_CLI_NETWORK])
        .output()
        .await
        .context("run stellar contract asset deploy --asset native")?;
    if !output.status.success() {
        bail!(
            "stellar contract asset deploy --asset native failed ({}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    std::fs::write(deploy_cache_path(KEY), b"done").context("write native asset deploy marker")?;
    Ok(())
}

async fn native_asset_contract_id() -> Result<String> {
    let output = Command::new("stellar")
        .args(["contract", "id", "asset", "--asset", "native"])
        .args(["--network", STELLAR_CLI_NETWORK])
        .output()
        .await
        .context("run stellar contract id asset --asset native")?;
    if !output.status.success() {
        bail!(
            "stellar contract id asset --asset native failed ({}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn extract_contract_id(text: &str) -> Option<String> {
    text.split_whitespace()
        .find(|tok| {
            tok.len() == 56 && tok.starts_with('C') && tok.chars().all(char::is_alphanumeric)
        })
        .map(str::to_string)
}

fn deploy_lock_path(key: &str) -> PathBuf {
    repo_root().join(format!("target/integration-tests-deploy-{key}.lock"))
}

fn deploy_cache_path(key: &str) -> PathBuf {
    repo_root().join(format!("target/integration-tests-deploy-{key}.json"))
}

/// Held until dropped, so one process deploys `key` while others wait then
/// read the cache.
async fn acquire_deploy_lock(key: &str) -> Result<std::fs::File> {
    let key = key.to_string();
    tokio::task::spawn_blocking(move || {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(deploy_lock_path(&key))?;
        file.lock()?;
        std::io::Result::Ok(file)
    })
    .await
    .expect("lock task panicked")
    .context("acquire deploy lock")
}

/// Held for a test's entire critical section touching ASP tree state on
/// `contract_id` (leaf mutations and the deposits that prove against its
/// root), so a proof generated by one test sharing a deployed pool can't be
/// invalidated by a concurrent leaf mutation from another (or vice versa).
///
/// The membership tree keeps a history of recent roots and needs no lock. The
/// non-membership tree accepts only its current root.
///
/// Potential improvements:
/// - Consider `serial_test` when main SDK traits become Send + Sync;
pub async fn lock_asp_tree(contract_id: &str) -> Result<std::fs::File> {
    acquire_deploy_lock(&format!("asp-tree-{contract_id}")).await
}

pub(crate) fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("integration-tests has a parent directory")
        .to_path_buf()
}
