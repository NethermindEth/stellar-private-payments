use anyhow::Context;

use crate::types::{
    ContractConfig, Field, NoteKeyOwnerLookup, NoteOwnerAddress, OperationalFeedItem,
    RecipientLookup,
};

use crate::{
    Account, Error, ProverHandle, SignerHandle, StorageHandle, SyncMode,
    chain::{RpcClient, StateFetcher},
    correlation::correlation_id_or_new,
    operator::{self, AllowlistOperator, BlocklistOperator, GvkAuthority, PoolAdmin},
    prover::NoopProver,
    sync::{BackgroundSync, SyncHandle, catch_up, reset_contract_history},
};

/// Top-level SDK client for a privacy pools deployment.
///
/// Configure with local storage, a prover, and RPC; then sync and open
/// [`Account`] sessions. Starts in [`SyncMode::Inline`]; call
/// [`Self::background_sync`] to switch to background indexing.
pub struct Client {
    rpc: RpcClient,
    storage: StorageHandle,
    prover: ProverHandle,
    sync: SyncHandle,
    contract_config: ContractConfig,
}

impl Client {
    #[tracing::instrument(
        name = "client_init",
        skip_all,
        fields(correlation_id = %correlation_id_or_new())
    )]
    pub fn init(
        rpc_url: impl AsRef<str>,
        storage: StorageHandle,
        prover: ProverHandle,
        contract_config: ContractConfig,
        bootnode_url: Option<String>,
    ) -> Result<Self, Error> {
        let rpc = RpcClient::new(rpc_url.as_ref()).context("rpc error")?;
        Ok(Self {
            rpc,
            storage,
            prover,
            sync: SyncHandle::inline(bootnode_url),
            contract_config,
        })
    }

    /// Read-only client with a no-op prover (balance, notes, sync, portfolio).
    pub fn init_readonly(
        rpc_url: impl AsRef<str>,
        storage: StorageHandle,
        contract_config: ContractConfig,
        bootnode_url: Option<String>,
    ) -> Result<Self, Error> {
        Self::init(
            rpc_url,
            storage,
            ProverHandle::from(NoopProver),
            contract_config,
            bootnode_url,
        )
    }

    pub fn storage(&self) -> &StorageHandle {
        &self.storage
    }

    pub fn prover(&self) -> &ProverHandle {
        &self.prover
    }

    pub fn contract_config(&self) -> &ContractConfig {
        &self.contract_config
    }

    /// Shared Stellar RPC client (cheap to clone).
    pub fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    /// Catch local storage up to the current chain tip for the deployment.
    ///
    /// Uses the bootnode URL from [`Self::init`] when the wallet RPC has a
    /// retention gap.
    pub async fn sync(&self) -> Result<(), Error> {
        catch_up(
            &self.rpc,
            &self.storage,
            &self.contract_config,
            self.sync.bootnode_url(),
            self.sync.kick.history(),
        )
        .await
    }

    /// Forgets everything synced from `contract_id`: its events, what was
    /// derived from them, and the notes they made. The next sync fetches the
    /// contract's events again from its deployment. A sync in progress,
    /// inline or in the background, finishes its current step first.
    ///
    /// Recovers from [`Error::EventHistoryMismatch`] and
    /// [`Error::EventHistoryIncomplete`]. The same bootnode serves the same
    /// history, so to sync from another one, open a client with it first.
    ///
    /// # Errors
    ///
    /// Returns [`RetentionGap::SyncGap`](crate::RetentionGap::SyncGap),
    /// forgetting nothing, when no bootnode is configured and the wallet RPC
    /// no longer holds the contract's deployment ledger.
    pub async fn reset_history(&self, contract_id: &str) -> Result<(), Error> {
        reset_contract_history(
            &self.rpc,
            &self.storage,
            &self.contract_config,
            self.sync.bootnode_url(),
            contract_id,
            &self.sync.kick,
        )
        .await
    }

    /// Keep client synced in [`SyncMode::Background`] mode.
    ///
    /// Uses the bootnode URL from [`Self::init`] when the wallet RPC has a
    /// retention gap. Does not spawn — call/spawn [`BackgroundSync::run`] on
    /// your runtime.
    #[must_use = "client sync is now in background mode; call/spawn BackgroundSync::run to keep the client up-to-date"]
    pub fn background_sync(&mut self) -> Result<BackgroundSync, Error> {
        self.sync.set_mode(SyncMode::Background);
        Ok(BackgroundSync::new(
            self.rpc.clone(),
            self.storage.fork()?,
            self.contract_config.clone(),
            self.sync.bootnode_url().map(Into::into),
            self.sync.kick.clone(),
        ))
    }

    /// Recent deployment activity (pool events, registry registrations, ASP
    /// updates).
    ///
    /// With [`SyncMode::Inline`], local storage is synced before reading.
    pub async fn operational_feed(&self, limit: u32) -> Result<Vec<OperationalFeedItem>, Error> {
        self.ensure_synced().await?;
        self.storage
            .operational_feed(limit, &self.contract_config)
            .await
    }

    /// Look up a Stellar address in the on-chain public key registry index.
    ///
    /// With [`SyncMode::Inline`], local storage is synced before reading.
    pub async fn recipient_lookup(
        &self,
        address: impl AsRef<str>,
    ) -> Result<RecipientLookup, Error> {
        self.ensure_synced().await?;
        self.storage
            .recipient_lookup(address.as_ref(), &self.contract_config)
            .await
    }

    /// Reverse lookup in the configured public key registry: every Stellar
    /// address that registered each of `note_keys`. A key may map to several
    /// addresses or none; see [`NoteKeyOwnerLookup`].
    ///
    /// Only trust the result once
    /// [`registry_fully_synced`](NoteKeyOwnerLookup::registry_fully_synced)
    /// is set: until then a later registration can still add an address.
    ///
    /// With [`SyncMode::Inline`], local storage is synced before reading.
    pub async fn note_key_owner_lookup(
        &self,
        note_keys: &[Field],
    ) -> Result<NoteKeyOwnerLookup, Error> {
        self.ensure_synced().await?;
        self.storage
            .note_key_owner_lookup(note_keys, &self.contract_config)
            .await
    }

    /// Create an [`Account`] session.
    ///
    /// The signer's address need not be `user_address`: the signer pays and
    /// sources every envelope, the owner holds the notes. The operations that
    /// need the owner's own signature check for themselves — see
    /// [`Account::derive_privacy_keys`], [`Account::register_public_keys`], and
    /// [`Error::SignerIsNotNoteOwner`].
    ///
    /// # Errors
    /// Returns a storage error if the session's storage handle cannot be
    /// forked.
    #[tracing::instrument(
        name = "client_account",
        skip_all,
        fields(correlation_id = %correlation_id_or_new())
    )]
    pub fn account(
        &self,
        user_address: NoteOwnerAddress,
        signer: SignerHandle,
    ) -> Result<Account, Error> {
        Ok(Account::new(
            self.rpc.clone(),
            self.storage.fork()?,
            self.prover.clone(),
            user_address,
            signer,
            self.sync.clone(),
            self.contract_config.clone(),
        ))
    }

    /// Membership trees of the deployment, `asp_membership` first.
    pub fn allowlist_ids(&self) -> Vec<String> {
        operator::allowlist_ids(&self.contract_config)
    }

    /// Non-membership trees of the deployment.
    pub fn blocklist_ids(&self) -> Vec<String> {
        operator::blocklist_ids(&self.contract_config)
    }

    /// Pools of the deployment, enabled or not, in config order.
    pub fn pool_ids(&self) -> Vec<String> {
        operator::pool_ids(&self.contract_config)
    }

    /// Open an [`AllowlistOperator`] session for `contract_id`, listed in
    /// [`Self::allowlist_ids`] or not.
    pub fn allowlist_operator(&self, contract_id: &str) -> AllowlistOperator {
        AllowlistOperator::new(self.rpc.clone(), self.contract_config.clone(), contract_id)
    }

    /// Open a [`BlocklistOperator`] session for `contract_id`, listed in
    /// [`Self::blocklist_ids`] or not.
    pub fn blocklist_operator(&self, contract_id: &str) -> BlocklistOperator {
        BlocklistOperator::new(self.rpc.clone(), self.contract_config.clone(), contract_id)
    }

    /// Open a [`PoolAdmin`] session for `contract_id`, listed in
    /// [`Self::pool_ids`] or not.
    pub fn pool_admin(&self, contract_id: &str) -> PoolAdmin {
        PoolAdmin::new(self.rpc.clone(), self.contract_config.clone(), contract_id)
    }

    /// Open a [`GvkAuthority`] session for a Global View Key private key.
    ///
    /// # Errors
    /// Returns a storage error if the session's storage handle cannot be
    /// forked.
    pub fn gvk_authority(&self, global_view_private_key: Field) -> Result<GvkAuthority, Error> {
        Ok(GvkAuthority::new(
            self.rpc.clone(),
            self.storage.fork()?,
            self.sync.clone(),
            self.contract_config.clone(),
            global_view_private_key,
        ))
    }

    /// Chain-state accessor for this deployment.
    pub fn state_fetcher(&self) -> Result<StateFetcher, Error> {
        StateFetcher::new(self.rpc.clone(), self.contract_config.clone())
            .context("state fetcher")
            .map_err(Into::into)
    }

    async fn ensure_synced(&self) -> Result<(), Error> {
        self.sync
            .ensure_synced(&self.rpc, &self.storage, &self.contract_config)
            .await
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod divergent_session_tests {
    use super::*;
    use crate::{LocalSigner, types::SignerAddress};

    const OWNER: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
    const DELEGATE: &str = "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB6BQ";
    /// Ed25519 secret for `SigningKey::from_bytes(&[7u8; 32])`.
    const SECRET: &str = "SADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP54X";
    const PASSPHRASE: &str = "Test SDF Network ; September 2015";

    fn test_client() -> Client {
        static RUN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let db = std::env::temp_dir().join(format!(
            "spp-signer-owner-{}-{}.sqlite",
            std::process::id(),
            RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&db);
        Client::init_readonly(
            "https://soroban-testnet.stellar.org",
            StorageHandle::from(
                crate::state::test_local_storage(db.to_string_lossy().as_ref())
                    .expect("open storage"),
            ),
            ContractConfig {
                network_passphrase: None,
                rpc_url: None,

                network: PASSPHRASE.to_string(),
                kdf_domain: String::new(),
                curve: crate::types::Curve::Bn254,
                deployer: String::new(),
                admin: String::new(),
                asp_membership: String::new(),
                added_asp_memberships: Vec::new(),
                asp_non_membership: String::new(),
                verifiers: Default::default(),
                public_key_registry: String::new(),
                pools: Vec::new(),
            },
            None,
        )
        .expect("init client")
    }

    fn test_signer(address: &str) -> SignerHandle {
        SignerHandle::from(
            LocalSigner::new(SECRET, PASSPHRASE, SignerAddress::new(address))
                .expect("build signer"),
        )
    }

    // A delegated session signs and pays as one account and owns notes as
    // another. Nothing here asks for an owner signature, so nothing here has
    // cause to compare the two.
    #[test]
    fn client_account_opens_a_divergent_pair() {
        let account = test_client()
            .account(NoteOwnerAddress::new(OWNER), test_signer(DELEGATE))
            .expect("a payer that is not the note owner must still open a session");
        assert_eq!(account.user_address().as_str(), OWNER);
        assert_eq!(account.signer_address().as_str(), DELEGATE);
    }

    #[test]
    fn client_account_opens_when_the_owner_signs_for_itself() {
        let account = test_client()
            .account(NoteOwnerAddress::new(OWNER), test_signer(OWNER))
            .expect("the owner signing for itself must open a session");
        assert_eq!(account.user_address().as_str(), OWNER);
        assert_eq!(account.signer_address().as_str(), OWNER);
    }
}
