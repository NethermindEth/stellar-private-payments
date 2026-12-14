//! Async per-pool private payments API

use std::{str::FromStr, sync::OnceLock};

use anyhow::Context;

use crate::{
    planner::{SpendableNote, Transact},
    types::{
        AssetDescriptor, EncryptionPublicKey, NoteAmount, NotePublicKey, Sensitive, UserNoteSummary,
    },
};

use crate::chain::{Limits, ReadXdr, StateFetcher, TransactionEnvelope, submit_tx};

use crate::{
    PreparedTransaction,
    account::native_balance,
    chain::RpcClient,
    core::{PoolCore, pool_transact_input, transact_step_for_plan},
    correlation::correlation_id_or_new,
    disclosure::{
        DisclosureInputsRequest, DisclosureProveParams, DisclosureRequest,
        verify_disclosure_receipt,
    },
    error::{Error, PlanExecutionError},
    plan::PreparedTransactionPlan,
    prover::ProverHandle,
    signer::SignerHandle,
    sleep::sleep,
    storage::StorageHandle,
    sync::{SyncHandle, confirm_tx},
    transact::{self, DepositLimits, input_total, transact_request_from_step},
    types::{
        AspMembershipSync, DisclosureContext, DisclosureReceipt, DisclosureVerificationReport,
        Estimate, ExtAmount, PoolInfo, PrivatePoolConfig, SignedTransaction, TransactChainContext,
        TransactionResult, TransferRecipient, first_duplicate,
    },
};

const POLL_INTERVAL_MS: u32 = 200;
const SYNC_MAX_RETRIES: u32 = 50;
const DISCLOSE_MAX_RETRIES: u32 = 50;

/// Main entry point for a single privacy pool.
///
/// Construct via [`crate::Account::pool`].
pub struct PrivatePool {
    rpc: RpcClient,
    config: PrivatePoolConfig,
    core: PoolCore,
    fetcher: StateFetcher,
    storage: StorageHandle,
    prover: ProverHandle,
    signer: SignerHandle,
    sync: SyncHandle,
    fee: OnceLock<NoteAmount>,
}

impl PrivatePool {
    pub(crate) fn init(
        rpc: RpcClient,
        config: PrivatePoolConfig,
        storage: StorageHandle,
        signer: SignerHandle,
        prover: ProverHandle,
        sync: SyncHandle,
    ) -> Result<Self, Error> {
        config.validate()?;
        let fetcher = StateFetcher::new(rpc.clone(), config.contract_config.clone())
            .context("state fetcher")?;
        Ok(Self {
            rpc,
            core: PoolCore::new(config.clone())?,
            config,
            fetcher,
            storage,
            prover,
            signer,
            sync,
            fee: OnceLock::new(),
        })
    }

    pub fn config(&self) -> &PrivatePoolConfig {
        &self.config
    }
}

impl PrivatePool {
    // high level methods

    /// Read the configured pool token's SEP-41 precision.
    pub async fn token_decimals(&self) -> Result<u32, Error> {
        let pool = self
            .config
            .contract_config
            .pool(&self.config.pool_contract_id)?;
        Ok(self
            .rpc
            .get_token_decimals(&pool.token_contract_id, self.config.user_address.as_str())
            .await?)
    }

    /// Unspent amount of this account's notes in the pool, from synced
    /// events the pool's event chain has checked. Notes still waiting for that
    /// check are left out; see [`Self::pending_balance`].
    pub async fn balance(&self) -> Result<NoteAmount, Error> {
        let wallet = self.spendable_notes().await?;
        sum_amounts(wallet.iter().map(|note| note.amount))
    }

    /// Unspent amount of this account's pending notes in the pool: notes from
    /// synced events the pool's event chain has not checked yet, which
    /// [`Self::balance`] leaves out. A sync that checks them moves them into
    /// the balance; see [`UserNoteSummary::pending`].
    pub async fn pending_balance(&self) -> Result<NoteAmount, Error> {
        let notes = self.notes().await?;
        sum_amounts(
            notes
                .iter()
                .filter(|note| note.pending && !note.spent)
                .map(|note| note.amount),
        )
    }

    pub async fn notes(&self) -> Result<Vec<UserNoteSummary>, Error> {
        self.ensure_synced().await?;
        self.storage
            .notes(
                &self.config.pool_contract_id,
                self.config.user_address.as_str(),
                &self.config.contract_config.key_derivation_message()?,
                self.config.contract_config.curve,
            )
            .await
    }

    /// Reads this pool's on-chain state, its fee and deposit limits included.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Other`] when the pool's state cannot be fetched or does
    /// not include this pool.
    pub async fn pool_info(&self) -> Result<PoolInfo, Error> {
        let data = self
            .fetcher
            .contracts_data_for_pool(&self.config.pool_contract_id)
            .await
            .context("fetch pool state")?;
        let pool = data.pools.into_iter().next().ok_or_else(|| {
            Error::Other(anyhow::anyhow!(
                "pool {} not found in contract state",
                self.config.pool_contract_id
            ))
        })?;
        let _ = self.fee.set(pool.fee);
        Ok(pool)
    }

    /// Reads the fee the pool charges on every `transact`.
    ///
    /// The pool's fee never changes, so the first read, here or by
    /// [`Self::pool_info`], serves the session.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Other`] when the pool's state cannot be fetched or does
    /// not include this pool.
    pub async fn fee(&self) -> Result<NoteAmount, Error> {
        match self.fee.get() {
            Some(&fee) => Ok(fee),
            None => Ok(self.pool_info().await?.fee),
        }
    }

    pub async fn estimate(&self, amount: NoteAmount) -> Result<Estimate, Error> {
        let wallet = self.spendable_notes().await?;
        self.core.estimate(&wallet, amount, self.fee().await?)
    }

    /// Returns the most one spend from the spendable notes can send after
    /// paying the pool fee on every step.
    ///
    /// # Errors
    ///
    /// Returns the sync or storage error when the spendable notes cannot be
    /// read, the errors of [`Self::fee`], and [`Error::Plan`] when the notes'
    /// total or the fees overflow.
    pub async fn max_spend(&self) -> Result<NoteAmount, Error> {
        Ok(crate::planner::max_spend(
            &self.spendable_notes().await?,
            self.fee().await?,
        )?)
    }

    /// Refuses a deposit of `amount` that the pool would refuse, without
    /// building it.
    ///
    /// `amount` is what the notes receive; the pool fee goes on top, as
    /// [`Self::deposit`] adds it.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::pool_info`], then
    /// [`Error::DepositsPaused`], [`Error::DepositAboveMaximum`], or
    /// [`Error::DepositBelowMinimum`] in the pool's order, then
    /// [`Error::TrustlineMissing`] or [`Error::InsufficientBalance`] for an
    /// account that cannot pay the deposit and its fee.
    pub async fn check_deposit(&self, amount: NoteAmount) -> Result<(), Error> {
        let pool = self.pool_info().await?;
        DepositLimits::from(&pool).check_note_amount(amount, &self.config.pool_contract_id)?;
        let sent = transact::deposit_ext_amount(amount, pool.fee)
            .ok_or_else(|| Error::Other(anyhow::anyhow!("deposit amount out of range")))?;
        self.check_deposit_funds(sent).await
    }

    /// Refuses a transaction that [`Self::transact`] would refuse before
    /// proving, without building it.
    ///
    /// # Errors
    ///
    /// Returns the deposit-limit, recipient, trustline, and balance errors of
    /// [`Self::transact`], an error for a commitment listed more often than the
    /// wallet holds unspent copies of it, and [`Error::MembershipSync`] at once
    /// for an input not yet synced.
    pub async fn check_transact(&self, step: &Transact) -> Result<(), Error> {
        let pool = self.pool_info().await?;
        DepositLimits::from(&pool).check(step.ext_amount, &self.config.pool_contract_id)?;
        if step.ext_amount < ExtAmount::ZERO {
            self.core.check_withdrawal_recipient(&step.ext_recipient)?;
        }
        self.check_token_settlement(step).await?;
        self.check_balance(step, pool.fee).await
    }

    #[tracing::instrument(skip(self), fields(correlation_id = %correlation_id_or_new(), amount = ?Sensitive(amount)))]
    pub async fn deposit(&self, amount: NoteAmount) -> Result<TransactionResult, Error> {
        tracing::info!(amount = ?Sensitive(amount), "deposit started");
        let mut plan = self.prepare_deposit(amount)?;
        self.execute(&mut plan)
            .await?
            .pop()
            .ok_or_else(|| Error::Other(anyhow::anyhow!("deposit produced no transaction")))
    }

    #[tracing::instrument(skip(self, recipient), fields(correlation_id = %correlation_id_or_new(), amount = ?Sensitive(amount)))]
    pub async fn transfer(
        &self,
        recipient: impl Into<TransferRecipient>,
        amount: NoteAmount,
    ) -> Result<Vec<TransactionResult>, Error> {
        let recipient = recipient.into();
        tracing::info!(recipient = ?Sensitive(&recipient), amount = ?Sensitive(amount), "transfer started");
        let wallet = self.spendable_notes().await?;
        let mut plan = self.prepare_transfer(&wallet, recipient, amount).await?;
        self.execute(&mut plan).await
    }

    #[tracing::instrument(skip(self, recipient), fields(correlation_id = %correlation_id_or_new(), amount = ?Sensitive(amount)))]
    pub async fn withdraw(
        &self,
        amount: NoteAmount,
        recipient: impl Into<String>,
    ) -> Result<Vec<TransactionResult>, Error> {
        let recipient = recipient.into();
        tracing::info!(amount = ?Sensitive(amount), recipient = ?Sensitive(&recipient), "withdraw started");
        let wallet = self.spendable_notes().await?;
        let mut plan = self.prepare_withdraw(&wallet, amount, recipient).await?;
        self.execute(&mut plan).await
    }

    #[tracing::instrument(skip(self, step), fields(correlation_id = %correlation_id_or_new()))]
    pub async fn transact(&self, step: Transact) -> Result<TransactionResult, Error> {
        tracing::info!(step = ?Sensitive(&step), "transact started");
        let mut plan = self.prepare_transact(step);
        self.execute(&mut plan)
            .await?
            .pop()
            .ok_or_else(|| Error::Other(anyhow::anyhow!("transact produced no transaction")))
    }

    #[tracing::instrument(skip(self, req), fields(correlation_id = %correlation_id_or_new()))]
    pub async fn disclose(
        &self,
        req: DisclosureRequest,
    ) -> Result<Option<DisclosureReceipt>, Error> {
        tracing::info!(selected_commitments = ?Sensitive(&req.selected_commitments), "disclose started");
        if req.selected_commitments.is_empty() || req.selected_commitments.len() > 4 {
            return Err(Error::Other(anyhow::anyhow!(
                "selective disclosure requires 1..=4 selected commitments"
            )));
        }
        if let Some(duplicate) = first_duplicate(&req.selected_commitments) {
            return Err(Error::Other(anyhow::anyhow!(
                "duplicate note commitment in disclosure: {duplicate}"
            )));
        }

        let selected_commitments = req.selected_commitments;
        let mut sync_waits = 0u32;
        loop {
            let pool = self.pool_info().await?;
            let pool_root = pool
                .merkle_root
                .ok_or_else(|| Error::Other(anyhow::anyhow!("pool merkle_root not fetched")))?;
            let pool_next_index = pool
                .merkle_next_index
                .parse::<u32>()
                .context("invalid pool merkle_next_index")?;

            let inputs_req = DisclosureInputsRequest {
                user_address: self.config.user_address.as_str().to_string(),
                kdf_domain: self.config.contract_config.key_derivation_message()?,
                curve: self.config.contract_config.curve,
                pool_address: self.config.pool_contract_id.clone(),
                selected_commitments: selected_commitments.clone(),
                pool_root: Some(pool_root),
                pool_next_index,
                tree_depth: pool.merkle_levels,
            };

            match self.storage.build_disclosure_inputs(&inputs_req).await {
                Ok(notes) => {
                    let context = DisclosureContext {
                        network: self.fetcher.contract_config().network.clone(),
                        pool_address: pool.contract_id,
                        authority_label: req.authority_label,
                        authority_identity_payload_hex: req.authority_identity_payload_hex,
                        purpose: req.purpose,
                        context_nonce: req.context_nonce,
                    };
                    let receipt = self
                        .prover
                        .prove_disclosure(DisclosureProveParams {
                            notes,
                            context,
                            curve: self.config.contract_config.curve,
                        })
                        .await?;
                    return Ok(Some(receipt));
                }
                Err(Error::MembershipSync(AspMembershipSync::RegisterAtASP)) => {
                    return Ok(None);
                }
                Err(Error::MembershipSync(AspMembershipSync::SyncRequired(gap))) => {
                    sync_waits = sync_waits.saturating_add(1);
                    if sync_waits > DISCLOSE_MAX_RETRIES {
                        return Err(Error::MembershipSync(AspMembershipSync::SyncRequired(gap)));
                    }
                    self.ensure_synced().await?;
                    sleep(POLL_INTERVAL_MS).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    #[tracing::instrument(skip(self, receipt, expected_vk_hash), fields(correlation_id = %correlation_id_or_new()))]
    pub async fn verify_disclosure(
        &self,
        receipt: &DisclosureReceipt,
        expected_vk_hash: &str,
        expected_authority: Option<&str>,
    ) -> Result<DisclosureVerificationReport, Error> {
        tracing::info!(expected_vk_hash = ?Sensitive(expected_vk_hash), "verify_disclosure started");
        verify_disclosure_receipt(
            &self.fetcher,
            &self.prover,
            receipt,
            expected_vk_hash,
            Some(&self.config.pool_contract_id),
            expected_authority,
        )
        .await
    }

    pub async fn simulate(&self, prepared: &mut PreparedTransaction) -> Result<(), Error> {
        let chain_config = self.core.config();
        prepared.soroban_tx = self
            .fetcher
            .prepare_pool_transact(
                &chain_config.pool_contract_id,
                &pool_transact_input(prepared),
                // The signing address becomes the contract's `sender`, the
                // sequence-number lookup and the envelope source.
                &chain_config.signer_address,
            )
            .await
            .context("simulate transaction")?;

        Ok(())
    }

    // lower level methods

    pub async fn spendable_notes(&self) -> Result<Vec<SpendableNote>, Error> {
        self.ensure_synced().await?;
        self.storage
            .spendable_notes(
                &self.config.pool_contract_id,
                self.config.user_address.as_str(),
                &self.config.contract_config.key_derivation_message()?,
                self.config.contract_config.curve,
            )
            .await
    }

    pub fn prepare_deposit(&self, amount: NoteAmount) -> Result<PreparedTransactionPlan, Error> {
        self.core.prepare_deposit(amount)
    }

    pub async fn prepare_transfer(
        &self,
        wallet: &[SpendableNote],
        recipient: impl Into<TransferRecipient>,
        amount: NoteAmount,
    ) -> Result<PreparedTransactionPlan, Error> {
        let (note_public_key, encryption_public_key) =
            self.resolve_transfer_recipient(recipient.into()).await?;
        self.core.prepare_transfer(
            wallet,
            note_public_key,
            encryption_public_key,
            amount,
            self.fee().await?,
        )
    }

    pub async fn prepare_withdraw(
        &self,
        wallet: &[SpendableNote],
        amount: NoteAmount,
        recipient: impl Into<String>,
    ) -> Result<PreparedTransactionPlan, Error> {
        let recipient = recipient.into();
        // Before the plan, so a withdrawal of several steps is refused whole.
        self.check_withdrawal_trustline(&recipient).await?;
        self.core
            .prepare_withdraw(wallet, amount, recipient, self.fee().await?)
    }

    pub fn prepare_transact(&self, step: Transact) -> PreparedTransactionPlan {
        PreparedTransactionPlan::from_transact(step)
    }

    pub async fn prove_next(
        &self,
        plan: &mut PreparedTransactionPlan,
    ) -> Result<PreparedTransaction, Error> {
        self.next_prepared_transaction(plan).await
    }

    pub async fn submit(&self, signed_tx: SignedTransaction) -> Result<String, Error> {
        let envelope = TransactionEnvelope::from_xdr_base64(&signed_tx.signed_xdr, Limits::none())
            .context("invalid signed transaction xdr")?;

        submit_tx(&self.rpc, &envelope)
            .await
            .context("submit transaction")
            .map_err(Into::into)
    }

    pub async fn confirm(&self, hash: &str) -> Result<TransactionResult, Error> {
        confirm_tx(&self.rpc, hash).await
    }

    pub async fn sign(&self, prepared: &PreparedTransaction) -> Result<SignedTransaction, Error> {
        self.signer.sign_transaction(prepared).await
    }

    // helpers

    async fn ensure_synced(&self) -> Result<(), Error> {
        self.sync
            .ensure_synced(&self.rpc, &self.storage, &self.config.contract_config)
            .await
    }

    async fn resolve_transfer_recipient(
        &self,
        recipient: TransferRecipient,
    ) -> Result<(NotePublicKey, EncryptionPublicKey), Error> {
        match recipient {
            TransferRecipient::Keys {
                note_public_key,
                encryption_public_key,
            } => Ok((note_public_key, encryption_public_key)),
            TransferRecipient::Address(address) => {
                self.ensure_synced().await?;
                self.storage
                    .registered_privacy_keys(
                        &address,
                        &self.config.contract_config.public_key_registry,
                    )
                    .await
            }
        }
    }

    async fn next_prepared_transaction(
        &self,
        plan: &mut PreparedTransactionPlan,
    ) -> Result<PreparedTransaction, Error> {
        if plan.is_complete() {
            return Err(Error::Other(anyhow::anyhow!(
                "transaction plan is complete"
            )));
        }
        self.ensure_synced().await?;

        let chain = self.fetch_transact_chain_context().await?;
        let limits = DepositLimits::from(&chain);
        let step = if let Some(amount) = plan.deposit_amount() {
            // Before the step, which cannot hold an amount past `ExtAmount`.
            limits.check_note_amount(amount, &self.config.pool_contract_id)?;
            self.deposit_transact_step(amount, chain.fee).await?
        } else if let Some(step) = plan.raw_transact_step() {
            step.clone()
        } else {
            transact_step_for_plan(plan)?
        };
        limits.check(step.ext_amount, &self.config.pool_contract_id)?;
        if step.ext_amount < ExtAmount::ZERO {
            self.core.check_withdrawal_recipient(&step.ext_recipient)?;
        }
        self.check_token_settlement(&step).await?;
        if plan.raw_transact_step().is_some() {
            self.check_balance(&step, chain.fee).await?;
        }
        let req = transact_request_from_step(
            &step,
            self.config.user_address.as_str(),
            &self.config.contract_config.key_derivation_message()?,
            self.config.contract_config.curve,
            &self.config.pool_contract_id,
            &chain,
        );

        let params = self.storage.build_transact_params(&req).await?;
        let prepared = self.prover.prove_transact(params).await?;

        plan.finish_proved_tx(&prepared.prepared.output_commitments)?;
        Ok(prepared)
    }

    async fn check_balance(&self, step: &Transact, fee: NoteAmount) -> Result<(), Error> {
        // No sync: `transact` has synced, and `check_transact` must not.
        let notes = self
            .storage
            .spendable_notes(
                &self.config.pool_contract_id,
                self.config.user_address.as_str(),
                &self.config.contract_config.key_derivation_message()?,
                self.config.contract_config.curve,
            )
            .await?;
        transact::check_balance(
            input_total(&step.input_commitments, &notes)?,
            step.output_amounts,
            step.ext_amount,
            fee,
        )
    }

    /// Refuses a step the pool's token contract would refuse to settle, after
    /// the proof is built: a deposit its payer cannot fund, or a withdrawal
    /// its recipient cannot receive.
    async fn check_token_settlement(&self, step: &Transact) -> Result<(), Error> {
        if step.ext_amount > ExtAmount::ZERO {
            self.check_deposit_funds(step.ext_amount).await
        } else if step.ext_amount < ExtAmount::ZERO {
            self.check_withdrawal_trustline(&step.ext_recipient).await
        } else {
            Ok(())
        }
    }

    /// Refuses a deposit sending `sent` from an account that cannot pay it.
    ///
    /// The signing account pays. Only an account's own holding is read: a
    /// contract that pays, and a token that is a contract, are left to the
    /// simulation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TrustlineMissing`] when the pool's asset is classic and
    /// the account has no trustline for it, [`Error::InsufficientBalance`] when
    /// it holds less than `sent`, and [`Error::AccountNotFound`] when it is not
    /// on the ledger.
    async fn check_deposit_funds(&self, sent: ExtAmount) -> Result<(), Error> {
        let payer = self.config.signer_address.as_str();
        if !is_account_address(payer) {
            return Ok(());
        }
        let pool = self
            .config
            .contract_config
            .pool(&self.config.pool_contract_id)?;
        let available = match &pool.asset {
            AssetDescriptor::Native => native_balance(&self.rpc, payer).await?,
            // The issuer mints what it sends, and holds no trustline.
            AssetDescriptor::Classic { issuer, .. } if issuer == payer => return Ok(()),
            AssetDescriptor::Classic { code, issuer } => {
                match self.rpc.get_trustline(payer, code, issuer).await? {
                    Some(balance) => balance,
                    None => {
                        return Err(Error::TrustlineMissing {
                            account: payer.to_string(),
                            code: code.clone(),
                            issuer: issuer.clone(),
                        });
                    }
                }
            }
            AssetDescriptor::Contract { .. } => return Ok(()),
        };
        let available = NoteAmount::from(available);
        let needed = NoteAmount::try_from(sent)?;
        if available < needed {
            return Err(Error::InsufficientBalance { needed, available });
        }
        Ok(())
    }

    /// Refuses a withdrawal of a classic asset to an account that cannot
    /// receive it.
    ///
    /// A contract holds its balance in the asset's contract and the issuer
    /// burns what it receives, so neither needs a trustline.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RecipientTrustlineMissing`] when `recipient` is an
    /// account with no trustline for the pool's classic asset.
    async fn check_withdrawal_trustline(&self, recipient: &str) -> Result<(), Error> {
        let pool = self
            .config
            .contract_config
            .pool(&self.config.pool_contract_id)?;
        let AssetDescriptor::Classic { code, issuer } = &pool.asset else {
            return Ok(());
        };
        if issuer == recipient || !is_account_address(recipient) {
            return Ok(());
        }
        if self
            .rpc
            .get_trustline(recipient, code, issuer)
            .await?
            .is_none()
        {
            return Err(Error::RecipientTrustlineMissing {
                recipient: recipient.to_string(),
                code: code.clone(),
                issuer: issuer.clone(),
            });
        }
        Ok(())
    }

    async fn fetch_transact_chain_context(&self) -> Result<TransactChainContext, Error> {
        let (note_pub, _) = self
            .storage
            .privacy_keys(
                self.config.user_address.as_str(),
                &self.config.contract_config.key_derivation_message()?,
                self.config.contract_config.curve,
            )
            .await?;
        self.fetcher
            .transact_chain_context(&self.config.pool_contract_id, &note_pub)
            .await
            .context("fetch chain context")
            .map_err(Into::into)
    }

    async fn execute(
        &self,
        plan: &mut PreparedTransactionPlan,
    ) -> Result<Vec<TransactionResult>, Error> {
        let mut results = Vec::new();
        while !plan.is_complete() {
            let step_index = results.len();
            tracing::info!(step_index, "execute plan step");
            let mut prepared = {
                let mut sync_waits = 0u32;
                loop {
                    match self.prove_next(plan).await {
                        Ok(prepared) => break prepared,
                        Err(Error::MembershipSync(AspMembershipSync::SyncRequired(gap))) => {
                            sync_waits = sync_waits.saturating_add(1);
                            if sync_waits > SYNC_MAX_RETRIES {
                                return Err(PlanExecutionError::into_error(
                                    results,
                                    Error::MembershipSync(AspMembershipSync::SyncRequired(gap)),
                                ));
                            }
                            if let Err(error) = self.ensure_synced().await {
                                return Err(PlanExecutionError::into_error(results, error));
                            }
                            sleep(POLL_INTERVAL_MS).await;
                        }
                        Err(error) => return Err(PlanExecutionError::into_error(results, error)),
                    }
                }
            };
            if let Err(error) = self.simulate(&mut prepared).await {
                return Err(PlanExecutionError::into_error(results, error));
            }
            let signed = match self.sign(&prepared).await {
                Ok(signed) => signed,
                Err(error) => return Err(PlanExecutionError::into_error(results, error)),
            };
            let hash = match self.submit(signed).await {
                Ok(hash) => {
                    tracing::info!(hash, "transaction submitted");
                    hash
                }
                Err(error) => return Err(PlanExecutionError::into_error(results, error)),
            };
            let result = match self.confirm(&hash).await {
                Ok(result) => {
                    tracing::info!(hash, "transaction confirmed");
                    result
                }
                Err(error) => return Err(PlanExecutionError::into_error(results, error)),
            };
            results.push(result);
        }
        Ok(results)
    }

    async fn deposit_transact_step(
        &self,
        amount: NoteAmount,
        fee: NoteAmount,
    ) -> Result<Transact, Error> {
        let (note_pub, enc_pub) = self
            .storage
            .privacy_keys(
                self.config.user_address.as_str(),
                &self.config.contract_config.key_derivation_message()?,
                self.config.contract_config.curve,
            )
            .await?;
        self.core
            .deposit_transact_step(note_pub, enc_pub, amount, fee)
    }
}

fn sum_amounts(mut amounts: impl Iterator<Item = NoteAmount>) -> Result<NoteAmount, Error> {
    amounts.try_fold(NoteAmount::ZERO, |sum, amount| {
        sum.checked_add(amount)
            .ok_or_else(|| Error::Other(anyhow::anyhow!("wallet balance overflow")))
    })
}

/// Whether `address` is an account (`G...`), which holds a classic asset in a
/// trustline, and not a contract or a muxed address.
fn is_account_address(address: &str) -> bool {
    stellar_strkey::ed25519::PublicKey::from_str(address).is_ok()
}
