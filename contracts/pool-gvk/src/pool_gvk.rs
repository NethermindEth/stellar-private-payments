//! Privacy Pool Contract with Global View Key (GVK) support.
//!
//! Same shape as `pool::pool::PoolContract`, extended with an immutable
//! admin view key and GVK mode stored at construction time.
//!
//! The Merkle tree, policy flags, `ExtData`, and the cross-contract client
//! traits come from `pool-core`, shared with `contracts/pool`. They live there
//! rather than in either contract crate because Soroban's `#[contractimpl]`
//! exports are never dead-code-eliminated: a dependency edge onto `pool`
//! itself would drag `PoolContract`'s exported symbols (`get_root`,
//! `is_known_root`, ...) into this crate's wasm and collide at link time with
//! `PoolGvkContract`'s identically-named methods, which must keep those names
//! for cross-pool-variant SDK/indexer compatibility. `pool-core` declares no
//! `#[contract]`/`#[contractimpl]`, so it carries no exports to collide.
#![allow(clippy::too_many_arguments)]
use crate::gvk::{self, BabyJubJubPoint, GvkCiphertext};
use contract_types::{Curve, Groth16Proof};
use pool_core::{
    ASPMembershipClient, ASPNonMembershipClient, CircomGroth16VerifierClient, N_INPUT_NULLIFIERS,
    amounts,
    clients::{asp_membership_on, asp_non_membership_on, runs_wasm, verifier_on},
    events::{
        AspMembershipUpdated, AspNonMembershipUpdated, DepositPauseChanged, DepositPauseRepeated,
        FeesClaimed,
    },
    merkle_with_history::{Error as MerkleError, MerkleTreeWithHistory},
    policy,
    totals::{self, Error as TotalsError},
};
use soroban_sdk::{
    Address, Bytes, BytesN, Env, I256, String, U256, Vec, contract, contracterror, contractevent,
    contractimpl, contracttype, token::TokenClient,
};
use soroban_utils::{
    AdminError, EventChain, constants::scalar_modulus, event_chain, publish_event,
};

// Re-exported rather than merely imported so `pool_gvk::ExtData` and
// `pool_gvk::hash_ext_data` stay part of this crate's surface, mirroring
// `pool`.
pub use pool_core::{ExtData, hash_ext_data};

/// Contract error types for the GVK privacy pool.
///
/// Duplicated 1:1 from `pool::Error` plus the GVK-specific codes 15 to 17.
/// `pool` leaves those unassigned, so both pools share every code from 18 on.
/// Code 19 is unassigned.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    /// Caller is not authorized to perform this operation
    NotAuthorized = 1,
    /// Merkle tree has reached maximum capacity
    MerkleTreeFull = 2,
    /// Contract has already been initialized
    AlreadyInitialized = 3,
    /// Invalid Merkle tree levels configuration
    WrongLevels = 4,
    /// Internal error: next leaf index is not even
    NextIndexNotEven = 5,
    /// A deposit over the maximum or below the minimum after the fee, an
    /// amount outside the range the pool can hold, or a public amount other
    /// than `ext_amount` minus the fee
    WrongExtAmount = 6,
    /// Zero-knowledge proof verification failed
    InvalidProof = 7,
    /// Provided Merkle root is not in the recent history
    UnknownRoot = 8,
    /// Nullifier has already been spent (double-spend attempt)
    AlreadySpentNullifier = 9,
    /// External data hash does not match the provided data
    WrongExtHash = 10,
    /// Contract is not initialized
    NotInitialized = 11,
    /// Arithmetic overflow occurred
    Overflow = 12,
    /// Public input is not canonical in the scalar field
    NonCanonicalPublicInput = 13,
    /// Unsupported policy flag bits.
    InvalidPolicyFlags = 14,
    /// Unsupported GVK mode.
    InvalidGvkMode = 15,
    /// Wrong number of GVK ciphertexts for the configured mode.
    WrongGvkCiphertextCount = 16,
    /// Admin view key `D` is unusable as a circuit public input.
    InvalidAdminViewKey = 17,
    /// Deposits are paused
    DepositsPaused = 18,
    /// No admin transfer is pending
    NoPendingAdmin = 20,
    /// An association set does not run the code fixed at construction
    TreeCodeMismatch = 21,
    /// A call would take the notes total below zero
    NotesTotalExceeded = 22,
    /// A claim is negative or above the fees collected
    InvalidClaimAmount = 23,
    /// A withdrawal or a fee claim pays the pool or its token contract
    InvalidPayee = 24,
    /// The proof's nullifier count differs from the circuit's input count
    WrongNullifierCount = 25,
    /// The verifier or an association set is over another curve
    CurveMismatch = 26,
}

impl From<MerkleError> for Error {
    fn from(e: MerkleError) -> Self {
        match e {
            MerkleError::AlreadyInitialized => Error::AlreadyInitialized,
            MerkleError::MerkleTreeFull => Error::MerkleTreeFull,
            MerkleError::WrongLevels => Error::WrongLevels,
            MerkleError::NextIndexNotEven => Error::NextIndexNotEven,
            MerkleError::NotInitialized => Error::NotInitialized,
            MerkleError::Overflow => Error::Overflow,
        }
    }
}

impl From<TotalsError> for Error {
    fn from(e: TotalsError) -> Self {
        match e {
            TotalsError::NotInitialized => Error::NotInitialized,
            TotalsError::NotesTotalExceeded => Error::NotesTotalExceeded,
            TotalsError::Overflow => Error::Overflow,
            TotalsError::InvalidClaimAmount => Error::InvalidClaimAmount,
            TotalsError::InvalidPayee => Error::InvalidPayee,
        }
    }
}

impl From<AdminError> for Error {
    fn from(e: AdminError) -> Self {
        match e {
            AdminError::NotInitialized => Error::NotInitialized,
            AdminError::NoPendingAdmin => Error::NoPendingAdmin,
        }
    }
}

/// Storage keys: everything `pool` stores, plus `AdminViewKey` and `GvkMode`.
///
/// [`DataKey::Admin`], [`DataKey::PendingAdmin`], and [`DataKey::Nullifier`]
/// are persistent. Every other key lives in the instance.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DataKey {
    /// Administrator address with permissions to modify contract settings
    Admin,
    /// Proposed next administrator, present only during a transfer
    PendingAdmin,
    /// Address of the token contract used for deposits/withdrawals
    Token,
    /// Address of the ZK proof verifier contract
    Verifier,
    /// Maximum allowed deposit amount per transaction
    MaximumDepositAmount,
    /// Fee every transaction pays. Immutable.
    Fee,
    /// Smallest amount a deposit may add to notes after the fee. Immutable.
    MinimumDepositAmount,
    /// Spent nullifier marker keyed by nullifier (presence-only; value unused).
    Nullifier(U256),
    /// Address of the ASP Membership contract
    ASPMembership,
    /// Address of the ASP Non-Membership contract
    ASPNonMembership,
    /// Wasm hash every ASP Membership tree must run
    ASPMembershipWasmHash,
    /// Wasm hash every ASP Non-Membership tree must run
    ASPNonMembershipWasmHash,
    /// Pool ASP policy flags (bitset; see `crate::policy`).
    PolicyFlags,
    /// Privacy key derivation domain. Immutable.
    KdfDomain,
    /// Curve of the pool's proofs and hashes
    Curve,
    /// Admin's Global View Key public point `D`, fixed at construction.
    ///
    /// No setter. An admin transfer moves only the admin address, so a former
    /// admin still decrypts every later note, and a leaked `d` exposes the
    /// pool's whole history. Recovery is a new pool. `D` is a circuit
    /// public input, so a forward-only rotation would need no circuit
    /// change.
    AdminViewKey,
    /// Global View Key mode (`gvk::VIEW_ONLY` or `gvk::TRACEABLE`).
    GvkMode,
    /// Whether `transact` refuses deposits
    DepositsPaused,
}

/// Zero-knowledge proof data for a GVK transaction.
///
/// `pool::Proof`'s fields plus the per-note GVK ciphertexts. These are proof
/// *outputs* verified by the SNARK (like `output_commitment0/1`), so they
/// belong here rather than on `ExtData`.
#[contracttype]
pub struct Proof {
    /// The serialized zero-knowledge proof
    pub proof: Groth16Proof,
    /// Merkle root the proof was generated against
    pub root: U256,
    /// Nullifiers for spent input UTXOs
    pub input_nullifiers: Vec<U256>,
    /// Commitment for the first output UTXO
    pub output_commitment0: U256,
    /// Commitment for the second output UTXO
    pub output_commitment1: U256,
    /// Net public amount
    pub public_amount: U256,
    /// Hash of the external data (binds proof to transaction parameters).
    /// Also fed into the circuit's `nonce` public input
    pub ext_data_hash: BytesN<32>,
    /// Merkle root the policy membership proof was generated against
    pub asp_membership_root: U256,
    /// Merkle root the policy NON-membership proof was generated against
    pub asp_non_membership_root: U256,
    /// GVK ciphertexts for the output notes, always present.
    pub output_gvk_ciphertexts: Vec<GvkCiphertext>,
    /// GVK ciphertexts for the input notes: present iff `gvk_mode ==
    /// TRACEABLE`, empty otherwise.
    pub input_gvk_ciphertexts: Vec<GvkCiphertext>,
}

/// Event emitted when a new commitment is added to the Merkle tree.
///
/// `pool::NewCommitmentEvent`'s fields plus `gvk_ciphertext`, which is
/// mandatory: every output note is encrypted in both modes.
#[contractevent]
#[derive(Clone)]
pub struct NewCommitmentEvent {
    /// The commitment hash added to the tree
    #[topic]
    pub commitment: U256,
    /// Index position in the Merkle tree
    pub index: u32,
    /// Encrypted output data (decryptable by the recipient)
    pub encrypted_output: Bytes,
    /// GVK ciphertext of this output note, decryptable by the pool admin
    pub gvk_ciphertext: GvkCiphertext,
}

/// Event emitted when a nullifier is spent.
///
/// `pool::NewNullifierEvent`'s field plus `gvk_ciphertext`, present (`Some`)
/// only in `TRACEABLE` mode. `VIEW_ONLY` never encrypts input notes.
#[contractevent]
#[derive(Clone)]
pub struct NewNullifierEvent {
    /// The nullifier that was spent
    #[topic]
    pub nullifier: U256,
    /// GVK ciphertext of this input note, decryptable by the admin;
    /// `None` outside `TRACEABLE` mode
    pub gvk_ciphertext: Option<GvkCiphertext>,
}

/// Privacy Pool Contract with Global View Key support.
#[contract]
pub struct PoolGvkContract;

#[contractimpl]
impl PoolGvkContract {
    /// Initializes the pool.
    ///
    /// Takes `pool`'s constructor arguments plus the admin view key and the GVK
    /// mode, both fixed for the pool's life.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPolicyFlags`] for an unsupported bit,
    /// [`Error::TreeCodeMismatch`] if a tree runs other code,
    /// [`Error::CurveMismatch`] if the verifier or a tree is over another
    /// curve than `curve`,
    /// [`Error::WrongExtAmount`] for a negative fee or minimum, or for a fee
    /// and minimum that together exceed the maximum,
    /// [`Error::InvalidGvkMode`] for an unsupported mode,
    /// [`Error::InvalidAdminViewKey`] if the key is not a usable circuit input,
    /// and [`Error::WrongLevels`] if `levels` is outside 1 to 32.
    pub fn __constructor(
        env: Env,
        admin: Address,
        token: Address,
        curve: Curve,
        verifier: Address,
        asp_membership: Address,
        asp_non_membership: Address,
        asp_membership_wasm_hash: BytesN<32>,
        asp_non_membership_wasm_hash: BytesN<32>,
        fee: i128,
        minimum_deposit_amount: i128,
        maximum_deposit_amount: U256,
        levels: u32,
        policy_flags: u32,
        kdf_domain: String,
        admin_view_key: BabyJubJubPoint,
        gvk_mode: u32,
    ) -> Result<(), Error> {
        if !policy::is_valid(policy_flags) {
            return Err(Error::InvalidPolicyFlags);
        }
        if !runs_wasm(&asp_membership, &asp_membership_wasm_hash)
            || !runs_wasm(&asp_non_membership, &asp_non_membership_wasm_hash)
        {
            return Err(Error::TreeCodeMismatch);
        }
        if !verifier_on(&env, &verifier, curve)
            || !asp_membership_on(&env, &asp_membership, curve)
            || !asp_non_membership_on(&env, &asp_non_membership, curve)
        {
            return Err(Error::CurveMismatch);
        }
        if fee < 0 || minimum_deposit_amount < 0 {
            return Err(Error::WrongExtAmount);
        }
        let smallest_deposit = fee
            .checked_add(minimum_deposit_amount)
            .and_then(|sum| u128::try_from(sum).ok())
            .ok_or(Error::WrongExtAmount)?;
        if U256::from_u128(&env, smallest_deposit) > maximum_deposit_amount {
            return Err(Error::WrongExtAmount);
        }
        if !gvk::is_valid(gvk_mode) {
            return Err(Error::InvalidGvkMode);
        }
        Self::validate_admin_view_key(&env, curve, &admin_view_key)?;
        env.storage().persistent().set(&DataKey::Admin, &admin);
        let instance = env.storage().instance();
        instance.set(&DataKey::Token, &token);
        instance.set(&DataKey::Curve, &curve);
        instance.set(&DataKey::Verifier, &verifier);
        instance.set(&DataKey::ASPMembership, &asp_membership);
        instance.set(&DataKey::ASPNonMembership, &asp_non_membership);
        instance.set(&DataKey::ASPMembershipWasmHash, &asp_membership_wasm_hash);
        instance.set(
            &DataKey::ASPNonMembershipWasmHash,
            &asp_non_membership_wasm_hash,
        );
        instance.set(&DataKey::Fee, &fee);
        instance.set(&DataKey::MinimumDepositAmount, &minimum_deposit_amount);
        instance.set(&DataKey::MaximumDepositAmount, &maximum_deposit_amount);
        instance.set(&DataKey::PolicyFlags, &policy_flags);
        instance.set(&DataKey::KdfDomain, &kdf_domain);
        instance.set(&DataKey::AdminViewKey, &admin_view_key);
        instance.set(&DataKey::GvkMode, &gvk_mode);
        instance.set(&DataKey::DepositsPaused, &false);
        totals::init(&env);

        MerkleTreeWithHistory::init(&env, curve, levels)?;

        Ok(())
    }

    /// Reject an admin view key that could never produce a verifiable proof.
    ///
    /// Checked once here rather than in `verify_proof`, since `AdminViewKey`
    /// is written only by the constructor and has no setter.
    ///
    /// Requires canonical coordinates, a point on the curve, and `8·D` not the
    /// identity: the same conditions the circuit enforces on every proof.
    fn validate_admin_view_key(
        env: &Env,
        curve: Curve,
        key: &BabyJubJubPoint,
    ) -> Result<(), Error> {
        let modulus = scalar_modulus(env, curve);
        if key.x >= modulus || key.y >= modulus {
            return Err(Error::InvalidAdminViewKey);
        }
        if !key.is_on_curve() || key.has_small_order() {
            return Err(Error::InvalidAdminViewKey);
        }
        Ok(())
    }

    /// Get the admin's Global View Key public point `D`.
    ///
    /// Read-only and unauthenticated on purpose: `D` is a circuit public
    /// input and is published in every proof, so it is not secret. There is
    /// no corresponding setter — see [`DataKey::AdminViewKey`].
    pub fn get_admin_view_key(env: &Env) -> Result<BabyJubJubPoint, Error> {
        env.storage()
            .instance()
            .get(&DataKey::AdminViewKey)
            .ok_or(Error::NotInitialized)
    }

    /// Get the Global View Key mode (`gvk::VIEW_ONLY` or `gvk::TRACEABLE`).
    pub fn get_gvk_mode(env: &Env) -> Result<u32, Error> {
        env.storage()
            .instance()
            .get(&DataKey::GvkMode)
            .ok_or(Error::NotInitialized)
    }

    /// Get the deployment's privacy key derivation domain.
    pub fn get_kdf_domain(env: &Env) -> Result<String, Error> {
        env.storage()
            .instance()
            .get(&DataKey::KdfDomain)
            .ok_or(Error::NotInitialized)
    }

    /// Get the pool's ASP policy flags.
    pub fn get_policy_flags(env: &Env) -> Result<u32, Error> {
        Self::load_policy_flags(env)
    }

    /// Returns the curve of the pool's proofs and hashes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the constructor has not run.
    pub fn get_curve(env: &Env) -> Result<Curve, Error> {
        env.storage()
            .instance()
            .get(&DataKey::Curve)
            .ok_or(Error::NotInitialized)
    }

    fn load_policy_flags(env: &Env) -> Result<u32, Error> {
        env.storage()
            .instance()
            .get(&DataKey::PolicyFlags)
            .ok_or(Error::NotInitialized)
    }

    /// Reports whether the pool refuses deposits.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the deposit flag is not stored.
    pub fn deposits_paused(env: &Env) -> Result<bool, Error> {
        env.storage()
            .instance()
            .get(&DataKey::DepositsPaused)
            .ok_or(Error::NotInitialized)
    }

    /// Returns the pool fee every transaction pays.
    ///
    /// The fee is in the token's smallest unit, and a proof's public amount is
    /// `ext_amount` minus it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the fee is not stored.
    pub fn get_fee(env: &Env) -> Result<i128, Error> {
        env.storage()
            .instance()
            .get(&DataKey::Fee)
            .ok_or(Error::NotInitialized)
    }

    /// Returns the fees the pool has collected and not paid out.
    pub fn get_fees_total(env: &Env) -> Result<i128, Error> {
        Ok(totals::fees_total(env)?)
    }

    /// Get the latest root of the Merkle tree that defines the pool.
    pub fn get_root(env: &Env) -> Result<U256, Error> {
        Ok(MerkleTreeWithHistory::get_last_root(env)?)
    }

    /// Check whether a pool Merkle root is still in the recent root history.
    pub fn is_known_root(env: &Env, root: &U256) -> Result<bool, Error> {
        Ok(MerkleTreeWithHistory::is_known_root(env, root)?)
    }

    /// Check whether a nullifier has already been spent.
    ///
    /// Presence of the per-nullifier storage key is the spent flag.
    pub fn is_spent(env: &Env, n: &U256) -> Result<bool, Error> {
        let key = DataKey::Nullifier(n.clone());
        Ok(env.storage().persistent().has(&key))
    }

    /// Returns the running hash over every event the pool has published, and
    /// how many there were, for clients to check the events they synced.
    pub fn event_chain(env: &Env) -> EventChain {
        event_chain::event_chain(env)
    }

    /// Proposes a new contract administrator.
    ///
    /// Replaces any earlier proposal. The current admin keeps every power until
    /// `new_admin` calls `accept_admin`.
    ///
    /// The admin view key does not move: it stays with whoever holds its
    /// private key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the contract has no admin address
    /// stored.
    ///
    /// # Panics
    ///
    /// Panics if the admin does not authorize the call.
    pub fn update_admin(env: Env, new_admin: Address) -> Result<(), Error> {
        let event =
            soroban_utils::update_admin(&env, &DataKey::Admin, &DataKey::PendingAdmin, &new_admin)?;
        publish_event!(&env, event);
        Ok(())
    }

    /// Withdraws the pending admin transfer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoPendingAdmin`] if no transfer is pending, and
    /// [`Error::NotInitialized`] if no admin is stored.
    ///
    /// # Panics
    ///
    /// Panics if the admin does not authorize the call.
    pub fn cancel_admin_transfer(env: &Env) -> Result<(), Error> {
        let event =
            soroban_utils::cancel_admin_transfer(env, &DataKey::Admin, &DataKey::PendingAdmin)?;
        publish_event!(env, event);
        Ok(())
    }

    /// Installs the pending admin as the contract administrator.
    ///
    /// The previous admin loses every power over the contract.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoPendingAdmin`] if no transfer is pending, and
    /// [`Error::NotInitialized`] if no admin is stored.
    ///
    /// # Panics
    ///
    /// Panics if the pending admin does not authorize the call.
    pub fn accept_admin(env: &Env) -> Result<(), Error> {
        let event = soroban_utils::accept_admin(env, &DataKey::Admin, &DataKey::PendingAdmin)?;
        publish_event!(env, event);
        Ok(())
    }

    /// Returns the contract administrator.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the contract has no admin address
    /// stored.
    pub fn get_admin(env: &Env) -> Result<Address, Error> {
        soroban_utils::get_admin(env, &DataKey::Admin).map_err(Error::from)
    }

    /// Returns the address proposed as the next administrator, or `None` when
    /// no transfer is pending.
    pub fn get_pending_admin(env: &Env) -> Option<Address> {
        soroban_utils::get_pending_admin(env, &DataKey::PendingAdmin)
    }

    /// Pauses deposits.
    ///
    /// While paused, `transact` refuses `ext_amount > 0` before any token
    /// moves. Transfers and withdrawals still go through. Publishes
    /// [`DepositPauseChanged`], or [`DepositPauseRepeated`] on a paused pool.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the admin or the deposit flag is
    /// not stored.
    ///
    /// # Panics
    ///
    /// Panics if the admin does not authorize the call.
    pub fn pause_deposits(env: &Env) -> Result<(), Error> {
        Self::set_deposits_paused(env, true)
    }

    /// Resumes deposits. Publishes [`DepositPauseChanged`], or
    /// [`DepositPauseRepeated`] on an open pool.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the admin or the deposit flag is
    /// not stored.
    ///
    /// # Panics
    ///
    /// Panics if the admin does not authorize the call.
    pub fn unpause_deposits(env: &Env) -> Result<(), Error> {
        Self::set_deposits_paused(env, false)
    }

    fn set_deposits_paused(env: &Env, paused: bool) -> Result<(), Error> {
        soroban_utils::get_admin(env, &DataKey::Admin)?.require_auth();
        // A failed call publishes the signed authorization unspent, for anyone
        // to replay. So a no-op succeeds, and still writes: simulated as a
        // no-op, the call keeps write access if the opposite call lands first.
        let changed = Self::deposits_paused(env)? != paused;
        env.storage()
            .instance()
            .set(&DataKey::DepositsPaused, &paused);
        if changed {
            publish_event!(env, DepositPauseChanged { paused });
        } else {
            publish_event!(env, DepositPauseRepeated { paused });
        }
        Ok(())
    }

    /// Pays `amount` of the collected fees to `to` and publishes
    /// [`FeesClaimed`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPayee`] for a `to` that is the pool or its token
    /// contract, and [`Error::InvalidClaimAmount`] for a negative amount or one
    /// above the fees collected.
    ///
    /// # Panics
    ///
    /// Panics if the admin does not authorize the call or the token transfer
    /// fails.
    pub fn claim_fees(env: &Env, to: Address, amount: i128) -> Result<(), Error> {
        soroban_utils::get_admin(env, &DataKey::Admin)?.require_auth();
        let token = Self::get_token(env)?;
        totals::check_payee(env, &to, &token)?;
        totals::claim(env, amount)?;
        let token_client = TokenClient::new(env, &token);
        token_client.transfer(&env.current_contract_address(), &to, &amount);
        publish_event!(env, FeesClaimed { to, amount });
        Ok(())
    }

    // ========== ASP Contract Functions ==========

    /// Get the ASP Membership contract address.
    fn get_asp_membership(env: &Env) -> Result<Address, Error> {
        env.storage()
            .instance()
            .get(&DataKey::ASPMembership)
            .ok_or(Error::NotInitialized)
    }

    /// Get the ASP Non-Membership contract address.
    fn get_asp_non_membership(env: &Env) -> Result<Address, Error> {
        env.storage()
            .instance()
            .get(&DataKey::ASPNonMembership)
            .ok_or(Error::NotInitialized)
    }

    /// Points the pool at another ASP Membership tree and publishes
    /// [`AspMembershipUpdated`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::TreeCodeMismatch`] if the tree does not run the Wasm
    /// fixed at construction, [`Error::CurveMismatch`] if it is over another
    /// curve than the pool, and [`Error::NotInitialized`] if the admin, the
    /// hash, the curve, or the current tree is not stored.
    ///
    /// # Panics
    ///
    /// Panics if the admin does not authorize the call.
    pub fn update_asp_membership(env: &Env, new_asp_membership: Address) -> Result<(), Error> {
        soroban_utils::get_admin(env, &DataKey::Admin)?.require_auth();
        let (wasm_hash, _) = Self::get_asp_wasm_hashes(env)?;
        if !runs_wasm(&new_asp_membership, &wasm_hash) {
            return Err(Error::TreeCodeMismatch);
        }
        if !asp_membership_on(env, &new_asp_membership, Self::get_curve(env)?) {
            return Err(Error::CurveMismatch);
        }
        let old_tree = Self::get_asp_membership(env)?;
        env.storage()
            .instance()
            .set(&DataKey::ASPMembership, &new_asp_membership);
        publish_event!(
            env,
            AspMembershipUpdated {
                old_tree,
                new_tree: new_asp_membership,
            }
        );
        Ok(())
    }

    /// Points the pool at another ASP Non-Membership tree and publishes
    /// [`AspNonMembershipUpdated`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::TreeCodeMismatch`] if the tree does not run the Wasm
    /// fixed at construction, [`Error::CurveMismatch`] if it is over another
    /// curve than the pool, and [`Error::NotInitialized`] if the admin, the
    /// hash, the curve, or the current tree is not stored.
    ///
    /// # Panics
    ///
    /// Panics if the admin does not authorize the call.
    pub fn update_asp_non_membership(
        env: &Env,
        new_asp_non_membership: Address,
    ) -> Result<(), Error> {
        soroban_utils::get_admin(env, &DataKey::Admin)?.require_auth();
        let (_, wasm_hash) = Self::get_asp_wasm_hashes(env)?;
        if !runs_wasm(&new_asp_non_membership, &wasm_hash) {
            return Err(Error::TreeCodeMismatch);
        }
        if !asp_non_membership_on(env, &new_asp_non_membership, Self::get_curve(env)?) {
            return Err(Error::CurveMismatch);
        }
        let old_tree = Self::get_asp_non_membership(env)?;
        env.storage()
            .instance()
            .set(&DataKey::ASPNonMembership, &new_asp_non_membership);
        publish_event!(
            env,
            AspNonMembershipUpdated {
                old_tree,
                new_tree: new_asp_non_membership,
            }
        );
        Ok(())
    }

    /// Returns the Wasm hashes the ASP Membership and ASP Non-Membership trees
    /// must run, in that order.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if either hash is missing.
    pub fn get_asp_wasm_hashes(env: &Env) -> Result<(BytesN<32>, BytesN<32>), Error> {
        let instance = env.storage().instance();
        let membership = instance
            .get(&DataKey::ASPMembershipWasmHash)
            .ok_or(Error::NotInitialized)?;
        let non_membership = instance
            .get(&DataKey::ASPNonMembershipWasmHash)
            .ok_or(Error::NotInitialized)?;
        Ok((membership, non_membership))
    }

    /// Returns the ASP Membership tree's current root.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TreeCodeMismatch`] if the tree does not run the Wasm
    /// fixed at construction, [`Error::InvalidProof`] if the tree call fails,
    /// and [`Error::NotInitialized`] if the tree or the hash is not stored.
    pub fn get_asp_membership_root(env: &Env) -> Result<U256, Error> {
        let asp_address = Self::get_asp_membership(env)?;
        let (wasm_hash, _) = Self::get_asp_wasm_hashes(env)?;
        if !runs_wasm(&asp_address, &wasm_hash) {
            return Err(Error::TreeCodeMismatch);
        }
        let client = ASPMembershipClient::new(env, &asp_address);
        match client.try_get_root() {
            Ok(Ok(root)) => Ok(root),
            _ => Err(Error::InvalidProof),
        }
    }

    /// Returns the ASP Non-Membership tree's current root.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TreeCodeMismatch`] if the tree does not run the Wasm
    /// fixed at construction, [`Error::InvalidProof`] if the tree call fails,
    /// and [`Error::NotInitialized`] if the tree or the hash is not stored.
    pub fn get_asp_non_membership_root(env: &Env) -> Result<U256, Error> {
        let asp_address = Self::get_asp_non_membership(env)?;
        let (_, wasm_hash) = Self::get_asp_wasm_hashes(env)?;
        if !runs_wasm(&asp_address, &wasm_hash) {
            return Err(Error::TreeCodeMismatch);
        }
        let client = ASPNonMembershipClient::new(env, &asp_address);
        match client.try_get_root() {
            Ok(Ok(root)) => Ok(root),
            _ => Err(Error::InvalidProof),
        }
    }

    /// Get the token contract address.
    fn get_token(env: &Env) -> Result<Address, Error> {
        env.storage()
            .instance()
            .get(&DataKey::Token)
            .ok_or(Error::NotInitialized)
    }

    /// Get the maximum deposit amount.
    fn get_maximum_deposit(env: &Env) -> Result<U256, Error> {
        env.storage()
            .instance()
            .get(&DataKey::MaximumDepositAmount)
            .ok_or(Error::NotInitialized)
    }

    /// Get the smallest amount a deposit may add to notes after the fee.
    fn get_minimum_deposit(env: &Env) -> Result<i128, Error> {
        env.storage()
            .instance()
            .get(&DataKey::MinimumDepositAmount)
            .ok_or(Error::NotInitialized)
    }

    /// Get the verifier contract address.
    fn get_verifier(env: &Env) -> Result<Address, Error> {
        env.storage()
            .instance()
            .get(&DataKey::Verifier)
            .ok_or(Error::NotInitialized)
    }

    /// Convert a non-negative I256 to i128 with bounds checking.
    fn i256_to_i128_nonneg(env: &Env, v: &I256) -> Result<i128, Error> {
        amounts::i256_to_i128_nonneg(env, v).ok_or(Error::WrongExtAmount)
    }

    /// Calculate the public amount from external amount:
    /// `public_amount = ext_amount` in the scalar field, wrapping negative
    /// values to `r - |ext_amount|`.
    fn calculate_public_amount(env: &Env, ext_amount: I256) -> Result<U256, Error> {
        amounts::calculate_public_amount(env, Self::get_curve(env)?, ext_amount)
            .ok_or(Error::WrongExtAmount)
    }

    /// Mark a nullifier as spent. Presence of the key is the spent flag.
    fn mark_spent(env: &Env, n: &U256) -> Result<(), Error> {
        let key = DataKey::Nullifier(n.clone());
        env.storage().persistent().set(&key, &());
        Ok(())
    }

    /// Reject values outside the canonical scalar-field range.
    fn validate_public_input(value: &U256, modulus: &U256) -> Result<(), Error> {
        if amounts::is_canonical_public_input(value, modulus) {
            Ok(())
        } else {
            Err(Error::NonCanonicalPublicInput)
        }
    }

    /// Validate a ciphertext's `r.x`, `r.y`, `c1`, `c2`, `c3` fields.
    fn validate_gvk_ciphertext(ct: &GvkCiphertext, modulus: &U256) -> Result<(), Error> {
        Self::validate_public_input(&ct.r.x, modulus)?;
        Self::validate_public_input(&ct.r.y, modulus)?;
        Self::validate_public_input(&ct.c1, modulus)?;
        Self::validate_public_input(&ct.c2, modulus)?;
        Self::validate_public_input(&ct.c3, modulus)?;
        Ok(())
    }

    /// Validate every `U256` field that contributes to the verifier's public
    /// input vector: the base pool fields plus every GVK ciphertext field.
    /// The transaction path checks `ext_data_hash` against `hash_ext_data`
    /// before proof verification, so this covers the remaining public-input
    /// values.
    fn validate_public_inputs(
        _env: &Env,
        proof: &Proof,
        policy_flags: u32,
        modulus: &U256,
    ) -> Result<(), Error> {
        if !amounts::is_canonical_common_public_inputs(
            &proof.root,
            &proof.public_amount,
            &proof.input_nullifiers,
            &proof.output_commitment0,
            &proof.output_commitment1,
            &proof.asp_membership_root,
            &proof.asp_non_membership_root,
            policy_flags,
            modulus,
        ) {
            return Err(Error::NonCanonicalPublicInput);
        }
        for ct in proof.input_gvk_ciphertexts.iter() {
            Self::validate_gvk_ciphertext(&ct, modulus)?;
        }
        for ct in proof.output_gvk_ciphertexts.iter() {
            Self::validate_gvk_ciphertext(&ct, modulus)?;
        }

        Ok(())
    }

    /// Validate the ciphertext vector lengths against the configured GVK
    /// mode: `output_gvk_ciphertexts` always covers both output notes;
    /// `input_gvk_ciphertexts` covers every input note iff `gvk_mode ==
    /// TRACEABLE`, and must be empty otherwise.
    fn validate_gvk_ciphertext_counts(proof: &Proof, gvk_mode: u32) -> Result<(), Error> {
        if proof.output_gvk_ciphertexts.len() != 2 {
            return Err(Error::WrongGvkCiphertextCount);
        }
        let expected_inputs = if gvk::requires_input_encryption(gvk_mode) {
            proof.input_nullifiers.len()
        } else {
            0
        };
        if proof.input_gvk_ciphertexts.len() != expected_inputs {
            return Err(Error::WrongGvkCiphertextCount);
        }
        Ok(())
    }

    /// Verify a zero-knowledge proof.
    ///
    /// Public inputs are assembled in the order measured (not merely
    /// source-read) off `policy_tx_2_2_gvk_V`/`_T`: the GVK
    /// ciphertext tail (an *output* signal) comes first, then the declared
    /// public inputs `D, nonce, root, publicAmount, extDataHash,
    /// inputNullifier[], outputCommitment[]`, then any ASP roots for the A/B/
    /// AB variants — see `circuits/src/test/prove_policy.rs::
    /// run_policy_gvk_public_input_order`.
    ///
    /// `D` always comes from this contract's own immutably-stored
    /// `AdminViewKey`, never from caller-supplied data — there is no `D`
    /// field on `Proof` at all, so a caller cannot influence it.
    fn verify_proof(env: &Env, proof: &Proof) -> Result<bool, Error> {
        let policy_flags = Self::load_policy_flags(env)?;
        let gvk_mode = Self::load_gvk_mode(env)?;
        let admin_view_key = Self::get_admin_view_key(env)?;
        let verifier = Self::get_verifier(env)?;
        soroban_utils::extend_contract(env, &verifier);
        let client = CircomGroth16VerifierClient::new(env, &verifier);
        Self::validate_gvk_ciphertext_counts(proof, gvk_mode)?;
        Self::validate_public_inputs(
            env,
            proof,
            policy_flags,
            &scalar_modulus(env, Self::get_curve(env)?),
        )?;

        let ext_data_hash = U256::from_be_bytes(env, proof.ext_data_hash.as_ref());
        let mut public_inputs: Vec<U256> = Vec::new(env);

        // Ciphertext tail: input ciphertexts (traceable only) then output
        // ciphertexts, field-major (all R pairs, then all c1s, c2s, c3s).
        let mut ciphertexts: Vec<GvkCiphertext> = Vec::new(env);
        for ct in proof.input_gvk_ciphertexts.iter() {
            ciphertexts.push_back(ct);
        }
        for ct in proof.output_gvk_ciphertexts.iter() {
            ciphertexts.push_back(ct);
        }
        for ct in ciphertexts.iter() {
            public_inputs.push_back(ct.r.x.clone());
            public_inputs.push_back(ct.r.y.clone());
        }
        for ct in ciphertexts.iter() {
            public_inputs.push_back(ct.c1.clone());
        }
        for ct in ciphertexts.iter() {
            public_inputs.push_back(ct.c2.clone());
        }
        for ct in ciphertexts.iter() {
            public_inputs.push_back(ct.c3.clone());
        }

        // Declared public inputs: D, nonce, root, publicAmount, extDataHash,
        // inputNullifier[], outputCommitment[]. `nonce` reuses
        // `ext_data_hash` (already checked equal by `internal_transact`).
        public_inputs.push_back(admin_view_key.x.clone());
        public_inputs.push_back(admin_view_key.y.clone());
        public_inputs.push_back(ext_data_hash.clone());
        public_inputs.push_back(proof.root.clone());
        public_inputs.push_back(proof.public_amount.clone());
        public_inputs.push_back(ext_data_hash.clone());
        for nullifier in proof.input_nullifiers.iter() {
            public_inputs.push_back(nullifier);
        }
        public_inputs.push_back(proof.output_commitment0.clone());
        public_inputs.push_back(proof.output_commitment1.clone());
        if policy::requires_membership_proofs(policy_flags) {
            for _ in 0..proof.input_nullifiers.len() {
                public_inputs.push_back(proof.asp_membership_root.clone());
            }
        }
        if policy::requires_non_membership_proofs(policy_flags) {
            for _ in 0..proof.input_nullifiers.len() {
                public_inputs.push_back(proof.asp_non_membership_root.clone());
            }
        }

        // `try_verify`, not `verify`. `Groth16Error` and this contract's
        // `Error` are separate `#[repr(u32)]` enums whose codes overlap.
        // Catch verifier rejections here so callers always receive pool-gvk's
        // own error domain rather than decoding a verifier code as a pool
        // error.
        match client.try_verify(&proof.proof, &public_inputs) {
            Ok(Ok(is_valid)) => Ok(is_valid),
            _ => Err(Error::InvalidProof),
        }
    }

    /// Get the GVK mode, for internal use where the getter's `Result`
    /// wrapping would otherwise need re-mapping.
    fn load_gvk_mode(env: &Env) -> Result<u32, Error> {
        env.storage()
            .instance()
            .get(&DataKey::GvkMode)
            .ok_or(Error::NotInitialized)
    }

    /// Executes a shielded transaction.
    ///
    /// Every call pays the pool fee, from its deposit or from the notes it
    /// spends, so the proof's public amount is `ext_amount` minus the fee.
    /// Tokens move only after every check and the proof pass and the pool's
    /// state is updated: a deposit pulls `ext_amount` from `sender`, a
    /// withdrawal pays `recipient`. Renews the pool, its tree, and its
    /// verifier by at most a day each.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DepositsPaused`] for a deposit while paused, before the
    /// cap and minimum checks and any transfer, [`Error::WrongExtAmount`] for
    /// a deposit over the cap or below the pool minimum after the fee, or an
    /// out-of-range or mismatched amount, [`Error::InvalidProof`] for an
    /// empty or refused proof, an ASP root the trees reject, or a failed tree
    /// call, [`Error::TreeCodeMismatch`] for a tree the policy reads that no
    /// longer runs the Wasm fixed at construction, and
    /// [`Error::InvalidPayee`] for a withdrawal paid to the pool or its token
    /// contract. Every other error names the failed check or marks
    /// missing or corrupt state.
    ///
    /// # Panics
    ///
    /// Panics if `sender` does not authorize the call or a token transfer
    /// fails.
    pub fn transact(
        env: &Env,
        proof: Proof,
        ext_data: ExtData,
        sender: Address,
    ) -> Result<(), Error> {
        sender.require_auth();
        soroban_utils::extend_instance(env);

        Self::internal_transact(env, proof, ext_data, &sender)
    }

    /// Process a private transaction: validates the proof and all public
    /// inputs, marks nullifiers as spent, inserts new commitments into the
    /// Merkle tree, processes token transfers, and emits transaction events.
    fn internal_transact(
        env: &Env,
        proof: Proof,
        ext_data: ExtData,
        sender: &Address,
    ) -> Result<(), Error> {
        let zero = I256::from_i32(env, 0);

        // 1. Deposit pause, cap, minimum, and i128 range check
        let deposit_amount = if ext_data.ext_amount > zero {
            if Self::deposits_paused(env)? {
                return Err(Error::DepositsPaused);
            }
            let deposit_u = U256::from_be_bytes(env, &ext_data.ext_amount.to_be_bytes());
            let max = Self::get_maximum_deposit(env)?;
            if deposit_u > max {
                return Err(Error::WrongExtAmount);
            }
            let amount = Self::i256_to_i128_nonneg(env, &ext_data.ext_amount)?;
            let net = amount
                .checked_sub(Self::get_fee(env)?)
                .ok_or(Error::WrongExtAmount)?;
            if net < Self::get_minimum_deposit(env)? {
                return Err(Error::WrongExtAmount);
            }
            Some(amount)
        } else {
            None
        };

        // 2. Merkle root check
        if !MerkleTreeWithHistory::is_known_root(env, &proof.root)? {
            return Err(Error::UnknownRoot);
        }
        // 3. Nullifier count and spent checks (prevent double-spending). The
        // count comes first. A proof with the wrong count would fail at the
        // verifier anyway, but here it fails before the spent-nullifier reads
        // and with its own code instead of `InvalidProof`.
        if proof.input_nullifiers.len() != N_INPUT_NULLIFIERS {
            return Err(Error::WrongNullifierCount);
        }
        for n in proof.input_nullifiers.iter() {
            if Self::is_spent(env, &n)? {
                return Err(Error::AlreadySpentNullifier);
            }
        }
        // 4. External data hash check. The same hash is the circuit's `nonce`
        // (see `verify_proof`), which binds the GVK ciphertexts to this
        // transaction. It is not unique: two transactions with identical
        // `ExtData` on the same pool share a nonce. The per-note salt keeps the
        // ephemeral scalar distinct.
        let token = Self::get_token(env)?;
        let ext_hash = hash_ext_data(env, Self::get_curve(env)?, &ext_data, &token);
        if ext_hash != proof.ext_data_hash {
            return Err(Error::WrongExtHash);
        }

        // 5. Public amount net of the fee, withdrawal range and payee check
        let fee = Self::get_fee(env)?;
        let net = ext_data
            .ext_amount
            .to_i128()
            .and_then(|amount| amount.checked_sub(fee))
            .ok_or(Error::WrongExtAmount)?;
        let expected_public_amount = Self::calculate_public_amount(env, I256::from_i128(env, net))?;
        if proof.public_amount != expected_public_amount {
            return Err(Error::WrongExtAmount);
        }
        let withdrawal_amount = if ext_data.ext_amount < zero {
            totals::check_payee(env, &ext_data.recipient, &token)?;
            let abs = zero.sub(&ext_data.ext_amount);
            Some(Self::i256_to_i128_nonneg(env, &abs)?)
        } else {
            None
        };

        // 6. ASP root validation. The owner of an executable reference can
        // change a tree's code after the pool accepted the tree, so the pool
        // checks the code before each tree call, here and in the root getters.
        let policy_flags = Self::load_policy_flags(env)?;
        if policy::requires_non_membership_proofs(policy_flags) {
            let non_member_root = Self::get_asp_non_membership_root(env)?;
            if non_member_root != proof.asp_non_membership_root {
                return Err(Error::InvalidProof);
            }
        }
        if policy::requires_membership_proofs(policy_flags) {
            let asp_address = Self::get_asp_membership(env)?;
            let (wasm_hash, _) = Self::get_asp_wasm_hashes(env)?;
            if !runs_wasm(&asp_address, &wasm_hash) {
                return Err(Error::TreeCodeMismatch);
            }
            let client = ASPMembershipClient::new(env, &asp_address);
            // `try_` here and in the root getters: tree error codes overlap the
            // pool's, so a trapped tree error would read as a pool error.
            if !matches!(
                client.try_is_known_root(&proof.asp_membership_root),
                Ok(Ok(true))
            ) {
                return Err(Error::InvalidProof);
            }
        }

        // 7. ZK proof verification (includes the GVK ciphertext-count and
        // canonical-range checks)
        if !Self::verify_proof(env, &proof)? {
            return Err(Error::InvalidProof);
        }

        // Only a broken circuit or verifier could take the notes total below
        // zero, since every note a call spends came from an earlier output.
        totals::record(env, net, fee)?;

        // 8. Mark nullifiers as spent
        for n in proof.input_nullifiers.iter() {
            let _ = Self::mark_spent(env, &n);
        }

        // 9. Insert new commitments into Merkle tree
        let (idx_0, idx_1) = MerkleTreeWithHistory::insert_two_leaves(
            env,
            Self::get_curve(env)?,
            proof.output_commitment0.clone(),
            proof.output_commitment1.clone(),
        )?;

        // 10. Process token transfers
        let token_client = TokenClient::new(env, &token);
        let this = env.current_contract_address();

        if let Some(amount) = deposit_amount {
            token_client.transfer(sender, &this, &amount);
        } else if let Some(amount) = withdrawal_amount {
            token_client.transfer(&this, &ext_data.recipient, &amount);
        }

        // 11. Emit events
        //
        // Nullifier events. `input_gvk_ciphertexts` is either empty
        // (view-only) or exactly as long as `input_nullifiers` (traceable) —
        // already enforced by `verify_proof`'s ciphertext-count check above —
        // so a non-empty vec means every nullifier has a matching ciphertext
        // at the same index.
        let has_input_ciphertexts = !proof.input_gvk_ciphertexts.is_empty();
        for i in 0..proof.input_nullifiers.len() {
            let n = proof
                .input_nullifiers
                .get(i)
                .expect("index within input_nullifiers bounds");
            let gvk_ciphertext = if has_input_ciphertexts {
                Some(proof.input_gvk_ciphertexts.get(i).expect(
                    "input_gvk_ciphertexts length already validated equal to input_nullifiers",
                ))
            } else {
                None
            };
            publish_event!(
                env,
                NewNullifierEvent {
                    nullifier: n,
                    gvk_ciphertext,
                }
            );
        }

        // Commitment events, each carrying its GVK ciphertext
        // (always present: both view-only and traceable modes encrypt every
        // output note).
        publish_event!(
            env,
            NewCommitmentEvent {
                commitment: proof.output_commitment0,
                index: idx_0,
                encrypted_output: ext_data.encrypted_output0.clone(),
                gvk_ciphertext: proof
                    .output_gvk_ciphertexts
                    .get(0)
                    .expect("output_gvk_ciphertexts length already validated to be 2"),
            }
        );

        publish_event!(
            env,
            NewCommitmentEvent {
                commitment: proof.output_commitment1,
                index: idx_1,
                encrypted_output: ext_data.encrypted_output1.clone(),
                gvk_ciphertext: proof
                    .output_gvk_ciphertexts
                    .get(1)
                    .expect("output_gvk_ciphertexts length already validated to be 2"),
            }
        );

        Ok(())
    }
}
