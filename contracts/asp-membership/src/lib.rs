//! ASP Membership Contract
//!
//! This contract implements a Merkle tree-based membership system using
//! Poseidon2 hash function for Association Set Provider (ASP) membership
//! tracking. The contract maintains a Merkle tree where each leaf represents a
//! member, and the root serves as a commitment to the entire membership set.
#![no_std]
use contract_types::Curve;
use soroban_sdk::{
    Address, Env, U256, Vec, contract, contracterror, contractevent, contractimpl, contracttype,
};
use soroban_utils::{
    AdminError, extend_instance, extend_persistent, poseidon2_compress, zero_hash,
};

/// Number of roots kept in history for proof verification
const ROOT_HISTORY_SIZE: u32 = 90;

/// The tree state an insertion mutates, kept in one persistent entry.
///
/// The entry's size is fixed at construction: `roots` holds
/// `ROOT_HISTORY_SIZE` slots from the first ledger on.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct TreeState {
    /// Left-sibling hashes along the insertion path, element `i` holding the
    /// hash at level `i`
    filled_subtrees: Vec<U256>,
    /// Root history ring, `ROOT_HISTORY_SIZE` slots from construction onward
    roots: Vec<U256>,
}

/// Returns the root history slot that holds the root produced by the insertion
/// that set the leaf counter to `next_index`.
fn root_index_for(next_index: u64) -> Result<u32, Error> {
    let slot = next_index
        .checked_rem(u64::from(ROOT_HISTORY_SIZE))
        .ok_or(Error::Overflow)?;
    u32::try_from(slot).map_err(|_| Error::Overflow)
}

/// Storage keys for contract data
///
/// [`DataKey::Curve`], [`DataKey::Levels`] and [`DataKey::Root`] are instance
/// keys.
/// [`DataKey::Admin`], [`DataKey::PendingAdmin`], [`DataKey::NextIndex`], and
/// [`DataKey::State`] are persistent keys. Every key has a fixed name and a
/// fixed value size.
#[contracttype]
#[derive(Clone, Debug)]
enum DataKey {
    /// Administrator address with permissions to modify the tree
    Admin,
    /// Proposed next administrator, present only during a transfer
    PendingAdmin,
    /// Curve the tree hashes over
    Curve,
    /// Number of levels in the Merkle tree
    Levels,
    /// Next available index for leaf insertion, kept outside [`TreeState`]
    /// for off-chain readers
    NextIndex,
    /// Current Merkle root, mirroring the newest slot of the root history
    /// for off-chain readers
    Root,
    /// The [`TreeState`] entry
    State,
}

/// Contract error types
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    /// Caller is not authorized to perform this operation
    NotAuthorized = 1,
    /// Merkle tree has reached maximum capacity
    MerkleTreeFull = 2,
    /// Wrong Number of levels specified
    WrongLevels = 3,
    /// The contract has not been yet initialized
    NotInitialized = 4,
    /// Arithmetic overflow occurred
    Overflow = 5,
    /// No admin transfer is pending
    NoPendingAdmin = 6,
}

impl From<AdminError> for Error {
    fn from(e: AdminError) -> Self {
        match e {
            AdminError::NotInitialized => Error::NotInitialized,
            AdminError::NoPendingAdmin => Error::NoPendingAdmin,
        }
    }
}

/// Event emitted when a new leaf is added to the Merkle tree
#[contractevent(topics = ["LeafAdded"])]
struct LeafAddedEvent {
    /// The leaf value that was inserted
    leaf: U256,
    /// Index position where the leaf was inserted
    index: u64,
    /// New Merkle root after insertion
    root: U256,
}

/// ASP Membership contract
#[contract]
pub struct ASPMembership;

#[contractimpl]
impl ASPMembership {
    /// Constructor: initialize the ASP Membership contract
    ///
    /// Creates a new Merkle tree with the specified number of levels and sets
    /// the admin address. The tree is initialized with zero hashes at each
    /// level.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `admin` - Address of the contract administrator
    /// * `curve` - Curve the tree hashes over
    /// * `levels` - Number of levels in the Merkle tree (must be in range
    ///   [1..32])
    ///
    /// # Returns
    /// Returns `Ok(())` on success
    ///
    /// # Errors
    ///
    /// Returns [`Error::WrongLevels`] if `levels` is zero or above 32, and
    /// [`Error::NotInitialized`] if the zero hash table has no entry for a
    /// level the tree needs.
    pub fn __constructor(env: Env, admin: Address, curve: Curve, levels: u32) -> Result<(), Error> {
        let store = env.storage().persistent();

        if levels == 0 || levels > 32 {
            return Err(Error::WrongLevels);
        }

        // Initialize admin and tree parameters
        store.set(&DataKey::Admin, &admin);
        let instance = env.storage().instance();
        instance.set(&DataKey::Curve, &curve);
        instance.set(&DataKey::Levels, &levels);
        store.set(&DataKey::NextIndex, &0u64);

        // The top level is the root itself and is never read back as a
        // sibling, so it is not written.
        let mut filled = Vec::new(&env);
        for lvl in 0..levels {
            filled.push_back(zero_hash(&env, curve, lvl).ok_or(Error::NotInitialized)?);
        }

        // Every slot starts at the empty root
        let empty_root = zero_hash(&env, curve, levels).ok_or(Error::NotInitialized)?;
        let mut roots = Vec::new(&env);
        for _ in 0..ROOT_HISTORY_SIZE {
            roots.push_back(empty_root.clone());
        }
        instance.set(&DataKey::Root, &empty_root);
        store.set(
            &DataKey::State,
            &TreeState {
                filled_subtrees: filled,
                roots,
            },
        );

        Ok(())
    }

    /// Proposes a new contract administrator.
    ///
    /// Replaces any earlier proposal. The current admin keeps every power until
    /// `new_admin` calls `accept_admin`.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `new_admin` - Address proposed as the next administrator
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
        soroban_utils::update_admin(&env, &DataKey::Admin, &DataKey::PendingAdmin, &new_admin)?
            .publish(&env);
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
    pub fn cancel_admin_transfer(env: Env) -> Result<(), Error> {
        soroban_utils::cancel_admin_transfer(&env, &DataKey::Admin, &DataKey::PendingAdmin)?
            .publish(&env);
        Ok(())
    }

    /// Installs the pending admin as the contract administrator.
    ///
    /// The previous admin loses every power over the tree.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoPendingAdmin`] if no transfer is pending, and
    /// [`Error::NotInitialized`] if no admin is stored.
    ///
    /// # Panics
    ///
    /// Panics if the pending admin does not authorize the call.
    pub fn accept_admin(env: Env) -> Result<(), Error> {
        soroban_utils::accept_admin(&env, &DataKey::Admin, &DataKey::PendingAdmin)?.publish(&env);
        Ok(())
    }

    /// Returns the contract administrator.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the contract has no admin address
    /// stored.
    pub fn get_admin(env: Env) -> Result<Address, Error> {
        soroban_utils::get_admin(&env, &DataKey::Admin).map_err(Error::from)
    }

    /// Returns the address proposed as the next administrator, or `None` when
    /// no transfer is pending.
    pub fn get_pending_admin(env: Env) -> Option<Address> {
        soroban_utils::get_pending_admin(&env, &DataKey::PendingAdmin)
    }

    /// Get the current Merkle root
    ///
    /// Returns the current root hash of the Merkle tree.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    ///
    /// # Returns
    /// The current Merkle root as U256
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the constructor has not run.
    pub fn get_root(env: Env) -> Result<U256, Error> {
        env.storage()
            .instance()
            .get(&DataKey::Root)
            .ok_or(Error::NotInitialized)
    }

    /// Check if a root is in the recent root history
    ///
    /// For any nonzero root, renews the contract and its tree by at most a day,
    /// since an allowlist pool calls this on every transaction.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `root` - The Merkle root to check
    ///
    /// # Returns
    /// `true` if the root is among the last `ROOT_HISTORY_SIZE` roots. The
    /// zero root is never known.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the constructor has not run.
    pub fn is_known_root(env: Env, root: U256) -> Result<bool, Error> {
        if root == U256::from_u32(&env, 0u32) {
            return Ok(false);
        }

        // The ring is read even for the current root, so a transaction
        // simulated before another insertion declares the same entries.
        let state: TreeState = env
            .storage()
            .persistent()
            .get(&DataKey::State)
            .ok_or(Error::NotInitialized)?;
        extend_instance(&env);
        extend_persistent(&env, &DataKey::State);
        Ok(state.roots.contains(&root))
    }

    /// Hash two U256 values using Poseidon2 compression
    ///
    /// Computes the Poseidon2 hash of two field elements in compression mode.
    /// This is the core hashing function used for Merkle tree operations.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `left` - Left input value
    /// * `right` - Right input value
    ///
    /// # Returns
    /// The Poseidon2 hash result as U256
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the constructor has not run.
    pub fn hash_pair(env: &Env, left: U256, right: U256) -> Result<U256, Error> {
        Ok(poseidon2_compress(env, Self::get_curve(env)?, left, right))
    }

    /// Returns the curve the tree hashes over.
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

    /// Insert a new leaf into the Merkle tree
    ///
    /// Adds a new member to the Merkle tree and updates the root. The leaf is
    /// inserted at the next available index and the tree is updated efficiently
    /// by only recomputing the hashes along the path to the root. The admin
    /// must authorize the call.
    ///
    /// # Arguments
    /// * `env` - The Soroban environment
    /// * `leaf` - The leaf value to insert (typically a commitment or hash)
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotInitialized`] if the contract is missing the admin
    /// address or any tree state the insertion reads,
    /// [`Error::MerkleTreeFull`] if the tree is at capacity, and
    /// [`Error::Overflow`] if the next leaf index would exceed `u64::MAX`.
    pub fn insert_leaf(env: Env, leaf: U256) -> Result<(), Error> {
        let store = env.storage().persistent();
        soroban_utils::get_admin(&env, &DataKey::Admin)?.require_auth();

        let instance = env.storage().instance();
        let levels: u32 = instance
            .get(&DataKey::Levels)
            .ok_or(Error::NotInitialized)?;
        let actual_index: u64 = store
            .get(&DataKey::NextIndex)
            .ok_or(Error::NotInitialized)?;
        let mut state: TreeState = store.get(&DataKey::State).ok_or(Error::NotInitialized)?;
        let mut current_index = actual_index;

        // Check if tree is full (capacity is 2^levels leaves)
        if current_index >= 1u64.checked_shl(levels).ok_or(Error::MerkleTreeFull)? {
            return Err(Error::MerkleTreeFull);
        }
        let curve = Self::get_curve(&env)?;
        let mut current_hash = leaf.clone();

        // Update tree by recomputing hashes along the path to root
        for lvl in 0..levels {
            let is_right = current_index & 1 == 1;
            if is_right {
                // Leaf is right child, get the stored left sibling
                let left = state
                    .filled_subtrees
                    .get(lvl)
                    .ok_or(Error::NotInitialized)?;
                current_hash = poseidon2_compress(&env, curve, left, current_hash);
            } else {
                // Leaf is left child, store it and pair with zero hash
                state.filled_subtrees.set(lvl, current_hash.clone());
                let zero_val = zero_hash(&env, curve, lvl).ok_or(Error::NotInitialized)?;
                current_hash = poseidon2_compress(&env, curve, current_hash, zero_val);
            }
            current_index >>= 1;
        }

        let next_index = actual_index.checked_add(1).ok_or(Error::Overflow)?;
        state
            .roots
            .set(root_index_for(next_index)?, current_hash.clone());
        store.set(&DataKey::State, &state);
        store.set(&DataKey::NextIndex, &next_index);
        instance.set(&DataKey::Root, &current_hash);

        // Emit event with leaf details
        LeafAddedEvent {
            leaf: leaf.clone(),
            index: actual_index,
            root: current_hash,
        }
        .publish(&env);

        Ok(())
    }
}

mod test;
