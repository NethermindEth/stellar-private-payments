use crate::{
    Error, ExtData, PoolContract, PoolContractClient, Proof, hash_ext_data,
    merkle_with_history::{Error as MerkleError, MerkleDataKey, MerkleTreeWithHistory, TreeState},
    policy,
    pool::DataKey,
};
use asp_membership::{ASPMembership, ASPMembershipClient};
use asp_non_membership::{ASPNonMembership, ASPNonMembershipClient};
use circom_groth16_verifier::{CircomGroth16Verifier, Groth16Proof};
use contract_types::Curve;
use pool_core::{
    events::{
        AspMembershipUpdated, AspNonMembershipUpdated, DepositPauseChanged, DepositPauseRepeated,
        FeesClaimed,
    },
    totals::{self, TotalsDataKey},
};
use soroban_sdk::{
    Address, Bytes, BytesN, ConstructorArgs, ContractExecutable, ContractExecutableRef, Env,
    Executable, I256, IntoVal, String, Symbol, U256, Val, Vec, contract, contracterror,
    contractimpl, contracttype,
    testutils::{Address as _, Ledger as _, MockAuth, MockAuthInvoke, storage::Persistent as _},
    token::{Client as TokenClient, StellarAssetClient},
    xdr::ToXdr,
};
use soroban_utils::{
    AdminTransferAccepted, AdminTransferCancelled, AdminTransferProposed, LIFETIME_LEDGERS,
    MAX_EXTENSION_LEDGERS,
    constants::scalar_modulus,
    utils::{AcceptingVerifier, MockToken},
};

/// Number of levels for the ASP Membership Merkle tree in tests
const ASP_MEMBERSHIP_LEVELS: u32 = 8;

// Helper to get 32 bytes
fn mk_bytesn32(env: &Env, fill: u8) -> BytesN<32> {
    BytesN::from_array(env, &[fill; 32])
}

fn mk_ext_data(env: &Env, recipient: Address, ext_amount: i32) -> ExtData {
    ExtData {
        recipient,
        ext_amount: I256::from_i32(env, ext_amount),
        encrypted_output0: Bytes::new(env),
        encrypted_output1: Bytes::new(env),
    }
}

/// Computes the hash `internal_transact` checks the proof against, by calling
/// the real `hash_ext_data` inside `pool`'s contract frame rather than
/// reimplementing the encoding.
fn compute_ext_hash(env: &Env, pool: &Address, token: &Address, ext: &ExtData) -> BytesN<32> {
    env.as_contract(pool, || hash_ext_data(env, Curve::Bn254, ext, token))
}

fn register_mock_token(env: &Env) -> Address {
    env.register(MockToken, ())
}

/// A real asset contract with `holder` funded. `MockToken` reports zero for
/// everyone and moves nothing, so a balance assertion against it would pass
/// whatever the pool did.
fn register_funded_token(env: &Env, holder: &Address, amount: i128) -> Address {
    let token = env.register_stellar_asset_contract_v2(Address::generate(env));
    let address = token.address();
    StellarAssetClient::new(env, &address).mint(holder, &amount);
    address
}

/// Create a mock Groth16 proof for testing
///
/// This creates a dummy proof with valid curve points.
/// The actual proof validity is not checked in unit tests for now
fn mk_mock_groth16_proof(env: &Env) -> Groth16Proof {
    // G1 generator point
    let g1_bytes = {
        let mut bytes = [0u8; 64];
        bytes[31] = 1; // x = 1 (big-endian)
        bytes[63] = 2; // y = 2 (big-endian)
        bytes
    };

    // G2 generator point
    let g2_bytes = {
        let mut bytes = [0u8; 128];
        // Set some non-zero values for a valid-looking G2 point
        bytes[31] = 1;
        bytes[63] = 1;
        bytes[95] = 1;
        bytes[127] = 1;
        bytes
    };

    Groth16Proof {
        a: Bytes::from_array(env, &g1_bytes),
        b: Bytes::from_array(env, &g2_bytes),
        c: Bytes::from_array(env, &g1_bytes),
    }
}

/// Helper struct to hold all test setup
struct TestSetup {
    admin: Address,
    token: Address,
    verifier: Address,
    asp_membership_address: Address,
    asp_non_membership_address: Address,
    asp_membership_client: ASPMembershipClient<'static>,
    asp_non_membership_client: ASPNonMembershipClient<'static>,
}

/// Creates and deploys all contracts needed for testing
fn setup_test_contracts(env: &Env) -> TestSetup {
    let admin = Address::generate(env);

    // Register ASP Membership contract
    let asp_membership_address = env.register(
        ASPMembership,
        (admin.clone(), Curve::Bn254, ASP_MEMBERSHIP_LEVELS),
    );
    let asp_membership_client = ASPMembershipClient::new(env, &asp_membership_address);

    // Register ASP Non-Membership contract
    let asp_non_membership_address = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let asp_non_membership_client = ASPNonMembershipClient::new(env, &asp_non_membership_address);

    // Register CircomGroth16Verifier contract
    let verifier_address = env.register(CircomGroth16Verifier, ());

    TestSetup {
        admin,
        token: register_mock_token(env),
        verifier: verifier_address,
        asp_membership_address,
        asp_non_membership_address,
        asp_membership_client,
        asp_non_membership_client,
    }
}

/// Same admin, verifier and ASP contracts as `base`, but a different token.
fn setup_with_token(env: &Env, base: &TestSetup, token: Address) -> TestSetup {
    TestSetup {
        admin: base.admin.clone(),
        token,
        verifier: base.verifier.clone(),
        asp_membership_address: base.asp_membership_address.clone(),
        asp_non_membership_address: base.asp_non_membership_address.clone(),
        asp_membership_client: ASPMembershipClient::new(env, &base.asp_membership_address),
        asp_non_membership_client: ASPNonMembershipClient::new(
            env,
            &base.asp_non_membership_address,
        ),
    }
}

const KDF_DOMAIN: &str = "tests";

/// Returns the hash of the Wasm `contract` runs.
fn wasm_hash(contract: &Address) -> BytesN<32> {
    match contract.executable() {
        Some(Executable::Wasm(hash)) => hash,
        other => panic!("expected a Wasm contract, found {other:?}"),
    }
}

/// Deploys a contract running `contract`'s code; a natively registered contract
/// fails the pool's code check. Mock auths first: the deployer authorizes the
/// deploy.
fn deploy_same_code(env: &Env, contract: &Address, args: impl ConstructorArgs) -> Address {
    env.deployer()
        .with_address(Address::generate(env), [0u8; 32])
        .deploy_contract(ContractExecutable::Wasm(wasm_hash(contract)), args)
}

fn register_pool(
    env: &Env,
    setup: &TestSetup,
    maximum_deposit_amount: U256,
    levels: u32,
    policy_flags: u32,
) -> Address {
    register_pool_with(
        env,
        setup,
        0,
        0,
        maximum_deposit_amount,
        levels,
        policy_flags,
    )
}

/// Registers a pool charging `fee` with a minimum deposit of `minimum`,
/// configured as `mk_moving_transact_proof` expects.
fn register_pool_charging(env: &Env, setup: &TestSetup, fee: i128, minimum: i128) -> Address {
    register_pool_with(env, setup, fee, minimum, U256::from_u32(env, 1000), 3, 0)
}

fn register_pool_with(
    env: &Env,
    setup: &TestSetup,
    fee: i128,
    minimum_deposit_amount: i128,
    maximum_deposit_amount: U256,
    levels: u32,
    policy_flags: u32,
) -> Address {
    env.register(
        PoolContract,
        Vec::<Val>::from_array(
            env,
            [
                setup.admin.into_val(env),
                setup.token.into_val(env),
                Curve::Bn254.into_val(env),
                setup.verifier.into_val(env),
                setup.asp_membership_address.into_val(env),
                setup.asp_non_membership_address.into_val(env),
                wasm_hash(&setup.asp_membership_address).into_val(env),
                wasm_hash(&setup.asp_non_membership_address).into_val(env),
                fee.into_val(env),
                minimum_deposit_amount.into_val(env),
                maximum_deposit_amount.into_val(env),
                levels.into_val(env),
                policy_flags.into_val(env),
                String::from_str(env, KDF_DOMAIN).into_val(env),
            ],
        ),
    )
}

fn asp_roots(setup: &TestSetup) -> (U256, U256) {
    (
        setup.asp_membership_client.get_root(),
        setup.asp_non_membership_client.get_root(),
    )
}

/// Builds the two nullifiers a transaction proof carries from one seed. The
/// second is the seed with its top bit set. No test seed has that bit, so it
/// never equals another seed's first nullifier.
fn mk_nullifiers(env: &Env, seed: u32) -> Vec<U256> {
    soroban_sdk::vec![
        env,
        U256::from_u32(env, seed),
        U256::from_u32(env, seed | 0x8000_0000),
    ]
}

/// Baseline transact proof with valid pool root, ext hash, and public amount.
fn mk_transact_proof(
    env: &Env,
    pool: &PoolContractClient,
    token: &Address,
    asp_membership_root: U256,
    asp_non_membership_root: U256,
    nullifier: u32,
) -> (Proof, ExtData) {
    let root = pool.get_root();
    let ext = mk_ext_data(env, Address::generate(env), 0);
    let ext_hash = compute_ext_hash(env, &pool.address, token, &ext);
    let proof = Proof {
        proof: mk_mock_groth16_proof(env),
        root,
        input_nullifiers: mk_nullifiers(env, nullifier),
        output_commitment0: U256::from_u32(env, 0x01),
        output_commitment1: U256::from_u32(env, 0x02),
        public_amount: U256::from_u32(env, 0),
        ext_data_hash: ext_hash,
        asp_membership_root,
        asp_non_membership_root,
    };
    (proof, ext)
}

fn wrong_asp_root(env: &Env) -> U256 {
    U256::from_u32(env, 0xBAD0_BEEF)
}

#[derive(Clone, Copy, Debug)]
enum PolicyAspRootField {
    Membership,
    NonMembership,
}

fn assert_policy_transact_rejects_wrong_asp_root(
    flags: u32,
    wrong_field: PolicyAspRootField,
    nullifier: u32,
) {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, flags);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let sender = Address::generate(&env);

    let (member_root, non_member_root) = asp_roots(&setup);
    let wrong = wrong_asp_root(&env);
    let (asp_membership_root, asp_non_membership_root) = match wrong_field {
        PolicyAspRootField::Membership => (wrong, non_member_root),
        PolicyAspRootField::NonMembership => (member_root, wrong),
    };
    let (proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        asp_membership_root,
        asp_non_membership_root,
        nullifier,
    );

    assert!(
        matches!(
            pool.try_transact(&proof, &ext, &sender),
            Err(Ok(Error::InvalidProof))
        ),
        "expected InvalidProof for flags={} with wrong {wrong_field:?} root",
        flags
    );
}

/// Sends a non-canonical root in the ASP field `flags` ignores. The call
/// settles, where excluding only `NonCanonicalPublicInput` let any refusal
/// through. `AcceptingVerifier` skips the pairing check, which is not covered.
fn assert_policy_transact_skips_ignored_asp_root_validation(flags: u32, nullifier: u32) {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    setup.verifier = env.register(AcceptingVerifier, ());
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, flags);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let sender = Address::generate(&env);

    let (member_root, non_member_root) = asp_roots(&setup);
    let non_canonical = scalar_modulus(&env, Curve::Bn254);
    let (asp_membership_root, asp_non_membership_root) = match flags {
        0u32 => (non_canonical.clone(), non_canonical),
        policy::ALLOWLIST_BIT => (member_root, non_canonical),
        policy::BLOCKLIST_BIT => (non_canonical, non_member_root),
        flags if flags == policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT => {
            panic!("AB policy validates both ASP roots")
        }
        _ => panic!("unexpected policy flags in test"),
    };
    let (proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        asp_membership_root,
        asp_non_membership_root,
        nullifier,
    );

    assert!(
        matches!(pool.try_transact(&proof, &ext, &sender), Ok(Ok(()))),
        "expected ASP root field to be skipped for flags={}",
        flags
    );
}

/// Create a test environment that disables snapshot writing under Miri.
/// Miri's isolation mode blocks filesystem operations, which the Soroban SDK
/// uses for test snapshots.
fn test_env() -> Env {
    #[cfg(miri)]
    {
        use soroban_sdk::testutils::EnvTestConfig;
        Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        })
    }
    #[cfg(not(miri))]
    {
        Env::default()
    }
}

fn insert_pair(env: &Env, pool_id: &Address, left: u32, right: u32) {
    env.as_contract(pool_id, || {
        MerkleTreeWithHistory::insert_two_leaves(
            env,
            Curve::Bn254,
            U256::from_u32(env, left),
            U256::from_u32(env, right),
        )
        .unwrap_or_else(|err| panic!("expected leaf insertion to succeed: {err:?}"));
    });
}

fn tree_state(env: &Env, pool_id: &Address) -> TreeState {
    env.as_contract(pool_id, || {
        env.storage()
            .persistent()
            .get(&MerkleDataKey::State)
            .unwrap_or_else(|| panic!("expected the tree state to be stored"))
    })
}

/// Keys of every persistent entry in the environment, the footprint an
/// insertion may touch.
fn persistent_keys(env: &Env, pool_id: &Address) -> Vec<Val> {
    env.as_contract(pool_id, || env.storage().persistent().all().keys())
}

#[test]
fn pool_constructor_sets_state() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let max = U256::from_u32(&env, 100);
    let levels = 8u32;
    let pool_id = register_pool(
        &env,
        &setup,
        max.clone(),
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);

    let stored_admin: Address = env.as_contract(&pool_id, || {
        env.storage()
            .persistent()
            .get(&crate::pool::DataKey::Admin)
            .unwrap_or_else(|| panic!("expected admin to be stored"))
    });
    let stored_max: U256 = env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .get(&crate::pool::DataKey::MaximumDepositAmount)
            .unwrap_or_else(|| panic!("expected maximum deposit amount to be stored"))
    });
    let root_index = env.as_contract(&pool_id, || {
        MerkleTreeWithHistory::current_root_index(&env)
            .unwrap_or_else(|err| panic!("expected the tree to be initialized: {err:?}"))
    });

    assert_eq!(stored_admin, setup.admin);
    assert_eq!(stored_max, max);
    assert_eq!(root_index, 0);
    assert_eq!(pool.get_curve(), Curve::Bn254);
    let _root = pool.get_root();
}

/// The tree already exists, so the second init must answer
/// `AlreadyInitialized`. Asserting only an error passed on any other failure.
#[test]
#[cfg_attr(miri, ignore)]
fn merkle_init_only_once() {
    let env = test_env();
    // As MerkleTreeWithHistory is now a module
    // We need to register the contract first to access the env.storage of a
    // smart contract
    let setup = setup_test_contracts(&env);
    let max = U256::from_u32(&env, 100);
    let levels = 8u32;
    // First init should succeed
    let pool_id = register_pool(
        &env,
        &setup,
        max,
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );

    env.as_contract(&pool_id, || {
        let result = MerkleTreeWithHistory::init(&env, Curve::Bn254, levels);
        assert!(matches!(result, Err(MerkleError::AlreadyInitialized)));
    });
}

#[test]
fn the_depth_lives_in_the_instance() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let levels = 8u32;
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 100),
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );

    env.as_contract(&pool_id, || {
        assert_eq!(
            env.storage()
                .instance()
                .get::<_, u32>(&MerkleDataKey::Levels),
            Some(levels)
        );
        assert!(!env.storage().persistent().has(&MerkleDataKey::Levels));
    });
}

#[test]
fn the_filled_subtrees_are_one_entry() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let levels = 8u32;
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 100),
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );

    assert_eq!(
        tree_state(&env, &pool_id).filled_subtrees.len(),
        levels.saturating_sub(1)
    );
}

/// The pool keeps two persistent entries, the administrator and the tree, and
/// insertions rewrite the tree's entry and create no other, so the persistent
/// keys a transaction touches do not depend on how many leaves the tree holds.
///
/// The listing covers every contract in the environment, so the contracts the
/// pool names store nothing persistent.
#[test]
fn the_tree_is_one_persistent_entry() {
    let env = test_env();
    // `FailingTree`, with its own hash passed for both trees, passes the code
    // and curve checks as either.
    let tree = env.register(FailingTree, ());
    let verifier = env.register(AcceptingVerifier, ());
    let pool_id = env.register(
        PoolContract,
        Vec::<Val>::from_array(
            &env,
            [
                Address::generate(&env).into_val(&env),
                Address::generate(&env).into_val(&env),
                Curve::Bn254.into_val(&env),
                verifier.into_val(&env),
                tree.into_val(&env),
                tree.into_val(&env),
                wasm_hash(&tree).into_val(&env),
                wasm_hash(&tree).into_val(&env),
                0i128.into_val(&env),
                0i128.into_val(&env),
                U256::from_u32(&env, 1000).into_val(&env),
                8u32.into_val(&env),
                (policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT).into_val(&env),
                String::from_str(&env, KDF_DOMAIN).into_val(&env),
            ],
        ),
    );
    let keys_after_init = persistent_keys(&env, &pool_id);
    let admin_key: Val = crate::pool::DataKey::Admin.into_val(&env);
    let state_key: Val = MerkleDataKey::State.into_val(&env);
    assert_eq!(keys_after_init.len(), 2);
    assert!(keys_after_init.contains(admin_key));
    assert!(keys_after_init.contains(state_key));

    for pair in 0..3u32 {
        let left = pair.saturating_mul(2);
        insert_pair(&env, &pool_id, left, left.saturating_add(1));
    }

    assert_eq!(persistent_keys(&env, &pool_id), keys_after_init);
}

/// The entry's size is part of a transaction's declared footprint too, so it
/// is fixed at `init` rather than growing with the ring.
#[test]
#[cfg_attr(
    miri,
    ignore = "too slow under Miri: 91 Merkle insertions exceed the 6h job limit"
)]
fn the_tree_entry_size_is_fixed() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        8,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let entry_len = || tree_state(&env, &pool_id).to_xdr(&env).len();
    let len_after_init = entry_len();

    insert_pair(&env, &pool_id, 0, 1);
    let len_after_one_pair = entry_len();
    for pair in 1..=ROOT_HISTORY_SIZE {
        let left = pair.saturating_mul(2);
        insert_pair(&env, &pool_id, left, left.saturating_add(1));
    }

    assert_eq!(len_after_one_pair, len_after_init);
    assert_eq!(entry_len(), len_after_init);
}

/// Filling every ring slot with the empty root at `init` changes nothing
/// about when that root stops being known: the ninetieth insertion overwrites
/// slot zero, where the empty root lived before the slots were prefilled.
#[test]
#[cfg_attr(
    miri,
    ignore = "too slow under Miri: 90 Merkle insertions exceed the 6h job limit"
)]
fn the_empty_root_is_evicted_at_the_ninetieth_insertion() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        8,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    let empty_root = pool.get_root();
    assert!(pool.is_known_root(&empty_root));

    for pair in 0..ROOT_HISTORY_SIZE.saturating_sub(1) {
        let left = pair.saturating_mul(2);
        insert_pair(&env, &pool_id, left, left.saturating_add(1));
    }
    assert!(pool.is_known_root(&empty_root));

    insert_pair(&env, &pool_id, 178, 179);

    assert!(!pool.is_known_root(&empty_root));
}

#[test]
fn the_root_slot_follows_the_leaf_count() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        8,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);

    for pair in 0..3u32 {
        let left = pair.saturating_mul(2);
        insert_pair(&env, &pool_id, left, left.saturating_add(1));
    }
    let third_root = pool.get_root();

    let slot = env.as_contract(&pool_id, || {
        MerkleTreeWithHistory::current_root_index(&env)
            .unwrap_or_else(|err| panic!("expected the tree to be initialized: {err:?}"))
    });
    let slot_three = tree_state(&env, &pool_id)
        .roots
        .get(3)
        .unwrap_or_else(|| panic!("expected the third slot to hold a root"));

    assert_eq!(slot, 3);
    assert_eq!(slot_three, third_root);
}

#[test]
fn the_root_slot_wraps_after_ninety_inserts() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        8,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    let first_root = pool.get_root();

    insert_pair(&env, &pool_id, 0, 1);
    let slot_one_root = pool.get_root();
    for pair in 1..89u32 {
        let left = pair.saturating_mul(2);
        insert_pair(&env, &pool_id, left, left.saturating_add(1));
    }
    let slot_eighty_nine_root = pool.get_root();
    insert_pair(&env, &pool_id, 178, 179);

    let slot = env.as_contract(&pool_id, || {
        MerkleTreeWithHistory::current_root_index(&env)
            .unwrap_or_else(|err| panic!("expected the tree to be initialized: {err:?}"))
    });
    assert_eq!(slot, 0);
    assert!(!pool.is_known_root(&first_root));
    assert!(pool.is_known_root(&slot_one_root));
    assert!(pool.is_known_root(&slot_eighty_nine_root));
}

#[test]
fn is_known_root_finds_the_previous_root_after_one_insert() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        8,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    let previous = pool.get_root();

    insert_pair(&env, &pool_id, 1, 2);

    assert!(pool.is_known_root(&previous));
}

#[test]
fn the_configuration_lives_in_the_instance() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );

    env.as_contract(&pool_id, || {
        let instance = env.storage().instance();
        let persistent = env.storage().persistent();
        for key in [
            DataKey::Token,
            DataKey::Verifier,
            DataKey::Fee,
            DataKey::MinimumDepositAmount,
            DataKey::MaximumDepositAmount,
            DataKey::ASPMembership,
            DataKey::ASPNonMembership,
            DataKey::ASPMembershipWasmHash,
            DataKey::ASPNonMembershipWasmHash,
            DataKey::PolicyFlags,
            DataKey::DepositsPaused,
        ] {
            assert!(instance.has(&key), "{key:?} should live in the instance");
            assert!(
                !persistent.has(&key),
                "{key:?} should not have a persistent entry"
            );
        }
    });
}

#[test]
fn update_asp_membership_rewrites_the_instance_key() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    let new_asp_membership = deploy_same_code(
        &env,
        &setup.asp_membership_address,
        (setup.admin.clone(), Curve::Bn254, ASP_MEMBERSHIP_LEVELS),
    );
    pool.update_asp_membership(&new_asp_membership);

    let stored: Address = env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .get(&DataKey::ASPMembership)
            .unwrap_or_else(|| panic!("expected the membership address to be stored"))
    });
    assert_eq!(stored, new_asp_membership);
}

#[test]
fn update_asp_non_membership_rewrites_the_instance_key() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    let new_asp_non_membership = deploy_same_code(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), Curve::Bn254),
    );
    pool.update_asp_non_membership(&new_asp_non_membership);

    let stored: Address = env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .get(&DataKey::ASPNonMembership)
            .unwrap_or_else(|| panic!("expected the non-membership address to be stored"))
    });
    assert_eq!(stored, new_asp_non_membership);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #21)")]
fn constructor_refuses_an_allowlist_of_another_code() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    env.register(
        PoolContract,
        Vec::<Val>::from_array(
            &env,
            [
                setup.admin.into_val(&env),
                setup.token.into_val(&env),
                Curve::Bn254.into_val(&env),
                setup.verifier.into_val(&env),
                setup.asp_membership_address.into_val(&env),
                setup.asp_non_membership_address.into_val(&env),
                mk_bytesn32(&env, 7).into_val(&env),
                wasm_hash(&setup.asp_non_membership_address).into_val(&env),
                0i128.into_val(&env),
                0i128.into_val(&env),
                U256::from_u32(&env, 1000).into_val(&env),
                3u32.into_val(&env),
                0u32.into_val(&env),
                String::from_str(&env, KDF_DOMAIN).into_val(&env),
            ],
        ),
    );
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #21)")]
fn constructor_refuses_a_blocklist_of_another_code() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    env.register(
        PoolContract,
        Vec::<Val>::from_array(
            &env,
            [
                setup.admin.into_val(&env),
                setup.token.into_val(&env),
                Curve::Bn254.into_val(&env),
                setup.verifier.into_val(&env),
                setup.asp_membership_address.into_val(&env),
                setup.asp_non_membership_address.into_val(&env),
                wasm_hash(&setup.asp_membership_address).into_val(&env),
                mk_bytesn32(&env, 7).into_val(&env),
                0i128.into_val(&env),
                0i128.into_val(&env),
                U256::from_u32(&env, 1000).into_val(&env),
                3u32.into_val(&env),
                0u32.into_val(&env),
                String::from_str(&env, KDF_DOMAIN).into_val(&env),
            ],
        ),
    );
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #26)")]
fn constructor_refuses_a_verifier_without_a_curve() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    setup.verifier = env.register(MockToken, ());
    register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #26)")]
fn constructor_refuses_an_allowlist_without_a_curve() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    // Passed with its own hash, `MockToken` passes the code check.
    setup.asp_membership_address = env.register(MockToken, ());
    register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #26)")]
fn constructor_refuses_a_blocklist_without_a_curve() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    setup.asp_non_membership_address = env.register(MockToken, ());
    register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #6)")]
fn constructor_refuses_a_negative_fee() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    // The sum is positive and within the cap, so only the sign can refuse it.
    register_pool_charging(&env, &setup, -5, 10);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #6)")]
fn constructor_refuses_a_negative_minimum_deposit() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    // The sum is positive and within the cap, so only the sign can refuse it.
    register_pool_charging(&env, &setup, 10, -5);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #6)")]
fn constructor_refuses_a_fee_and_minimum_above_the_maximum() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    register_pool_charging(&env, &setup, 600, 500);
}

#[test]
fn constructor_accepts_a_fee_and_minimum_equal_to_the_maximum() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    register_pool_charging(&env, &setup, 500, 500);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #6)")]
fn constructor_refuses_a_fee_and_minimum_that_overflow() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    // The cap is past `i128::MAX`, so only the overflow can refuse the sum.
    let maximum = U256::from_parts(&env, 0x100, 0, 0, 0);
    register_pool_with(&env, &setup, i128::MAX, 1, maximum, 3, 0);
}

#[test]
fn constructor_stores_the_fee_and_the_minimum() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_charging(&env, &setup, 5, 10);

    assert_eq!(PoolContractClient::new(&env, &pool_id).get_fee(), 5);
    env.as_contract(&pool_id, || {
        let instance = env.storage().instance();
        assert_eq!(
            instance.get::<_, i128>(&DataKey::MinimumDepositAmount),
            Some(10)
        );
    });
}

/// The cross-check compares in `U256`, so a cap past `u128::MAX` constructs.
#[test]
fn constructor_accepts_a_maximum_above_u128() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let maximum = U256::from_parts(&env, 0x100, 0, 0, 0);

    register_pool_with(&env, &setup, 5, 10, maximum, 3, 0);
}

#[test]
fn update_asp_membership_refuses_a_tree_of_another_code() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let asset = env
        .register_stellar_asset_contract_v2(Address::generate(&env))
        .address();

    assert_eq!(
        pool.try_update_asp_membership(&asset),
        Err(Ok(Error::TreeCodeMismatch))
    );
    let stored: Address = env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .get(&DataKey::ASPMembership)
            .unwrap_or_else(|| panic!("expected the membership address to be stored"))
    });
    assert_eq!(stored, setup.asp_membership_address);
}

#[test]
fn update_asp_non_membership_refuses_a_tree_of_another_code() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let asset = env
        .register_stellar_asset_contract_v2(Address::generate(&env))
        .address();

    assert_eq!(
        pool.try_update_asp_non_membership(&asset),
        Err(Ok(Error::TreeCodeMismatch))
    );
    let stored: Address = env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .get(&DataKey::ASPNonMembership)
            .unwrap_or_else(|| panic!("expected the non-membership address to be stored"))
    });
    assert_eq!(stored, setup.asp_non_membership_address);
}

#[test]
fn update_asp_membership_publishes_the_old_and_new_tree() {
    use soroban_sdk::{events::Event, testutils::Events};
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let new_tree = deploy_same_code(
        &env,
        &setup.asp_membership_address,
        (setup.admin.clone(), Curve::Bn254, ASP_MEMBERSHIP_LEVELS),
    );

    pool.update_asp_membership(&new_tree);

    assert_eq!(
        env.events().all().events(),
        [AspMembershipUpdated {
            old_tree: setup.asp_membership_address,
            new_tree,
        }
        .to_xdr(&env, &pool_id)]
    );
}

#[test]
fn update_asp_non_membership_publishes_the_old_and_new_tree() {
    use soroban_sdk::{events::Event, testutils::Events};
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let new_tree = deploy_same_code(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), Curve::Bn254),
    );

    pool.update_asp_non_membership(&new_tree);

    assert_eq!(
        env.events().all().events(),
        [AspNonMembershipUpdated {
            old_tree: setup.asp_non_membership_address,
            new_tree,
        }
        .to_xdr(&env, &pool_id)]
    );
}

/// Corrupts only the stored blocklist hash, so only the blocklist re-point may
/// refuse.
#[test]
fn update_asp_membership_checks_only_the_membership_hash() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .set(&DataKey::ASPNonMembershipWasmHash, &mk_bytesn32(&env, 7));
    });
    env.mock_all_auths();
    let allowlist = deploy_same_code(
        &env,
        &setup.asp_membership_address,
        (setup.admin.clone(), Curve::Bn254, ASP_MEMBERSHIP_LEVELS),
    );
    let blocklist = deploy_same_code(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), Curve::Bn254),
    );

    assert_eq!(pool.try_update_asp_membership(&allowlist), Ok(Ok(())));
    assert_eq!(
        pool.try_update_asp_non_membership(&blocklist),
        Err(Ok(Error::TreeCodeMismatch))
    );
}

/// Corrupts only the stored allowlist hash, so only the allowlist re-point may
/// refuse.
#[test]
fn update_asp_non_membership_checks_only_the_non_membership_hash() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .set(&DataKey::ASPMembershipWasmHash, &mk_bytesn32(&env, 7));
    });
    env.mock_all_auths();
    let allowlist = deploy_same_code(
        &env,
        &setup.asp_membership_address,
        (setup.admin.clone(), Curve::Bn254, ASP_MEMBERSHIP_LEVELS),
    );
    let blocklist = deploy_same_code(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), Curve::Bn254),
    );

    assert_eq!(pool.try_update_asp_non_membership(&blocklist), Ok(Ok(())));
    assert_eq!(
        pool.try_update_asp_membership(&allowlist),
        Err(Ok(Error::TreeCodeMismatch))
    );
}

/// Writes two distinct hashes, so the order is visible whichever hashes the
/// test host gives the trees.
#[test]
fn get_asp_wasm_hashes_returns_the_membership_hash_first() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    env.as_contract(&pool_id, || {
        let instance = env.storage().instance();
        instance.set(&DataKey::ASPMembershipWasmHash, &mk_bytesn32(&env, 1));
        instance.set(&DataKey::ASPNonMembershipWasmHash, &mk_bytesn32(&env, 2));
    });

    assert_eq!(
        PoolContractClient::new(&env, &pool_id).get_asp_wasm_hashes(),
        (mk_bytesn32(&env, 1), mk_bytesn32(&env, 2))
    );
}

#[test]
fn merkle_insert_updates_root_and_index() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let max = U256::from_u32(&env, 100);
    let levels = 8u32;
    let pool_id = register_pool(
        &env,
        &setup,
        max,
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );

    env.as_contract(&pool_id, || {
        let leaf1 = U256::from_u32(&env, 0x01);
        let leaf2 = U256::from_u32(&env, 0x02);

        let (idx_0, idx_1) =
            MerkleTreeWithHistory::insert_two_leaves(&env, Curve::Bn254, leaf1, leaf2)
                .unwrap_or_else(|err| panic!("expected leaf insertion to succeed: {err:?}"));
        assert_eq!(idx_0, 0);
        assert_eq!(idx_1, 1);

        // last root must be known
        let root = MerkleTreeWithHistory::get_last_root(&env)
            .unwrap_or_else(|err| panic!("expected last root to exist: {err:?}"));
        assert!(
            MerkleTreeWithHistory::is_known_root(&env, &root)
                .unwrap_or_else(|err| panic!("expected root lookup to succeed: {err:?}"))
        );
    });

    assert_eq!(tree_state(&env, &pool_id).next_index, 2);
}

#[test]
fn pool_is_known_root_returns_true_for_latest_root() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        8,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);

    let latest_root = pool.get_root();

    assert!(pool.is_known_root(&latest_root));
}

#[test]
fn pool_is_known_root_returns_true_for_recent_historical_root() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        8,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);

    env.as_contract(&pool_id, || {
        MerkleTreeWithHistory::insert_two_leaves(
            &env,
            Curve::Bn254,
            U256::from_u32(&env, 1),
            U256::from_u32(&env, 2),
        )
        .unwrap_or_else(|err| panic!("expected first insertion to succeed: {err:?}"));
    });
    let historical_root = pool.get_root();
    env.as_contract(&pool_id, || {
        MerkleTreeWithHistory::insert_two_leaves(
            &env,
            Curve::Bn254,
            U256::from_u32(&env, 3),
            U256::from_u32(&env, 4),
        )
        .unwrap_or_else(|err| panic!("expected second insertion to succeed: {err:?}"));
    });

    assert!(pool.is_known_root(&historical_root));
}

#[test]
fn pool_is_known_root_returns_false_for_zero_root() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        8,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    let zero_root = U256::from_u32(&env, 0);

    assert!(!pool.is_known_root(&zero_root));
}

#[cfg_attr(
    miri,
    ignore = "too slow under Miri: 90 Merkle insertions exceed the 6h job limit"
)]
#[test]
fn pool_is_known_root_returns_false_for_evicted_root() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        8,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);

    env.as_contract(&pool_id, || {
        MerkleTreeWithHistory::insert_two_leaves(
            &env,
            Curve::Bn254,
            U256::from_u32(&env, 1),
            U256::from_u32(&env, 2),
        )
        .unwrap_or_else(|err| panic!("expected first insertion to succeed: {err:?}"));
    });
    let evicted_root = pool.get_root();

    for i in 0..90u32 {
        let left = i
            .checked_mul(2)
            .and_then(|value| value.checked_add(3))
            .unwrap_or_else(|| panic!("left leaf value overflow"));
        let right = left
            .checked_add(1)
            .unwrap_or_else(|| panic!("right leaf value overflow"));
        env.as_contract(&pool_id, || {
            MerkleTreeWithHistory::insert_two_leaves(
                &env,
                Curve::Bn254,
                U256::from_u32(&env, left),
                U256::from_u32(&env, right),
            )
            .unwrap_or_else(|err| {
                panic!("expected history rotation insertion to succeed: {err:?}")
            });
        });
    }

    assert!(!pool.is_known_root(&evicted_root));
}

/// A depth-1 tree takes one pair. Asserting only an error would also pass on
/// `NextIndexNotEven` or `NotInitialized`, so the test pins `MerkleTreeFull`.
#[test]
fn merkle_insert_fails_when_full() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let max = U256::from_u32(&env, 100);
    let levels = 1u32;
    let pool_id = register_pool(
        &env,
        &setup,
        max,
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );

    env.as_contract(&pool_id, || {
        let leaf1 = U256::from_u32(&env, 0x0A);
        let leaf2 = U256::from_u32(&env, 0x0B);

        // First insert should succeed
        let result1 = MerkleTreeWithHistory::insert_two_leaves(
            &env,
            Curve::Bn254,
            leaf1.clone(),
            leaf2.clone(),
        );
        assert!(result1.is_ok());

        // Second insert should fail with MerkleTreeFull error
        let result2 = MerkleTreeWithHistory::insert_two_leaves(&env, Curve::Bn254, leaf1, leaf2);
        assert!(matches!(result2, Err(MerkleError::MerkleTreeFull)));
    });
}

/// The tree already exists, so asserting only an error would pass on
/// `AlreadyInitialized` with the depth check removed.
#[test]
#[cfg_attr(miri, ignore)]
fn merkle_init_rejects_zero_levels() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let max = U256::from_u32(&env, 100);
    let levels = 8u32;
    let pool_id = register_pool(
        &env,
        &setup,
        max,
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let levels = 0u32;

    env.as_contract(&pool_id, || {
        let result = MerkleTreeWithHistory::init(&env, Curve::Bn254, levels);
        assert!(matches!(result, Err(MerkleError::WrongLevels)));
    });
}

/// A pool of 32 levels constructs, and 33 levels is refused before the
/// existing tree could answer `AlreadyInitialized`.
#[test]
fn merkle_init_bounds_the_depth_at_32() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 32, 0);

    env.as_contract(&pool_id, || {
        assert!(matches!(
            MerkleTreeWithHistory::init(&env, Curve::Bn254, 33),
            Err(MerkleError::WrongLevels)
        ));
    });
}

/// With the hash check removed the call still fails at the verifier, so the
/// test pins `WrongExtHash`, not just an error.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_rejects_bad_ext_hash() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let max = U256::from_u32(&env, 1000);
    let levels = 3u32;
    let pool_id = register_pool(
        &env,
        &setup,
        max,
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let root = pool.get_root();
    let ext = mk_ext_data(&env, Address::generate(&env), 0);

    // Get actual roots
    let asp_membership_root = setup.asp_membership_client.get_root();
    let asp_non_membership_root = setup.asp_non_membership_client.get_root();

    let proof = Proof {
        proof: mk_mock_groth16_proof(&env),
        root,
        input_nullifiers: mk_nullifiers(&env, 0xCC),
        output_commitment0: U256::from_u32(&env, 0x03),
        output_commitment1: U256::from_u32(&env, 0x04),
        public_amount: U256::from_u32(&env, 0),
        ext_data_hash: mk_bytesn32(&env, 0x99), // mismatched hash
        asp_membership_root,
        asp_non_membership_root,
    };

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::WrongExtHash))
    ));
}

/// With the public amount check removed the call still fails at the verifier,
/// so the test pins `WrongExtAmount`, not just an error.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_rejects_bad_public_amount() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let max = U256::from_u32(&env, 1000);
    let levels = 3u32;
    let pool_id = register_pool(
        &env,
        &setup,
        max,
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let root = pool.get_root();
    let ext = mk_ext_data(&env, Address::generate(&env), 0);
    let ext_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);

    // Get actual roots
    let asp_membership_root = setup.asp_membership_client.get_root();
    let asp_non_membership_root = setup.asp_non_membership_client.get_root();

    let proof = Proof {
        proof: mk_mock_groth16_proof(&env),
        root,
        input_nullifiers: mk_nullifiers(&env, 0xDD),
        output_commitment0: U256::from_u32(&env, 0x05),
        output_commitment1: U256::from_u32(&env, 0x06),
        public_amount: U256::from_u32(&env, 1), // should be 0 for ext_amount=0, fee=0
        ext_data_hash: ext_hash,
        asp_membership_root,
        asp_non_membership_root,
    };

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::WrongExtAmount))
    ));
}

/// A withdrawal of 5 must carry `r − 5`, not the 5 a deposit carries. An
/// absolute value taken where the sign matters would let this call reach the
/// verifier.
#[test]
fn transact_rejects_a_withdrawal_with_a_deposit_signed_public_amount() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let (mut proof, mut ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xA1,
    );
    ext.ext_amount = I256::from_i32(&env, -5);
    proof.ext_data_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);
    proof.public_amount = U256::from_u32(&env, 5);

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("a withdrawal with a deposit's public amount must be refused");
    assert_eq!(err, Ok(Error::WrongExtAmount));
}

/// Fee 0 and policy flags 0 leave `i256_to_i128_nonneg` the only refusal of
/// `i128::MIN` before verification; `-i128::MAX` reaches the verifier.
#[test]
fn transact_bounds_withdrawals_to_i128() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let r = scalar_modulus(&env, Curve::Bn254);
    let cases = [
        (
            I256::from_i128(&env, i128::MIN),
            r.sub(&U256::from_parts(&env, 0, 0, 0x8000_0000_0000_0000, 0)),
            Error::WrongExtAmount,
        ),
        (
            I256::from_i128(&env, -i128::MAX),
            r.sub(&U256::from_u128(&env, i128::MAX as u128)),
            Error::InvalidProof,
        ),
    ];

    for (ext_amount, public_amount, expected) in cases {
        let (mut proof, mut ext) = mk_transact_proof(
            &env,
            &pool,
            &setup.token,
            member_root.clone(),
            non_member_root.clone(),
            0xA2,
        );
        ext.ext_amount = ext_amount;
        proof.ext_data_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);
        proof.public_amount = public_amount;

        let err = pool
            .try_transact(&proof, &ext, &Address::generate(&env))
            .expect_err("a mock proof must never settle");
        assert_eq!(err, Ok(expected));
    }
}

/// The spent check keys on the raw value, so this is the only refusal of a
/// spent `n` resent as `n + r`.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_rejects_non_canonical_nullifier() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let maximum_deposit_amount = U256::from_u32(&env, 1000);
    let levels = 3u32;
    let pool_id = register_pool(
        &env,
        &setup,
        maximum_deposit_amount.clone(),
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let root = pool.get_root();
    let ext = mk_ext_data(&env, Address::generate(&env), 0);
    let ext_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);

    let asp_membership_root = setup.asp_membership_client.get_root();
    let asp_non_membership_root = setup.asp_non_membership_client.get_root();

    let proof = Proof {
        proof: mk_mock_groth16_proof(&env),
        root,
        input_nullifiers: {
            let mut v: Vec<U256> = Vec::new(&env);
            let non_canonical_nullifier = scalar_modulus(&env, Curve::Bn254);
            v.push_back(non_canonical_nullifier);
            v.push_back(U256::from_u32(&env, 0x07));
            v
        },
        output_commitment0: U256::from_u32(&env, 0x07),
        output_commitment1: U256::from_u32(&env, 0x08),
        public_amount: U256::from_u32(&env, 0),
        ext_data_hash: ext_hash,
        asp_membership_root,
        asp_non_membership_root,
    };

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::NonCanonicalPublicInput))
    ));
}

#[test]
#[cfg_attr(miri, ignore)]
fn transact_rejects_wrong_asp_root_when_flags_require() {
    let cases = [
        (policy::ALLOWLIST_BIT, PolicyAspRootField::Membership, 0xB1),
        (
            policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
            PolicyAspRootField::Membership,
            0xB2,
        ),
        (
            policy::BLOCKLIST_BIT,
            PolicyAspRootField::NonMembership,
            0xB3,
        ),
        (
            policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
            PolicyAspRootField::NonMembership,
            0xB4,
        ),
    ];

    for (flags, wrong_field, nullifier) in cases {
        assert_policy_transact_rejects_wrong_asp_root(flags, wrong_field, nullifier);
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn transact_accepts_a_previous_asp_membership_root() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    let (stale_root, non_member_root) = asp_roots(&setup);
    setup
        .asp_membership_client
        .insert_leaf(&U256::from_u32(&env, 1));
    assert_ne!(setup.asp_membership_client.get_root(), stale_root);

    let (mut proof, ext) =
        mk_transact_proof(&env, &pool, &setup.token, stale_root, non_member_root, 0xB8);
    // Checked after the ASP roots, so reaching it means the stale root passed.
    proof.output_commitment0 = scalar_modulus(&env, Curve::Bn254);

    assert!(matches!(
        pool.try_transact(&proof, &ext, &Address::generate(&env)),
        Err(Ok(Error::NonCanonicalPublicInput))
    ));
}

#[test]
#[cfg_attr(miri, ignore)]
fn transact_rejects_an_evicted_asp_membership_root() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    let (evicted_root, non_member_root) = asp_roots(&setup);
    for leaf in 1..=90u32 {
        setup
            .asp_membership_client
            .insert_leaf(&U256::from_u32(&env, leaf));
    }

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        evicted_root,
        non_member_root,
        0xB9,
    );
    proof.output_commitment0 = scalar_modulus(&env, Curve::Bn254);

    assert!(matches!(
        pool.try_transact(&proof, &ext, &Address::generate(&env)),
        Err(Ok(Error::InvalidProof))
    ));
}

/// The pool compares the blocklist root with the current one only, so a root
/// one insert old is refused. The output commitment `r` would stop a call that
/// passed that check with `NonCanonicalPublicInput`.
#[test]
fn transact_rejects_a_blocklist_root_one_insert_old() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    let (member_root, stale_root) = asp_roots(&setup);
    setup
        .asp_non_membership_client
        .insert_leaf(&U256::from_u32(&env, 1), &U256::from_u32(&env, 1));

    let (mut proof, ext) =
        mk_transact_proof(&env, &pool, &setup.token, member_root, stale_root, 0xBA);
    proof.output_commitment0 = scalar_modulus(&env, Curve::Bn254);

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("a stale blocklist root must be refused");
    assert_eq!(err, Ok(Error::InvalidProof));
}

const REFERENCE_TAG: &str = "tree";

/// Owns the executable reference a tree from `deploy_by_reference` runs.
#[contract]
struct ReferenceOwner;

#[contractimpl]
impl ReferenceOwner {
    pub fn point(env: Env, wasm_hash: BytesN<32>) {
        env.executable_refs()
            .set(&String::from_str(&env, REFERENCE_TAG), &wasm_hash);
    }

    /// Points the reference at `tampering`, has `tree` store `root` under
    /// that code, and points the reference back at `genuine`, in one
    /// invocation.
    pub fn swap_and_restore(
        env: Env,
        tree: Address,
        tampering: BytesN<32>,
        genuine: BytesN<32>,
        root: U256,
    ) {
        let tag = String::from_str(&env, REFERENCE_TAG);
        env.executable_refs().set(&tag, &tampering);
        env.invoke_contract::<()>(
            &tree,
            &Symbol::new(&env, "set_root"),
            soroban_sdk::vec![&env, root.into_val(&env)],
        );
        env.executable_refs().set(&tag, &genuine);
    }
}

/// The key `asp-non-membership` stores its root under, in instance storage.
#[contracttype]
enum BlocklistKey {
    Root,
}

/// Code a reference's owner swaps in to rewrite a blocklist's stored root.
#[contract]
struct TamperingTree;

#[contractimpl]
impl TamperingTree {
    pub fn set_root(env: Env, root: U256) {
        env.storage().instance().set(&BlocklistKey::Root, &root);
    }
}

/// Deploys a contract running `contract`'s code through an executable
/// reference, and returns it with the reference's owner. Mock auths first: the
/// deployer authorizes the deploy.
fn deploy_by_reference(
    env: &Env,
    contract: &Address,
    args: impl ConstructorArgs,
) -> (Address, Address) {
    let owner = env.register(ReferenceOwner, ());
    ReferenceOwnerClient::new(env, &owner).point(&wasm_hash(contract));
    let deployed = env
        .deployer()
        .with_address(Address::generate(env), [0u8; 32])
        .deploy_contract(
            ContractExecutable::ExternalRef(ContractExecutableRef {
                owner: owner.clone(),
                tag: String::from_str(env, REFERENCE_TAG),
            }),
            args,
        );
    (deployed, owner)
}

/// Builds a proof that passes the ASP checks of a pool reading empty trees.
/// Its output commitment is checked after them, so `NonCanonicalPublicInput`
/// means the trees passed.
fn mk_proof_stopping_after_the_asp_checks(
    env: &Env,
    setup: &TestSetup,
    pool: &PoolContractClient,
    nullifier: u32,
) -> (Proof, ExtData) {
    let (member_root, non_member_root) = asp_roots(setup);
    let (mut proof, ext) = mk_transact_proof(
        env,
        pool,
        &setup.token,
        member_root,
        non_member_root,
        nullifier,
    );
    proof.output_commitment0 = scalar_modulus(env, Curve::Bn254);
    (proof, ext)
}

/// The pool accepts an allowlist deployed as an executable reference while the
/// reference points at the tree code. Once the owner points the reference at
/// other code the pool stops calling the tree, and the admin can still replace
/// it.
#[test]
#[cfg_attr(miri, ignore)]
fn the_pool_refuses_an_allowlist_whose_code_changed() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let (allowlist, owner) = deploy_by_reference(
        &env,
        &setup.asp_membership_address,
        (setup.admin.clone(), Curve::Bn254, ASP_MEMBERSHIP_LEVELS),
    );
    pool.update_asp_membership(&allowlist);
    let (proof, ext) = mk_proof_stopping_after_the_asp_checks(&env, &setup, &pool, 0xBB);
    let sender = Address::generate(&env);
    assert_eq!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::NonCanonicalPublicInput))
    );

    ReferenceOwnerClient::new(&env, &owner).point(&wasm_hash(&setup.verifier));

    assert_eq!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::TreeCodeMismatch))
    );
    assert_eq!(
        pool.try_get_asp_membership_root(),
        Err(Ok(Error::TreeCodeMismatch))
    );

    pool.update_asp_membership(&setup.asp_membership_address);

    assert_eq!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::NonCanonicalPublicInput))
    );
}

/// As for the allowlist: the blocklist's reference owner changes its code
/// after the pool accepted it.
#[test]
#[cfg_attr(miri, ignore)]
fn the_pool_refuses_a_blocklist_whose_code_changed() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let (blocklist, owner) = deploy_by_reference(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), Curve::Bn254),
    );
    pool.update_asp_non_membership(&blocklist);
    let (proof, ext) = mk_proof_stopping_after_the_asp_checks(&env, &setup, &pool, 0xBC);
    let sender = Address::generate(&env);
    assert_eq!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::NonCanonicalPublicInput))
    );

    ReferenceOwnerClient::new(&env, &owner).point(&wasm_hash(&setup.verifier));

    assert_eq!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::TreeCodeMismatch))
    );
    assert_eq!(
        pool.try_get_asp_non_membership_root(),
        Err(Ok(Error::TreeCodeMismatch))
    );

    pool.update_asp_non_membership(&setup.asp_non_membership_address);

    assert_eq!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::NonCanonicalPublicInput))
    );
}

/// An allowlist-only pool never calls its blocklist, so the blocklist's code
/// doesn't stop a call.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_ignores_the_code_of_a_tree_the_policy_skips() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let (blocklist, owner) = deploy_by_reference(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), Curve::Bn254),
    );
    pool.update_asp_non_membership(&blocklist);
    ReferenceOwnerClient::new(&env, &owner).point(&wasm_hash(&setup.verifier));
    let (proof, ext) = mk_proof_stopping_after_the_asp_checks(&env, &setup, &pool, 0xBD);

    assert_eq!(
        pool.try_transact(&proof, &ext, &Address::generate(&env)),
        Err(Ok(Error::NonCanonicalPublicInput))
    );
}

/// The code check cannot see this, which is why a tree must never be an
/// executable reference: in one invocation the owner swaps the reference,
/// rewrites the blocklist's stored root under the swapped code, and restores
/// the reference. The pool then reads the forged root from the tree code.
#[test]
#[cfg_attr(miri, ignore)]
fn a_swap_and_restore_forges_a_root_the_pool_accepts() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let (blocklist, owner) = deploy_by_reference(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), Curve::Bn254),
    );
    pool.update_asp_non_membership(&blocklist);
    let forged = U256::from_u32(&env, 0xF0);
    let tampering = wasm_hash(&env.register(TamperingTree, ()));

    ReferenceOwnerClient::new(&env, &owner).swap_and_restore(
        &blocklist,
        &tampering,
        &wasm_hash(&setup.asp_non_membership_address),
        &forged,
    );

    assert_eq!(pool.get_asp_non_membership_root(), forged);
    let (member_root, _) = asp_roots(&setup);
    let (mut proof, ext) = mk_transact_proof(&env, &pool, &setup.token, member_root, forged, 0xBE);
    proof.output_commitment0 = scalar_modulus(&env, Curve::Bn254);
    assert_eq!(
        pool.try_transact(&proof, &ext, &Address::generate(&env)),
        Err(Ok(Error::NonCanonicalPublicInput))
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn transact_skips_asp_root_canonical_validation_when_flags_ignore_field() {
    let cases = [
        (0u32, 0xB5),
        (policy::ALLOWLIST_BIT, 0xB6),
        (policy::BLOCKLIST_BIT, 0xB7),
    ];

    for (flags, nullifier) in cases {
        assert_policy_transact_skips_ignored_asp_root_validation(flags, nullifier);
    }
}

#[test]
fn get_policy_flags_returns_registered_value() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let flag_sets = [
        0u32,
        policy::ALLOWLIST_BIT,
        policy::BLOCKLIST_BIT,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    ];

    for flags in flag_sets {
        let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, flags);
        let pool = PoolContractClient::new(&env, &pool_id);
        assert_eq!(pool.get_policy_flags(), flags);
    }
}

#[test]
fn get_kdf_domain_returns_registered_value() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0u32);
    let pool = PoolContractClient::new(&env, &pool_id);
    assert_eq!(pool.get_kdf_domain(), String::from_str(&env, KDF_DOMAIN));
}

#[test]
fn get_policy_flags_errors_when_unset() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0u32);
    let pool = PoolContractClient::new(&env, &pool_id);

    env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .remove(&crate::pool::DataKey::PolicyFlags);
    });

    assert!(matches!(
        pool.try_get_policy_flags(),
        Err(Ok(Error::NotInitialized))
    ));
}

#[test]
fn update_admin_errors_when_admin_unset() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0u32);
    let pool = PoolContractClient::new(&env, &pool_id);
    let new_admin = Address::generate(&env);

    env.as_contract(&pool_id, || {
        env.storage()
            .persistent()
            .remove(&crate::pool::DataKey::Admin);
    });

    assert!(matches!(
        pool.try_update_admin(&new_admin),
        Err(Ok(Error::NotInitialized))
    ));
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn update_admin_requires_admin() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0u32);
    let pool = PoolContractClient::new(&env, &pool_id);

    pool.update_admin(&Address::generate(&env));
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn update_asp_membership_requires_admin() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0u32);
    let pool = PoolContractClient::new(&env, &pool_id);

    pool.update_asp_membership(&Address::generate(&env));
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn update_asp_non_membership_requires_admin() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0u32);
    let pool = PoolContractClient::new(&env, &pool_id);

    pool.update_asp_non_membership(&Address::generate(&env));
}

#[test]
fn update_admin_records_a_pending_admin() {
    use soroban_sdk::{events::Event, testutils::Events};
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let new_admin = Address::generate(&env);
    env.mock_all_auths();

    pool.update_admin(&new_admin);

    assert_eq!(
        env.events().all().events(),
        [AdminTransferProposed {
            admin: setup.admin.clone(),
            pending_admin: new_admin.clone(),
        }
        .to_xdr(&env, &pool_id)]
    );
    assert_eq!(pool.get_admin(), setup.admin);
    assert_eq!(pool.get_pending_admin(), Some(new_admin));
}

#[test]
fn accept_admin_installs_the_pending_admin() {
    use soroban_sdk::{events::Event, testutils::Events};
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let new_admin = Address::generate(&env);
    env.mock_all_auths();
    pool.update_admin(&new_admin);

    pool.accept_admin();

    assert_eq!(
        env.events().all().events(),
        [AdminTransferAccepted {
            old_admin: setup.admin.clone(),
            new_admin: new_admin.clone(),
        }
        .to_xdr(&env, &pool_id)]
    );
    assert_eq!(pool.get_admin(), new_admin);
    assert_eq!(pool.get_pending_admin(), None);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn the_old_admin_loses_control_on_acceptance() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.update_admin(&Address::generate(&env));
    pool.accept_admin();

    let new_tree = Address::generate(&env);
    env.mock_auths(&[MockAuth {
        address: &setup.admin,
        invoke: &MockAuthInvoke {
            contract: &pool_id,
            fn_name: "update_asp_membership",
            args: (new_tree.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    pool.update_asp_membership(&new_tree);
}

#[test]
fn the_old_admin_keeps_control_until_acceptance() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let new_admin = Address::generate(&env);
    env.mock_all_auths();
    pool.update_admin(&new_admin);
    assert_eq!(pool.get_pending_admin(), Some(new_admin));

    env.mock_auths(&[MockAuth {
        address: &setup.admin,
        invoke: &MockAuthInvoke {
            contract: &pool_id,
            fn_name: "pause_deposits",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    pool.pause_deposits();

    assert!(pool.deposits_paused());
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn the_new_admin_has_no_control_before_acceptance() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let new_admin = Address::generate(&env);
    env.mock_all_auths();
    pool.update_admin(&new_admin);

    env.mock_auths(&[MockAuth {
        address: &new_admin,
        invoke: &MockAuthInvoke {
            contract: &pool_id,
            fn_name: "pause_deposits",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    pool.pause_deposits();
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn accept_admin_requires_the_pending_admin() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.update_admin(&Address::generate(&env));

    env.mock_auths(&[MockAuth {
        address: &setup.admin,
        invoke: &MockAuthInvoke {
            contract: &pool_id,
            fn_name: "accept_admin",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    pool.accept_admin();
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn a_replaced_proposal_cannot_be_accepted() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let replaced = Address::generate(&env);
    env.mock_all_auths();
    pool.update_admin(&replaced);
    pool.update_admin(&Address::generate(&env));

    env.mock_auths(&[MockAuth {
        address: &replaced,
        invoke: &MockAuthInvoke {
            contract: &pool_id,
            fn_name: "accept_admin",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    pool.accept_admin();
}

#[test]
fn cancel_admin_transfer_clears_the_pending_admin() {
    use soroban_sdk::{events::Event, testutils::Events};
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let new_admin = Address::generate(&env);
    env.mock_all_auths();
    pool.update_admin(&new_admin);

    pool.cancel_admin_transfer();

    assert_eq!(
        env.events().all().events(),
        [AdminTransferCancelled {
            admin: setup.admin.clone(),
            pending_admin: new_admin,
        }
        .to_xdr(&env, &pool_id)]
    );
    assert_eq!(pool.get_pending_admin(), None);
    assert_eq!(pool.try_accept_admin(), Err(Ok(Error::NoPendingAdmin)));
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn cancel_admin_transfer_requires_the_admin() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let new_admin = Address::generate(&env);
    env.mock_all_auths();
    pool.update_admin(&new_admin);

    env.mock_auths(&[MockAuth {
        address: &new_admin,
        invoke: &MockAuthInvoke {
            contract: &pool_id,
            fn_name: "cancel_admin_transfer",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    pool.cancel_admin_transfer();
}

#[test]
fn cancel_admin_transfer_without_a_pending_admin_is_refused() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    assert_eq!(
        pool.try_cancel_admin_transfer(),
        Err(Ok(Error::NoPendingAdmin))
    );
}

#[test]
fn accept_admin_without_a_pending_admin_is_refused() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    assert_eq!(pool.try_accept_admin(), Err(Ok(Error::NoPendingAdmin)));
}

#[test]
fn accepting_the_admin_leaves_deposits_paused() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.pause_deposits();

    pool.update_admin(&Address::generate(&env));
    pool.accept_admin();

    assert!(pool.deposits_paused());
}

#[test]
fn accept_admin_renews_the_admin_entry() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0u32);
    let pool = PoolContractClient::new(&env, &pool_id);

    let admin_ttl = || {
        env.as_contract(&pool_id, || {
            env.storage().persistent().get_ttl(&DataKey::Admin)
        })
    };
    let before = admin_ttl();

    env.mock_all_auths();
    pool.update_admin(&Address::generate(&env));
    assert_eq!(admin_ttl(), before);
    pool.accept_admin();

    assert_eq!(admin_ttl(), LIFETIME_LEDGERS);
}

/// A replacement proposal gets a full lifetime, not the remainder of the one it
/// replaces.
#[test]
fn update_admin_renews_the_pending_admin_entry() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0u32);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.update_admin(&Address::generate(&env));
    env.ledger()
        .set_sequence_number(env.ledger().sequence().saturating_add(1_000));

    pool.update_admin(&Address::generate(&env));

    let ttl = env.as_contract(&pool_id, || {
        env.storage().persistent().get_ttl(&DataKey::PendingAdmin)
    });
    assert_eq!(ttl, LIFETIME_LEDGERS);
}

#[test]
#[cfg_attr(miri, ignore)]
fn transact_errors_when_policy_flags_unset() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);

    env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .remove(&crate::pool::DataKey::PolicyFlags);
    });

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let (member_root, non_member_root) = asp_roots(&setup);
    let (proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xB8,
    );

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::NotInitialized))
    ));
}

#[test]
#[cfg_attr(miri, ignore)]
fn transact_rejects_non_canonical_output_commitment() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let maximum_deposit_amount = U256::from_u32(&env, 1000);
    let levels = 3u32;
    let pool_id = register_pool(
        &env,
        &setup,
        maximum_deposit_amount.clone(),
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let root = pool.get_root();
    let ext = mk_ext_data(&env, Address::generate(&env), 0);
    let ext_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);

    let asp_membership_root = setup.asp_membership_client.get_root();
    let asp_non_membership_root = setup.asp_non_membership_client.get_root();

    let proof = Proof {
        proof: mk_mock_groth16_proof(&env),
        root,
        input_nullifiers: mk_nullifiers(&env, 0xEE),
        output_commitment0: scalar_modulus(&env, Curve::Bn254),
        output_commitment1: U256::from_u32(&env, 0x08),
        public_amount: U256::from_u32(&env, 0),
        ext_data_hash: ext_hash,
        asp_membership_root,
        asp_non_membership_root,
    };

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::NonCanonicalPublicInput))
    ));
}

/// The modulus minus one is canonical, so the call reaches the verifier, where
/// excluding only `NonCanonicalPublicInput` passed on any refusal. Policy
/// flags 0 keep the ASP root checks from answering `InvalidProof` first.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_does_not_reject_boundary_canonical_public_input() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let maximum_deposit_amount = U256::from_u32(&env, 1000);
    let levels = 3u32;
    let pool_id = register_pool(&env, &setup, maximum_deposit_amount.clone(), levels, 0);
    let pool = PoolContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let root = pool.get_root();
    let ext = mk_ext_data(&env, Address::generate(&env), 0);
    let ext_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);

    let asp_membership_root = setup.asp_membership_client.get_root();
    let asp_non_membership_root = setup.asp_non_membership_client.get_root();
    let one = U256::from_u32(&env, 1);

    let proof = Proof {
        proof: mk_mock_groth16_proof(&env),
        root,
        input_nullifiers: {
            let mut v: Vec<U256> = Vec::new(&env);
            let canonical_boundary_nullifier = scalar_modulus(&env, Curve::Bn254).sub(&one);
            v.push_back(canonical_boundary_nullifier.sub(&one));
            v.push_back(canonical_boundary_nullifier);
            v
        },
        output_commitment0: scalar_modulus(&env, Curve::Bn254).sub(&one),
        output_commitment1: U256::from_u32(&env, 0x08),
        public_amount: U256::from_u32(&env, 0),
        ext_data_hash: ext_hash,
        asp_membership_root,
        asp_non_membership_root,
    };

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::InvalidProof))
    ));
}

#[test]
fn is_spent_false_for_unseen_nullifier() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    let nullifier = U256::from_u32(&env, 0xB1);

    assert!(!pool.is_spent(&nullifier));
}

#[test]
fn is_spent_true_after_nullifier_marked() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    let spent = U256::from_u32(&env, 0xA1);
    let other = U256::from_u32(&env, 0xA2);

    assert!(!pool.is_spent(&spent));
    assert!(!pool.is_spent(&other));

    // mark spent
    env.as_contract(&pool_id, || {
        env.storage()
            .persistent()
            .set(&crate::pool::DataKey::Nullifier(spent.clone()), &());
    });

    assert!(pool.is_spent(&spent));
    assert!(!pool.is_spent(&other));

    // indempotency check
    env.as_contract(&pool_id, || {
        env.storage()
            .persistent()
            .set(&crate::pool::DataKey::Nullifier(spent.clone()), &());
    });
    assert!(pool.is_spent(&spent));
}

#[test]
fn test_pool_events_exact_shapes() {
    use crate::pool::{NewCommitmentEvent, NewNullifierEvent};
    use soroban_sdk::{events::Event, testutils::Events};
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let contract_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let commitment = U256::from_u32(&env, 123);
    let nullifier = U256::from_u32(&env, 456);
    let encrypted_output = Bytes::from_array(&env, &[0u8; 120]);

    env.as_contract(&contract_id, || {
        let event1 = NewCommitmentEvent {
            commitment: commitment.clone(),
            index: 0,
            encrypted_output: encrypted_output.clone(),
        };
        event1.publish(&env);

        let event2 = NewNullifierEvent {
            nullifier: nullifier.clone(),
        };
        event2.publish(&env);
    });

    let events = env.events().all();
    assert_eq!(events.events().len(), 2);

    let expected_commitment = NewCommitmentEvent {
        commitment,
        index: 0,
        encrypted_output,
    }
    .to_xdr(&env, &contract_id);
    assert_eq!(events.events()[0], expected_commitment);

    let expected_nullifier = NewNullifierEvent { nullifier }.to_xdr(&env, &contract_id);
    assert_eq!(events.events()[1], expected_nullifier);
}

/// Marks a nullifier as spent directly in pool storage, mirroring what a
/// successful `transact` does after verifying the proof. Used to reach the
/// replay path without needing a real Groth16 proof for the first spend.
fn mark_nullifier_spent(env: &Env, pool_id: &Address, nullifier: &U256) {
    env.as_contract(pool_id, || {
        env.storage()
            .persistent()
            .set(&crate::pool::DataKey::Nullifier(nullifier.clone()), &());
    });
}

/// Replay: a nullifier that is already spent must be refused, and refused for
/// that reason rather than falling through to proof verification.
#[test]
fn transact_rejects_replay_of_spent_nullifier() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let nullifier = 0xC0FFEE;
    mark_nullifier_spent(&env, &pool_id, &U256::from_u32(&env, nullifier));

    let (proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        nullifier,
    );
    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("spent nullifier must be refused");
    assert_eq!(err, Ok(Error::AlreadySpentNullifier));
}

/// The spent nullifier comes second, so a check of the first element alone
/// would let the call reach the verifier.
#[test]
fn transact_rejects_a_batch_with_one_spent_nullifier() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let spent = U256::from_u32(&env, 0xC2);
    mark_nullifier_spent(&env, &pool_id, &spent);

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xC3,
    );
    proof.input_nullifiers.set(1, spent);

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("a batch holding a spent nullifier must be refused");
    assert_eq!(err, Ok(Error::AlreadySpentNullifier));
}

/// A deposit above the configured maximum is refused before any token moves,
/// so the check cannot be bypassed by an unfunded sender.
#[test]
fn transact_rejects_deposit_above_maximum() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let max = 1000u32;
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, max), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let (proof, _) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xD1,
    );
    // try_from rather than `as`: the boundary is the whole point of this test,
    // so a value that did not fit i32 must fail loudly instead of wrapping
    // into a negative deposit.
    let above_max = i32::try_from(max + 1).expect("max + 1 must fit i32");
    let over = mk_ext_data(&env, Address::generate(&env), above_max);

    let err = pool
        .try_transact(&proof, &over, &Address::generate(&env))
        .expect_err("deposit above the maximum must be refused");
    assert_eq!(err, Ok(Error::WrongExtAmount));
}

/// A deposit equal to the cap settles and moves the cap. Excluding only
/// `WrongExtAmount` would pass on any other refusal too. `AcceptingVerifier`
/// stands in for the pairing check, which this test does not cover.
#[test]
fn transact_accepts_deposit_at_maximum_bound() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();

    let sender = Address::generate(&env);
    setup.token = register_funded_token(&env, &sender, 10_000);
    setup.verifier = env.register(AcceptingVerifier, ());
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);

    let (mut proof, _) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xD2,
    );
    let at = mk_ext_data(&env, Address::generate(&env), 1000);
    proof.ext_data_hash = compute_ext_hash(&env, &pool_id, &setup.token, &at);
    proof.public_amount = U256::from_u32(&env, 1000);

    pool.transact(&proof, &at, &sender);
    assert_eq!(token.balance(&sender), 9_000);
    assert_eq!(token.balance(&pool_id), 1000);
}

/// The 2^200 cap and the matching public amount pass 2^127, so only the
/// `i128` conversion before the transfer refuses it.
#[test]
fn transact_rejects_a_deposit_past_i128_under_a_larger_cap() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_parts(&env, 0x100, 0, 0, 0), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let (mut proof, mut ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xD3,
    );
    ext.ext_amount = I256::from_parts(&env, 0, 0, 0x8000_0000_0000_0000, 0);
    proof.ext_data_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);
    proof.public_amount = U256::from_parts(&env, 0, 0, 0x8000_0000_0000_0000, 0);

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("a deposit past i128 must be refused");
    assert_eq!(err, Ok(Error::WrongExtAmount));
}

/// An all-zero proof must be refused with a clean error rather than panicking.
///
/// The caller sees `InvalidProof`, the pool's own error, rather than whichever
/// `Groth16Error` the verifier happened to raise.
#[test]
fn transact_rejects_zeroed_proof() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
    );
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xE1,
    );
    proof.proof = Groth16Proof {
        a: Bytes::from_array(&env, &[0u8; 64]),
        b: Bytes::from_array(&env, &[0u8; 128]),
        c: Bytes::from_array(&env, &[0u8; 64]),
    };

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("a zeroed proof must be refused");
    assert_eq!(
        err,
        Ok(Error::InvalidProof),
        "a proof the verifier refuses must be reported as InvalidProof"
    );
}

/// Points of the wrong length are the verifier's `MalformedProof`, which the
/// pool reports as its own `InvalidProof`.
#[test]
fn transact_refuses_a_proof_with_empty_points() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xE7,
    );
    proof.proof = Groth16Proof {
        a: Bytes::new(&env),
        b: Bytes::new(&env),
        c: Bytes::new(&env),
    };

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("empty points must be refused");
    assert_eq!(err, Ok(Error::InvalidProof));
}

/// The spent check reads stored state only, so a repeated nullifier reaches
/// the verifier, where `assert_ne!` passed on any refusal. Policy flags 0 keep
/// the ASP root checks from answering `InvalidProof` first.
#[test]
#[cfg_attr(
    miri,
    ignore = "Stacked Borrows UB in the host error path, not in this contract"
)]
fn transact_leaves_duplicate_nullifier_detection_to_the_circuit() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let dup = U256::from_u32(&env, 0xDEAD);
    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xDEAD,
    );
    proof.input_nullifiers.set(1, dup);

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("the mock proof fails verification");
    assert_eq!(
        err,
        Ok(Error::InvalidProof),
        "the spent-check compares each nullifier against stored state only, so a \
         duplicate inside one call passes it and is left to the circuit"
    );
}

/// Proofs with zero, one or three nullifiers are refused with
/// `WrongNullifierCount`. `AcceptingVerifier` accepts any proof, so without
/// the count check each of these calls would settle.
#[test]
fn transact_refuses_a_wrong_nullifier_count() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    setup.verifier = env.register(AcceptingVerifier, ());
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    for count in [0u32, 1, 3] {
        let (mut proof, ext) = mk_transact_proof(
            &env,
            &pool,
            &setup.token,
            member_root.clone(),
            non_member_root.clone(),
            0xE8,
        );
        proof.input_nullifiers = Vec::new(&env);
        for i in 0..count {
            proof
                .input_nullifiers
                .push_back(U256::from_u32(&env, 0xE8 + i));
        }

        assert_eq!(
            pool.try_transact(&proof, &ext, &Address::generate(&env)),
            Err(Ok(Error::WrongNullifierCount)),
            "{count} nullifiers"
        );
    }
    assert!(!pool.is_spent(&U256::from_u32(&env, 0xE8)));
}

/// Number of root history slots the pool keeps. Rotating this many times
/// evicts a root that was valid when it was recorded.
const ROOT_HISTORY_SIZE: u32 = 90;

/// Inserts two leaves through the pool's Merkle module, rotating the root
/// history by one slot. Used to age a root out of history without needing a
/// real proof for each intermediate transaction.
fn rotate_root(env: &Env, pool_id: &Address, left: u32, right: u32) {
    env.as_contract(pool_id, || {
        MerkleTreeWithHistory::insert_two_leaves(
            env,
            Curve::Bn254,
            U256::from_u32(env, left),
            U256::from_u32(env, right),
        )
        .unwrap_or_else(|err| panic!("expected root rotation to succeed: {err:?}"));
    });
}

/// A root the pool has never recorded must be refused as `UnknownRoot`.
/// Everything else in the proof is well formed, so the root is the only reason
/// left to refuse.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_rejects_root_never_inserted() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xE1,
    );
    proof.root = U256::from_u32(&env, 0xFF);

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("a root the pool never recorded must be refused");
    assert_eq!(err, Ok(Error::UnknownRoot));
}

/// A root pushed out of the history ring must be refused too. This is the
/// stale-proof case: built against real pool state, arriving too late.
#[test]
#[cfg_attr(
    miri,
    ignore = "too slow under Miri: 90 Merkle insertions exceed the 6h job limit"
)]
fn transact_rejects_evicted_root() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 8, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    rotate_root(&env, &pool_id, 1, 2);
    let evicted_root = pool.get_root();
    assert!(
        pool.is_known_root(&evicted_root),
        "the root must start out known, otherwise this test proves nothing"
    );

    for i in 0..ROOT_HISTORY_SIZE {
        let left = i
            .checked_mul(2)
            .and_then(|value| value.checked_add(3))
            .unwrap_or_else(|| panic!("left leaf value overflow"));
        let right = left
            .checked_add(1)
            .unwrap_or_else(|| panic!("right leaf value overflow"));
        rotate_root(&env, &pool_id, left, right);
    }

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xE2,
    );
    proof.root = evicted_root;

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("a root evicted from history must be refused");
    assert_eq!(err, Ok(Error::UnknownRoot));
}

/// The root check runs first, so a transaction wrong in all three ways is
/// reported as `UnknownRoot`. The caller only ever sees the first failure.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_reports_unknown_root_before_later_checks() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let nullifier = 0xE3;
    // Presence of the key is the spent flag, the same shape `mark_spent`
    // writes.
    env.as_contract(&pool_id, || {
        env.storage().persistent().set(
            &crate::pool::DataKey::Nullifier(U256::from_u32(&env, nullifier)),
            &(),
        );
    });

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        nullifier,
    );
    proof.root = U256::from_u32(&env, 0xFF);
    proof.ext_data_hash = mk_bytesn32(&env, 0x99);

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("an unknown root must be refused whatever else is wrong");
    assert_eq!(err, Ok(Error::UnknownRoot));
}

/// The deposit branch is strictly greater than zero, so `ext_amount == 0`
/// skips the maximum-deposit bound even when that maximum is zero, and the
/// transaction is refused only by the verifier.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_accepts_zero_ext_amount_with_zero_maximum_deposit() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 0), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let (proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xE4,
    );
    assert_eq!(ext.ext_amount, I256::from_i32(&env, 0));

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("the mock proof still fails verification");
    assert_ne!(
        err,
        Ok(Error::WrongExtAmount),
        "a zero-value transaction must not be treated as a deposit"
    );
    assert_eq!(err, Ok(Error::InvalidProof));
}

/// A verifier rejection must reach the caller as the pool's own `InvalidProof`.
/// The two enums are both `#[repr(u32)]` and their codes collide, so an
/// untrapped rejection used to surface as `NotAuthorized`.
#[test]
fn transact_reports_verifier_rejection_as_invalid_proof() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    // Policy flags 0: neither ASP root is compared, so neither can produce the
    // InvalidProof this test asserts.
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    // Authorization is mocked, so NotAuthorized cannot be a genuine answer.
    env.mock_all_auths();

    let (proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xE5,
    );

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("a proof the verifier refuses must be refused by the pool");
    assert_eq!(
        err,
        Ok(Error::InvalidProof),
        "a verifier rejection must be reported as the pool's InvalidProof, not as the \
         NotAuthorized that Groth16Error::MalformedPublicInputs shares a code with"
    );
}

/// Code 4: `asp-membership`'s `NotInitialized`, the pool's `WrongLevels`.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
enum TreeError {
    NotInitialized = 4,
}

/// An association set on BN254 whose root reads all fail with code 4.
#[contract]
struct FailingTree;

#[contractimpl]
impl FailingTree {
    pub fn get_curve() -> Curve {
        Curve::Bn254
    }

    pub fn get_root() -> Result<U256, TreeError> {
        Err(TreeError::NotInitialized)
    }

    pub fn is_known_root(_root: U256) -> Result<bool, TreeError> {
        Err(TreeError::NotInitialized)
    }
}

/// Asserts that `transact` reports a failing tree in `field` as `InvalidProof`.
/// The output commitment is out of field, checked only after the trees, and a
/// raw tree failure would read as `WrongLevels`.
fn assert_transact_reports_a_failing_tree(field: PolicyAspRootField, nullifier: u32) {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    let flags = match field {
        PolicyAspRootField::Membership => {
            setup.asp_membership_address = env.register(FailingTree, ());
            policy::ALLOWLIST_BIT
        }
        PolicyAspRootField::NonMembership => {
            setup.asp_non_membership_address = env.register(FailingTree, ());
            policy::BLOCKLIST_BIT
        }
    };
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, flags);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let zero = U256::from_u32(&env, 0);
    let (mut proof, ext) =
        mk_transact_proof(&env, &pool, &setup.token, zero.clone(), zero, nullifier);
    proof.output_commitment0 = scalar_modulus(&env, Curve::Bn254);

    assert_eq!(
        pool.try_transact(&proof, &ext, &Address::generate(&env)),
        Err(Ok(Error::InvalidProof))
    );
}

#[test]
fn transact_reports_a_failing_allowlist_as_invalid_proof() {
    assert_transact_reports_a_failing_tree(PolicyAspRootField::Membership, 0xE7);
}

#[test]
fn transact_reports_a_failing_blocklist_as_invalid_proof() {
    assert_transact_reports_a_failing_tree(PolicyAspRootField::NonMembership, 0xE8);
}

#[test]
fn get_asp_membership_root_reports_a_failing_tree_as_invalid_proof() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    setup.asp_membership_address = env.register(FailingTree, ());
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);

    assert_eq!(
        PoolContractClient::new(&env, &pool_id).try_get_asp_membership_root(),
        Err(Ok(Error::InvalidProof))
    );
}

#[test]
fn get_asp_non_membership_root_reports_a_failing_tree_as_invalid_proof() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    setup.asp_non_membership_address = env.register(FailingTree, ());
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);

    assert_eq!(
        PoolContractClient::new(&env, &pool_id).try_get_asp_non_membership_root(),
        Err(Ok(Error::InvalidProof))
    );
}

/// A deposit whose proof the verifier refuses must be rejected without moving
/// funds. Transaction validation must happen before deposit transfers.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_rejects_deposit_with_invalid_proof_without_moving_funds() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();

    let sender = Address::generate(&env);
    let funded = 10_000i128;
    setup.token = register_funded_token(&env, &sender, funded);
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);

    let deposit_amount = 500u32;
    let deposit = mk_ext_data(
        &env,
        Address::generate(&env),
        i32::try_from(deposit_amount).expect("the deposit must fit i32"),
    );
    let (mut proof, _) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xE6,
    );
    // Everything before verification must pass, or the revert being asserted
    // would be an earlier check rather than the verifier.
    proof.ext_data_hash = compute_ext_hash(&env, &pool_id, &setup.token, &deposit);
    proof.public_amount = U256::from_u32(&env, deposit_amount);

    assert_eq!(token.balance(&sender), funded);
    assert_eq!(token.balance(&pool_id), 0);

    let err = pool
        .try_transact(&proof, &deposit, &sender)
        .expect_err("a deposit carrying a proof the verifier refuses must be refused");
    assert_eq!(
        err,
        Ok(Error::InvalidProof),
        "the transaction must reach verifier rejection"
    );
    assert_eq!(
        token.balance(&sender),
        funded,
        "a refused deposit must not debit the sender"
    );
    assert_eq!(
        token.balance(&pool_id),
        0,
        "a refused deposit must not credit the pool"
    );
}

/// An unfunded sender attempting a deposit with an invalid proof must fail with
/// `Error::InvalidProof`, proving that transaction validation and proof
/// verification run before token transfer is attempted.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_deposit_verification_runs_before_transfer_when_sender_unfunded() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();

    let sender = Address::generate(&env);
    // Sender is funded with 0 tokens:
    setup.token = register_funded_token(&env, &sender, 0);
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);

    let deposit_amount = 500u32;
    let deposit = mk_ext_data(
        &env,
        Address::generate(&env),
        i32::try_from(deposit_amount).expect("the deposit must fit i32"),
    );
    let (mut proof, _) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xE6,
    );
    proof.ext_data_hash = compute_ext_hash(&env, &pool_id, &setup.token, &deposit);
    proof.public_amount = U256::from_u32(&env, deposit_amount);

    assert_eq!(token.balance(&sender), 0);
    assert_eq!(token.balance(&pool_id), 0);

    // If transfer ran before verification, the asset contract's
    // insufficient-balance error (code 10) would surface as
    // `Error::WrongExtHash` (also code 10). Because verification runs first,
    // it fails with `Error::InvalidProof`.
    let err = pool
        .try_transact(&proof, &deposit, &sender)
        .expect_err("a deposit with invalid proof must be refused");
    assert_eq!(err, Ok(Error::InvalidProof));

    assert_eq!(token.balance(&sender), 0);
    assert_eq!(token.balance(&pool_id), 0);
}

/// Deposit validation failures (e.g. unknown root, wrong external data hash, or
/// wrong public amount) must fail with their respective errors before any token
/// transfer is attempted.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_deposit_validation_failures_do_not_transfer() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();

    let sender = Address::generate(&env);
    // Unfunded sender: if transfer ran before validation, the asset contract's
    // insufficient-balance error (code 10, colliding with `WrongExtHash`) would
    // preempt `UnknownRoot` and `WrongExtAmount`.
    setup.token = register_funded_token(&env, &sender, 0);
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);

    let deposit_amount = 500u32;
    let deposit = mk_ext_data(
        &env,
        Address::generate(&env),
        i32::try_from(deposit_amount).expect("the deposit must fit i32"),
    );
    let (mut proof, _) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xE6,
    );
    proof.ext_data_hash = compute_ext_hash(&env, &pool_id, &setup.token, &deposit);
    proof.public_amount = U256::from_u32(&env, deposit_amount);

    // 1. Unknown root failure
    proof.root = U256::from_u32(&env, 0xBAD);
    let err = pool.try_transact(&proof, &deposit, &sender);
    assert_eq!(err, Err(Ok(Error::UnknownRoot)));
    assert_eq!(token.balance(&sender), 0);
    assert_eq!(token.balance(&pool_id), 0);
    // Restore root
    proof.root = pool.get_root();

    // 2. Wrong ext data hash failure
    let orig_hash = proof.ext_data_hash.clone();
    proof.ext_data_hash = mk_bytesn32(&env, 0xFF);
    let err = pool.try_transact(&proof, &deposit, &sender);
    assert_eq!(err, Err(Ok(Error::WrongExtHash)));
    assert_eq!(token.balance(&sender), 0);
    assert_eq!(token.balance(&pool_id), 0);
    // Restore hash
    proof.ext_data_hash = orig_hash;

    // 3. Wrong public amount failure
    proof.public_amount = U256::from_u32(&env, 999);
    let err = pool.try_transact(&proof, &deposit, &sender);
    assert_eq!(err, Err(Ok(Error::WrongExtAmount)));
    assert_eq!(token.balance(&sender), 0);
    assert_eq!(token.balance(&pool_id), 0);
}

/// A valid deposit transfers `ext_amount` from `sender` (not
/// `ext_data.recipient`) to the pool and marks the input nullifier as spent.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_accepts_positive_ext_amount_deposit() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();

    let sender = Address::generate(&env);
    let funded = 1_000i128;
    setup.token = register_funded_token(&env, &sender, funded);
    setup.verifier = env.register(AcceptingVerifier, ());
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let nullifier = 0xEA;
    let (proof, deposit) = mk_moving_transact_proof(&env, &pool, &setup.token, 500, nullifier);
    assert_ne!(sender, deposit.recipient);

    assert_eq!(pool.try_transact(&proof, &deposit, &sender), Ok(Ok(())));
    assert_eq!(token.balance(&sender), funded - 500);
    assert_eq!(token.balance(&pool_id), 500);
    assert_eq!(token.balance(&deposit.recipient), 0);
    assert!(pool.is_spent(&U256::from_u32(&env, nullifier)));
}

/// A valid withdrawal transfers `|ext_amount|` from the pool to
/// `ext_data.recipient` (not `sender`) and marks the input nullifier as spent.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_accepts_negative_ext_amount_withdrawal() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();

    let sender = Address::generate(&env);
    let funded = 1_000i128;
    setup.token = register_funded_token(&env, &sender, 0);
    setup.verifier = env.register(AcceptingVerifier, ());
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    StellarAssetClient::new(&env, &setup.token).mint(&pool_id, &funded);
    // Stands for the deposit that made the note the withdrawal spends.
    env.as_contract(&pool_id, || {
        totals::record(&env, 500, 0).expect("the notes total takes the credit");
    });
    let pool = PoolContractClient::new(&env, &pool_id);
    let nullifier = 0xEB;
    let (proof, withdrawal) = mk_moving_transact_proof(&env, &pool, &setup.token, -500, nullifier);
    assert_ne!(sender, withdrawal.recipient);

    assert_eq!(pool.try_transact(&proof, &withdrawal, &sender), Ok(Ok(())));
    assert_eq!(token.balance(&pool_id), funded - 500);
    assert_eq!(token.balance(&withdrawal.recipient), 500);
    assert_eq!(token.balance(&sender), 0);
    assert!(pool.is_spent(&U256::from_u32(&env, nullifier)));
}

/// A depth-1 tree holds one pair, so the first deposit settles and the second
/// is refused after verification. `AcceptingVerifier` stands in for the
/// pairing check, which this test does not cover.
#[test]
fn transact_refuses_an_insertion_into_a_full_tree() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();

    let sender = Address::generate(&env);
    setup.token = register_funded_token(&env, &sender, 10_000);
    setup.verifier = env.register(AcceptingVerifier, ());
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 1, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    let deposit = |nullifier| {
        let (mut proof, _) = mk_transact_proof(
            &env,
            &pool,
            &setup.token,
            member_root.clone(),
            non_member_root.clone(),
            nullifier,
        );
        let ext = mk_ext_data(&env, Address::generate(&env), 100);
        proof.ext_data_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);
        proof.public_amount = U256::from_u32(&env, 100);
        (proof, ext)
    };

    let (proof, ext) = deposit(1);
    pool.transact(&proof, &ext, &sender);

    let (proof, ext) = deposit(2);
    let err = pool
        .try_transact(&proof, &ext, &sender)
        .expect_err("a full tree must refuse the next insertion");
    assert_eq!(err, Ok(Error::MerkleTreeFull));
    assert_eq!(token.balance(&sender), 9_900);
    assert_eq!(token.balance(&pool_id), 100);
}

/// Cross-pool regression test for proof-domain binding.
///
/// Pool A and Pool B share a verifier, ASP contracts and tree depth but have
/// distinct addresses and tokens, as when one verifier is reused across pools
/// for different assets. Before `hash_ext_data` bound `pool`/`token`, Pool A's
/// `(proof, ExtData)` cleared every check on Pool B up to the shared
/// verifier; now Pool B must refuse it at the `ext_data_hash` check.
#[test]
#[cfg_attr(miri, ignore)]
fn transact_rejects_pool_a_proof_replayed_on_pool_b() {
    let env = test_env();
    let setup = setup_test_contracts(&env);

    // Pool B reuses Pool A's verifier and ASP contracts but a different token.
    let pool_a_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 8, 0);
    let setup_b = setup_with_token(&env, &setup, register_mock_token(&env));
    let pool_b_id = register_pool(&env, &setup_b, U256::from_u32(&env, 1000), 8, 0);

    assert_ne!(
        setup.token, setup_b.token,
        "the two pools must have distinct token/asset identity"
    );
    assert_ne!(
        pool_a_id, pool_b_id,
        "the two pools must be distinct contract instances"
    );

    let pool_a = PoolContractClient::new(&env, &pool_a_id);
    let pool_b = PoolContractClient::new(&env, &pool_b_id);

    // Equal genesis roots, so the root check cannot be what stops the replay.
    assert_eq!(
        pool_a.get_root(),
        pool_b.get_root(),
        "genesis roots must collide for this test to be meaningful"
    );

    env.mock_all_auths();
    // Policy flags 0: neither ASP root is compared, so an ASP mismatch cannot
    // masquerade as a domain-binding rejection.
    let (proof, ext) = mk_transact_proof(
        &env,
        &pool_a,
        &setup.token,
        U256::from_u32(&env, 0),
        U256::from_u32(&env, 0),
        0xF00D,
    );

    // Baseline: on the pool it was built for, the proof still clears every
    // check ahead of the verifier and is refused only there.
    let err_a = pool_a
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("the mock proof always fails the verifier's pairing check");
    assert_eq!(
        err_a,
        Ok(Error::InvalidProof),
        "sanity check: Pool A must reach the verifier boundary, not an earlier check"
    );

    // The same (proof, ext) values, submitted unchanged to Pool B.
    let err_b = pool_b.try_transact(&proof, &ext, &Address::generate(&env));

    match err_b {
        // Pool B's own hash differs from Pool A's for the identical `ext`,
        // so the replay is refused before the verifier is reached.
        Err(Ok(Error::WrongExtHash)) => {}
        Err(Ok(Error::InvalidProof)) => panic!(
            "domain binding missing: Pool B accepted Pool A's ext_data_hash \
             and reached the verifier boundary ({err_b:?})"
        ),
        other => panic!("unexpected result reaching a check this test does not isolate: {other:?}"),
    }
}

/// A rewrite keeps an entry's lifetime, so an insertion also extends the tree.
#[test]
fn an_insertion_renews_the_tree_entry_by_a_day() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0u32);
    let tree_ttl = || {
        env.as_contract(&pool_id, || {
            env.storage().persistent().get_ttl(&MerkleDataKey::State)
        })
    };
    let before = tree_ttl();

    insert_pair(&env, &pool_id, 1, 2);

    assert_eq!(tree_ttl(), before.saturating_add(MAX_EXTENSION_LEDGERS));
}

/// A proof moving `ext_amount` that passes every check before the verifier on
/// a pool with policy flags 0, so `InvalidProof` is the first error it can hit.
fn mk_moving_transact_proof(
    env: &Env,
    pool: &PoolContractClient,
    token: &Address,
    ext_amount: i32,
    nullifier: u32,
) -> (Proof, ExtData) {
    let zero = U256::from_u32(env, 0);
    let (mut proof, _) = mk_transact_proof(env, pool, token, zero.clone(), zero, nullifier);
    let ext = mk_ext_data(env, Address::generate(env), ext_amount);
    proof.ext_data_hash = compute_ext_hash(env, &pool.address, token, &ext);
    proof.public_amount =
        pool_core::amounts::calculate_public_amount(env, Curve::Bn254, ext.ext_amount.clone())
            .expect("the amount must fit the field");
    (proof, ext)
}

#[test]
fn deposits_paused_is_false_after_construction() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);

    assert!(!PoolContractClient::new(&env, &pool_id).deposits_paused());
}

#[test]
fn pause_deposits_sets_the_flag_and_publishes_the_change() {
    use soroban_sdk::{events::Event, testutils::Events};
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    pool.pause_deposits();

    assert_eq!(
        env.events().all().events(),
        [DepositPauseChanged { paused: true }.to_xdr(&env, &pool_id)]
    );
    assert!(pool.deposits_paused());
}

/// A refused deposit changes no balance, nullifier, or event.
#[test]
fn transact_refuses_a_deposit_while_deposits_are_paused() {
    use soroban_sdk::testutils::Events;
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();

    let sender = Address::generate(&env);
    let funded = 10_000i128;
    setup.token = register_funded_token(&env, &sender, funded);
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    pool.pause_deposits();
    let nullifier = 0xF1;
    let (proof, deposit) = mk_moving_transact_proof(&env, &pool, &setup.token, 500, nullifier);

    assert_eq!(
        pool.try_transact(&proof, &deposit, &sender),
        Err(Ok(Error::DepositsPaused))
    );
    assert!(env.events().all().events().is_empty());
    assert_eq!(token.balance(&sender), funded);
    assert_eq!(token.balance(&pool_id), 0);
    assert!(!pool.is_spent(&U256::from_u32(&env, nullifier)));
}

#[test]
fn transact_passes_a_transfer_to_the_verifier_while_deposits_are_paused() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.pause_deposits();

    let (proof, transfer) = mk_moving_transact_proof(&env, &pool, &setup.token, 0, 0xF2);

    assert_eq!(
        pool.try_transact(&proof, &transfer, &Address::generate(&env)),
        Err(Ok(Error::InvalidProof))
    );
}

#[test]
fn transact_passes_a_withdrawal_to_the_verifier_while_deposits_are_paused() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.pause_deposits();

    let (proof, withdrawal) = mk_moving_transact_proof(&env, &pool, &setup.token, -500, 0xF3);

    assert_eq!(
        pool.try_transact(&proof, &withdrawal, &Address::generate(&env)),
        Err(Ok(Error::InvalidProof))
    );
}

#[test]
fn unpause_deposits_lets_a_deposit_reach_the_verifier() {
    use soroban_sdk::{events::Event, testutils::Events};
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.pause_deposits();

    pool.unpause_deposits();
    assert_eq!(
        env.events().all().events(),
        [DepositPauseChanged { paused: false }.to_xdr(&env, &pool_id)]
    );
    let (proof, deposit) = mk_moving_transact_proof(&env, &pool, &setup.token, 500, 0xF4);

    assert_eq!(
        pool.try_transact(&proof, &deposit, &Address::generate(&env)),
        Err(Ok(Error::InvalidProof))
    );
}

/// A pause on a paused pool succeeds, so it spends a pre-signed authorization
/// instead of leaving it open to replay.
#[test]
fn pause_deposits_on_a_paused_pool_changes_nothing() {
    use soroban_sdk::{
        Symbol,
        events::Event,
        testutils::{AuthorizedFunction, AuthorizedInvocation, Events},
    };
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.pause_deposits();
    let writes = env.cost_estimate().resources().write_entries;

    assert_eq!(pool.try_pause_deposits(), Ok(Ok(())));
    assert_eq!(env.cost_estimate().resources().write_entries, writes);
    assert_eq!(
        env.auths(),
        [(
            setup.admin.clone(),
            AuthorizedInvocation {
                function: AuthorizedFunction::Contract((
                    pool_id.clone(),
                    Symbol::new(&env, "pause_deposits"),
                    ().into_val(&env),
                )),
                sub_invocations: Default::default(),
            }
        )]
    );
    assert_eq!(
        env.events().all().events(),
        [DepositPauseRepeated { paused: true }.to_xdr(&env, &pool_id)]
    );
    assert!(pool.deposits_paused());
}

/// A paused pool still requires the admin's authorization, so a pre-signed
/// pause sent there is spent.
///
/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn pause_deposits_on_a_paused_pool_requires_admin() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.pause_deposits();

    env.mock_auths(&[MockAuth {
        address: &Address::generate(&env),
        invoke: &MockAuthInvoke {
            contract: &pool_id,
            fn_name: "pause_deposits",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    pool.pause_deposits();
}

#[test]
fn unpause_deposits_on_an_open_pool_changes_nothing() {
    use soroban_sdk::{
        Symbol,
        events::Event,
        testutils::{AuthorizedFunction, AuthorizedInvocation, Events},
    };
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.pause_deposits();
    pool.unpause_deposits();
    let writes = env.cost_estimate().resources().write_entries;

    assert_eq!(pool.try_unpause_deposits(), Ok(Ok(())));
    assert_eq!(env.cost_estimate().resources().write_entries, writes);
    assert_eq!(
        env.auths(),
        [(
            setup.admin.clone(),
            AuthorizedInvocation {
                function: AuthorizedFunction::Contract((
                    pool_id.clone(),
                    Symbol::new(&env, "unpause_deposits"),
                    ().into_val(&env),
                )),
                sub_invocations: Default::default(),
            }
        )]
    );
    assert_eq!(
        env.events().all().events(),
        [DepositPauseRepeated { paused: false }.to_xdr(&env, &pool_id)]
    );
    assert!(!pool.deposits_paused());
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn pause_deposits_requires_admin() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);

    env.mock_auths(&[MockAuth {
        address: &Address::generate(&env),
        invoke: &MockAuthInvoke {
            contract: &pool_id,
            fn_name: "pause_deposits",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    pool.pause_deposits();
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn unpause_deposits_requires_admin() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.pause_deposits();

    env.mock_auths(&[MockAuth {
        address: &Address::generate(&env),
        invoke: &MockAuthInvoke {
            contract: &pool_id,
            fn_name: "unpause_deposits",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    pool.unpause_deposits();
}

/// The deposit is above the cap, so a cap check ahead of the pause would answer
/// `WrongExtAmount` instead.
#[test]
fn transact_refuses_a_paused_deposit_before_the_cap() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    pool.pause_deposits();

    let (proof, deposit) = mk_moving_transact_proof(&env, &pool, &setup.token, 1500, 0xF5);

    assert_eq!(
        pool.try_transact(&proof, &deposit, &Address::generate(&env)),
        Err(Ok(Error::DepositsPaused))
    );
}

/// The sender holds none of the token, so a transfer ahead of the pause would
/// trap instead.
#[test]
fn transact_refuses_a_paused_deposit_before_moving_tokens() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();
    setup.token = register_funded_token(&env, &Address::generate(&env), 10_000);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    pool.pause_deposits();

    let (proof, deposit) = mk_moving_transact_proof(&env, &pool, &setup.token, 500, 0xF6);

    assert_eq!(
        pool.try_transact(&proof, &deposit, &Address::generate(&env)),
        Err(Ok(Error::DepositsPaused))
    );
}

#[test]
fn transact_errors_when_the_deposit_flag_is_unset() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.as_contract(&pool_id, || {
        env.storage().instance().remove(&DataKey::DepositsPaused);
    });
    env.mock_all_auths();

    let (proof, deposit) = mk_moving_transact_proof(&env, &pool, &setup.token, 500, 0xF7);

    assert_eq!(
        pool.try_transact(&proof, &deposit, &Address::generate(&env)),
        Err(Ok(Error::NotInitialized))
    );
}

#[test]
fn pause_deposits_errors_when_admin_unset() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.as_contract(&pool_id, || {
        env.storage().persistent().remove(&DataKey::Admin);
    });

    assert_eq!(pool.try_pause_deposits(), Err(Ok(Error::NotInitialized)));
}

/// A proof moving `ext_amount` with a public amount of `public_amount`. The
/// real verifier refuses it, so `InvalidProof` means every amount check passed.
fn mk_paying_proof(
    env: &Env,
    pool: &PoolContractClient,
    token: &Address,
    ext_amount: i32,
    public_amount: i128,
    nullifier: u32,
) -> (Proof, ExtData) {
    let (mut proof, ext) = mk_moving_transact_proof(env, pool, token, ext_amount, nullifier);
    proof.public_amount = pool_core::amounts::calculate_public_amount(
        env,
        Curve::Bn254,
        I256::from_i128(env, public_amount),
    )
    .expect("the amount must fit the field");
    (proof, ext)
}

fn assert_transact_charging_five(ext_amount: i32, public_amount: i128, expected: Error) {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_charging(&env, &setup, 5, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    let (proof, ext) = mk_paying_proof(&env, &pool, &setup.token, ext_amount, public_amount, 0xF8);

    assert_eq!(
        pool.try_transact(&proof, &ext, &Address::generate(&env)),
        Err(Ok(expected))
    );
}

#[test]
fn transact_takes_the_fee_from_a_transfer() {
    assert_transact_charging_five(0, -5, Error::InvalidProof);
}

/// The all-zero call, which needs no funds, must pay the fee like any other.
#[test]
fn transact_refuses_a_transfer_that_skips_the_fee() {
    assert_transact_charging_five(0, 0, Error::WrongExtAmount);
}

/// `I256::MIN` does not convert to `i128`, and `i128::MIN` minus the fee
/// overflows it. The public amounts are what a wrapping or a saturating
/// subtraction would give, so only the overflow check refuses them.
#[test]
fn transact_refuses_an_ext_amount_outside_i128() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_charging(&env, &setup, 5, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    for (ext_amount, public_amount) in [
        (I256::min_value(&env), -5),
        (I256::from_i128(&env, i128::MIN), i128::MIN.wrapping_sub(5)),
        (I256::from_i128(&env, i128::MIN), i128::MIN),
    ] {
        let (mut proof, mut ext) =
            mk_paying_proof(&env, &pool, &setup.token, 0, public_amount, 0xF9);
        ext.ext_amount = ext_amount;
        proof.ext_data_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);

        assert_eq!(
            pool.try_transact(&proof, &ext, &Address::generate(&env)),
            Err(Ok(Error::WrongExtAmount))
        );
    }
}

fn mk_transact_charging_five_minimum_ten(
    env: &Env,
    setup: &TestSetup,
    ext_amount: i32,
    public_amount: i128,
) -> (PoolContractClient<'static>, Proof, ExtData) {
    let pool = PoolContractClient::new(env, &register_pool_charging(env, setup, 5, 10));
    let (proof, ext) = mk_paying_proof(env, &pool, &setup.token, ext_amount, public_amount, 0xFA);
    (pool, proof, ext)
}

/// Without the minimum check the call would reach the verifier, which refuses
/// this proof as `InvalidProof`.
#[test]
fn transact_refuses_a_deposit_below_the_minimum_after_the_fee() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    env.mock_all_auths();
    let (pool, proof, deposit) = mk_transact_charging_five_minimum_ten(&env, &setup, 14, 9);

    assert_eq!(
        pool.try_transact(&proof, &deposit, &Address::generate(&env)),
        Err(Ok(Error::WrongExtAmount))
    );
}

/// The deposit is below the minimum, so a minimum check ahead of the pause
/// would answer `WrongExtAmount` instead.
#[test]
fn transact_reports_a_paused_pool_before_the_minimum() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    env.mock_all_auths();
    let (pool, proof, deposit) = mk_transact_charging_five_minimum_ten(&env, &setup, 12, 7);
    pool.pause_deposits();

    assert_eq!(
        pool.try_transact(&proof, &deposit, &Address::generate(&env)),
        Err(Ok(Error::DepositsPaused))
    );
}

#[test]
fn transact_admits_a_deposit_at_the_minimum_after_the_fee() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    env.mock_all_auths();
    let (pool, proof, deposit) = mk_transact_charging_five_minimum_ten(&env, &setup, 15, 10);

    assert_eq!(
        pool.try_transact(&proof, &deposit, &Address::generate(&env)),
        Err(Ok(Error::InvalidProof))
    );
}

/// The cap counts the fee. 1001 carries its matching public amount, so only the
/// cap answers `WrongExtAmount`.
#[test]
fn transact_caps_a_deposit_fee_included() {
    assert_transact_charging_five(1001, 996, Error::WrongExtAmount);
    assert_transact_charging_five(1000, 995, Error::InvalidProof);
}

#[test]
fn transact_does_not_bound_a_withdrawal_by_the_minimum() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    env.mock_all_auths();
    let (pool, proof, withdrawal) = mk_transact_charging_five_minimum_ten(&env, &setup, -1, -6);

    assert_eq!(
        pool.try_transact(&proof, &withdrawal, &Address::generate(&env)),
        Err(Ok(Error::InvalidProof))
    );
}

/// Deposits 50 into a pool charging a fee of 5 with a minimum deposit of 1, on
/// a real token and the accepting verifier, so later calls succeed and only
/// their amounts are under test.
fn deposit_fifty_charging_five(env: &Env) -> (PoolContractClient<'static>, TokenClient<'static>) {
    let mut setup = setup_test_contracts(env);
    env.mock_all_auths();
    let sender = Address::generate(env);
    setup.token = register_funded_token(env, &sender, 50);
    setup.verifier = env.register(AcceptingVerifier, ());
    let pool = PoolContractClient::new(env, &register_pool_charging(env, &setup, 5, 1));
    let (proof, deposit) = mk_paying_proof(env, &pool, &setup.token, 50, 45, 0xFB);
    pool.transact(&proof, &deposit, &sender);
    (pool, TokenClient::new(env, &setup.token))
}

/// Asserts both totals, and that the pool's token balance is their sum.
fn assert_totals(
    env: &Env,
    pool: &PoolContractClient,
    token: &TokenClient,
    notes: i128,
    fees: i128,
) {
    let stored_notes = env.as_contract(&pool.address, || {
        env.storage()
            .instance()
            .get::<_, i128>(&TotalsDataKey::NotesTotal)
    });
    assert_eq!(stored_notes, Some(notes));
    assert_eq!(pool.get_fees_total(), fees);
    assert_eq!(notes.checked_add(fees), Some(token.balance(&pool.address)));
}

#[test]
fn the_totals_follow_a_deposit_a_transfer_and_a_withdrawal() {
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);
    assert_totals(&env, &pool, &token, 45, 5);

    let (proof, transfer) = mk_paying_proof(&env, &pool, &token.address, 0, -5, 0xFC);
    pool.transact(&proof, &transfer, &Address::generate(&env));
    assert_totals(&env, &pool, &token, 40, 10);

    let (proof, withdrawal) = mk_paying_proof(&env, &pool, &token.address, -20, -25, 0xFD);
    pool.transact(&proof, &withdrawal, &Address::generate(&env));
    assert_totals(&env, &pool, &token, 15, 15);
    assert_eq!(token.balance(&withdrawal.recipient), 20);
}

/// The pool holds the tokens, so only the notes total can refuse the
/// withdrawal.
#[test]
fn a_withdrawal_beyond_the_notes_total_is_refused() {
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);
    StellarAssetClient::new(&env, &token.address).mint(&pool.address, &1_000);

    let (proof, withdrawal) = mk_paying_proof(&env, &pool, &token.address, -41, -46, 0xFC);

    assert_eq!(
        pool.try_transact(&proof, &withdrawal, &Address::generate(&env)),
        Err(Ok(Error::NotesTotalExceeded))
    );
    assert_eq!(token.balance(&pool.address), 1_050);
}

fn paid_to(
    env: &Env,
    pool: &PoolContractClient,
    token: &Address,
    (mut proof, mut ext): (Proof, ExtData),
    recipient: Address,
) -> (Proof, ExtData) {
    ext.recipient = recipient;
    proof.ext_data_hash = compute_ext_hash(env, &pool.address, token, &ext);
    (proof, ext)
}

#[test]
fn a_withdrawal_to_the_pool_itself_is_refused() {
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);
    let withdrawal = mk_paying_proof(&env, &pool, &token.address, -20, -25, 0xFC);
    let (proof, withdrawal) = paid_to(
        &env,
        &pool,
        &token.address,
        withdrawal,
        pool.address.clone(),
    );

    assert_eq!(
        pool.try_transact(&proof, &withdrawal, &Address::generate(&env)),
        Err(Ok(Error::InvalidPayee))
    );
    assert_totals(&env, &pool, &token, 45, 5);
}

/// The setup's verifier refuses the mock proof, so `InvalidPayee` shows the
/// payee check runs first.
#[test]
fn transact_checks_the_payee_before_the_proof() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    env.mock_all_auths();
    let pool = PoolContractClient::new(&env, &register_pool_charging(&env, &setup, 5, 1));
    let withdrawal = mk_paying_proof(&env, &pool, &setup.token, -20, -25, 0xFC);
    assert_eq!(
        pool.try_transact(&withdrawal.0, &withdrawal.1, &Address::generate(&env)),
        Err(Ok(Error::InvalidProof))
    );

    let (proof, withdrawal) = paid_to(&env, &pool, &setup.token, withdrawal, pool.address.clone());
    assert_eq!(
        pool.try_transact(&proof, &withdrawal, &Address::generate(&env)),
        Err(Ok(Error::InvalidPayee))
    );
}

#[test]
fn a_withdrawal_to_the_token_is_refused() {
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);
    let withdrawal = mk_paying_proof(&env, &pool, &token.address, -20, -25, 0xFC);
    let (proof, withdrawal) = paid_to(
        &env,
        &pool,
        &token.address,
        withdrawal,
        token.address.clone(),
    );

    assert_eq!(
        pool.try_transact(&proof, &withdrawal, &Address::generate(&env)),
        Err(Ok(Error::InvalidPayee))
    );
    assert_totals(&env, &pool, &token, 45, 5);
}

#[test]
fn a_deposit_and_a_transfer_may_name_the_pool() {
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);
    let sender = Address::generate(&env);
    StellarAssetClient::new(&env, &token.address).mint(&sender, &50);

    let deposit = mk_paying_proof(&env, &pool, &token.address, 50, 45, 0xFC);
    let (proof, deposit) = paid_to(&env, &pool, &token.address, deposit, pool.address.clone());
    assert_eq!(pool.try_transact(&proof, &deposit, &sender), Ok(Ok(())));

    let transfer = mk_paying_proof(&env, &pool, &token.address, 0, -5, 0xFD);
    let (proof, transfer) = paid_to(&env, &pool, &token.address, transfer, pool.address.clone());
    assert_eq!(pool.try_transact(&proof, &transfer, &sender), Ok(Ok(())));
}

#[test]
fn the_admin_claims_collected_fees() {
    use soroban_sdk::{
        Symbol,
        events::Event,
        testutils::{AuthorizedFunction, AuthorizedInvocation, Events},
    };
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);
    let to = Address::generate(&env);
    let admin = pool.get_admin();

    pool.claim_fees(&to, &3);

    assert_eq!(
        env.auths(),
        [(
            admin,
            AuthorizedInvocation {
                function: AuthorizedFunction::Contract((
                    pool.address.clone(),
                    Symbol::new(&env, "claim_fees"),
                    (to.clone(), 3i128).into_val(&env),
                )),
                sub_invocations: Default::default(),
            }
        )]
    );
    assert_eq!(
        env.events().all().events().last(),
        Some(
            &FeesClaimed {
                to: to.clone(),
                amount: 3
            }
            .to_xdr(&env, &pool.address)
        )
    );
    assert_totals(&env, &pool, &token, 45, 2);
    assert_eq!(token.balance(&to), 3);
}

#[test]
fn the_admin_claims_the_whole_fees_total_while_deposits_are_paused() {
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);
    let to = Address::generate(&env);
    pool.pause_deposits();

    pool.claim_fees(&to, &5);

    assert_totals(&env, &pool, &token, 45, 0);
    assert_eq!(token.balance(&to), 5);
}

#[test]
fn a_claim_above_the_fees_total_is_refused() {
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);

    assert_eq!(
        pool.try_claim_fees(&Address::generate(&env), &6),
        Err(Ok(Error::InvalidClaimAmount))
    );
    assert_totals(&env, &pool, &token, 45, 5);
}

#[test]
fn a_negative_claim_is_refused() {
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);

    assert_eq!(
        pool.try_claim_fees(&Address::generate(&env), &-1),
        Err(Ok(Error::InvalidClaimAmount))
    );
    assert_totals(&env, &pool, &token, 45, 5);
}

/// Claims above the fees, so `InvalidPayee` shows the payee check runs first.
#[test]
fn a_claim_to_the_pool_itself_is_refused() {
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);

    assert_eq!(
        pool.try_claim_fees(&pool.address, &6),
        Err(Ok(Error::InvalidPayee))
    );
    assert_totals(&env, &pool, &token, 45, 5);
}

#[test]
fn a_claim_to_the_token_is_refused() {
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);

    assert_eq!(
        pool.try_claim_fees(&token.address, &6),
        Err(Ok(Error::InvalidPayee))
    );
    assert_totals(&env, &pool, &token, 45, 5);
}

#[test]
fn a_zero_claim_is_accepted() {
    let env = test_env();
    let (pool, token) = deposit_fifty_charging_five(&env);

    assert_eq!(
        pool.try_claim_fees(&Address::generate(&env), &0),
        Ok(Ok(()))
    );
    assert_totals(&env, &pool, &token, 45, 5);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn claim_fees_requires_the_admin() {
    let env = test_env();
    let (pool, _) = deposit_fifty_charging_five(&env);
    let to = Address::generate(&env);

    // The recipient signs for itself, which only the admin check refuses.
    env.mock_auths(&[MockAuth {
        address: &to,
        invoke: &MockAuthInvoke {
            contract: &pool.address,
            fn_name: "claim_fees",
            args: (to.clone(), 3i128).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    pool.claim_fees(&to, &3);
}

#[test]
fn claim_fees_errors_when_admin_unset() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool(&env, &setup, U256::from_u32(&env, 1000), 3, 0);
    let pool = PoolContractClient::new(&env, &pool_id);
    env.as_contract(&pool_id, || {
        env.storage().persistent().remove(&DataKey::Admin);
    });

    assert_eq!(
        pool.try_claim_fees(&Address::generate(&env), &0),
        Err(Ok(Error::NotInitialized))
    );
}

/// Folds the events the pool's last call published into `chain`, as a client
/// folds the events it syncs, and checks that the pool reports the same chain.
fn follow_chain(
    env: &Env,
    pool: &PoolContractClient,
    chain: &soroban_utils::EventChain,
    published: usize,
) -> soroban_utils::EventChain {
    use soroban_sdk::testutils::Events as _;
    let events = env.events().all().filter_by_contract(&pool.address);
    assert_eq!(events.events().len(), published);
    let next = soroban_utils::event_chain::testutils::fold(env, chain, events.events());
    assert_eq!(pool.event_chain(), next);
    next
}

/// Every entry point that publishes extends the pool's event chain with
/// exactly the events it published, encoded as a client receives them.
#[test]
#[cfg_attr(miri, ignore)]
fn the_event_chain_covers_every_event_the_pool_publishes() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();
    let sender = Address::generate(&env);
    setup.token = register_funded_token(&env, &sender, 50);
    setup.verifier = env.register(AcceptingVerifier, ());
    let pool = PoolContractClient::new(&env, &register_pool_charging(&env, &setup, 5, 1));
    let mut chain = soroban_utils::EventChain::empty(&env);
    assert_eq!(pool.event_chain(), chain);

    let (proof, deposit) = mk_paying_proof(&env, &pool, &setup.token, 50, 45, 0xFB);
    pool.transact(&proof, &deposit, &sender);
    // Two nullifiers, then two commitments.
    chain = follow_chain(&env, &pool, &chain, 4);
    pool.pause_deposits();
    chain = follow_chain(&env, &pool, &chain, 1);
    pool.pause_deposits();
    chain = follow_chain(&env, &pool, &chain, 1);
    pool.unpause_deposits();
    chain = follow_chain(&env, &pool, &chain, 1);
    pool.claim_fees(&Address::generate(&env), &5);
    chain = follow_chain(&env, &pool, &chain, 1);
    let membership = deploy_same_code(
        &env,
        &setup.asp_membership_address,
        (setup.admin.clone(), Curve::Bn254, ASP_MEMBERSHIP_LEVELS),
    );
    pool.update_asp_membership(&membership);
    chain = follow_chain(&env, &pool, &chain, 1);
    let non_membership = deploy_same_code(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), Curve::Bn254),
    );
    pool.update_asp_non_membership(&non_membership);
    chain = follow_chain(&env, &pool, &chain, 1);
    let successor = Address::generate(&env);
    pool.update_admin(&successor);
    chain = follow_chain(&env, &pool, &chain, 1);
    pool.cancel_admin_transfer();
    chain = follow_chain(&env, &pool, &chain, 1);
    pool.update_admin(&successor);
    chain = follow_chain(&env, &pool, &chain, 1);
    pool.accept_admin();
    chain = follow_chain(&env, &pool, &chain, 1);

    assert_eq!(chain.count, 14);
}

/// A refused call publishes nothing and leaves the chain as it was.
#[test]
#[cfg_attr(miri, ignore)]
fn a_refused_call_leaves_the_event_chain_unchanged() {
    let env = test_env();
    let (pool, _) = deposit_fifty_charging_five(&env);
    let before = pool.event_chain();

    assert!(pool.try_claim_fees(&Address::generate(&env), &6).is_err());

    assert_eq!(pool.event_chain(), before);
    assert_eq!(before.count, 4);
}
