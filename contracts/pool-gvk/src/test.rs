// Needed only for the success-path tests below (`alloc::vec::Vec` feeding the
// toy arkworks circuit); the crate itself stays `#![no_std]`.
extern crate alloc;

use crate::{
    Error, ExtData, PoolGvkContract, PoolGvkContractClient, Proof,
    gvk::{self, EdwardsPoint, GvkCiphertext, TRACEABLE, VIEW_ONLY},
    hash_ext_data,
    merkle_with_history::{MerkleDataKey, MerkleTreeWithHistory, TreeState},
    policy,
    pool_gvk::DataKey,
};
use ark_bn254::{Bn254, Fr as ArkFr};
use ark_ff::{BigInteger, Field, MontFp, PrimeField};
use ark_groth16::{Groth16, Proof as ArkProof, VerifyingKey};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable};
use ark_std::rand::{SeedableRng, rngs::StdRng};
use asp_membership::{ASPMembership, ASPMembershipClient};
use asp_non_membership::{ASPNonMembership, ASPNonMembershipClient};
use circom_groth16_verifier::{CircomGroth16Verifier, Groth16Proof};
use circuits::circom_compat::CircomReduction;
use contract_types::{Curve, VerificationKeyBytes};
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
    testutils::{
        Address as _, Deployer as _, Events, MockAuth, MockAuthInvoke, storage::Persistent as _,
    },
    token::{Client as TokenClient, StellarAssetClient},
};
use soroban_utils::{
    MAX_EXTENSION_LEDGERS,
    constants::scalar_modulus,
    utils::{AcceptingVerifier, MockToken},
};
use zk_primitives::{
    edwards::{BabyJubJub, EdwardsParams, Jubjub, Point},
    soroban::{g1_bytes, g2_bytes},
};

/// Number of levels for the ASP Membership Merkle tree in tests
const ASP_MEMBERSHIP_LEVELS: u32 = 8;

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

fn mk_point(env: &Env, x: u32, y: u32) -> EdwardsPoint {
    EdwardsPoint {
        x: U256::from_u32(env, x),
        y: U256::from_u32(env, y),
    }
}

/// The curve of every contract here: the one the verifier's embedded key is
/// over.
const CURVE: Curve = circom_groth16_verifier::EMBEDDED_CURVE;

/// Evaluates `$body` with `$P` naming the parameters of `CURVE`'s embedded
/// curve.
macro_rules! on_embedded_curve {
    ($P:ident => $body:expr) => {
        zk_primitives::with_curve!(soroban_utils::zk_curve(CURVE), C => {
            type $P = <C as zk_primitives::ProvingCurve>::Embedded;
            $body
        })
    };
}

fn u256_from_ark<F: PrimeField>(env: &Env, v: F) -> U256 {
    U256::from_be_bytes(env, &Bytes::from_slice(env, &v.into_bigint().to_bytes_be()))
}

fn ark_point<F: PrimeField>(env: &Env, x: F, y: F) -> EdwardsPoint {
    EdwardsPoint {
        x: u256_from_ark(env, x),
        y: u256_from_ark(env, y),
    }
}

/// The generator of `P`'s prime-order subgroup, or its negation: valid admin
/// view keys.
#[allow(clippy::arithmetic_side_effects)] // field negation
fn generator_key_of<P: EdwardsParams>(env: &Env, negated: bool) -> EdwardsPoint {
    let (x, y) = P::GENERATOR;
    ark_point(env, if negated { -x } else { x }, y)
}

/// A valid admin view key.
fn generator_key(env: &Env) -> EdwardsPoint {
    on_embedded_curve!(P => generator_key_of::<P>(env, false))
}

/// A valid admin view key distinct from [`generator_key`].
fn neg_generator_key(env: &Env) -> EdwardsPoint {
    on_embedded_curve!(P => generator_key_of::<P>(env, true))
}

/// Helper struct to hold all test setup
struct TestSetup {
    curve: Curve,
    admin: Address,
    token: Address,
    verifier: Address,
    asp_membership_address: Address,
    asp_non_membership_address: Address,
    asp_membership_client: ASPMembershipClient<'static>,
    asp_non_membership_client: ASPNonMembershipClient<'static>,
}

/// Creates and deploys all contracts needed for testing, including a real
/// `CircomGroth16Verifier` and mock token so the transaction-flow tests below
/// can exercise `transact` end to end (mirrors `pool`'s test setup).
fn setup_test_contracts(env: &Env) -> TestSetup {
    setup_test_contracts_on(env, CURVE)
}

/// [`setup_test_contracts`] with the trees on `curve`.
fn setup_test_contracts_on(env: &Env, curve: Curve) -> TestSetup {
    let admin = Address::generate(env);

    let asp_membership_address =
        env.register(ASPMembership, (admin.clone(), curve, ASP_MEMBERSHIP_LEVELS));
    let asp_membership_client = ASPMembershipClient::new(env, &asp_membership_address);

    let asp_non_membership_address = env.register(ASPNonMembership, (admin.clone(), curve));
    let asp_non_membership_client = ASPNonMembershipClient::new(env, &asp_non_membership_address);

    let verifier_address = env.register(CircomGroth16Verifier, ());

    TestSetup {
        curve,
        admin,
        token: env.register(MockToken, ()),
        verifier: verifier_address,
        asp_membership_address,
        asp_non_membership_address,
        asp_membership_client,
        asp_non_membership_client,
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

fn register_pool_gvk(
    env: &Env,
    setup: &TestSetup,
    maximum_deposit_amount: U256,
    levels: u32,
    policy_flags: u32,
    admin_view_key: EdwardsPoint,
    gvk_mode: u32,
) -> Address {
    register_pool_with(
        env,
        setup,
        0,
        0,
        maximum_deposit_amount,
        levels,
        policy_flags,
        admin_view_key,
        gvk_mode,
    )
}

/// Registers a view-only pool charging `fee` with a minimum deposit of
/// `minimum`, configured as `mk_moving_transact_proof` expects.
fn register_pool_charging(env: &Env, setup: &TestSetup, fee: i128, minimum: i128) -> Address {
    register_pool_with(
        env,
        setup,
        fee,
        minimum,
        U256::from_u32(env, 1000),
        3,
        0,
        generator_key(env),
        VIEW_ONLY,
    )
}

#[allow(clippy::too_many_arguments)]
fn register_pool_with(
    env: &Env,
    setup: &TestSetup,
    fee: i128,
    minimum_deposit_amount: i128,
    maximum_deposit_amount: U256,
    levels: u32,
    policy_flags: u32,
    admin_view_key: EdwardsPoint,
    gvk_mode: u32,
) -> Address {
    // 15 arguments, past the 13 a `ConstructorArgs` tuple holds.
    let args: Vec<Val> = soroban_sdk::vec![
        env,
        setup.admin.into_val(env),
        setup.token.into_val(env),
        setup.curve.into_val(env),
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
        admin_view_key.into_val(env),
        gvk_mode.into_val(env),
    ];
    env.register(PoolGvkContract, args)
}

#[test]
fn pool_gvk_constructor_sets_state() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let max = U256::from_u32(&env, 100);
    let levels = 8u32;
    let admin_view_key = generator_key(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        max.clone(),
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
        admin_view_key.clone(),
        TRACEABLE,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    let stored_admin: Address = env.as_contract(&pool_id, || {
        env.storage()
            .persistent()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic!("expected admin to be stored"))
    });
    let stored_max: U256 = env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .get(&DataKey::MaximumDepositAmount)
            .unwrap_or_else(|| panic!("expected maximum deposit amount to be stored"))
    });
    let root_index = env.as_contract(&pool_id, || {
        MerkleTreeWithHistory::current_root_index(&env)
            .unwrap_or_else(|err| panic!("expected the tree to be initialized: {err:?}"))
    });

    assert_eq!(stored_admin, setup.admin);
    assert_eq!(stored_max, max);
    assert_eq!(root_index, 0);
    assert_eq!(pool.get_curve(), CURVE);
    assert_eq!(pool.get_admin_view_key(), admin_view_key);
    assert_eq!(pool.get_gvk_mode(), TRACEABLE);
    assert_eq!(pool.get_kdf_domain(), String::from_str(&env, KDF_DOMAIN));
    assert_eq!(
        pool.get_policy_flags(),
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT
    );
}

#[test]
fn the_depth_lives_in_the_instance() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let levels = 8u32;
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 100),
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
        generator_key(&env),
        TRACEABLE,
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
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 100),
        levels,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
        generator_key(&env),
        TRACEABLE,
    );

    let state: TreeState = env.as_contract(&pool_id, || {
        env.storage()
            .persistent()
            .get(&MerkleDataKey::State)
            .unwrap_or_else(|| panic!("expected the tree state to be stored"))
    });

    assert_eq!(state.filled_subtrees.len(), levels.saturating_sub(1));
}

#[test]
#[should_panic(expected = "Error(Contract, #14)")] // InvalidPolicyFlags = 14
fn pool_gvk_constructor_rejects_invalid_policy_flags() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 100),
        8,
        !policy::MASK,
        generator_key(&env),
        VIEW_ONLY,
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #15)")] // InvalidGvkMode = 15
fn pool_gvk_constructor_rejects_invalid_gvk_mode() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 100),
        8,
        policy::ALLOWLIST_BIT,
        generator_key(&env),
        0,
    );
}

fn register_with_admin_view_key(env: &Env, key: EdwardsPoint) -> Address {
    let setup = setup_test_contracts(env);
    register_pool_gvk(
        env,
        &setup,
        U256::from_u32(env, 100),
        8,
        policy::ALLOWLIST_BIT,
        key,
        VIEW_ONLY,
    )
}

/// `1/sqrt(a)`: the order-4 points are `(±1/sqrt(a), 0)`.
fn order_four_x<P: EdwardsParams>() -> P::Base {
    P::A.sqrt()
        .and_then(|s| s.inverse())
        .expect("a is a nonzero square")
}

/// An order-8 point, with its coordinates negated as asked.
#[allow(clippy::arithmetic_side_effects)] // field negation
fn order_two_point<P: EdwardsParams>(env: &Env) -> EdwardsPoint {
    ark_point(env, P::Base::from(0u64), -P::Base::from(1u64))
}

#[allow(clippy::arithmetic_side_effects)] // field negation
fn order_four_point<P: EdwardsParams>(env: &Env, neg_x: bool) -> EdwardsPoint {
    let x = order_four_x::<P>();
    ark_point(env, if neg_x { -x } else { x }, P::Base::from(0u64))
}

#[allow(clippy::arithmetic_side_effects)] // field negation
fn order_eight_point<P: EdwardsParams>(env: &Env, neg_x: bool, neg_y: bool) -> EdwardsPoint {
    let p = Point::<P>::order_eight().expect("rational 8-torsion");
    let x = if neg_x { -p.x } else { p.x };
    let y = if neg_y { -p.y } else { p.y };
    ark_point(env, x, y)
}

/// `AdminViewKey` is immutable and has no setter, so a key that can never
/// satisfy the circuit permanently bricks the pool: every `transact` would
/// fail at proof verification with no way to fix it.
///
/// `x + p` reduces to a valid key, so only the range check rejects it.
#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_non_canonical_admin_view_key_x() {
    let env = test_env();
    let key = generator_key(&env);
    let key = EdwardsPoint {
        x: key.x.add(&scalar_modulus(&env, CURVE)),
        y: key.y,
    };
    register_with_admin_view_key(&env, key);
}

#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_non_canonical_admin_view_key_y() {
    let env = test_env();
    let key = generator_key(&env);
    let key = EdwardsPoint {
        x: key.x,
        y: key.y.add(&scalar_modulus(&env, CURVE)),
    };
    register_with_admin_view_key(&env, key);
}

#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_zero_admin_view_key() {
    let env = test_env();
    register_with_admin_view_key(&env, mk_point(&env, 0, 0));
}

#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_off_curve_admin_view_key() {
    let env = test_env();
    register_with_admin_view_key(&env, mk_point(&env, 1, 2));
}

#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_identity_admin_view_key() {
    let env = test_env();
    register_with_admin_view_key(&env, mk_point(&env, 0, 1));
}

#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_order_two_admin_view_key() {
    let env = test_env();
    let key = on_embedded_curve!(P => order_two_point::<P>(&env));
    register_with_admin_view_key(&env, key);
}

#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_order_four_admin_view_key() {
    let env = test_env();
    let key = on_embedded_curve!(P => order_four_point::<P>(&env, false));
    register_with_admin_view_key(&env, key);
}

#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_negated_order_four_admin_view_key() {
    let env = test_env();
    let key = on_embedded_curve!(P => order_four_point::<P>(&env, true));
    register_with_admin_view_key(&env, key);
}

#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_order_eight_admin_view_key() {
    let env = test_env();
    let key = on_embedded_curve!(P => order_eight_point::<P>(&env, false, false));
    register_with_admin_view_key(&env, key);
}

#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_order_eight_admin_view_key_neg_x() {
    let env = test_env();
    let key = on_embedded_curve!(P => order_eight_point::<P>(&env, true, false));
    register_with_admin_view_key(&env, key);
}

#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_order_eight_admin_view_key_neg_y() {
    let env = test_env();
    let key = on_embedded_curve!(P => order_eight_point::<P>(&env, false, true));
    register_with_admin_view_key(&env, key);
}

#[test]
#[should_panic(expected = "Error(Contract, #17)")] // InvalidAdminViewKey = 17
fn pool_gvk_constructor_rejects_order_eight_admin_view_key_neg_xy() {
    let env = test_env();
    let key = on_embedded_curve!(P => order_eight_point::<P>(&env, true, true));
    register_with_admin_view_key(&env, key);
}

#[allow(clippy::arithmetic_side_effects)] // field arithmetic
fn small_order_matches_the_eight_torsion<P: EdwardsParams>(curve: Curve) {
    let env = test_env();
    let zero = P::Base::from(0u64);
    let one = P::Base::from(1u64);
    let torsion = [
        ark_point(&env, zero, one),
        ark_point(&env, zero, -one),
        ark_point(&env, order_four_x::<P>(), zero),
        ark_point(&env, -order_four_x::<P>(), zero),
        order_eight_point::<P>(&env, false, false),
        order_eight_point::<P>(&env, true, false),
        order_eight_point::<P>(&env, false, true),
        order_eight_point::<P>(&env, true, true),
    ];
    for p in &torsion {
        assert!(
            p.is_on_curve(curve) && p.has_small_order(curve),
            "{curve:?}"
        );
    }
    let (gx, gy) = P::GENERATOR;
    for g in [ark_point(&env, gx, gy), ark_point(&env, -gx, gy)] {
        assert!(
            g.is_on_curve(curve) && !g.has_small_order(curve),
            "{curve:?}"
        );
    }
    assert!(!mk_point(&env, 1, 2).is_on_curve(curve), "{curve:?}");
}

#[test]
fn has_small_order_matches_the_eight_torsion() {
    small_order_matches_the_eight_torsion::<BabyJubJub>(Curve::Bn254);
    small_order_matches_the_eight_torsion::<Jubjub>(Curve::Bls12_381);
}

#[test]
fn pool_gvk_constructor_accepts_subgroup_admin_view_keys() {
    let env = test_env();
    let mut keys = alloc::vec![generator_key(&env), neg_generator_key(&env)];
    // The BN254 testnet's admin view key.
    if CURVE == Curve::Bn254 {
        keys.push(ark_point::<ArkFr>(
            &env,
            MontFp!(
                "13251217480239285067729835136753440448520662553562064354198374928107380238783"
            ),
            MontFp!("8211928541513156342501887772690352868376962862021814735593036593447638044991"),
        ));
    }
    for key in keys {
        let pool = register_with_admin_view_key(&env, key.clone());
        assert_eq!(
            PoolGvkContractClient::new(&env, &pool).get_admin_view_key(),
            key
        );
    }
}

#[test]
fn pool_gvk_getters_round_trip() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let admin_view_key = generator_key(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT,
        admin_view_key.clone(),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    assert_eq!(pool.get_admin_view_key(), admin_view_key);
    assert_eq!(pool.get_gvk_mode(), VIEW_ONLY);
    assert_eq!(pool.get_policy_flags(), policy::ALLOWLIST_BIT);

    let root = pool.get_root();
    assert!(pool.is_known_root(&root));

    let nullifier = U256::from_u32(&env, 42);
    assert!(!pool.is_spent(&nullifier));

    assert_eq!(
        pool.get_asp_membership_root(),
        setup.asp_membership_client.get_root()
    );
    assert_eq!(
        pool.get_asp_non_membership_root(),
        setup.asp_non_membership_client.get_root()
    );
}

#[test]
fn pool_gvk_update_admin_transfers_control() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    let new_admin = Address::generate(&env);
    pool.update_admin(&new_admin);
    pool.accept_admin();

    let stored_admin: Address = env.as_contract(&pool_id, || {
        env.storage()
            .persistent()
            .get(&DataKey::Admin)
            .unwrap_or_else(|| panic!("expected admin to be stored"))
    });
    assert_eq!(stored_admin, new_admin);
}

#[test]
fn the_old_admin_keeps_control_until_acceptance() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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

#[test]
fn accept_admin_without_a_pending_admin_is_refused() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    assert_eq!(pool.try_accept_admin(), Err(Ok(Error::NoPendingAdmin)));
}

#[test]
fn cancel_admin_transfer_clears_the_pending_admin() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    let new_admin = Address::generate(&env);
    env.mock_all_auths();
    pool.update_admin(&new_admin);
    assert_eq!(pool.get_pending_admin(), Some(new_admin));

    pool.cancel_admin_transfer();

    assert_eq!(pool.get_pending_admin(), None);
    assert_eq!(pool.get_admin(), setup.admin);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
fn update_admin_errors_when_admin_unset() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    let new_admin = Address::generate(&env);

    env.as_contract(&pool_id, || {
        env.storage().persistent().remove(&DataKey::Admin);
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
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    pool.update_admin(&Address::generate(&env));
}

#[test]
fn pool_gvk_update_asp_membership_transfers_control() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    let new_asp_membership = deploy_same_code(
        &env,
        &setup.asp_membership_address,
        (setup.admin.clone(), CURVE, ASP_MEMBERSHIP_LEVELS),
    );
    pool.update_asp_membership(&new_asp_membership);

    let stored: Address = env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .get(&DataKey::ASPMembership)
            .unwrap_or_else(|| panic!("expected ASP membership address to be stored"))
    });
    assert_eq!(stored, new_asp_membership);
}

#[test]
fn pool_gvk_update_asp_non_membership_transfers_control() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    let new_asp_non_membership = deploy_same_code(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), CURVE),
    );
    pool.update_asp_non_membership(&new_asp_non_membership);

    let stored: Address = env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .get(&DataKey::ASPNonMembership)
            .unwrap_or_else(|| panic!("expected ASP non-membership address to be stored"))
    });
    assert_eq!(stored, new_asp_non_membership);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn pool_gvk_update_asp_membership_requires_admin() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    pool.update_asp_membership(&Address::generate(&env));
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn pool_gvk_update_asp_non_membership_requires_admin() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    pool.update_asp_non_membership(&Address::generate(&env));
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
    let args: Vec<Val> = soroban_sdk::vec![
        &env,
        setup.admin.into_val(&env),
        setup.token.into_val(&env),
        CURVE.into_val(&env),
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
        generator_key(&env).into_val(&env),
        VIEW_ONLY.into_val(&env),
    ];
    env.register(PoolGvkContract, args);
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
    let args: Vec<Val> = soroban_sdk::vec![
        &env,
        setup.admin.into_val(&env),
        setup.token.into_val(&env),
        CURVE.into_val(&env),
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
        generator_key(&env).into_val(&env),
        VIEW_ONLY.into_val(&env),
    ];
    env.register(PoolGvkContract, args);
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
    register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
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
    register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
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
    register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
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
    register_pool_with(
        &env,
        &setup,
        i128::MAX,
        1,
        maximum,
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
}

#[test]
fn constructor_stores_the_fee_and_the_minimum() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_charging(&env, &setup, 5, 10);

    assert_eq!(PoolGvkContractClient::new(&env, &pool_id).get_fee(), 5);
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

    register_pool_with(
        &env,
        &setup,
        5,
        10,
        maximum,
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
}

#[test]
fn update_asp_membership_refuses_a_tree_of_another_code() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    use soroban_sdk::events::Event;
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let new_tree = deploy_same_code(
        &env,
        &setup.asp_membership_address,
        (setup.admin.clone(), CURVE, ASP_MEMBERSHIP_LEVELS),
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
    use soroban_sdk::events::Event;
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let new_tree = deploy_same_code(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), CURVE),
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .set(&DataKey::ASPNonMembershipWasmHash, &mk_bytesn32(&env, 7));
    });
    env.mock_all_auths();
    let allowlist = deploy_same_code(
        &env,
        &setup.asp_membership_address,
        (setup.admin.clone(), CURVE, ASP_MEMBERSHIP_LEVELS),
    );
    let blocklist = deploy_same_code(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), CURVE),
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.as_contract(&pool_id, || {
        env.storage()
            .instance()
            .set(&DataKey::ASPMembershipWasmHash, &mk_bytesn32(&env, 7));
    });
    env.mock_all_auths();
    let allowlist = deploy_same_code(
        &env,
        &setup.asp_membership_address,
        (setup.admin.clone(), CURVE, ASP_MEMBERSHIP_LEVELS),
    );
    let blocklist = deploy_same_code(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), CURVE),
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    env.as_contract(&pool_id, || {
        let instance = env.storage().instance();
        instance.set(&DataKey::ASPMembershipWasmHash, &mk_bytesn32(&env, 1));
        instance.set(&DataKey::ASPNonMembershipWasmHash, &mk_bytesn32(&env, 2));
    });

    assert_eq!(
        PoolGvkContractClient::new(&env, &pool_id).get_asp_wasm_hashes(),
        (mk_bytesn32(&env, 1), mk_bytesn32(&env, 2))
    );
}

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
    env.as_contract(pool, || hash_ext_data(env, CURVE, ext, token))
}

/// Create a mock Groth16 proof for testing: a dummy proof with valid curve
/// points. Actual proof validity is not checked in these unit tests, since
/// a real `CircomGroth16Verifier` always rejects a proof this shallow — the
/// tests below all exercise checks that run before or independently of that
/// rejection.
fn mk_mock_groth16_proof(env: &Env) -> Groth16Proof {
    let g1_bytes = {
        let mut bytes = [0u8; 64];
        bytes[31] = 1;
        bytes[63] = 2;
        bytes
    };
    let g2_bytes = {
        let mut bytes = [0u8; 128];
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

fn mk_ciphertext(env: &Env, x: u32, y: u32, c1: u32, c2: u32, c3: u32) -> GvkCiphertext {
    GvkCiphertext {
        r: mk_point(env, x, y),
        c1: U256::from_u32(env, c1),
        c2: U256::from_u32(env, c2),
        c3: U256::from_u32(env, c3),
    }
}

fn mk_output_ciphertexts(env: &Env) -> Vec<GvkCiphertext> {
    let mut v = Vec::new(env);
    v.push_back(mk_ciphertext(env, 20, 21, 22, 23, 24));
    v.push_back(mk_ciphertext(env, 30, 31, 32, 33, 34));
    v
}

/// Build `n` input ciphertexts with distinct, arbitrary values. Only ever
/// called with `n <= 1` in this test module (the fixed single-nullifier
/// scenario `mk_transact_proof` builds), so a fixed lookup table sidesteps
/// `clippy::arithmetic_side_effects` without an unused overflow guard.
fn mk_input_ciphertexts(env: &Env, n: u32) -> Vec<GvkCiphertext> {
    const VALUES: [(u32, u32, u32, u32, u32); 2] = [(10, 11, 12, 13, 14), (15, 16, 17, 18, 19)];
    let mut v = Vec::new(env);
    for &(x, y, c1, c2, c3) in VALUES.iter().take(n as usize) {
        v.push_back(mk_ciphertext(env, x, y, c1, c2, c3));
    }
    v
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

/// Baseline transact proof with valid pool root, ext hash, public amount,
/// and correctly-shaped (but arbitrary-valued) GVK ciphertexts for
/// `gvk_mode`.
fn mk_transact_proof(
    env: &Env,
    pool: &PoolGvkContractClient,
    token: &Address,
    asp_membership_root: U256,
    asp_non_membership_root: U256,
    nullifier: u32,
    gvk_mode: u32,
) -> (Proof, ExtData) {
    let root = pool.get_root();
    let ext = mk_ext_data(env, Address::generate(env), 0);
    let ext_hash = compute_ext_hash(env, &pool.address, token, &ext);
    let input_gvk_ciphertexts = if gvk::requires_input_encryption(gvk_mode) {
        mk_input_ciphertexts(env, 2)
    } else {
        Vec::new(env)
    };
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
        output_gvk_ciphertexts: mk_output_ciphertexts(env),
        input_gvk_ciphertexts,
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
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        flags,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
        VIEW_ONLY,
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
    setup.verifier = env.register(AcceptingVerifier, (CURVE,));
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        flags,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let sender = Address::generate(&env);

    let (member_root, non_member_root) = asp_roots(&setup);
    let non_canonical = scalar_modulus(&env, CURVE);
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
        VIEW_ONLY,
    );

    assert!(
        matches!(pool.try_transact(&proof, &ext, &sender), Ok(Ok(()))),
        "expected ASP root field to be skipped for flags={flags}"
    );
}

/// The ext hash is wrong too, and answers `WrongExtHash` if the root check
/// moves after it, so the test pins `UnknownRoot`, not just an error.
#[test]
fn transact_rejects_unknown_root() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let ext = mk_ext_data(&env, Address::generate(&env), 0);
    let (asp_membership_root, asp_non_membership_root) = asp_roots(&setup);

    let proof = Proof {
        proof: mk_mock_groth16_proof(&env),
        root: U256::from_u32(&env, 0xFF), // not a known root
        input_nullifiers: mk_nullifiers(&env, 0xAB),
        output_commitment0: U256::from_u32(&env, 0x01),
        output_commitment1: U256::from_u32(&env, 0x02),
        public_amount: U256::from_u32(&env, 0),
        ext_data_hash: mk_bytesn32(&env, 0xEE),
        asp_membership_root,
        asp_non_membership_root,
        output_gvk_ciphertexts: mk_output_ciphertexts(&env),
        input_gvk_ciphertexts: Vec::new(&env),
    };

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::UnknownRoot))
    ));
}

/// With the hash check removed the call still fails at the verifier, so the
/// test pins `WrongExtHash`, not just an error.
#[test]
fn transact_rejects_bad_ext_hash() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let root = pool.get_root();
    let ext = mk_ext_data(&env, Address::generate(&env), 0);
    let (asp_membership_root, asp_non_membership_root) = asp_roots(&setup);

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
        output_gvk_ciphertexts: mk_output_ciphertexts(&env),
        input_gvk_ciphertexts: Vec::new(&env),
    };

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::WrongExtHash))
    ));
}

/// With the public amount check removed the call still fails at the verifier,
/// so the test pins `WrongExtAmount`, not just an error.
#[test]
fn transact_rejects_bad_public_amount() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let root = pool.get_root();
    let ext = mk_ext_data(&env, Address::generate(&env), 0);
    let ext_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);
    let (asp_membership_root, asp_non_membership_root) = asp_roots(&setup);

    let proof = Proof {
        proof: mk_mock_groth16_proof(&env),
        root,
        input_nullifiers: mk_nullifiers(&env, 0xDD),
        output_commitment0: U256::from_u32(&env, 0x05),
        output_commitment1: U256::from_u32(&env, 0x06),
        public_amount: U256::from_u32(&env, 1), // should be 0 for ext_amount=0
        ext_data_hash: ext_hash,
        asp_membership_root,
        asp_non_membership_root,
        output_gvk_ciphertexts: mk_output_ciphertexts(&env),
        input_gvk_ciphertexts: Vec::new(&env),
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
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let (mut proof, mut ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xA1,
        VIEW_ONLY,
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
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let r = scalar_modulus(&env, CURVE);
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
            VIEW_ONLY,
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
fn transact_rejects_non_canonical_nullifier() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let root = pool.get_root();
    let ext = mk_ext_data(&env, Address::generate(&env), 0);
    let ext_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);
    let (asp_membership_root, asp_non_membership_root) = asp_roots(&setup);

    let proof = Proof {
        proof: mk_mock_groth16_proof(&env),
        root,
        input_nullifiers: {
            let mut v: Vec<U256> = Vec::new(&env);
            v.push_back(scalar_modulus(&env, CURVE));
            v.push_back(U256::from_u32(&env, 0x07));
            v
        },
        output_commitment0: U256::from_u32(&env, 0x07),
        output_commitment1: U256::from_u32(&env, 0x08),
        public_amount: U256::from_u32(&env, 0),
        ext_data_hash: ext_hash,
        asp_membership_root,
        asp_non_membership_root,
        output_gvk_ciphertexts: mk_output_ciphertexts(&env),
        input_gvk_ciphertexts: Vec::new(&env),
    };

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::NonCanonicalPublicInput))
    ));
}

#[test]
fn transact_rejects_non_canonical_output_commitment() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let root = pool.get_root();
    let ext = mk_ext_data(&env, Address::generate(&env), 0);
    let ext_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);
    let (asp_membership_root, asp_non_membership_root) = asp_roots(&setup);

    let proof = Proof {
        proof: mk_mock_groth16_proof(&env),
        root,
        input_nullifiers: mk_nullifiers(&env, 0xEE),
        output_commitment0: scalar_modulus(&env, CURVE),
        output_commitment1: U256::from_u32(&env, 0x08),
        public_amount: U256::from_u32(&env, 0),
        ext_data_hash: ext_hash,
        asp_membership_root,
        asp_non_membership_root,
        output_gvk_ciphertexts: mk_output_ciphertexts(&env),
        input_gvk_ciphertexts: Vec::new(&env),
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
fn transact_does_not_reject_boundary_canonical_public_input() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let root = pool.get_root();
    let ext = mk_ext_data(&env, Address::generate(&env), 0);
    let ext_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);
    let (asp_membership_root, asp_non_membership_root) = asp_roots(&setup);
    let one = U256::from_u32(&env, 1);

    let proof = Proof {
        proof: mk_mock_groth16_proof(&env),
        root,
        input_nullifiers: {
            let mut v: Vec<U256> = Vec::new(&env);
            v.push_back(scalar_modulus(&env, CURVE).sub(&one).sub(&one));
            v.push_back(scalar_modulus(&env, CURVE).sub(&one));
            v
        },
        output_commitment0: scalar_modulus(&env, CURVE).sub(&one),
        output_commitment1: U256::from_u32(&env, 0x08),
        public_amount: U256::from_u32(&env, 0),
        ext_data_hash: ext_hash,
        asp_membership_root,
        asp_non_membership_root,
        output_gvk_ciphertexts: mk_output_ciphertexts(&env),
        input_gvk_ciphertexts: Vec::new(&env),
    };

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::InvalidProof))
    ));
}

#[test]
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
fn transact_accepts_a_previous_asp_membership_root() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    let (stale_root, non_member_root) = asp_roots(&setup);
    setup
        .asp_membership_client
        .insert_leaf(&U256::from_u32(&env, 1));
    assert_ne!(setup.asp_membership_client.get_root(), stale_root);

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        stale_root,
        non_member_root,
        0xB8,
        VIEW_ONLY,
    );
    // Checked after the ASP roots, so reaching it means the stale root passed.
    proof.output_commitment0 = scalar_modulus(&env, CURVE);

    assert!(matches!(
        pool.try_transact(&proof, &ext, &Address::generate(&env)),
        Err(Ok(Error::NonCanonicalPublicInput))
    ));
}

#[test]
fn transact_rejects_an_evicted_asp_membership_root() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
        VIEW_ONLY,
    );
    proof.output_commitment0 = scalar_modulus(&env, CURVE);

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
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::BLOCKLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();

    let (member_root, stale_root) = asp_roots(&setup);
    setup
        .asp_non_membership_client
        .insert_leaf(&U256::from_u32(&env, 1), &U256::from_u32(&env, 1));

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        stale_root,
        0xBA,
        VIEW_ONLY,
    );
    proof.output_commitment0 = scalar_modulus(&env, CURVE);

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
    pool: &PoolGvkContractClient,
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
        VIEW_ONLY,
    );
    proof.output_commitment0 = scalar_modulus(env, CURVE);
    (proof, ext)
}

/// The pool accepts an allowlist deployed as an executable reference while the
/// reference points at the tree code. Once the owner points the reference at
/// other code the pool stops calling the tree, and the admin can still replace
/// it.
#[test]
fn the_pool_refuses_an_allowlist_whose_code_changed() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let (allowlist, owner) = deploy_by_reference(
        &env,
        &setup.asp_membership_address,
        (setup.admin.clone(), CURVE, ASP_MEMBERSHIP_LEVELS),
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
fn the_pool_refuses_a_blocklist_whose_code_changed() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::BLOCKLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let (blocklist, owner) = deploy_by_reference(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), CURVE),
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
fn transact_ignores_the_code_of_a_tree_the_policy_skips() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let (blocklist, owner) = deploy_by_reference(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), CURVE),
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
fn a_swap_and_restore_forges_a_root_the_pool_accepts() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::BLOCKLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let (blocklist, owner) = deploy_by_reference(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), CURVE),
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
    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        forged,
        0xBE,
        VIEW_ONLY,
    );
    proof.output_commitment0 = scalar_modulus(&env, CURVE);
    assert_eq!(
        pool.try_transact(&proof, &ext, &Address::generate(&env)),
        Err(Ok(Error::NonCanonicalPublicInput))
    );
}

#[test]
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
fn transact_errors_when_policy_flags_unset() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    env.as_contract(&pool_id, || {
        env.storage().instance().remove(&DataKey::PolicyFlags);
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
        VIEW_ONLY,
    );

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::NotInitialized))
    ));
}

#[test]
fn transact_rejects_wrong_output_gvk_ciphertext_count() {
    for gvk_mode in [VIEW_ONLY, TRACEABLE] {
        let env = test_env();
        let setup = setup_test_contracts(&env);
        let pool_id = register_pool_gvk(
            &env,
            &setup,
            U256::from_u32(&env, 1000),
            3,
            0,
            generator_key(&env),
            gvk_mode,
        );
        let pool = PoolGvkContractClient::new(&env, &pool_id);
        env.mock_all_auths();
        let sender = Address::generate(&env);
        let (member_root, non_member_root) = asp_roots(&setup);

        let (mut proof, ext) = mk_transact_proof(
            &env,
            &pool,
            &setup.token,
            member_root,
            non_member_root,
            0xC1,
            gvk_mode,
        );
        // Only one output ciphertext instead of the required two.
        let mut wrong_outputs = Vec::new(&env);
        wrong_outputs.push_back(mk_ciphertext(&env, 1, 2, 3, 4, 5));
        proof.output_gvk_ciphertexts = wrong_outputs;

        assert!(
            matches!(
                pool.try_transact(&proof, &ext, &sender),
                Err(Ok(Error::WrongGvkCiphertextCount))
            ),
            "gvk_mode={gvk_mode} should reject a wrong output ciphertext count"
        );
    }
}

#[test]
fn transact_rejects_wrong_input_gvk_ciphertext_count_when_traceable() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        TRACEABLE,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let sender = Address::generate(&env);
    let (member_root, non_member_root) = asp_roots(&setup);

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xC2,
        TRACEABLE,
    );
    // Traceable mode requires one input ciphertext per nullifier (two here);
    // leave it empty instead.
    proof.input_gvk_ciphertexts = Vec::new(&env);

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::WrongGvkCiphertextCount))
    ));
}

#[test]
fn transact_rejects_input_gvk_ciphertexts_present_when_view_only() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let sender = Address::generate(&env);
    let (member_root, non_member_root) = asp_roots(&setup);

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xC3,
        VIEW_ONLY,
    );
    // View-only requires zero input ciphertexts; smuggle one in.
    proof.input_gvk_ciphertexts = mk_input_ciphertexts(&env, 1);

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::WrongGvkCiphertextCount))
    ));
}

#[test]
fn transact_rejects_non_canonical_gvk_ciphertext_field() {
    for gvk_mode in [VIEW_ONLY, TRACEABLE] {
        let env = test_env();
        let setup = setup_test_contracts(&env);
        let pool_id = register_pool_gvk(
            &env,
            &setup,
            U256::from_u32(&env, 1000),
            3,
            0,
            generator_key(&env),
            gvk_mode,
        );
        let pool = PoolGvkContractClient::new(&env, &pool_id);
        env.mock_all_auths();
        let sender = Address::generate(&env);
        let (member_root, non_member_root) = asp_roots(&setup);

        let (mut proof, ext) = mk_transact_proof(
            &env,
            &pool,
            &setup.token,
            member_root,
            non_member_root,
            0xC4,
            gvk_mode,
        );
        let mut bad_output = proof.output_gvk_ciphertexts.get(0).expect("output ct 0");
        bad_output.c1 = scalar_modulus(&env, CURVE);
        proof.output_gvk_ciphertexts.set(0, bad_output);

        assert!(
            matches!(
                pool.try_transact(&proof, &ext, &sender),
                Err(Ok(Error::NonCanonicalPublicInput))
            ),
            "gvk_mode={gvk_mode} should reject a non-canonical ciphertext field"
        );
    }
}

/// A ciphertext field of the modulus minus one is canonical, so the call
/// reaches the verifier. Excluding only `NonCanonicalPublicInput` would pass on
/// an earlier refusal too.
#[test]
fn transact_does_not_reject_boundary_canonical_gvk_ciphertext_field() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let sender = Address::generate(&env);
    let (member_root, non_member_root) = asp_roots(&setup);
    let one = U256::from_u32(&env, 1);

    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xC5,
        VIEW_ONLY,
    );
    let mut boundary_output = proof.output_gvk_ciphertexts.get(0).expect("output ct 0");
    boundary_output.c1 = scalar_modulus(&env, CURVE).sub(&one);
    proof.output_gvk_ciphertexts.set(0, boundary_output);

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::InvalidProof))
    ));
}

/// The caller cannot influence the admin view key `D` fed into the
/// verifier: there is no `D` field on `Proof` at all, so `verify_proof`
/// always injects the contract's own stored `AdminViewKey` regardless of
/// what's passed anywhere else — structurally enforced by `Proof`'s shape,
/// not by a runtime check. This test pins the observable consequence:
/// two pools with different admin view keys but byte-identical transact
/// inputs (same proof, same ext data) are indistinguishable to the caller.
/// Both calls reach the verifier (a real `CircomGroth16Verifier` with no
/// verifying key configured, so it always errors on the public-input
/// count) and fail with the exact same error, regardless of which admin
/// view key the pool holds — because nothing about the call the caller
/// makes changed between the two pools.
fn transact_with_admin_view_key(
    env: &Env,
    setup: &TestSetup,
    admin_view_key: EdwardsPoint,
    member_root: U256,
    non_member_root: U256,
) -> bool {
    let pool_id = register_pool_gvk(
        env,
        setup,
        U256::from_u32(env, 1000),
        3,
        0,
        admin_view_key,
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(env, &pool_id);
    env.mock_all_auths();
    let sender = Address::generate(env);

    let (proof, ext) = mk_transact_proof(
        env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xC6,
        VIEW_ONLY,
    );

    let result = pool.try_transact(&proof, &ext, &sender);
    assert!(result.is_err(), "expected transact to fail: {result:?}");
    matches!(result, Err(Ok(Error::InvalidProof)))
}

#[test]
fn transact_never_accepts_caller_supplied_admin_view_key() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let (member_root, non_member_root) = asp_roots(&setup);

    let is_invalid_proof_a = transact_with_admin_view_key(
        &env,
        &setup,
        generator_key(&env),
        member_root.clone(),
        non_member_root.clone(),
    );
    let is_invalid_proof_b = transact_with_admin_view_key(
        &env,
        &setup,
        neg_generator_key(&env),
        member_root,
        non_member_root,
    );

    assert_eq!(
        is_invalid_proof_a, is_invalid_proof_b,
        "changing the pool's admin view key must not change the caller-observable transact outcome"
    );
}

// No test in this crate can drive a full `transact` success path (there's
// no real Groth16 verifying key to prove against, same limitation `pool`'s
// own suite has — see `test_pool_events_exact_shapes` there), so these
// tests pin `NewCommitmentEvent`/`NewNullifierEvent`'s exact XDR shape (now
// carrying `gvk_ciphertext` directly, no separate memo event) by publishing
// them directly via `env.as_contract`, exactly like `pool`'s precedent.

#[test]
fn pool_gvk_commitment_event_carries_ciphertext() {
    use crate::NewCommitmentEvent;
    use soroban_sdk::events::Event;

    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let commitment = U256::from_u32(&env, 123);
    let encrypted_output = Bytes::from_array(&env, &[0u8; 120]);
    let ciphertext = mk_ciphertext(&env, 20, 21, 22, 23, 24);

    env.as_contract(&pool_id, || {
        NewCommitmentEvent {
            commitment: commitment.clone(),
            index: 0,
            encrypted_output: encrypted_output.clone(),
            gvk_ciphertext: ciphertext.clone(),
        }
        .publish(&env);
    });

    let events = env.events().all();
    assert_eq!(events.events().len(), 1);

    let expected = NewCommitmentEvent {
        commitment,
        index: 0,
        encrypted_output,
        gvk_ciphertext: ciphertext,
    }
    .to_xdr(&env, &pool_id);
    assert_eq!(events.events()[0], expected);
}

#[test]
fn pool_gvk_nullifier_event_carries_ciphertext_only_when_traceable() {
    use crate::NewNullifierEvent;
    use soroban_sdk::events::Event;

    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        TRACEABLE,
    );
    let nullifier = U256::from_u32(&env, 456);
    let ciphertext = mk_ciphertext(&env, 10, 11, 12, 13, 14);

    env.as_contract(&pool_id, || {
        NewNullifierEvent {
            nullifier: nullifier.clone(),
            gvk_ciphertext: Some(ciphertext.clone()),
        }
        .publish(&env);
        NewNullifierEvent {
            nullifier: nullifier.clone(),
            gvk_ciphertext: None,
        }
        .publish(&env);
    });

    let events = env.events().all();
    assert_eq!(events.events().len(), 2);

    let expected_traceable = NewNullifierEvent {
        nullifier: nullifier.clone(),
        gvk_ciphertext: Some(ciphertext),
    }
    .to_xdr(&env, &pool_id);
    assert_eq!(events.events()[0], expected_traceable);

    let expected_view_only = NewNullifierEvent {
        nullifier,
        gvk_ciphertext: None,
    }
    .to_xdr(&env, &pool_id);
    assert_eq!(events.events()[1], expected_view_only);
}

// Every test above either fails before `verify_proof` is reached, or checks
// event *shapes* without going through `transact` at all — because the
// workspace's shared `CircomGroth16Verifier` (registered by
// `setup_test_contracts`) embeds a compile-time verification key for an
// 11-public-input policy circuit (wired via `.cargo/config.toml`'s
// `VERIFIER_VK_JSON`), which can never match a
// GVK-shaped public input vector (19+ elements once the ciphertext tail is
// included) — every call through it fails on `Groth16Error::
// MalformedPublicInputs` before the pairing check ever runs.
//
// To actually observe a *successful* `transact` and its GVK-carrying events,
// this section deploys `TestVerifier`, a minimal Groth16 verifier that stores
// an arbitrary verification key supplied at construction (rather than one
// baked in at compile time), and proves a real Groth16 proof against a
// trivial toy circuit (`NInputCircuit`, generalizing
// `circom_groth16_verifier`'s own test fixture, `ElevenInputCircuit`) whose
// public inputs are unconstrained except the first, tied to a matching
// witness — so it's satisfiable for any chosen values, letting the fixture
// match `verify_proof`'s exact public-input sequence for a specific,
// concrete transaction. The toy circuit is proved over BN254, so this section's
// pools and trees are on BN254 whatever the embedded key's curve.

/// Placeholder used to reserve the final pool address.
#[contract]
struct ReservedPoolAddress;

#[contractimpl]
impl ReservedPoolAddress {
    pub fn noop() {}
}

/// Minimal Groth16 verifier storing an arbitrary verification key supplied at
/// construction. Unlike `circom_groth16_verifier::CircomGroth16Verifier`
/// (whose VK is embedded at compile time, fixed workspace-wide to an
/// 11-public-input policy circuit), this lets each test prove against its
/// own toy circuit sized to match a specific GVK public-input vector.
#[contract]
struct TestVerifier;

#[contractimpl]
impl TestVerifier {
    pub fn __constructor(env: Env, vk: VerificationKeyBytes) {
        env.storage()
            .instance()
            .set(&soroban_sdk::symbol_short!("vk"), &vk);
    }

    pub fn get_curve(_env: Env) -> Curve {
        Curve::Bn254
    }

    pub fn verify(
        env: Env,
        proof: Groth16Proof,
        public_inputs: Vec<U256>,
    ) -> Result<bool, contract_types::Groth16Error> {
        let vk: VerificationKeyBytes = env
            .storage()
            .instance()
            .get(&soroban_sdk::symbol_short!("vk"))
            .expect("TestVerifier not initialized");
        circom_groth16_verifier::verify_with_key_bytes(&env, &vk, proof, public_inputs)
    }
}

/// A toy circuit exposing `inputs.len()` public inputs. Only the first is
/// constrained (tied to a matching witness), so it's satisfiable for any
/// chosen values — generalizes `circom_groth16_verifier::test::
/// ElevenInputCircuit` to an arbitrary length.
#[derive(Clone)]
struct NInputCircuit {
    inputs: alloc::vec::Vec<ArkFr>,
}

impl ConstraintSynthesizer<ArkFr> for NInputCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<ArkFr>) -> Result<(), SynthesisError> {
        let mut input_vars = alloc::vec::Vec::with_capacity(self.inputs.len());
        for value in &self.inputs {
            input_vars.push(cs.new_input_variable(|| Ok(*value))?);
        }
        let witness = cs.new_witness_variable(|| Ok(self.inputs[0]))?;
        let a_lc = witness.into();
        let b_lc = Variable::One.into();
        let c_lc = input_vars[0].into();
        cs.enforce_r1cs_constraint(|| a_lc, || b_lc, || c_lc)?;
        Ok(())
    }
}

fn seeded_rng() -> StdRng {
    StdRng::seed_from_u64(7)
}

fn groth16_proof_from_ark(env: &Env, proof: &ArkProof<Bn254>) -> Groth16Proof {
    Groth16Proof {
        a: Bytes::from_slice(env, &g1_bytes::<zk_primitives::Bn254>(&proof.a)),
        b: Bytes::from_slice(env, &g2_bytes::<zk_primitives::Bn254>(&proof.b)),
        c: Bytes::from_slice(env, &g1_bytes::<zk_primitives::Bn254>(&proof.c)),
    }
}

fn vk_bytes_from_ark(env: &Env, vk: &VerifyingKey<Bn254>) -> VerificationKeyBytes {
    let g1 = |p| {
        let bytes = g1_bytes::<zk_primitives::Bn254>(p);
        BytesN::from_array(
            env,
            &bytes.try_into().expect("a BN254 G1 point is 64 bytes"),
        )
    };
    let g2 = |p| {
        let bytes = g2_bytes::<zk_primitives::Bn254>(p);
        BytesN::from_array(
            env,
            &bytes.try_into().expect("a BN254 G2 point is 128 bytes"),
        )
    };
    let mut ic = Vec::new(env);
    for point in &vk.gamma_abc_g1 {
        ic.push_back(g1(point));
    }
    VerificationKeyBytes {
        alpha: g1(&vk.alpha_g1),
        beta: g2(&vk.beta_g2),
        gamma: g2(&vk.gamma_g2),
        delta: g2(&vk.delta_g2),
        ic,
    }
}

/// Generate a real Groth16 (VK, proof) pair proving `NInputCircuit(values)`,
/// i.e. one that verifies if and only if the public inputs equal `values` in
/// this exact order.
fn groth16_fixture_for(env: &Env, values: &[ArkFr]) -> (VerificationKeyBytes, Groth16Proof) {
    let mut rng = seeded_rng();
    let circuit = NInputCircuit {
        inputs: values.to_vec(),
    };
    let params = Groth16::<Bn254, CircomReduction>::generate_random_parameters_with_reduction(
        circuit.clone(),
        &mut rng,
    )
    .expect("toy circuit params failed to generate");
    let proof = Groth16::<Bn254, CircomReduction>::create_random_proof_with_reduction(
        circuit, &params, &mut rng,
    )
    .expect("toy circuit proof failed to generate");
    let vk_bytes = vk_bytes_from_ark(env, &params.vk);
    (vk_bytes, groth16_proof_from_ark(env, &proof))
}

fn ark_fr_from_u256(v: &U256) -> ArkFr {
    let mut buf = [0u8; 32];
    v.to_be_bytes().copy_into_slice(&mut buf);
    ArkFr::from_be_bytes_mod_order(&buf)
}

fn ark_fr_from_bytesn32(v: &BytesN<32>) -> ArkFr {
    ArkFr::from_be_bytes_mod_order(&v.to_array())
}

/// Independently mirrors `PoolGvkContract::verify_proof`'s public-input
/// assembly order (ciphertext tail first, then `D, nonce, root,
/// publicAmount, extDataHash, inputNullifier[], outputCommitment[]` — no ASP
/// roots, since every test using this helper registers with `policy_flags =
/// 0`) so the toy-circuit fixture and the real contract call are checked
/// against the same sequence without one implementation calling the other.
fn expected_ark_public_inputs(
    proof: &Proof,
    admin_view_key: &EdwardsPoint,
) -> alloc::vec::Vec<ArkFr> {
    let mut ciphertexts: alloc::vec::Vec<GvkCiphertext> = alloc::vec::Vec::new();
    for ct in proof.input_gvk_ciphertexts.iter() {
        ciphertexts.push(ct);
    }
    for ct in proof.output_gvk_ciphertexts.iter() {
        ciphertexts.push(ct);
    }

    let mut result: alloc::vec::Vec<ArkFr> = alloc::vec::Vec::new();
    for ct in &ciphertexts {
        result.push(ark_fr_from_u256(&ct.r.x));
        result.push(ark_fr_from_u256(&ct.r.y));
    }
    for ct in &ciphertexts {
        result.push(ark_fr_from_u256(&ct.c1));
    }
    for ct in &ciphertexts {
        result.push(ark_fr_from_u256(&ct.c2));
    }
    for ct in &ciphertexts {
        result.push(ark_fr_from_u256(&ct.c3));
    }

    result.push(ark_fr_from_u256(&admin_view_key.x));
    result.push(ark_fr_from_u256(&admin_view_key.y));
    result.push(ark_fr_from_bytesn32(&proof.ext_data_hash)); // nonce
    result.push(ark_fr_from_u256(&proof.root));
    result.push(ark_fr_from_u256(&proof.public_amount));
    result.push(ark_fr_from_bytesn32(&proof.ext_data_hash)); // ext_data_hash

    for n in proof.input_nullifiers.iter() {
        result.push(ark_fr_from_u256(&n));
    }
    result.push(ark_fr_from_u256(&proof.output_commitment0));
    result.push(ark_fr_from_u256(&proof.output_commitment1));

    result
}

/// Builds a pool, a matching Groth16 fixture, and a ready-to-submit
/// `(Proof, ExtData)` pair for `gvk_mode`/`ext_amount`, without calling
/// `transact`.
fn build_gvk_transact(
    gvk_mode: u32,
    nullifier: u32,
    ext_amount: i32,
    maximum_deposit_amount: u32,
) -> (Env, PoolGvkContractClient<'static>, Proof, ExtData, Address) {
    let env = test_env();
    let mut setup = setup_test_contracts_on(&env, Curve::Bn254);
    setup.verifier = env.register(AcceptingVerifier, (Curve::Bn254,));
    setup.token = env
        .register_stellar_asset_contract_v2(Address::generate(&env))
        .address();
    let admin_view_key = generator_key_of::<BabyJubJub>(&env, false);
    let levels = 3u32;

    // Root is a pure function of `levels` (the empty-tree root), so it can be
    // read off a throwaway pool sharing the same `levels`, before the
    // real, fixture-matched verifier address is known.
    let throwaway_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, maximum_deposit_amount),
        levels,
        0,
        admin_view_key.clone(),
        gvk_mode,
    );
    let root = PoolGvkContractClient::new(&env, &throwaway_id).get_root();

    // Reserve the address used by ext_data_hash before installing the real
    // pool.
    let pool_id = env.register(ReservedPoolAddress, ());

    let ext = mk_ext_data(&env, Address::generate(&env), ext_amount);
    let ext_hash = env.as_contract(&pool_id, || {
        hash_ext_data(&env, Curve::Bn254, &ext, &setup.token)
    });
    let input_gvk_ciphertexts = if gvk::requires_input_encryption(gvk_mode) {
        mk_input_ciphertexts(&env, 2)
    } else {
        Vec::new(&env)
    };

    let input_nullifiers = mk_nullifiers(&env, nullifier);

    let public_amount =
        pool_core::amounts::calculate_public_amount(&env, Curve::Bn254, ext.ext_amount.clone())
            .expect("ext_amount within the 2^248 bound used by these tests");

    let mut proof = Proof {
        proof: mk_mock_groth16_proof(&env), // placeholder, replaced below
        root,
        input_nullifiers,
        output_commitment0: U256::from_u32(&env, 0x01),
        output_commitment1: U256::from_u32(&env, 0x02),
        public_amount,
        ext_data_hash: ext_hash,
        asp_membership_root: U256::from_u32(&env, 0),
        asp_non_membership_root: U256::from_u32(&env, 0),
        output_gvk_ciphertexts: mk_output_ciphertexts(&env),
        input_gvk_ciphertexts,
    };

    let values = expected_ark_public_inputs(&proof, &admin_view_key);
    let (vk_bytes, real_proof) = groth16_fixture_for(&env, &values);
    proof.proof = real_proof;

    let verifier_id = env.register(TestVerifier, (vk_bytes,));

    // Install the real pool at the reserved address, replacing the placeholder.
    let args: Vec<Val> = soroban_sdk::vec![
        &env,
        setup.admin.into_val(&env),
        setup.token.into_val(&env),
        Curve::Bn254.into_val(&env),
        verifier_id.into_val(&env),
        setup.asp_membership_address.into_val(&env),
        setup.asp_non_membership_address.into_val(&env),
        wasm_hash(&setup.asp_membership_address).into_val(&env),
        wasm_hash(&setup.asp_non_membership_address).into_val(&env),
        0i128.into_val(&env),
        0i128.into_val(&env),
        U256::from_u32(&env, maximum_deposit_amount).into_val(&env),
        levels.into_val(&env),
        0u32.into_val(&env),
        String::from_str(&env, KDF_DOMAIN).into_val(&env),
        admin_view_key.into_val(&env),
        gvk_mode.into_val(&env),
    ];
    env.register_at(&pool_id, PoolGvkContract, args);
    if ext_amount < 0 {
        // Stands for the deposit that made the note the withdrawal spends.
        env.as_contract(&pool_id, || {
            totals::record(&env, i128::from(ext_amount.unsigned_abs()), 0)
                .expect("the notes total takes the credit");
        });
    }
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let sender = Address::generate(&env);

    (env, pool, proof, ext, sender)
}

/// Runs a full successful `transact` for `gvk_mode`, using a `TestVerifier`
/// proving a toy circuit matched to this exact call's public inputs, and
/// returns the pool address for the caller to inspect emitted events on.
fn run_successful_gvk_transact(gvk_mode: u32, nullifier: u32) -> (Env, Address /* pool_id */) {
    let (env, pool, proof, ext, sender) = build_gvk_transact(gvk_mode, nullifier, 0, 1000);
    let pool_id = pool.address.clone();

    let result = pool.try_transact(&proof, &ext, &sender);
    assert!(
        result.is_ok(),
        "expected transact to succeed with a matching toy-circuit proof: {result:?}"
    );

    (env, pool_id)
}

#[test]
fn transact_accepts_correct_view_only_ciphertexts_and_emits_commitment_events() {
    use crate::NewCommitmentEvent;
    use soroban_sdk::events::Event;

    let (env, pool_id) = run_successful_gvk_transact(VIEW_ONLY, 0xE1);
    let events = env.events().all().filter_by_contract(&pool_id);
    let events = events.events();

    // Two output commitments, each carrying its GVK ciphertext directly; no
    // nullifier-side ciphertext (view-only never encrypts inputs).
    let output_ciphertexts = mk_output_ciphertexts(&env);
    let expected0 = NewCommitmentEvent {
        commitment: U256::from_u32(&env, 0x01),
        index: 0,
        encrypted_output: Bytes::new(&env),
        gvk_ciphertext: output_ciphertexts.get(0).expect("output ct 0"),
    }
    .to_xdr(&env, &pool_id);
    let expected1 = NewCommitmentEvent {
        commitment: U256::from_u32(&env, 0x02),
        index: 1,
        encrypted_output: Bytes::new(&env),
        gvk_ciphertext: output_ciphertexts.get(1).expect("output ct 1"),
    }
    .to_xdr(&env, &pool_id);

    assert!(
        events.contains(&expected0),
        "missing NewCommitmentEvent+ciphertext for output_commitment0"
    );
    assert!(
        events.contains(&expected1),
        "missing NewCommitmentEvent+ciphertext for output_commitment1"
    );
}

#[test]
fn transact_accepts_correct_traceable_ciphertexts_and_emits_all_events() {
    use crate::{NewCommitmentEvent, NewNullifierEvent};
    use soroban_sdk::events::Event;

    let (env, pool_id) = run_successful_gvk_transact(TRACEABLE, 0xE2);
    let events = env.events().all().filter_by_contract(&pool_id);
    let events = events.events();

    let output_ciphertexts = mk_output_ciphertexts(&env);
    let input_ciphertexts = mk_input_ciphertexts(&env, 2);

    let expected_output0 = NewCommitmentEvent {
        commitment: U256::from_u32(&env, 0x01),
        index: 0,
        encrypted_output: Bytes::new(&env),
        gvk_ciphertext: output_ciphertexts.get(0).expect("output ct 0"),
    }
    .to_xdr(&env, &pool_id);
    let expected_output1 = NewCommitmentEvent {
        commitment: U256::from_u32(&env, 0x02),
        index: 1,
        encrypted_output: Bytes::new(&env),
        gvk_ciphertext: output_ciphertexts.get(1).expect("output ct 1"),
    }
    .to_xdr(&env, &pool_id);
    let expected_nullifier = NewNullifierEvent {
        nullifier: U256::from_u32(&env, 0xE2),
        gvk_ciphertext: Some(input_ciphertexts.get(0).expect("input ct 0")),
    }
    .to_xdr(&env, &pool_id);

    assert!(
        events.contains(&expected_output0),
        "missing NewCommitmentEvent+ciphertext for output_commitment0"
    );
    assert!(
        events.contains(&expected_output1),
        "missing NewCommitmentEvent+ciphertext for output_commitment1"
    );
    assert!(
        events.contains(&expected_nullifier),
        "missing NewNullifierEvent+ciphertext for the traceable input nullifier"
    );
}

#[test]
fn transact_accepts_positive_ext_amount_deposit() {
    let (env, pool, proof, ext, sender) = build_gvk_transact(VIEW_ONLY, 0xE3, 50, 1000);
    let token_addr: Address = env.as_contract(&pool.address, || {
        env.storage()
            .instance()
            .get(&DataKey::Token)
            .expect("token set in constructor")
    });
    let funded = 1_000i128;
    StellarAssetClient::new(&env, &token_addr).mint(&sender, &funded);
    let token = TokenClient::new(&env, &token_addr);
    assert_ne!(sender, ext.recipient);

    let result = pool.try_transact(&proof, &ext, &sender);
    assert!(
        result.is_ok(),
        "expected transact to succeed on the deposit path (ext_amount > 0): {result:?}"
    );
    assert_eq!(token.balance(&sender), funded - 50);
    assert_eq!(token.balance(&pool.address), 50);
    assert_eq!(token.balance(&ext.recipient), 0);
    assert!(pool.is_spent(&U256::from_u32(&env, 0xE3)));
}

#[test]
fn transact_accepts_negative_ext_amount_withdrawal() {
    let (env, pool, proof, ext, sender) = build_gvk_transact(VIEW_ONLY, 0xE4, -50, 1000);
    let token_addr: Address = env.as_contract(&pool.address, || {
        env.storage()
            .instance()
            .get(&DataKey::Token)
            .expect("token set in constructor")
    });
    let funded = 1_000i128;
    StellarAssetClient::new(&env, &token_addr).mint(&pool.address, &funded);
    let token = TokenClient::new(&env, &token_addr);
    assert_ne!(sender, ext.recipient);

    let result = pool.try_transact(&proof, &ext, &sender);
    assert!(
        result.is_ok(),
        "expected transact to succeed on the withdrawal path (ext_amount < 0): {result:?}"
    );
    assert_eq!(token.balance(&pool.address), funded - 50);
    assert_eq!(token.balance(&ext.recipient), 50);
    assert_eq!(token.balance(&sender), 0);
    assert!(pool.is_spent(&U256::from_u32(&env, 0xE4)));
}

#[test]
fn transact_rejects_deposit_over_maximum() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 100),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);

    env.mock_all_auths();
    let sender = Address::generate(&env);
    let ext = mk_ext_data(&env, Address::generate(&env), 101); // exceeds the 100 maximum
    let (asp_membership_root, asp_non_membership_root) = asp_roots(&setup);

    // Mock proof: `internal_transact` rejects the over-cap deposit before
    // proof verification is reached, so the proof itself never needs to be
    // valid.
    let proof = Proof {
        proof: mk_mock_groth16_proof(&env),
        root: pool.get_root(),
        input_nullifiers: mk_nullifiers(&env, 0xD1),
        output_commitment0: U256::from_u32(&env, 0x01),
        output_commitment1: U256::from_u32(&env, 0x02),
        public_amount: U256::from_u32(&env, 0),
        ext_data_hash: compute_ext_hash(&env, &pool_id, &setup.token, &ext),
        asp_membership_root,
        asp_non_membership_root,
        output_gvk_ciphertexts: mk_output_ciphertexts(&env),
        input_gvk_ciphertexts: Vec::new(&env),
    };

    assert!(matches!(
        pool.try_transact(&proof, &ext, &sender),
        Err(Ok(Error::WrongExtAmount))
    ));
}

/// A deposit equal to the cap settles and moves the cap. `AcceptingVerifier`
/// stands in for the pairing check, which this test does not cover.
#[test]
fn transact_accepts_deposit_at_maximum_bound() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();

    let sender = Address::generate(&env);
    setup.token = register_funded_token(&env, &sender, 10_000);
    setup.verifier = env.register(AcceptingVerifier, (CURVE,));
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);

    let (mut proof, _) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xD2,
        VIEW_ONLY,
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
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_parts(&env, 0x100, 0, 0, 0),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let (mut proof, mut ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xD3,
        VIEW_ONLY,
    );
    ext.ext_amount = I256::from_parts(&env, 0, 0, 0x8000_0000_0000_0000, 0);
    proof.ext_data_hash = compute_ext_hash(&env, &pool_id, &setup.token, &ext);
    proof.public_amount = U256::from_parts(&env, 0, 0, 0x8000_0000_0000_0000, 0);

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("a deposit past i128 must be refused");
    assert_eq!(err, Ok(Error::WrongExtAmount));
}

/// A zero cap does not refuse a zero `ext_amount`, so only the verifier
/// refuses the mock proof.
#[test]
fn transact_accepts_zero_ext_amount_with_zero_maximum_deposit() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 0),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let (proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        0xE4,
        VIEW_ONLY,
    );

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("the mock proof fails verification");
    assert_eq!(err, Ok(Error::InvalidProof));
}

/// Replaying the same nullifier must be rejected
#[test]
fn transact_rejects_replayed_nullifier() {
    let (_env, pool, proof, ext, sender) = build_gvk_transact(VIEW_ONLY, 0xE5, 0, 1000);

    let first = pool.try_transact(&proof, &ext, &sender);
    assert!(
        first.is_ok(),
        "expected the first transact to succeed: {first:?}"
    );

    let second = pool.try_transact(&proof, &ext, &sender);
    assert!(
        matches!(second, Err(Ok(Error::AlreadySpentNullifier))),
        "expected replaying the same nullifier to be rejected, got {second:?}"
    );
}

/// Marks a nullifier as spent directly in pool storage, the key a settled
/// `transact` writes.
fn mark_nullifier_spent(env: &Env, pool_id: &Address, nullifier: &U256) {
    env.as_contract(pool_id, || {
        env.storage()
            .persistent()
            .set(&DataKey::Nullifier(nullifier.clone()), &());
    });
}

/// The spent nullifier comes second, so a check of the first element alone
/// would let the call reach the verifier.
#[test]
fn transact_rejects_a_batch_with_one_spent_nullifier() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
        VIEW_ONLY,
    );
    proof.input_nullifiers.set(1, spent);

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("a batch holding a spent nullifier must be refused");
    assert_eq!(err, Ok(Error::AlreadySpentNullifier));
}

/// The spent check reads stored state only, so a nullifier repeated in one call
/// reaches the verifier and is left to the circuit. Policy flags 0 keep the ASP
/// root checks from answering `InvalidProof` first.
#[test]
fn transact_leaves_duplicate_nullifier_detection_to_the_circuit() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let nullifier = 0xDEAD;
    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        member_root,
        non_member_root,
        nullifier,
        VIEW_ONLY,
    );
    proof
        .input_nullifiers
        .set(1, U256::from_u32(&env, nullifier));

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("the mock proof fails verification");
    assert_eq!(err, Ok(Error::InvalidProof));
}

/// Proofs with zero, one or three nullifiers are refused with
/// `WrongNullifierCount`. `AcceptingVerifier` accepts any proof, so without
/// the count check each of these calls would settle. In traceable mode each
/// proof also carries one input ciphertext per nullifier, so the nullifier
/// count is the only thing wrong with it.
#[test]
fn transact_refuses_a_wrong_nullifier_count() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    setup.verifier = env.register(AcceptingVerifier, (CURVE,));
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    for gvk_mode in [VIEW_ONLY, TRACEABLE] {
        let pool_id = register_pool_gvk(
            &env,
            &setup,
            U256::from_u32(&env, 1000),
            3,
            0,
            generator_key(&env),
            gvk_mode,
        );
        let pool = PoolGvkContractClient::new(&env, &pool_id);
        for count in [0u32, 1, 3] {
            let (mut proof, ext) = mk_transact_proof(
                &env,
                &pool,
                &setup.token,
                member_root.clone(),
                non_member_root.clone(),
                0xE8,
                gvk_mode,
            );
            proof.input_nullifiers = Vec::new(&env);
            proof.input_gvk_ciphertexts = Vec::new(&env);
            for i in 0..count {
                proof
                    .input_nullifiers
                    .push_back(U256::from_u32(&env, 0xE8 + i));
                if gvk::requires_input_encryption(gvk_mode) {
                    proof.input_gvk_ciphertexts.push_back(mk_ciphertext(
                        &env,
                        20 + i,
                        21,
                        22,
                        23,
                        24,
                    ));
                }
            }

            assert_eq!(
                pool.try_transact(&proof, &ext, &Address::generate(&env)),
                Err(Ok(Error::WrongNullifierCount)),
                "{count} nullifiers, gvk mode {gvk_mode}"
            );
        }
        assert!(!pool.is_spent(&U256::from_u32(&env, 0xE8)));
    }
}

#[test]
fn the_configuration_lives_in_the_instance() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT,
        generator_key(&env),
        TRACEABLE,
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
            DataKey::AdminViewKey,
            DataKey::GvkMode,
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

fn register_funded_token(env: &Env, holder: &Address, amount: i128) -> Address {
    let token = env.register_stellar_asset_contract_v2(Address::generate(env));
    let address = token.address();
    StellarAssetClient::new(env, &address).mint(holder, &amount);
    address
}

/// A verifier rejection must reach the caller as pool-gvk's own `InvalidProof`.
/// The verifier error enum and this contract's error enum use overlapping
/// numeric codes, so an untrapped verifier rejection can otherwise surface
/// as an unrelated pool-gvk error.
#[test]
fn transact_reports_verifier_rejection_as_invalid_proof() {
    let env = test_env();
    let setup = setup_test_contracts(&env);

    // Policy flags 0: neither ASP root is compared, so neither can produce
    // the InvalidProof asserted by this test.
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );

    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
        VIEW_ONLY,
    );

    let err = pool
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("a proof the verifier refuses must be refused by pool-gvk");

    assert_eq!(
        err,
        Ok(Error::InvalidProof),
        "a verifier rejection must be reported as pool-gvk's InvalidProof"
    );
}

/// Points of the wrong length are the verifier's `MalformedProof`, which the
/// pool reports as its own `InvalidProof`.
#[test]
fn transact_refuses_a_proof_with_empty_points() {
    let (env, pool, mut proof, ext, sender) = build_gvk_transact(VIEW_ONLY, 0xE7, 0, 1000);
    proof.proof = Groth16Proof {
        a: Bytes::new(&env),
        b: Bytes::new(&env),
        c: Bytes::new(&env),
    };

    let err = pool
        .try_transact(&proof, &ext, &sender)
        .expect_err("empty points must be refused");
    assert_eq!(err, Ok(Error::InvalidProof));
}

/// Code 4: `asp-membership`'s `NotInitialized`, pool-gvk's `WrongLevels`.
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
        CURVE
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
    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        flags,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.mock_all_auths();
    let zero = U256::from_u32(&env, 0);
    let (mut proof, ext) = mk_transact_proof(
        &env,
        &pool,
        &setup.token,
        zero.clone(),
        zero,
        nullifier,
        VIEW_ONLY,
    );
    proof.output_commitment0 = scalar_modulus(&env, CURVE);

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
    let pool_id = register_open_pool_gvk(&env, &setup);

    assert_eq!(
        PoolGvkContractClient::new(&env, &pool_id).try_get_asp_membership_root(),
        Err(Ok(Error::InvalidProof))
    );
}

#[test]
fn get_asp_non_membership_root_reports_a_failing_tree_as_invalid_proof() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    setup.asp_non_membership_address = env.register(FailingTree, ());
    let pool_id = register_open_pool_gvk(&env, &setup);

    assert_eq!(
        PoolGvkContractClient::new(&env, &pool_id).try_get_asp_non_membership_root(),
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

    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );

    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
        VIEW_ONLY,
    );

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
    setup.token = register_funded_token(&env, &sender, 0);
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );

    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
        VIEW_ONLY,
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

    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        3,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );

    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
        VIEW_ONLY,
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
    setup.verifier = env.register(AcceptingVerifier, (CURVE,));
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        1,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    let deposit = |nullifier| {
        let (mut proof, _) = mk_transact_proof(
            &env,
            &pool,
            &setup.token,
            member_root.clone(),
            non_member_root.clone(),
            nullifier,
            VIEW_ONLY,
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

/// Pool B shares pool A's verifier, ASP contracts, and depth, but not its
/// address or token, so pool A's `(proof, ExtData)` must stop at pool B's
/// `ext_data_hash` check.
#[test]
fn transact_rejects_pool_a_proof_replayed_on_pool_b() {
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    let pool_a_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        8,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let token_a = setup.token.clone();
    setup.token = env.register(MockToken, ());
    let pool_b_id = register_pool_gvk(
        &env,
        &setup,
        U256::from_u32(&env, 1000),
        8,
        0,
        generator_key(&env),
        VIEW_ONLY,
    );
    let pool_a = PoolGvkContractClient::new(&env, &pool_a_id);
    let pool_b = PoolGvkContractClient::new(&env, &pool_b_id);
    let (member_root, non_member_root) = asp_roots(&setup);
    env.mock_all_auths();

    let (proof, ext) = mk_transact_proof(
        &env,
        &pool_a,
        &token_a,
        member_root,
        non_member_root,
        0xF00D,
        VIEW_ONLY,
    );

    let err_a = pool_a
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("the mock proof fails verification");
    assert_eq!(
        err_a,
        Ok(Error::InvalidProof),
        "pool A must reach the verifier, not an earlier check"
    );

    let err_b = pool_b
        .try_transact(&proof, &ext, &Address::generate(&env))
        .expect_err("pool A's proof must be refused on pool B");
    assert_eq!(err_b, Ok(Error::WrongExtHash));
}

#[test]
fn transact_renews_the_pool_the_tree_and_the_verifier_by_a_day() {
    let (env, pool, proof, ext, sender) = build_gvk_transact(VIEW_ONLY, 0xE6, 0, 1000);
    let verifier: Address = env.as_contract(&pool.address, || {
        env.storage()
            .instance()
            .get(&DataKey::Verifier)
            .expect("verifier set in constructor")
    });
    let ttls = || {
        [
            env.deployer().get_contract_instance_ttl(&pool.address),
            env.as_contract(&pool.address, || {
                env.storage().persistent().get_ttl(&MerkleDataKey::State)
            }),
            env.deployer().get_contract_instance_ttl(&verifier),
        ]
    };
    let before = ttls();

    pool.transact(&proof, &ext, &sender);

    assert_eq!(
        ttls(),
        before.map(|ttl| ttl.saturating_add(MAX_EXTENSION_LEDGERS))
    );
}

/// Registers a view-only pool with a deposit cap of 1000, depth 3, and policy
/// flags 0, so no ASP root is compared.
fn register_open_pool_gvk(env: &Env, setup: &TestSetup) -> Address {
    register_pool_gvk(
        env,
        setup,
        U256::from_u32(env, 1000),
        3,
        0,
        generator_key(env),
        VIEW_ONLY,
    )
}

/// A proof moving `ext_amount` that passes every check before the verifier on
/// a pool with policy flags 0, so `InvalidProof` is the first error it can hit.
fn mk_moving_transact_proof(
    env: &Env,
    pool: &PoolGvkContractClient,
    token: &Address,
    ext_amount: i32,
    nullifier: u32,
) -> (Proof, ExtData) {
    let zero = U256::from_u32(env, 0);
    let (mut proof, _) =
        mk_transact_proof(env, pool, token, zero.clone(), zero, nullifier, VIEW_ONLY);
    let ext = mk_ext_data(env, Address::generate(env), ext_amount);
    proof.ext_data_hash = compute_ext_hash(env, &pool.address, token, &ext);
    proof.public_amount =
        pool_core::amounts::calculate_public_amount(env, CURVE, ext.ext_amount.clone())
            .expect("the amount must fit the field");
    (proof, ext)
}

#[test]
fn deposits_paused_is_false_after_construction() {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_open_pool_gvk(&env, &setup);

    assert!(!PoolGvkContractClient::new(&env, &pool_id).deposits_paused());
}

#[test]
fn pause_deposits_sets_the_flag_and_publishes_the_change() {
    use soroban_sdk::events::Event;
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let env = test_env();
    let mut setup = setup_test_contracts(&env);
    env.mock_all_auths();

    let sender = Address::generate(&env);
    let funded = 10_000i128;
    setup.token = register_funded_token(&env, &sender, funded);
    let token = TokenClient::new(&env, &setup.token);

    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    use soroban_sdk::events::Event;
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
        testutils::{AuthorizedFunction, AuthorizedInvocation},
    };
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
        testutils::{AuthorizedFunction, AuthorizedInvocation},
    };
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);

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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
    env.as_contract(&pool_id, || {
        env.storage().persistent().remove(&DataKey::Admin);
    });

    assert_eq!(pool.try_pause_deposits(), Err(Ok(Error::NotInitialized)));
}

/// A proof moving `ext_amount` with a public amount of `public_amount`. The
/// real verifier refuses it, so `InvalidProof` means every amount check passed.
fn mk_paying_proof(
    env: &Env,
    pool: &PoolGvkContractClient,
    token: &Address,
    ext_amount: i32,
    public_amount: i128,
    nullifier: u32,
) -> (Proof, ExtData) {
    let (mut proof, ext) = mk_moving_transact_proof(env, pool, token, ext_amount, nullifier);
    proof.public_amount = pool_core::amounts::calculate_public_amount(
        env,
        CURVE,
        I256::from_i128(env, public_amount),
    )
    .expect("the amount must fit the field");
    (proof, ext)
}

fn assert_transact_charging_five(ext_amount: i32, public_amount: i128, expected: Error) {
    let env = test_env();
    let setup = setup_test_contracts(&env);
    let pool_id = register_pool_charging(&env, &setup, 5, 0);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
) -> (PoolGvkContractClient<'static>, Proof, ExtData) {
    let pool = PoolGvkContractClient::new(env, &register_pool_charging(env, setup, 5, 10));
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
fn deposit_fifty_charging_five(
    env: &Env,
) -> (PoolGvkContractClient<'static>, TokenClient<'static>) {
    let mut setup = setup_test_contracts(env);
    env.mock_all_auths();
    let sender = Address::generate(env);
    setup.token = register_funded_token(env, &sender, 50);
    setup.verifier = env.register(AcceptingVerifier, (CURVE,));
    let pool = PoolGvkContractClient::new(env, &register_pool_charging(env, &setup, 5, 1));
    let (proof, deposit) = mk_paying_proof(env, &pool, &setup.token, 50, 45, 0xFB);
    pool.transact(&proof, &deposit, &sender);
    (pool, TokenClient::new(env, &setup.token))
}

/// Asserts both totals, and that the pool's token balance is their sum.
fn assert_totals(
    env: &Env,
    pool: &PoolGvkContractClient,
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
    pool: &PoolGvkContractClient,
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
    let pool = PoolGvkContractClient::new(&env, &register_pool_charging(&env, &setup, 5, 1));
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
        testutils::{AuthorizedFunction, AuthorizedInvocation},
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
    let pool_id = register_open_pool_gvk(&env, &setup);
    let pool = PoolGvkContractClient::new(&env, &pool_id);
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
    pool: &PoolGvkContractClient,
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
    setup.verifier = env.register(AcceptingVerifier, (CURVE,));
    let pool = PoolGvkContractClient::new(&env, &register_pool_charging(&env, &setup, 5, 1));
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
        (setup.admin.clone(), CURVE, ASP_MEMBERSHIP_LEVELS),
    );
    pool.update_asp_membership(&membership);
    chain = follow_chain(&env, &pool, &chain, 1);
    let non_membership = deploy_same_code(
        &env,
        &setup.asp_non_membership_address,
        (setup.admin.clone(), CURVE),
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

/// A GVK transact extends the chain in either mode. A view-only nullifier
/// event omits its ciphertext and a traceable one carries it, and the chain
/// follows the encoding a client receives in both.
#[test]
#[cfg_attr(miri, ignore)]
fn a_gvk_transact_extends_the_event_chain_in_either_mode() {
    for (gvk_mode, nullifier) in [(VIEW_ONLY, 0xE5), (TRACEABLE, 0xE6)] {
        let (env, pool_id) = run_successful_gvk_transact(gvk_mode, nullifier);
        let pool = PoolGvkContractClient::new(&env, &pool_id);
        follow_chain(&env, &pool, &soroban_utils::EventChain::empty(&env), 4);
    }
}
