#![cfg(test)]

use super::*;
use ark_bn254::Fr as Scalar;
use ark_ff::{BigInteger, PrimeField};
use core::ops::Add;
use num_bigint::BigUint;
use soroban_sdk::{
    Address, Bytes, Env, IntoVal, InvokeError, U256, Vec,
    testutils::{Address as _, Deployer as _, MockAuth, MockAuthInvoke, storage::Persistent as _},
    vec,
    xdr::ToXdr,
};
use soroban_utils::{MAX_EXTENSION_LEDGERS, constants::scalar_modulus};
use zk_primitives::{Bn254, ProvingCurve};

fn tree_state(env: &Env, contract_id: &Address) -> TreeState {
    env.as_contract(contract_id, || {
        env.storage()
            .persistent()
            .get(&DataKey::State)
            .expect("tree state is set in the constructor")
    })
}

fn next_index(env: &Env, contract_id: &Address) -> u64 {
    env.as_contract(contract_id, || {
        env.storage()
            .persistent()
            .get(&DataKey::NextIndex)
            .expect("next index is set in the constructor")
    })
}

/// The root stored under its own instance key.
fn stored_root(env: &Env, contract_id: &Address) -> U256 {
    env.as_contract(contract_id, || {
        env.storage()
            .instance()
            .get(&DataKey::Root)
            .expect("root is set in the constructor")
    })
}

/// The root at the ring slot the leaf counter names.
fn ring_root(env: &Env, contract_id: &Address) -> U256 {
    tree_state(env, contract_id)
        .roots
        .get(root_index_for(next_index(env, contract_id)).expect("slot fits"))
        .expect("the slot holds a root")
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

#[test]
fn test_init_valid() {
    let env = test_env();
    let admin = Address::generate(&env);
    env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #3)")]
fn test_init_invalid_levels_zero() {
    let env = test_env();
    let admin = Address::generate(&env);
    env.register(ASPMembership, (admin, Curve::Bn254, 0u32));
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #3)")]
fn test_init_invalid_levels_too_large() {
    let env = test_env();
    let admin = Address::generate(&env);
    env.register(ASPMembership, (admin, Curve::Bn254, 33u32));
}

#[test]
fn test_constructor_sets_admin_and_levels() {
    let env = test_env();
    let admin = Address::generate(&env);
    let levels = 3u32;
    let contract_id = env.register(ASPMembership, (admin.clone(), Curve::Bn254, levels));

    let stored_admin: Address = env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .get(&DataKey::Admin)
            .expect("Admin set in constructor")
    });
    let stored_levels: u32 = env.as_contract(&contract_id, || {
        env.storage()
            .instance()
            .get(&DataKey::Levels)
            .expect("Levels set in constructor")
    });

    assert_eq!(stored_admin, admin);
    assert_eq!(stored_levels, levels);
    assert_eq!(
        ASPMembershipClient::new(&env, &contract_id).get_curve(),
        Curve::Bn254
    );
}

#[test]
fn test_get_root() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin.clone(), Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    // Get the initial root
    let initial_root = client.get_root();
    let zero = U256::from_u32(&env, 0u32);
    assert_ne!(initial_root, zero, "Initial root should not be zero"); // As we define zero in a different way

    // Verify initial root matches what's in storage
    let stored_initial_root = stored_root(&env, &contract_id);
    assert_eq!(
        initial_root, stored_initial_root,
        "get_root should match stored root"
    );

    // Insert a leaf and verify root changes
    env.mock_all_auths();
    let leaf = U256::from_u32(&env, 100u32);
    client.insert_leaf(&leaf);

    let new_root = client.get_root();
    assert_ne!(
        new_root, initial_root,
        "Root should change after inserting a leaf"
    );

    // Verify new root also matches storage
    let stored_new_root = stored_root(&env, &contract_id);
    assert_eq!(
        new_root, stored_new_root,
        "get_root should match updated stored root"
    );
}

#[test]
fn test_hash_pair() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    // Test hash_pair with two U256 values
    let left = U256::from_u32(&env, 1u32);
    let right = U256::from_u32(&env, 2u32);

    let result = client.hash_pair(&left, &right);

    // Verify result is a valid U256 (not zero, since we're hashing non-zero
    // values)
    let zero = U256::from_u32(&env, 0u32);
    assert_ne!(result, zero);

    // Test that hash is deterministic
    let result2 = client.hash_pair(&left, &right);
    assert_eq!(result, result2);

    // Test that different inputs produce different hashes
    let left2 = U256::from_u32(&env, 3u32);
    let result3 = client.hash_pair(&left2, &right);
    assert_ne!(result, result3);
}

#[test]
fn test_insert_leaf() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin.clone(), Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    // Mock all auths for testing purposes
    env.mock_all_auths();

    // Insert first leaf
    let leaf1 = U256::from_u32(&env, 100u32);
    client.insert_leaf(&leaf1);

    // Insert the second leaf
    let leaf2 = U256::from_u32(&env, 200u32);
    client.insert_leaf(&leaf2);

    // Check NextIndex after both insertions
    let next_index1 = next_index(&env, &contract_id);
    assert_eq!(next_index1, 2, "NextIndex should be 2 after two insertions");
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn test_insert_leaf_requires_admin() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    // Try to insert leaf
    // It should fail as we did not call mock_all_auths()
    let leaf = U256::from_u32(&env, 100u32);
    client.insert_leaf(&leaf);
}

/// A bare `should_panic` also passed when the fifth insert failed with any
/// other error.
#[test]
fn test_insert_leaf_merkle_tree_full() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin.clone(), Curve::Bn254, 2u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    // Mock all auths for testing purposes
    env.mock_all_auths();

    // Insert 4 leaves
    for i in 0u32..4 {
        let leaf = U256::from_u32(&env, i + 1);
        client.insert_leaf(&leaf);
    }

    let leaf5 = U256::from_u32(&env, 5u32);
    assert!(matches!(
        client.try_insert_leaf(&leaf5),
        Err(Ok(Error::MerkleTreeFull))
    ));
}

/// The host reduces Poseidon2 inputs modulo `r`, so only the hash's range
/// check stops a leaf of `r` hashing as 0. The control `r − 1` inserts.
#[test]
fn insert_leaf_refuses_a_leaf_at_the_field_modulus() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    let r = scalar_modulus(&env, Curve::Bn254);

    assert!(matches!(
        client.try_insert_leaf(&r),
        Err(Err(InvokeError::Abort))
    ));

    client.insert_leaf(&r.sub(&U256::from_u32(&env, 1)));
    assert_eq!(next_index(&env, &contract_id), 1);
}

#[test]
fn test_update_admin() {
    let env = test_env();
    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin.clone(), Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    // Verify admin was set correctly
    let stored_admin: Address = env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .get(&DataKey::Admin)
            .expect("Admin set in constructor")
    });
    assert_eq!(stored_admin, admin);

    // Update admin (using mock_all_auths to authorize the update)
    env.mock_all_auths();
    client.update_admin(&new_admin);
    client.accept_admin();

    // Verify admin was updated in storage
    let stored_admin_after: Address = env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .get(&DataKey::Admin)
            .expect("Admin updated")
    });
    assert_eq!(stored_admin_after, new_admin);
}

#[test]
fn test_update_admin_errors_when_admin_unset() {
    let env = test_env();
    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    env.as_contract(&contract_id, || {
        env.storage().persistent().remove(&DataKey::Admin);
    });

    assert!(matches!(
        client.try_update_admin(&new_admin),
        Err(Ok(Error::NotInitialized))
    ));
}

#[test]
fn test_new_admin_can_insert_after_update() {
    let env = test_env();
    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin.clone(), Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();
    // Update admin
    client.update_admin(&new_admin);
    client.accept_admin();

    // Verify the new admin can insert a leaf (using mock_all_auths to
    // authorize)

    let leaf = U256::from_u32(&env, 100u32);
    client.insert_leaf(&leaf);

    // Verify the insertion succeeded
    let next_index = next_index(&env, &contract_id);
    assert_eq!(
        next_index, 1,
        "NextIndex should be 1 after insertion by new admin"
    );
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn test_update_admin_requires_admin() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    client.update_admin(&Address::generate(&env));
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn test_old_admin_cannot_insert_after_update() {
    let env = test_env();
    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin.clone(), Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();
    client.update_admin(&new_admin);
    client.accept_admin();

    let leaf = U256::from_u32(&env, 100u32);
    env.mock_auths(&[MockAuth {
        address: &admin,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "insert_leaf",
            args: (leaf.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.insert_leaf(&leaf);
}

#[test]
fn test_old_admin_can_insert_before_acceptance() {
    let env = test_env();
    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin.clone(), Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    client.update_admin(&new_admin);
    assert_eq!(client.get_pending_admin(), Some(new_admin));

    let leaf = U256::from_u32(&env, 100u32);
    env.mock_auths(&[MockAuth {
        address: &admin,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "insert_leaf",
            args: (leaf.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.insert_leaf(&leaf);

    assert_eq!(next_index(&env, &contract_id), 1);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn test_new_admin_cannot_insert_before_acceptance() {
    let env = test_env();
    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    client.update_admin(&new_admin);

    let leaf = U256::from_u32(&env, 100u32);
    env.mock_auths(&[MockAuth {
        address: &new_admin,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "insert_leaf",
            args: (leaf.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.insert_leaf(&leaf);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn test_accept_admin_requires_the_pending_admin() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin.clone(), Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    client.update_admin(&Address::generate(&env));

    env.mock_auths(&[MockAuth {
        address: &admin,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "accept_admin",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.accept_admin();
}

#[test]
fn test_accept_admin_without_a_pending_admin_is_refused() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    assert_eq!(client.try_accept_admin(), Err(Ok(Error::NoPendingAdmin)));
}

#[test]
fn test_cancel_admin_transfer_clears_the_pending_admin() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin.clone(), Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    let new_admin = Address::generate(&env);
    env.mock_all_auths();
    client.update_admin(&new_admin);
    assert_eq!(client.get_pending_admin(), Some(new_admin));

    client.cancel_admin_transfer();

    assert_eq!(client.get_pending_admin(), None);
    assert_eq!(client.get_admin(), admin);
    assert_eq!(client.try_accept_admin(), Err(Ok(Error::NoPendingAdmin)));
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn test_cancel_admin_transfer_requires_the_admin() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    let new_admin = Address::generate(&env);
    env.mock_all_auths();
    client.update_admin(&new_admin);

    env.mock_auths(&[MockAuth {
        address: &new_admin,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "cancel_admin_transfer",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.cancel_admin_transfer();
}

#[test]
fn test_multiple_insertions() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin.clone(), Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert 5 leaves
    for i in 0u32..5 {
        let leaf = U256::from_u32(&env, (i + 1) * 100u32);
        client.insert_leaf(&leaf);
    }

    // Verify NextIndex was updated correctly
    let next_index = next_index(&env, &contract_id);
    assert_eq!(
        next_index, 5,
        "NextIndex should be 5 after inserting 5 leaves"
    );
}

#[test]
fn test_insert_leaf_errors_when_admin_unset() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    env.as_contract(&contract_id, || {
        env.storage().persistent().remove(&DataKey::Admin);
    });

    let leaf = U256::from_u32(&env, 100u32);
    assert!(matches!(
        client.try_insert_leaf(&leaf),
        Err(Ok(Error::NotInitialized))
    ));

    let next_index = next_index(&env, &contract_id);
    assert_eq!(next_index, 0, "a rejected insert must not advance the tree");
}

/// Key shape of the removed `AdminInsertOnly` flag, so a stale entry can be
/// written.
#[contracttype]
#[derive(Clone)]
enum LegacyDataKey {
    AdminInsertOnly,
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn test_legacy_admin_insert_only_flag_is_ignored() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .set(&LegacyDataKey::AdminInsertOnly, &false);
    });

    let leaf = U256::from_u32(&env, 100u32);
    client.insert_leaf(&leaf);
}

/// Poseidon2 compression function (same as in
/// circuits/src/test/utils/general.rs)
fn poseidon2_compression(left: Scalar, right: Scalar) -> Scalar {
    let mut perm = Bn254::poseidon2_t2(&[left, right]);
    perm[0] = perm[0].add(left);
    perm[1] = perm[1].add(right);
    perm[0] // By default, we truncate to one element
}

/// Convert Soroban U256 to an off-chain BN254 Scalar
fn u256_to_scalar(_env: &Env, u256: &U256) -> Scalar {
    // Convert U256 to bytes (big-endian)
    let bytes: Bytes = u256.to_be_bytes();
    let mut bytes_array = [0u8; 32];
    bytes.copy_into_slice(&mut bytes_array);

    // Convert bytes to BigUint
    let biguint = BigUint::from_bytes_be(&bytes_array);

    // Convert BigUint to Scalar
    Scalar::from(biguint)
}

#[test]
fn test_hash_pair_consistency_1() {
    // Verify that hash_pair on-chain matches poseidon2_compression off-chain
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    // Test on-chain hash
    let left_u256 = U256::from_u32(&env, 1234u32);
    let right_u256 = U256::from_u32(&env, 6789u32);
    let on_chain_hash = client.hash_pair(&left_u256, &right_u256);

    // Test off-chain hash
    let off_chain_hash = poseidon2_compression(Scalar::from(1234u32), Scalar::from(6789u32));
    let bytes_offchain = off_chain_hash.into_bigint().to_bytes_be();
    let bytes_on_chain = on_chain_hash.to_be_bytes();

    // They should match
    for (i, item) in bytes_offchain.iter().enumerate().take(32) {
        assert_eq!(
            *item,
            bytes_on_chain
                .get(u32::try_from(i).expect("index fits in u32"))
                .expect("byte exists at index"),
            "hash_pair compression on-chain should match poseidon2_compression off-chain"
        );
    }
}

#[test]
fn test_hash_pair_consistency_2() {
    // Verify that hash_pair on-chain matches poseidon2_compression off-chain
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);

    let a_bytes = [
        38, 87, 116, 229, 180, 73, 149, 93, 95, 216, 55, 138, 202, 129, 16, 169, 208, 107, 174, 63,
        131, 35, 230, 172, 229, 181, 244, 209, 137, 98, 89, 216,
    ];
    let b_bytes = [
        33, 244, 234, 36, 146, 173, 224, 6, 168, 238, 127, 183, 100, 6, 10, 149, 164, 238, 245,
        202, 147, 30, 3, 123, 205, 240, 95, 194, 128, 103, 208, 8,
    ];
    // Test on-chain hash
    let left_u256 = U256::from_be_bytes(&env, &Bytes::from_array(&env, &a_bytes));
    let right_u256 = U256::from_be_bytes(&env, &Bytes::from_array(&env, &b_bytes));
    let on_chain_hash = client.hash_pair(&left_u256, &right_u256);

    // Test off-chain hash
    let off_chain_hash = poseidon2_compression(
        u256_to_scalar(&env, &left_u256),
        u256_to_scalar(&env, &right_u256),
    );
    let bytes_offchain = off_chain_hash.into_bigint().to_bytes_be();
    let bytes_on_chain = on_chain_hash.to_be_bytes();

    // They should match
    for (i, item) in bytes_offchain.iter().enumerate().take(32) {
        assert_eq!(
            *item,
            bytes_on_chain
                .get(u32::try_from(i).expect("index fits in u32"))
                .expect("byte exists at index"),
            "hash_pair compression on-chain should match poseidon2_compression off-chain"
        );
    }
}

#[test]
fn test_merkle_consistency() {
    let env = test_env();
    let admin = Address::generate(&env);
    // Initialize with 2 levels (4 leaves)
    let levels = 2u32;
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, levels));
    let client = ASPMembershipClient::new(&env, &contract_id);
    let num_leaves = 1u32 << levels;

    // Mock all auths for testing
    env.mock_all_auths();

    // Precomputed expected state off-chain
    // These were pre-computed to remove any std dependency in the test
    let off_chain_roots: Vec<U256> = vec![
        &env,
        U256::from_be_bytes(
            &env,
            &Bytes::from_array(
                &env,
                &[
                    14, 191, 180, 210, 240, 91, 182, 164, 115, 201, 191, 247, 37, 134, 254, 200, 6,
                    241, 172, 35, 112, 21, 197, 112, 215, 199, 130, 73, 207, 125, 119, 64,
                ],
            ),
        ), //empty tree
        U256::from_be_bytes(
            &env,
            &Bytes::from_array(
                &env,
                &[
                    2, 120, 28, 13, 110, 36, 206, 135, 94, 188, 115, 139, 73, 49, 6, 70, 96, 170,
                    230, 104, 63, 121, 109, 180, 247, 21, 224, 124, 162, 43, 81, 226,
                ],
            ),
        ), // 1 leaf added
        U256::from_be_bytes(
            &env,
            &Bytes::from_array(
                &env,
                &[
                    35, 47, 88, 177, 89, 72, 81, 64, 42, 108, 133, 103, 90, 175, 228, 78, 125, 225,
                    236, 43, 45, 75, 137, 233, 157, 170, 59, 210, 133, 19, 9, 22,
                ],
            ),
        ), // and so on.
        U256::from_be_bytes(
            &env,
            &Bytes::from_array(
                &env,
                &[
                    20, 99, 15, 109, 230, 120, 0, 242, 185, 15, 101, 119, 246, 133, 191, 209, 130,
                    200, 88, 195, 93, 67, 169, 4, 191, 181, 247, 8, 79, 181, 177, 115,
                ],
            ),
        ),
        U256::from_be_bytes(
            &env,
            &Bytes::from_array(
                &env,
                &[
                    23, 225, 197, 156, 139, 142, 232, 34, 202, 96, 195, 138, 141, 144, 133, 159,
                    77, 162, 48, 234, 115, 60, 82, 8, 161, 113, 175, 199, 85, 247, 46, 82,
                ],
            ),
        ),
    ];

    // Get the on-chain root
    let on_chain_root = stored_root(&env, &contract_id);

    // Empty roots should match
    assert_eq!(
        on_chain_root,
        off_chain_roots
            .get(0)
            .expect("off_chain_roots has element 0")
    );

    // Insert all leaves on-chain
    for i in 0..num_leaves {
        let leaf = U256::from_u32(&env, (i + 1) * 100u32);
        client.insert_leaf(&leaf);

        // Get the on-chain root
        let on_chain_root = stored_root(&env, &contract_id);

        // Enforce roots match after inserting a leaf
        assert_eq!(
            on_chain_root,
            off_chain_roots
                .get(i + 1)
                .expect("off_chain_roots has element")
        );
    }
}

#[test]
fn test_leaf_added_event_exact_shape() {
    use soroban_sdk::{events::Event, testutils::Events};
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    let leaf = U256::from_u32(&env, 12345);

    env.mock_all_auths();
    client.insert_leaf(&leaf);

    let events = env.events().all();
    assert_eq!(events.events().len(), 1);

    let root = client.get_root();
    let expected = LeafAddedEvent {
        leaf,
        index: 0,
        root,
    }
    .to_xdr(&env, &contract_id);
    assert_eq!(events.events()[0], expected);
}
#[test]
fn the_filled_subtrees_are_one_entry() {
    let env = test_env();
    let admin = Address::generate(&env);
    let levels = 3u32;
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, levels));

    assert_eq!(tree_state(&env, &contract_id).filled_subtrees.len(), levels);
}

#[test]
fn the_tree_state_is_one_entry() {
    let env = test_env();
    let admin = Address::generate(&env);
    let levels = 3u32;
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, levels));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    client.insert_leaf(&U256::from_u32(&env, 1));
    let root = client.get_root();

    assert_eq!(next_index(&env, &contract_id), 1);
    assert_eq!(
        tree_state(&env, &contract_id).roots.len(),
        ROOT_HISTORY_SIZE
    );
    assert_eq!(stored_root(&env, &contract_id), root);
    assert_eq!(ring_root(&env, &contract_id), root);
}

#[test]
fn the_depth_lives_in_the_instance() {
    let env = test_env();
    let admin = Address::generate(&env);
    let levels = 3u32;
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, levels));

    env.as_contract(&contract_id, || {
        let instance = env.storage().instance();
        assert_eq!(instance.get::<_, u32>(&DataKey::Levels), Some(levels));
        assert!(!env.storage().persistent().has(&DataKey::Levels));
    });
}

#[test]
fn the_root_slot_follows_the_leaf_count() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 8u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    for i in 1..=3u32 {
        client.insert_leaf(&U256::from_u32(&env, i));
    }

    assert_eq!(root_index_for(next_index(&env, &contract_id)), Ok(3));
    assert_eq!(
        tree_state(&env, &contract_id).roots.get(3),
        Some(client.get_root())
    );
}

#[test]
fn the_root_slot_wraps_after_ninety_inserts() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 8u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    client.insert_leaf(&U256::from_u32(&env, 1));
    let slot_one_root = client.get_root();
    for i in 2..ROOT_HISTORY_SIZE {
        client.insert_leaf(&U256::from_u32(&env, i));
    }
    let slot_eighty_nine_root = client.get_root();
    client.insert_leaf(&U256::from_u32(&env, ROOT_HISTORY_SIZE));

    let state = tree_state(&env, &contract_id);
    assert_eq!(root_index_for(next_index(&env, &contract_id)), Ok(0));
    assert_eq!(state.roots.get(1), Some(slot_one_root));
    assert_eq!(state.roots.get(89), Some(slot_eighty_nine_root));
    assert_eq!(state.roots.get(0), Some(client.get_root()));
    assert_eq!(
        stored_root(&env, &contract_id),
        ring_root(&env, &contract_id)
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "too slow under Miri: 91 Merkle insertions exceed the 6h job limit"
)]
fn the_tree_entry_size_is_fixed() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 8u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    let entry_len = || tree_state(&env, &contract_id).to_xdr(&env).len();
    let len_after_init = entry_len();

    client.insert_leaf(&U256::from_u32(&env, 1));
    let len_after_one_insert = entry_len();
    for i in 2..=ROOT_HISTORY_SIZE + 1 {
        client.insert_leaf(&U256::from_u32(&env, i));
    }

    assert_eq!(len_after_one_insert, len_after_init);
    assert_eq!(entry_len(), len_after_init);
}

/// Inserts leaves `1..=count` and returns the root after each one.
fn insert_roots(env: &Env, client: &ASPMembershipClient<'_>, count: u32) -> Vec<U256> {
    let mut roots = Vec::new(env);
    for i in 1..=count {
        client.insert_leaf(&U256::from_u32(env, i));
        roots.push_back(client.get_root());
    }
    roots
}

#[test]
fn is_known_root_finds_the_current_and_previous_root() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 8u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    let roots = insert_roots(&env, &client, 2);

    assert!(client.is_known_root(&roots.get(1).expect("two roots")));
    assert!(client.is_known_root(&roots.get(0).expect("two roots")));
}

#[test]
fn is_known_root_rejects_zero_and_unknown_roots() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 8u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    insert_roots(&env, &client, 2);

    assert!(!client.is_known_root(&U256::from_u32(&env, 0)));
    assert!(!client.is_known_root(&U256::from_u32(&env, 12345)));
}

#[test]
fn is_known_root_errors_when_the_state_is_missing() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 8u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    env.as_contract(&contract_id, || {
        env.storage().persistent().remove(&DataKey::State);
    });

    assert!(matches!(
        client.try_is_known_root(&U256::from_u32(&env, 1)),
        Err(Ok(Error::NotInitialized))
    ));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "too slow under Miri: 90 Merkle insertions exceed the 6h job limit"
)]
fn the_empty_root_is_evicted_at_the_ninetieth_insertion() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 8u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    let empty_root = client.get_root();
    assert!(client.is_known_root(&empty_root));

    insert_roots(&env, &client, ROOT_HISTORY_SIZE - 1);
    assert!(client.is_known_root(&empty_root));

    client.insert_leaf(&U256::from_u32(&env, ROOT_HISTORY_SIZE));
    assert!(!client.is_known_root(&empty_root));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "too slow under Miri: 91 Merkle insertions exceed the 6h job limit"
)]
fn the_oldest_root_is_evicted_first_once_the_ring_is_full() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 8u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    let roots = insert_roots(&env, &client, ROOT_HISTORY_SIZE);
    for root in roots.iter() {
        assert!(client.is_known_root(&root));
    }

    client.insert_leaf(&U256::from_u32(&env, ROOT_HISTORY_SIZE + 1));
    assert!(!client.is_known_root(&roots.get(0).expect("ninety roots")));
    for root in roots.iter().skip(1) {
        assert!(client.is_known_root(&root));
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "too slow under Miri: 180 Merkle insertions exceed the 6h job limit"
)]
fn only_the_last_ninety_roots_are_known_after_two_laps() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPMembership, (admin, Curve::Bn254, 8u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    let lap = ROOT_HISTORY_SIZE;

    let roots = insert_roots(&env, &client, 2 * lap);

    for (i, root) in roots.iter().enumerate() {
        let known = client.is_known_root(&root);
        assert_eq!(known, i >= lap as usize, "root of insertion {}", i + 1);
    }
}

#[test]
fn test_is_known_root_renews_the_instance_and_the_tree() {
    let env = test_env();
    let contract_id = env.register(ASPMembership, (Address::generate(&env), Curve::Bn254, 3u32));
    let client = ASPMembershipClient::new(&env, &contract_id);
    let ttls = || {
        [
            env.deployer().get_contract_instance_ttl(&contract_id),
            env.as_contract(&contract_id, || {
                env.storage().persistent().get_ttl(&DataKey::State)
            }),
        ]
    };
    let before = ttls();

    client.is_known_root(&client.get_root());

    assert_eq!(
        ttls(),
        before.map(|ttl| ttl.saturating_add(MAX_EXTENSION_LEDGERS))
    );
}
