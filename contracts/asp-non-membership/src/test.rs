#![cfg(test)]

use super::*;
use soroban_sdk::{
    Address, Bytes, Env, IntoVal, TryFromVal, U256,
    testutils::{Address as _, Deployer as _, MockAuth, MockAuthInvoke, storage::Persistent as _},
};
use soroban_utils::{MAX_EXTENSION_LEDGERS, constants::scalar_modulus};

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
fn test_init() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    // Verify root is zero (empty tree)
    let root = client.get_root();
    assert_eq!(root, U256::from_u32(&env, 0u32));
    assert_eq!(client.get_curve(), Curve::Bn254);
}

#[test]
fn test_insert_leaf() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    // Insert leaf
    let key = U256::from_u32(&env, 1u32);
    let value = U256::from_u32(&env, 42u32);
    client.insert_leaf(&key, &value);

    // Root should have changed
    let root = client.get_root();
    assert_ne!(root, U256::from_u32(&env, 0u32));
}

#[test]
fn test_insert_multiple_keys() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    // Mock all auths for testing purposes
    env.mock_all_auths();

    // Insert multiple keys
    for i in 1..=5 {
        let key = U256::from_u32(&env, i);
        let value = U256::from_u32(&env, i * 10);
        client.insert_leaf(&key, &value);
    }

    // Root should be non-zero
    let root = client.get_root();
    assert_ne!(root, U256::from_u32(&env, 0u32));
}

/// Three key-value pairs. Keys 1 and 3 share their lowest bit, so inserting
/// key 3 moves leaf 1 one level down.
fn three_entries(env: &Env) -> [(U256, U256); 3] {
    [(1, 10), (2, 20), (3, 30)]
        .map(|(key, value)| (U256::from_u32(env, key), U256::from_u32(env, value)))
}

#[test]
fn test_insert_leaves_matches_inserting_one_at_a_time() {
    let env = test_env();
    let admin = Address::generate(&env);
    let batched = ASPNonMembershipClient::new(
        &env,
        &env.register(ASPNonMembership, (admin.clone(), Curve::Bn254)),
    );
    let one_at_a_time =
        ASPNonMembershipClient::new(&env, &env.register(ASPNonMembership, (admin, Curve::Bn254)));
    env.mock_all_auths();
    let entries = three_entries(&env);

    batched.insert_leaves(&Vec::from_slice(&env, &entries));
    for (key, value) in &entries {
        one_at_a_time.insert_leaf(key, value);
    }

    assert_eq!(batched.get_root(), one_at_a_time.get_root());
    for (key, value) in &entries {
        let found = batched.find_key(key);
        assert!(found.found);
        assert_eq!(found.found_value, *value);
    }
}

#[test]
fn test_insert_leaves_publishes_one_leaf_inserted_per_key() {
    use soroban_sdk::{events::Event, testutils::Events};
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    let one_at_a_time =
        ASPNonMembershipClient::new(&env, &env.register(ASPNonMembership, (admin, Curve::Bn254)));
    env.mock_all_auths();
    let entries = three_entries(&env);
    let expected = entries.clone().map(|(key, value)| {
        one_at_a_time.insert_leaf(&key, &value);
        LeafInsertedEvent {
            key,
            value,
            root: one_at_a_time.get_root(),
        }
        .to_xdr(&env, &contract_id)
    });

    client.insert_leaves(&Vec::from_array(&env, entries));

    assert_eq!(env.events().all().events(), expected);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn test_insert_leaves_requires_admin() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    let outsider = Address::generate(&env);
    let entries = Vec::from_array(&env, three_entries(&env));

    env.mock_auths(&[MockAuth {
        address: &outsider,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "insert_leaves",
            args: (entries.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.insert_leaves(&entries);
}

#[test]
fn test_insert_leaves_refuses_the_whole_batch_when_a_key_exists() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    let entries = three_entries(&env);
    let [(first, _), (second, second_value), _] = &entries;
    client.insert_leaf(second, second_value);
    let root = client.get_root();

    assert_eq!(
        client.try_insert_leaves(&Vec::from_slice(&env, &entries)),
        Err(Ok(Error::KeyAlreadyExists))
    );
    assert_eq!(client.get_root(), root);
    assert!(!client.find_key(first).found);
}

#[test]
fn test_insert_leaves_accepts_an_empty_list() {
    use soroban_sdk::testutils::Events;
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    client.insert_leaf(&U256::from_u32(&env, 1), &U256::from_u32(&env, 10));
    let root = client.get_root();

    assert_eq!(client.try_insert_leaves(&Vec::new(&env)), Ok(Ok(())));
    assert!(env.events().all().events().is_empty());
    assert_eq!(client.get_root(), root);
}

#[test]
fn test_insert_leaves_refuses_a_key_repeated_in_the_batch() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    let key = U256::from_u32(&env, 1);
    let value = U256::from_u32(&env, 10);

    assert_eq!(
        client.try_insert_leaves(&Vec::from_array(
            &env,
            [(key.clone(), value.clone()), (key.clone(), value)]
        )),
        Err(Ok(Error::KeyAlreadyExists))
    );
    assert_eq!(client.get_root(), U256::from_u32(&env, 0));
    assert!(!client.find_key(&key).found);
}

/// A bare `should_panic` also passed when the second insert failed with any
/// other error.
#[test]
fn test_duplicate_insert_fails() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    // Mock auth for the contract
    env.mock_all_auths();

    let key = U256::from_u32(&env, 1u32);
    let value = U256::from_u32(&env, 42u32);
    let second_value = U256::from_u32(&env, 24u32);

    // First insert should succeed
    client.insert_leaf(&key, &value);

    assert!(matches!(
        client.try_insert_leaf(&key, &second_value),
        Err(Ok(Error::KeyAlreadyExists))
    ));
}

/// The host reduces Poseidon2 inputs modulo `r`, so a key of `r` would hash as
/// 0. The control `r − 1` inserts.
#[test]
fn insert_leaf_refuses_a_key_at_the_field_modulus() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    let r = scalar_modulus(&env, Curve::Bn254);
    let below_r = r.sub(&U256::from_u32(&env, 1u32));
    let value = U256::from_u32(&env, 42u32);

    assert_eq!(
        client.try_insert_leaf(&r, &value),
        Err(Ok(Error::KeyOutOfRange))
    );
    assert_eq!(
        client.try_insert_leaves(&vec![&env, (r.clone(), value.clone())]),
        Err(Ok(Error::KeyOutOfRange))
    );

    client.insert_leaf(&below_r, &value);
    assert!(client.find_key(&below_r).found);
}

/// `k + r` is the same field element as a listed key `k` but takes a different
/// bit path, so every entry point must refuse it rather than report it absent.
#[test]
fn every_entry_point_refuses_a_key_aliasing_a_listed_key() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    let key = U256::from_u32(&env, 5u32);
    let value = U256::from_u32(&env, 9u32);
    client.insert_leaf(&key, &value);
    client.insert_leaf(&U256::from_u32(&env, 6u32), &value);

    let alias = key.add(&scalar_modulus(&env, Curve::Bn254));
    let zero = U256::from_u32(&env, 0u32);
    let root = client.get_root();

    assert!(matches!(
        client.try_find_key(&alias),
        Err(Ok(Error::KeyOutOfRange))
    ));
    assert_eq!(
        client.try_verify_non_membership(&alias, &Vec::new(&env), &zero, &zero),
        Err(Ok(Error::KeyOutOfRange))
    );
    assert_eq!(
        client.try_delete_leaf(&alias),
        Err(Ok(Error::KeyOutOfRange))
    );
    assert_eq!(
        client.try_insert_leaf(&alias, &value),
        Err(Ok(Error::KeyOutOfRange))
    );
    assert_eq!(client.get_root(), root);
}

/// Test that matches the circuits test: insert key=1, value=42
#[test]
fn test_root_consistency_with_circuits_insert_1_42() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    // Insert leaf
    let key = U256::from_u32(&env, 1u32);
    let value = U256::from_u32(&env, 42u32);
    client.insert_leaf(&key, &value);

    let root = client.get_root();

    // Expected root from circuits/src/test/utils/sparse_merkle_tree.rs
    // test_new_tree
    let expected_root_bytes = [
        36, 47, 214, 99, 44, 86, 82, 102, 2, 180, 27, 116, 85, 152, 220, 251, 240, 186, 68, 254,
        31, 87, 13, 109, 107, 75, 208, 28, 34, 234, 154, 162,
    ];

    let expected_root = U256::from_be_bytes(&env, &Bytes::from_array(&env, &expected_root_bytes));
    assert_eq!(root, expected_root, "Root should match the circuits test");
}

/// Test that matches the circuits test: insert key=1, value=42, then insert
/// key=2, value=324
#[test]
fn test_root_consistency_with_circuits_insert_2_324() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert key=1, value=42
    let key1 = U256::from_u32(&env, 1u32);
    let value1 = U256::from_u32(&env, 42u32);
    client.insert_leaf(&key1, &value1);

    // Insert key=2, value=324
    let key2 = U256::from_u32(&env, 2u32);
    let value2 = U256::from_u32(&env, 324u32);
    client.insert_leaf(&key2, &value2);

    let root = client.get_root();

    // Expected root from circuits test:
    // 5609325791308905881148228299085922973290228927442613473721605762655624624574
    // Hex: 0x0c66c411436951f3846f7b784b3da933cb56d973afdcec1b1d56af709df7f9be
    let expected_root_bytes = [
        12, 102, 196, 17, 67, 105, 81, 243, 132, 111, 123, 120, 75, 61, 169, 51, 203, 86, 217, 115,
        175, 220, 236, 27, 29, 86, 175, 112, 157, 247, 249, 190,
    ];

    let expected_root = U256::from_be_bytes(&env, &Bytes::from_array(&env, &expected_root_bytes));
    assert_eq!(
        root, expected_root,
        "Root should match the circuits test after inserting key=2, value=324"
    );
}

#[test]
fn test_find_key_public_method() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Test. Find in empty tree
    let key1 = U256::from_u32(&env, 42);
    let result = client.find_key(&key1);
    assert!(!result.found, "Key should not be found in empty tree");
    assert_eq!(result.siblings.len(), 0, "No siblings in empty tree");
    assert_eq!(
        result.found_value,
        U256::from_u32(&env, 0),
        "Found value should be zero"
    );
    assert_eq!(
        result.not_found_key, key1,
        "Not found key should be the query key"
    );
    assert_eq!(
        result.not_found_value,
        U256::from_u32(&env, 0),
        "Not found value should be zero"
    );
    assert!(result.is_old0, "old0 should be true");

    // Insert a key
    let value1 = U256::from_u32(&env, 100);
    client.insert_leaf(&key1, &value1);

    // Test. Find existing key
    let result = client.find_key(&key1);
    assert!(result.found, "Key should be found");
    assert_eq!(result.siblings.len(), 0, "No siblings for single leaf");
    assert_eq!(
        result.found_value, value1,
        "Found value should match inserted value"
    );
    assert_eq!(
        result.not_found_key,
        U256::from_u32(&env, 0),
        "Not found key should be zero when found"
    );
    assert_eq!(
        result.not_found_value,
        U256::from_u32(&env, 0),
        "Not found value should be zero when found"
    );
    assert!(!result.is_old0, "old0 should be false when key exists");

    // Test. Find a non-existent key whose path collides with an existing key
    let key2 = U256::from_u32(&env, 43);
    client.insert_leaf(&key2, &U256::from_u32(&env, 200));
    let key3 = U256::from_u32(&env, 99); // Will collide with key2
    let result = client.find_key(&key3);
    assert!(!result.found, "Key should not be found");
    assert!(
        !result.siblings.is_empty(),
        "Should have siblings in populated tree"
    );
    assert_eq!(
        result.found_value,
        U256::from_u32(&env, 0),
        "Found value should be zero"
    );
    assert_eq!(
        result.not_found_key,
        U256::from_u32(&env, 43),
        "Should collide with key2"
    );
    assert_eq!(
        result.not_found_value,
        U256::from_u32(&env, 200),
        "Should collide with key2 value"
    );
    assert!(
        !result.is_old0,
        "Should not be true as we found a collision"
    );
}

#[test]
fn test_delete_single_leaf() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert a single key
    let key = U256::from_u32(&env, 1u32);
    let value = U256::from_u32(&env, 42u32);
    client.insert_leaf(&key, &value);

    let root_before = client.get_root();
    assert_ne!(
        root_before,
        U256::from_u32(&env, 0),
        "Root should not be zero after insert"
    );

    // Delete the key
    client.delete_leaf(&key);

    // Tree should be empty now
    let root_after = client.get_root();
    assert_eq!(
        root_after,
        U256::from_u32(&env, 0),
        "Root should be zero after deleting only key"
    );

    // Key should not be found
    let result = client.find_key(&key);
    assert!(!result.found, "Key should not be found after deletion");
    assert!(result.is_old0, "Should be old0 (empty tree)");
}

#[test]
fn test_delete_from_two_keys() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert two keys
    let key1 = U256::from_u32(&env, 1u32);
    let value1 = U256::from_u32(&env, 42u32);
    client.insert_leaf(&key1, &value1);

    let key2 = U256::from_u32(&env, 2u32);
    let value2 = U256::from_u32(&env, 324u32);
    client.insert_leaf(&key2, &value2);

    // Delete key2
    client.delete_leaf(&key2);

    let root_after_delete = client.get_root();

    // key2 should not be found
    let result2 = client.find_key(&key2);
    assert!(!result2.found, "key2 should not be found after deletion");

    // key1 should still be found
    let result1 = client.find_key(&key1);
    assert!(result1.found, "key1 should still be found");
    assert_eq!(result1.found_value, value1, "key1 value should match");

    // Root should match what we'd get from inserting just key1 (see previous
    // tests)
    let expected_root_bytes = [
        36, 47, 214, 99, 44, 86, 82, 102, 2, 180, 27, 116, 85, 152, 220, 251, 240, 186, 68, 254,
        31, 87, 13, 109, 107, 75, 208, 28, 34, 234, 154, 162,
    ];
    let expected_root = U256::from_be_bytes(&env, &Bytes::from_array(&env, &expected_root_bytes));

    assert_eq!(
        root_after_delete, expected_root,
        "Root should match single key1 tree"
    );
}

#[test]
fn test_delete_from_multiple_keys() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert multiple keys
    let keys_values: [(u32, u32); 5] = [(1, 10), (2, 20), (3, 30), (4, 40), (5, 50)];

    for (k, v) in keys_values.iter() {
        let key = U256::from_u32(&env, *k);
        let value = U256::from_u32(&env, *v);
        client.insert_leaf(&key, &value);
    }

    // Delete key 3
    let key_to_delete = U256::from_u32(&env, 3u32);
    client.delete_leaf(&key_to_delete);

    // key 3 should not be found
    let result = client.find_key(&key_to_delete);
    assert!(!result.found, "Deleted key should not be found");

    // Other keys should still be found
    for (k, v) in keys_values.iter() {
        if *k != 3 {
            let key = U256::from_u32(&env, *k);
            let value = U256::from_u32(&env, *v);
            let result = client.find_key(&key);
            assert!(result.found, "Key {k} should still be found");
            assert_eq!(result.found_value, value, "Value for key {k} should match");
        }
    }
}

/// Asserts that every stored node is reachable from the current root. The
/// storage listing spans all contracts in `env`, so `contract_id` must be the
/// only tree registered there.
fn assert_no_stale_nodes(env: &Env, contract_id: &Address) {
    env.as_contract(contract_id, || {
        let store = env.storage().persistent();
        let zero = U256::from_u32(env, 0u32);

        let stored = store
            .all()
            .keys()
            .iter()
            .filter(|k| matches!(DataKey::try_from_val(env, k), Ok(DataKey::Node(_))))
            .count();

        let root: U256 = env
            .storage()
            .instance()
            .get(&DataKey::Root)
            .expect("root is set");
        let mut reachable = 0usize;
        let mut pending = vec![env, root];
        while let Some(hash) = pending.pop_back() {
            if hash == zero {
                continue;
            }
            let node: Vec<U256> = store
                .get(&DataKey::Node(hash))
                .expect("reachable node is stored");
            reachable = reachable.saturating_add(1);
            if node.len() == 2 {
                pending.push_back(node.get(0).expect("left child"));
                pending.push_back(node.get(1).expect("right child"));
            }
        }

        assert_eq!(stored, reachable, "stored nodes not reachable from root");
    });
}

#[test]
fn test_delete_with_leaf_sibling_removes_old_path() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    let key1 = U256::from_u32(&env, 1u32);
    let key3 = U256::from_u32(&env, 3u32);
    let value = U256::from_u32(&env, 7u32);
    client.insert_leaf(&key1, &value);
    client.insert_leaf(&key3, &value);
    let old_root = client.get_root();

    client.delete_leaf(&key3);

    env.as_contract(&contract_id, || {
        let leaf1 = ASPNonMembership::hash_leaf(&env, Curve::Bn254, key1.clone(), value.clone());
        let leaf3 = ASPNonMembership::hash_leaf(&env, Curve::Bn254, key3.clone(), value.clone());
        let parent =
            ASPNonMembership::hash_internal(&env, Curve::Bn254, leaf1.clone(), leaf3.clone());
        let store = env.storage().persistent();

        assert_eq!(env.storage().instance().get(&DataKey::Root), Some(leaf1));
        assert!(!store.has(&DataKey::Node(leaf3)));
        assert!(!store.has(&DataKey::Node(parent)));
        assert!(!store.has(&DataKey::Node(old_root)));
    });
    assert_no_stale_nodes(&env, &contract_id);
}

#[test]
fn test_delete_all_keys_leaves_no_nodes() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    // Keys sharing low-bit prefixes so deletions hit both leaf and internal
    // siblings at several depths.
    let keys: [u32; 9] = [1, 3, 5, 7, 2, 6, 12, 15, 31];
    let delete_order: [u32; 9] = [3, 12, 1, 31, 6, 15, 2, 7, 5];

    for k in keys {
        client.insert_leaf(&U256::from_u32(&env, k), &U256::from_u32(&env, k * 10));
    }

    let mut deleted = [false; 9];
    for k in delete_order {
        client.delete_leaf(&U256::from_u32(&env, k));
        if let Some(i) = keys.iter().position(|r| *r == k) {
            deleted[i] = true;
        }
        assert_no_stale_nodes(&env, &contract_id);

        // The root must match a tree built from the remaining keys alone.
        let fresh_env = test_env();
        fresh_env.mock_all_auths();
        let fresh_id = fresh_env.register(
            ASPNonMembership,
            (Address::generate(&fresh_env), Curve::Bn254),
        );
        let fresh = ASPNonMembershipClient::new(&fresh_env, &fresh_id);
        for (r, gone) in keys.iter().zip(deleted) {
            if !gone {
                fresh.insert_leaf(
                    &U256::from_u32(&fresh_env, *r),
                    &U256::from_u32(&fresh_env, r * 10),
                );
            }
        }
        let mut expected = [0u8; 32];
        let mut actual = [0u8; 32];
        fresh
            .get_root()
            .to_be_bytes()
            .copy_into_slice(&mut expected);
        client.get_root().to_be_bytes().copy_into_slice(&mut actual);
        assert_eq!(actual, expected, "root after deleting {k}");
    }

    assert_eq!(client.get_root(), U256::from_u32(&env, 0u32));
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #2)")] // KeyNotFound = 2
fn test_delete_nonexistent_key_fails() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert a key
    let key1 = U256::from_u32(&env, 1u32);
    let value1 = U256::from_u32(&env, 42u32);
    client.insert_leaf(&key1, &value1);

    // Try to delete a different key that doesn't exist
    let key_nonexistent = U256::from_u32(&env, 99u32);
    client.delete_leaf(&key_nonexistent);
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #2)")] // KeyNotFound = 2
fn test_delete_from_empty_tree_fails() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Try to delete from empty tree
    let key = U256::from_u32(&env, 1u32);
    client.delete_leaf(&key);
}

// Verify Non Membership tests

/// Test verify_non_membership in an empty tree
#[test]
fn test_verify_non_membership_empty_tree() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    // In an empty tree, any key should have valid non-membership proof
    let key = U256::from_u32(&env, 42u32);
    let find_result = client.find_key(&key);

    assert!(!find_result.found);
    assert!(find_result.is_old0, "is_old0 should be true in empty tree");

    // Verify non-membership with the proof from find_key
    let result = client.verify_non_membership(
        &key,
        &find_result.siblings,
        &find_result.not_found_key,
        &find_result.not_found_value,
    );

    assert!(result, "Non-membership should be verified in empty tree");
}

/// Test verify_non_membership with single leaf (collision case, is_old0 =
/// false)
#[test]
fn test_verify_non_membership_single_leaf_collision() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert a single leaf
    let existing_key = U256::from_u32(&env, 1u32);
    let existing_value = U256::from_u32(&env, 42u32);
    client.insert_leaf(&existing_key, &existing_value);

    // Try to verify non-membership of a different key
    let non_existing_key = U256::from_u32(&env, 99u32);
    let find_result = client.find_key(&non_existing_key);

    assert!(!find_result.found);
    assert!(
        !find_result.is_old0,
        "is_old0 should be false (There's a collision)"
    );
    assert_eq!(
        find_result.not_found_key, existing_key,
        "Should collide with existing key"
    );
    assert_eq!(
        find_result.not_found_value, existing_value,
        "Should have existing value"
    );

    // Verify non-membership
    let result = client.verify_non_membership(
        &non_existing_key,
        &find_result.siblings,
        &find_result.not_found_key,
        &find_result.not_found_value,
    );

    assert!(
        result,
        "Non-membership should be verified for collision case"
    );
}

/// A leaf whose value is 0 still hashes as a leaf, so a key that collides with
/// it is absent and verifies.
#[test]
fn verify_non_membership_accepts_a_key_beside_a_zero_valued_leaf() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    let zero = U256::from_u32(&env, 0u32);
    client.insert_leaf(&U256::from_u32(&env, 1u32), &zero);

    let key = U256::from_u32(&env, 99u32);
    let find_result = client.find_key(&key);
    assert!(!find_result.is_old0);
    assert_eq!(find_result.not_found_key, U256::from_u32(&env, 1u32));
    assert_eq!(find_result.not_found_value, zero);

    assert!(client.verify_non_membership(
        &key,
        &find_result.siblings,
        &find_result.not_found_key,
        &find_result.not_found_value,
    ));
}

/// Test verify_non_membership returns false when the key actually exists
#[test]
fn test_verify_non_membership_key_exists_returns_false() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert a leaf
    let key = U256::from_u32(&env, 1u32);
    let value = U256::from_u32(&env, 42u32);
    client.insert_leaf(&key, &value);

    // Try to verify non-membership of the existing key (should return false)
    let find_result = client.find_key(&key);
    assert!(find_result.found, "Key should be found");

    // Even with "proof" data, verify_non_membership should return false
    let result = client.verify_non_membership(
        &key,
        &find_result.siblings,
        &find_result.not_found_key,
        &find_result.not_found_value,
    );

    assert!(
        !result,
        "verify_non_membership should return false when key exists"
    );
}

/// Test verify_non_membership with multiple leaves - collision case
#[test]
fn test_verify_non_membership_multiple_leaves_collision() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert multiple leaves
    let keys_values: [(u32, u32); 4] = [(1, 10), (2, 20), (4, 40), (8, 80)];
    for (k, v) in keys_values.iter() {
        client.insert_leaf(&U256::from_u32(&env, *k), &U256::from_u32(&env, *v));
    }

    // Verify non-membership of a key not in the tree
    let non_existing_key = U256::from_u32(&env, 3u32);
    let find_result = client.find_key(&non_existing_key);

    assert!(!find_result.found);

    let result = client.verify_non_membership(
        &non_existing_key,
        &find_result.siblings,
        &find_result.not_found_key,
        &find_result.not_found_value,
    );

    assert!(
        result,
        "Non-membership should be verified in multi-leaf tree"
    );
}

/// Test verify_non_membership fails with wrong siblings
///
/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #4)")] // InvalidProof = 4
fn test_verify_non_membership_wrong_siblings_fails() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert leaves
    client.insert_leaf(&U256::from_u32(&env, 1u32), &U256::from_u32(&env, 10u32));
    client.insert_leaf(&U256::from_u32(&env, 2u32), &U256::from_u32(&env, 20u32));

    // Get proof for a non-existing key
    let non_existing_key = U256::from_u32(&env, 3u32);
    let find_result = client.find_key(&non_existing_key);

    // Tamper with siblings, use wrong values
    let mut wrong_siblings = find_result.siblings.clone();
    if !wrong_siblings.is_empty() {
        wrong_siblings.set(0, U256::from_u32(&env, 999u32));
    }

    // This should fail with InvalidProof
    client.verify_non_membership(
        &non_existing_key,
        &wrong_siblings,
        &find_result.not_found_key,
        &find_result.not_found_value,
    );
}

/// Test verify_non_membership fails with wrong not_found_key
///
/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #4)")] // InvalidProof = 4
fn test_verify_non_membership_wrong_not_found_key_fails() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert a leaf
    client.insert_leaf(&U256::from_u32(&env, 1u32), &U256::from_u32(&env, 42u32));

    // Get proof for a non-existing key
    let non_existing_key = U256::from_u32(&env, 99u32);
    let find_result = client.find_key(&non_existing_key);

    // Use wrong not_found_key
    let wrong_not_found_key = U256::from_u32(&env, 777u32);

    // This should fail with InvalidProof
    client.verify_non_membership(
        &non_existing_key,
        &find_result.siblings,
        &wrong_not_found_key,
        &find_result.not_found_value,
    );
}

/// Test verify_non_membership fails with wrong not_found_value
///
/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #4)")] // InvalidProof = 4
fn test_verify_non_membership_wrong_not_found_value_fails() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert a leaf
    client.insert_leaf(&U256::from_u32(&env, 1u32), &U256::from_u32(&env, 42u32));

    // Get proof for a non-existing key
    let non_existing_key = U256::from_u32(&env, 99u32);
    let find_result = client.find_key(&non_existing_key);

    // Use wrong not_found_value
    let wrong_not_found_value = U256::from_u32(&env, 888u32);

    // This should fail with InvalidProof
    client.verify_non_membership(
        &non_existing_key,
        &find_result.siblings,
        &find_result.not_found_key,
        &wrong_not_found_value,
    );
}

/// Test verify_non_membership fails with wrong number of siblings
///
/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Contract, #4)")] // InvalidProof = 4
fn test_verify_non_membership_wrong_siblings_length_fails() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert leaves
    client.insert_leaf(&U256::from_u32(&env, 1u32), &U256::from_u32(&env, 10u32));
    client.insert_leaf(&U256::from_u32(&env, 2u32), &U256::from_u32(&env, 20u32));

    // Get proof for a non-existing key
    let non_existing_key = U256::from_u32(&env, 3u32);
    let find_result = client.find_key(&non_existing_key);

    // Create siblings with the wrong length
    let mut wrong_siblings = find_result.siblings.clone();
    wrong_siblings.push_back(U256::from_u32(&env, 123u32));

    // This should fail with InvalidProof
    client.verify_non_membership(
        &non_existing_key,
        &wrong_siblings,
        &find_result.not_found_key,
        &find_result.not_found_value,
    );
}

/// Test verify_non_membership after deletion (key was in tree, now deleted)
#[test]
fn test_verify_non_membership_after_deletion() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert multiple leaves
    let key1 = U256::from_u32(&env, 1u32);
    let key2 = U256::from_u32(&env, 2u32);
    let key3 = U256::from_u32(&env, 3u32);

    client.insert_leaf(&key1, &U256::from_u32(&env, 10u32));
    client.insert_leaf(&key2, &U256::from_u32(&env, 20u32));
    client.insert_leaf(&key3, &U256::from_u32(&env, 30u32));

    // Verify key2 exists
    let find_before = client.find_key(&key2);
    assert!(find_before.found, "key2 should exist before deletion");

    // Delete key2
    client.delete_leaf(&key2);

    // Now verify non-membership of key2
    let find_after = client.find_key(&key2);
    assert!(!find_after.found, "key2 should not exist after deletion");

    let result = client.verify_non_membership(
        &key2,
        &find_after.siblings,
        &find_after.not_found_key,
        &find_after.not_found_value,
    );

    assert!(result, "Non-membership should be verified after deletion");
}

/// Test verify_non_membership after deleting all leaves (tree becomes empty)
#[test]
fn test_verify_non_membership_after_all_deleted() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    // Insert and delete a single key
    let key = U256::from_u32(&env, 1u32);
    client.insert_leaf(&key, &U256::from_u32(&env, 42u32));
    client.delete_leaf(&key);

    // Tree should be empty
    assert_eq!(
        client.get_root(),
        U256::from_u32(&env, 0u32),
        "Tree should be empty"
    );

    // Verify non-membership
    let find_result = client.find_key(&key);
    assert!(find_result.is_old0, "Should be is_old0 in empty tree");

    let result = client.verify_non_membership(
        &key,
        &find_result.siblings,
        &find_result.not_found_key,
        &find_result.not_found_value,
    );

    assert!(result, "Non-membership should be verified in empty tree");
}

/// Test mixed scenario: insert, verify non-membership, delete, verify again
#[test]
fn test_verify_non_membership_comprehensive_scenario() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();

    let key_a = U256::from_u32(&env, 10u32);
    let key_b = U256::from_u32(&env, 20u32);
    let key_c = U256::from_u32(&env, 30u32);
    let key_x = U256::from_u32(&env, 15u32); // Never inserted, used for non-membership verification later

    // Step 1: Empty tree - verify non-membership of key_x
    let find_x = client.find_key(&key_x);
    assert!(
        client.verify_non_membership(
            &key_x,
            &find_x.siblings,
            &find_x.not_found_key,
            &find_x.not_found_value,
        ),
        "key_x non-membership should verify in empty tree"
    );

    // Step 2: Insert key_a - verify non-membership of key_x
    client.insert_leaf(&key_a, &U256::from_u32(&env, 100u32));
    let find_x = client.find_key(&key_x);
    assert!(
        client.verify_non_membership(
            &key_x,
            &find_x.siblings,
            &find_x.not_found_key,
            &find_x.not_found_value,
        ),
        "key_x non-membership should verify after inserting key_a"
    );

    // Step 3: Insert key_b and key_c - verify non-membership of key_x
    client.insert_leaf(&key_b, &U256::from_u32(&env, 200u32));
    client.insert_leaf(&key_c, &U256::from_u32(&env, 300u32));
    let find_x = client.find_key(&key_x);
    assert!(
        client.verify_non_membership(
            &key_x,
            &find_x.siblings,
            &find_x.not_found_key,
            &find_x.not_found_value,
        ),
        "key_x non-membership should verify after inserting key_b and key_c"
    );

    // Step 4: Verify that key_a return false
    assert!(
        !client.verify_non_membership(
            &key_a,
            &client.find_key(&key_a).siblings,
            &U256::from_u32(&env, 0u32),
            &U256::from_u32(&env, 0u32),
        ),
        "key_a non-membership should be false (key exists)"
    );

    // Step 5: Delete key_b - verify non-membership of key_b
    client.delete_leaf(&key_b);
    let find_b = client.find_key(&key_b);
    assert!(
        client.verify_non_membership(
            &key_b,
            &find_b.siblings,
            &find_b.not_found_key,
            &find_b.not_found_value,
        ),
        "key_b non-membership should verify after deletion"
    );

    // Step 6: key_a and key_c should still exist (non-membership returns false)
    let find_a = client.find_key(&key_a);
    assert!(find_a.found, "key_a should still exist");
    assert!(
        !client.verify_non_membership(
            &key_a,
            &find_a.siblings,
            &find_a.not_found_key,
            &find_a.not_found_value,
        ),
        "key_a non-membership should be false"
    );

    let find_c = client.find_key(&key_c);
    assert!(find_c.found, "key_c should still exist");
    assert!(
        !client.verify_non_membership(
            &key_c,
            &find_c.siblings,
            &find_c.not_found_key,
            &find_c.not_found_value,
        ),
        "key_c non-membership should be false"
    );
}

#[test]
fn test_leaf_inserted_and_deleted_event_exact_shapes() {
    use soroban_sdk::{events::Event, testutils::Events};
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    let key = U256::from_u32(&env, 1u32);
    let value = U256::from_u32(&env, 42u32);

    env.mock_all_auths();
    client.insert_leaf(&key, &value);

    let events_after_insert = env.events().all();
    assert_eq!(events_after_insert.events().len(), 1);
    let root_after_insert = client.get_root();
    let expected_inserted = LeafInsertedEvent {
        key: key.clone(),
        value,
        root: root_after_insert,
    }
    .to_xdr(&env, &contract_id);
    assert_eq!(events_after_insert.events()[0], expected_inserted);

    client.delete_leaf(&key);

    let events_after_delete = env.events().all();
    assert_eq!(events_after_delete.events().len(), 1);
    let root_after_delete = client.get_root();
    let expected_deleted = LeafDeletedEvent {
        key,
        root: root_after_delete,
    }
    .to_xdr(&env, &contract_id);
    assert_eq!(events_after_delete.events()[0], expected_deleted);
}

#[test]
fn test_update_admin_errors_when_admin_unset() {
    let env = test_env();
    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.as_contract(&contract_id, || {
        env.storage().persistent().remove(&DataKey::Admin);
    });

    assert!(matches!(
        client.try_update_admin(&new_admin),
        Err(Ok(Error::NotInitialized))
    ));
}

#[test]
fn test_update_admin() {
    let env = test_env();
    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();
    client.update_admin(&new_admin);
    client.accept_admin();

    let stored_admin: Address = env.as_contract(&contract_id, || {
        env.storage()
            .persistent()
            .get(&DataKey::Admin)
            .expect("Admin updated")
    });
    assert_eq!(stored_admin, new_admin);

    let key = U256::from_u32(&env, 1u32);
    let value = U256::from_u32(&env, 42u32);
    env.mock_auths(&[MockAuth {
        address: &new_admin,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "insert_leaf",
            args: (key.clone(), value.clone()).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.insert_leaf(&key, &value);

    assert_ne!(client.get_root(), U256::from_u32(&env, 0u32));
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
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    client.update_admin(&Address::generate(&env));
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
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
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
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    assert_eq!(client.try_accept_admin(), Err(Ok(Error::NoPendingAdmin)));
}

#[test]
fn test_cancel_admin_transfer_clears_the_pending_admin() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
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
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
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

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn test_insert_leaf_requires_admin() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    client.insert_leaf(&U256::from_u32(&env, 1u32), &U256::from_u32(&env, 42u32));
}

/// This test is skipped under Miri because the panic formatting path triggers
/// undefined behavior in the `ethnum` crate's unsafe formatting code.
/// See: https://github.com/nlordell/ethnum-rs/issues/34
#[test]
#[cfg_attr(miri, ignore)]
#[should_panic(expected = "Error(Auth, InvalidAction)")]
fn test_delete_leaf_requires_admin() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();
    let key = U256::from_u32(&env, 1u32);
    client.insert_leaf(&key, &U256::from_u32(&env, 42u32));

    env.mock_auths(&[]);
    client.delete_leaf(&key);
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
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);

    env.mock_all_auths();
    client.update_admin(&new_admin);
    client.accept_admin();

    let key = U256::from_u32(&env, 1u32);
    let value = U256::from_u32(&env, 42u32);
    env.mock_auths(&[MockAuth {
        address: &admin,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "insert_leaf",
            args: (key.clone(), value.clone()).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.insert_leaf(&key, &value);
}

#[test]
fn test_old_admin_can_insert_before_acceptance() {
    let env = test_env();
    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin.clone(), Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    client.update_admin(&new_admin);
    assert_eq!(client.get_pending_admin(), Some(new_admin));

    let key = U256::from_u32(&env, 1u32);
    let value = U256::from_u32(&env, 42u32);
    env.mock_auths(&[MockAuth {
        address: &admin,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "insert_leaf",
            args: (key.clone(), value.clone()).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.insert_leaf(&key, &value);

    assert!(client.find_key(&key).found);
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
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();
    client.update_admin(&new_admin);

    let key = U256::from_u32(&env, 1u32);
    let value = U256::from_u32(&env, 42u32);
    env.mock_auths(&[MockAuth {
        address: &new_admin,
        invoke: &MockAuthInvoke {
            contract: &contract_id,
            fn_name: "insert_leaf",
            args: (key.clone(), value.clone()).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    client.insert_leaf(&key, &value);
}

#[test]
fn the_root_lives_in_the_instance() {
    let env = test_env();
    let admin = Address::generate(&env);
    let contract_id = env.register(ASPNonMembership, (admin, Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &contract_id);
    env.mock_all_auths();

    client.insert_leaf(&U256::from_u32(&env, 1u32), &U256::from_u32(&env, 10u32));
    let root = client.get_root();

    env.as_contract(&contract_id, || {
        assert_eq!(env.storage().instance().get(&DataKey::Root), Some(root));
        assert!(!env.storage().persistent().has(&DataKey::Root));
    });
}

#[test]
fn test_get_root_renews_the_instance() {
    let env = test_env();
    let contract_id = env.register(ASPNonMembership, (Address::generate(&env), Curve::Bn254));
    let before = env.deployer().get_contract_instance_ttl(&contract_id);

    ASPNonMembershipClient::new(&env, &contract_id).get_root();

    assert_eq!(
        env.deployer().get_contract_instance_ttl(&contract_id),
        before.saturating_add(MAX_EXTENSION_LEDGERS)
    );
}
