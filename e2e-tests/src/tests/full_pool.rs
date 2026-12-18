//! A pool whose commitment tree runs out of leaves, with real proofs.
//!
//! Every `transact` inserts its two output commitments, withdrawals included,
//! so a full tree refuses every transaction and the funds still in the pool
//! cannot leave it. The app warns about this before it happens; these tests
//! pin the behaviour the warning describes.
//!
//! The pool keeps its real 20-level tree, since the circuits prove paths of
//! that depth. [`fast_forward_pool_tree`] moves the leaf counter to the end of
//! the tree instead of inserting a million leaves.

use super::utils::{
    LEVELS, TransactOutcome, contract_curve, deploy_contracts, fast_forward_pool_tree,
    prove_transaction, scalar_to_u256, sync_contract_state, test_env, transact,
};
use anyhow::Result;
use circuits::test::utils::circom_tester::CircomCurve;
use pool::{Error, PoolContractClient, merkle_with_history::MerkleTreeWithHistory};
use soroban_sdk::{Address, U256};

/// Leaves in the pool's tree.
const CAPACITY: u64 = 1 << LEVELS;

/// Proves a transaction, syncs the pool to the state it was made against,
/// moves the leaf counter to `next_index`, and sends it.
fn transact_at<C: CircomCurve>(
    in_amounts: [u64; 2],
    out_amounts: [u64; 2],
    ext_amount: i32,
    next_index: u64,
) -> Result<(TransactOutcome, u64)> {
    let env = test_env();
    env.mock_all_auths();
    let contracts = deploy_contracts::<C>(&env);
    let mut proven = prove_transaction(&env, &contracts, in_amounts, out_amounts, ext_amount, 0)?;
    let roots = sync_contract_state(
        &env,
        &contracts,
        &proven.case,
        &mut proven.leaves,
        &proven.membership_trees,
        &proven.witness,
    );
    fast_forward_pool_tree::<C>(&env, &contracts.pool, &proven.leaves, next_index);
    let ext_data = proven.ext_data.clone();
    let proof = proven.into_proof(&env, &roots);

    let outcome = transact(&env, &contracts, &proof, &ext_data);
    let state: pool::merkle_with_history::TreeState = env.as_contract(&contracts.pool, || {
        env.storage()
            .persistent()
            .get(&pool::merkle_with_history::MerkleDataKey::State)
            .expect("the pool stores its tree")
    });
    Ok((outcome, state.next_index))
}

/// The last two leaves take one more transaction, which leaves the tree full.
fn a_real_withdrawal_takes_the_last_two_leaves<C: CircomCurve>() -> Result<()> {
    let (outcome, next_index) = transact_at::<C>([13, 0], [0, 0], -13, CAPACITY - 2)?;

    assert_eq!(outcome, Ok(Ok(())));
    assert_eq!(next_index, CAPACITY);
    Ok(())
}

/// A full tree refuses a deposit, a transfer and a withdrawal alike, each with
/// a valid proof, so funds left in the pool cannot be withdrawn.
fn a_full_pool_refuses_every_real_transaction<C: CircomCurve>() -> Result<()> {
    let cases: [(&str, [u64; 2], [u64; 2], i32); 3] = [
        ("deposit", [0, 0], [13, 0], 13),
        ("transfer", [0, 13], [13, 0], 0),
        ("withdrawal", [13, 0], [0, 0], -13),
    ];
    for (name, in_amounts, out_amounts, ext_amount) in cases {
        let (outcome, next_index) =
            transact_at::<C>(in_amounts, out_amounts, ext_amount, CAPACITY)?;

        assert_eq!(
            outcome,
            Err(Ok(Error::MerkleTreeFull)),
            "a {name} on a full pool"
        );
        assert_eq!(next_index, CAPACITY, "a refused {name} inserts nothing");
    }
    Ok(())
}

/// A fast-forwarded pool builds the same tree as one that got there by
/// inserting empty leaves: every later insertion gives the same root.
fn fast_forwarding_matches_inserting_empty_leaves<C: CircomCurve>() {
    let env = test_env();
    env.mock_all_auths();
    let curve = contract_curve::<C>();
    let real = deploy_contracts::<C>(&env).pool;
    let forwarded = deploy_contracts::<C>(&env).pool;
    let leaf = |value: u64| scalar_to_u256(&env, C::Fr::from(value));
    let insert = |pool: &Address, left: U256, right: U256| {
        env.as_contract(pool, || {
            MerkleTreeWithHistory::insert_two_leaves(&env, curve, left, right)
                .expect("the tree has room")
        });
    };
    let root = |pool: &Address| PoolContractClient::new(&env, pool).get_root();

    let prefix: std::vec::Vec<C::Fr> = (1..=6u64).map(C::Fr::from).collect();
    for pool in [&real, &forwarded] {
        for pair in prefix.chunks_exact(2) {
            insert(
                pool,
                scalar_to_u256(&env, pair[0]),
                scalar_to_u256(&env, pair[1]),
            );
        }
    }
    // From 6 to 150 the insertion path changes sides at several levels.
    let empty = soroban_utils::zero_hash(&env, curve, 0).expect("the empty leaf");
    for _ in (6..150).step_by(2) {
        insert(&real, empty.clone(), empty.clone());
    }
    fast_forward_pool_tree::<C>(&env, &forwarded, &prefix, 150);
    assert_eq!(root(&real), root(&forwarded));

    for value in (100..110u64).step_by(2) {
        for pool in [&real, &forwarded] {
            insert(pool, leaf(value), leaf(value | 1));
        }
        assert_eq!(
            root(&real),
            root(&forwarded),
            "after inserting leaves {value} and {}",
            value | 1
        );
    }
}

zk_primitives::for_each_selected_curve!(
    #[cfg_attr(miri, ignore)]
    a_real_withdrawal_takes_the_last_two_leaves,
    a_full_pool_refuses_every_real_transaction,
    fast_forwarding_matches_inserting_empty_leaves,
);
