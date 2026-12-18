//! E2E: tx-planner spend session multi-step spend (consolidate + final) with
//! real proofs.
//!
//! Each step computes its witness from the committed `policy_tx_2_2_AB.graph
//! .bin` operation graph, the same artifact the CLI and the SDK load.

use super::utils::{
    DeployedContracts, LEAF_PREFIX, LEVELS, NonMembership, build_membership_trees,
    bytes32_to_bigint, contract_curve, deploy_contracts, generate_proof,
    non_membership_overrides_from_pubs, scalar_to_u256, test_env, u256_to_scalar,
    wrap_groth16_proof,
};
use anyhow::Result;
use ark_ff::{BigInteger, PrimeField};
use asp_membership::ASPMembershipClient;
use asp_non_membership::ASPNonMembershipClient;
use circuits::test::utils::{
    circom_tester::CircomCurve,
    general::{poseidon2_hash2, scalar_to_bigint},
    keypair::derive_public_key,
    merkle_tree::{merkle_root_padded, zero_leaf},
    transaction::{commitment, prepopulated_prefix},
    transaction_case::{InputNote, OutputNote, TxCase, prepare_transaction_witness},
};
use pool::{ExtData, PoolContractClient, Proof, hash_ext_data};
use soroban_sdk::{Address, Bytes, Env, I256, U256, Vec as SorobanVec, testutils::Address as _};
use stellar_private_payments::{
    planner::{SpendSession, SpendTarget, SpendableNote, Transact},
    types::{EncryptionPublicKey, Field, NoteAmount, NotePublicKey},
};

const USER_SKEY: u64 = 1001;
const POOL_ADDRESS: &str = "POOL";

struct TestNote<C: CircomCurve> {
    input: InputNote<C::Fr>,
}

impl<C: CircomCurve> TestNote<C> {
    fn new(leaf_index: usize, priv_key: u64, blinding: u64, amount: u64) -> Self {
        Self {
            input: InputNote {
                leaf_index,
                priv_key: C::Fr::from(priv_key),
                blinding: C::Fr::from(blinding),
                amount: C::Fr::from(amount),
            },
        }
    }

    fn commitment(&self) -> Field {
        scalar_to_field(commitment::<C>(
            self.input.amount,
            derive_public_key::<C>(self.input.priv_key),
            self.input.blinding,
        ))
    }

    fn as_spendable_note(&self) -> SpendableNote {
        SpendableNote {
            commitment: self.commitment(),
            amount: note_amount(self.input.amount),
        }
    }

    fn set_in_tree(&self, leaves: &mut [C::Fr]) {
        let pub_key = derive_public_key::<C>(self.input.priv_key);
        leaves[self.input.leaf_index] =
            commitment::<C>(self.input.amount, pub_key, self.input.blinding);
    }
}

fn scalar_to_field<F: PrimeField>(s: F) -> Field {
    let bytes = s.into_bigint().to_bytes_be();
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&bytes);
    Field::try_from_be_bytes(buf).expect("valid field element")
}

fn note_amount<F: PrimeField>(amount: F) -> NoteAmount {
    NoteAmount::from(u128::from(
        amount.into_bigint().as_ref().first().copied().unwrap_or(0),
    ))
}

fn spendable_notes<C: CircomCurve>(notes: &[TestNote<C>]) -> Vec<SpendableNote> {
    notes.iter().map(|n| n.as_spendable_note()).collect()
}

fn transfer_target() -> SpendTarget {
    SpendTarget::transfer(
        NotePublicKey::parse("0x0000000000000000000000000000000000000000000000000000000000000501")
            .expect("test recipient note key"),
        EncryptionPublicKey::parse(&format!("0x{}", "06".repeat(EncryptionPublicKey::LEN)))
            .expect("test recipient enc key"),
    )
}

fn tx_case_for_transact<C: CircomCurve>(
    step: &Transact,
    consolidate: bool,
    wallet: &[TestNote<C>],
    user_pub: C::Fr,
) -> TxCase<C::Fr> {
    let find_note = |commitment: Field| -> &TestNote<C> {
        wallet
            .iter()
            .find(|n| n.commitment() == commitment)
            .expect("wallet note for commitment")
    };

    let inputs = step
        .input_commitments
        .iter()
        .map(|c| find_note(*c).input.clone())
        .collect::<Vec<_>>();

    let out0 = C::Fr::from(u128::from(step.output_amounts[0]));
    let out1 = C::Fr::from(u128::from(step.output_amounts[1]));

    if consolidate {
        return TxCase::new(
            inputs,
            vec![
                OutputNote {
                    pub_key: user_pub,
                    blinding: C::Fr::from(900u64),
                    amount: out0,
                },
                OutputNote {
                    pub_key: C::Fr::from(0u64),
                    blinding: C::Fr::from(0u64),
                    amount: C::Fr::from(0u64),
                },
            ],
        );
    }

    let outputs = if step.output_amounts[1].is_zero() {
        vec![
            OutputNote {
                pub_key: C::Fr::from(501u64),
                blinding: C::Fr::from(601u64),
                amount: out0,
            },
            OutputNote {
                pub_key: C::Fr::from(0u64),
                blinding: C::Fr::from(0u64),
                amount: C::Fr::from(0u64),
            },
        ]
    } else {
        vec![
            OutputNote {
                pub_key: C::Fr::from(501u64),
                blinding: C::Fr::from(601u64),
                amount: out0,
            },
            OutputNote {
                pub_key: user_pub,
                blinding: C::Fr::from(602u64),
                amount: out1,
            },
        ]
    };

    TxCase::new(inputs, outputs)
}

fn remove_spent_test_notes<C: CircomCurve>(wallet: &mut Vec<TestNote<C>>, spent: &[Field]) {
    wallet.retain(|n| !spent.contains(&n.commitment()));
}

fn apply_consolidate_to_harness<C: CircomCurve>(
    step: &Transact,
    wallet: &mut Vec<TestNote<C>>,
    leaves: &mut [C::Fr],
    merge_leaf_index: usize,
    pool_client: &PoolContractClient,
) {
    let merge_amount =
        u64::try_from(u128::from(step.output_amounts[0])).expect("note amount fits in u64");
    let merged_note = TestNote::<C>::new(merge_leaf_index, USER_SKEY, 900, merge_amount);
    merged_note.set_in_tree(leaves);

    let dummy_leaf_index = merge_leaf_index
        .checked_add(1)
        .expect("merge output pair index");
    leaves[dummy_leaf_index] =
        commitment::<C>(C::Fr::from(0u64), C::Fr::from(0u64), C::Fr::from(0u64));

    assert_eq!(
        merkle_root_padded::<C>(leaves, LEVELS),
        u256_to_scalar::<C::Fr>(&pool_client.get_root()),
        "off-chain leaves must match pool after consolidate"
    );

    remove_spent_test_notes(wallet, &step.input_commitments);
    wallet.push(merged_note);
}

fn run_step<C: CircomCurve>(
    env: &Env,
    contracts: &DeployedContracts<C>,
    case: &TxCase<C::Fr>,
    leaves: &mut [C::Fr],
    ext_data: &ExtData,
    bootstrap_pool_through: Option<usize>,
) -> Result<()> {
    let asp_membership = ASPMembershipClient::new(env, &contracts.asp_membership);
    let asp_non_membership = ASPNonMembershipClient::new(env, &contracts.asp_non_membership);
    let pool_client = PoolContractClient::new(env, &contracts.pool);
    let ext_data_hash_bytes = env.as_contract(&contracts.pool, || {
        hash_ext_data(env, contract_curve::<C>(), ext_data, &contracts.token)
    });

    let mut membership_trees =
        build_membership_trees::<C>(case, |j| 0xFEED_FACEu64 ^ ((j as u64) << 40));
    membership_trees[0].index = 0;
    membership_trees[1].index = 1;

    let keys = case
        .inputs
        .iter()
        .map(|input| NonMembership {
            key_non_inclusion: scalar_to_bigint(derive_public_key::<C>(input.priv_key)),
        })
        .collect::<Vec<_>>();

    let witness = prepare_transaction_witness::<C>(case, leaves.to_vec(), LEVELS)?;
    let result = generate_proof::<C>(
        case,
        leaves.to_vec(),
        C::Fr::from(0u64),
        &membership_trees,
        &keys,
        Some(bytes32_to_bigint(&ext_data_hash_bytes)),
    )?;
    assert!(result.verified, "Proof should verify locally");

    if bootstrap_pool_through.is_some() {
        let mut memb_leaves = membership_trees[0].leaves.clone();
        memb_leaves[membership_trees[0].index] = poseidon2_hash2::<C>(
            witness.public_keys[0],
            membership_trees[0].blinding,
            Some(C::Fr::from(1u64)),
        );
        memb_leaves[membership_trees[1].index] = poseidon2_hash2::<C>(
            witness.public_keys[1],
            membership_trees[1].blinding,
            Some(C::Fr::from(1u64)),
        );
        for leaf in &memb_leaves {
            asp_membership.insert_leaf(&scalar_to_u256(env, *leaf));
        }

        for (key, value) in non_membership_overrides_from_pubs::<C>(&witness.public_keys) {
            let key_bytes = key.to_bytes_be().1;
            let mut padded_key = [0u8; 32];
            let start = padded_key.len().saturating_sub(key_bytes.len());
            padded_key[start..].copy_from_slice(&key_bytes);

            let value_bytes = value.to_bytes_be().1;
            let mut padded_value = [0u8; 32];
            let start = padded_value.len().saturating_sub(value_bytes.len());
            padded_value[start..].copy_from_slice(&value_bytes);
            asp_non_membership.insert_leaf(
                &U256::from_be_bytes(env, &Bytes::from_array(env, &padded_key)),
                &U256::from_be_bytes(env, &Bytes::from_array(env, &padded_value)),
            );
        }
    }

    for note in &case.inputs {
        let pk = derive_public_key::<C>(note.priv_key);
        leaves[note.leaf_index] = commitment::<C>(note.amount, pk, note.blinding);
    }

    if let Some(pool_through) = bootstrap_pool_through {
        assert_eq!(leaves.len() % 2, 0, "Leaves should be even for this test");
        for pair in leaves[..pool_through].chunks_exact(2) {
            let leaf_1 = scalar_to_u256(env, pair[0]);
            let leaf_2 = scalar_to_u256(env, pair[1]);
            env.as_contract(&contracts.pool, || {
                let _ = pool::merkle_with_history::MerkleTreeWithHistory::insert_two_leaves(
                    env,
                    contract_curve::<C>(),
                    leaf_1,
                    leaf_2,
                );
            });
        }
    }

    let circuit_root = scalar_to_u256(env, witness.root);
    assert_eq!(
        circuit_root,
        pool_client.get_root(),
        "Pool root should match circuit root"
    );

    let asp_membership_root = asp_membership.get_root();
    let asp_non_membership_root = asp_non_membership.get_root();

    let groth16_proof = wrap_groth16_proof(env, result);
    let mut input_nullifiers = SorobanVec::new(env);
    for nul in &witness.nullifiers {
        input_nullifiers.push_back(scalar_to_u256(env, *nul));
    }

    let output_commitment0 = scalar_to_u256(
        env,
        commitment::<C>(
            case.outputs[0].amount,
            case.outputs[0].pub_key,
            case.outputs[0].blinding,
        ),
    );
    let output_commitment1 = scalar_to_u256(
        env,
        commitment::<C>(
            case.outputs[1].amount,
            case.outputs[1].pub_key,
            case.outputs[1].blinding,
        ),
    );

    let proof = Proof {
        proof: groth16_proof,
        root: circuit_root,
        input_nullifiers,
        output_commitment0,
        output_commitment1,
        public_amount: U256::from_u32(env, 0),
        ext_data_hash: ext_data_hash_bytes,
        asp_membership_root,
        asp_non_membership_root,
    };

    let sender = Address::generate(env);
    match pool_client.try_transact(&proof, ext_data, &sender) {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => panic!("Transaction failed: {e:?}"),
        Err(e) => panic!("Transaction invoke failed: {e:?}"),
    }

    Ok(())
}

/// Wallet [2, 3, 5], spend 10 → consolidate then final, two on-chain txs.
fn test_e2e_planned_consolidate_final<C: CircomCurve>() -> Result<()> {
    let env = test_env();
    env.mock_all_auths();

    let user_pub = derive_public_key::<C>(C::Fr::from(USER_SKEY));

    let mut test_wallet = vec![
        TestNote::<C>::new(0, USER_SKEY, 201, 2),
        TestNote::new(1, USER_SKEY, 211, 3),
        TestNote::new(6, USER_SKEY, 221, 5),
    ];

    let mut session = SpendSession::setup(
        spendable_notes(&test_wallet),
        NoteAmount::from(10u128),
        NoteAmount::ZERO,
        POOL_ADDRESS.to_string(),
        transfer_target(),
    )?;
    assert_eq!(session.len(), 2);

    let mut leaves = prepopulated_prefix::<C>(0xDEAD_BEEFu64, &[0, 1, 6], LEAF_PREFIX);
    for note in &test_wallet {
        note.set_in_tree(&mut leaves);
    }

    // Reserve the slots `transact` appends each consolidate output pair into.
    let reserved_leaves = session.len().checked_mul(2).expect("reserved leaf count");
    let first_merge_leaf_index = leaves.len();
    leaves.resize(
        first_merge_leaf_index
            .checked_add(reserved_leaves)
            .expect("reserved tail"),
        zero_leaf::<C>(),
    );

    let ext_data = ExtData {
        recipient: Address::generate(&env),
        ext_amount: I256::from_i32(&env, 0),
        encrypted_output0: Bytes::new(&env),
        encrypted_output1: Bytes::new(&env),
    };
    let contracts = deploy_contracts::<C>(&env);
    let pool_client = PoolContractClient::new(&env, &contracts.pool);

    let mut next_merge_leaf_index = first_merge_leaf_index;
    let mut step_count = 0usize;

    while let Some(step) = session.step()? {
        let consolidate = session.is_consolidate_step();
        let case = tx_case_for_transact(&step, consolidate, &test_wallet, user_pub);
        let bootstrap = (step_count == 0).then_some(first_merge_leaf_index);
        run_step(&env, &contracts, &case, &mut leaves, &ext_data, bootstrap)?;

        let output_commitments = [
            scalar_to_field(commitment::<C>(
                case.outputs[0].amount,
                case.outputs[0].pub_key,
                case.outputs[0].blinding,
            )),
            scalar_to_field(commitment::<C>(
                case.outputs[1].amount,
                case.outputs[1].pub_key,
                case.outputs[1].blinding,
            )),
        ];

        if consolidate {
            apply_consolidate_to_harness(
                &step,
                &mut test_wallet,
                &mut leaves,
                next_merge_leaf_index,
                &pool_client,
            );
            next_merge_leaf_index = next_merge_leaf_index
                .checked_add(2)
                .expect("next merge leaf index");
        } else {
            remove_spent_test_notes(&mut test_wallet, &step.input_commitments);
        }

        session.complete_step(&output_commitments)?;
        step_count = step_count.checked_add(1).expect("step count");
    }

    assert_eq!(step_count, 2);
    assert!(session.is_done());
    Ok(())
}

zk_primitives::for_each_selected_curve!(
    #[cfg_attr(miri, ignore)]
    test_e2e_planned_consolidate_final
);
