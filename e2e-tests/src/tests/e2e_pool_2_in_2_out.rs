//! End-to-end tests for the Pool contract with real Groth16 proofs.
//!
//! Every case is 2 inputs and 2 outputs. The witness comes from the committed
//! `*.graph.bin` graph, the proof from `stellar_private_payments::zk::prover`,
//! and the verification from the pool contract. That is the pipeline the CLI,
//! the SDK and the browser use.
use super::utils::{
    ASP_MEMBERSHIP_LEVELS, DeployedContracts, LEAF_PREFIX, NonMembership, TRANSACT_STEMS,
    TransactOutcome, build_membership_trees, build_policy_inputs, contract_curve, deploy_contracts,
    deploy_contracts_with_fee, deploy_same_code, membership_leaves, prove_transaction,
    prove_with_graph, scalar_to_u256, sync_contract_state, test_env, transact,
};
use anyhow::Result;
use asp_membership::ASPMembershipClient;
use asp_non_membership::ASPNonMembershipClient;
use circuits::test::utils::{
    circom_tester::{CircomCurve, Inputs},
    general::scalar_to_bigint,
    keypair::derive_public_key,
    transaction::{commitment, prepopulated_prefix},
    transaction_case::{InputNote, OutputNote, TxCase},
};
use contract_types::Groth16Error;
use pool::{Error, ExtData, PoolContractClient, Proof};
use pool_core::totals::TotalsDataKey;
use soroban_sdk::{Address, Env, InvokeError, U256, Vec as SorobanVec, testutils::Address as _};
use soroban_utils::constants::scalar_modulus;
use stellar_private_payments::types::PolicyFlags;

/// A pool transaction that is ready for `transact`, with its proof made from
/// the committed witness graph.
struct TransactFixture<C> {
    env: soroban_sdk::Env,
    contracts: DeployedContracts<C>,
    proof: Proof,
    ext_data: ExtData,
}

impl<C> TransactFixture<C> {
    /// Send the transaction to the pool contract.
    fn transact(&self) -> TransactOutcome {
        transact(&self.env, &self.contracts, &self.proof, &self.ext_data)
    }

    /// Returns a client for the pool contract.
    fn pool(&self) -> PoolContractClient<'_> {
        PoolContractClient::new(&self.env, &self.contracts.pool)
    }
}

/// Build a 2-in/2-out pool transaction against a pool deployed with `fee` and
/// `minimum`, prove it from the witness graph, and put the contracts into the
/// state the proof was made against.
///
/// The amounts must balance: `inputs + ext_amount = outputs + fee`. A positive
/// `ext_amount` is a deposit, and zero is a private transfer.
fn transact_fixture<C: CircomCurve>(
    in_amounts: [u64; 2],
    out_amounts: [u64; 2],
    ext_amount: i32,
    fee: i128,
    minimum: i128,
) -> Result<TransactFixture<C>> {
    let env = test_env();
    env.mock_all_auths();
    let contracts = deploy_contracts_with_fee::<C>(&env, fee, minimum);
    let mut proven = prove_transaction(&env, &contracts, in_amounts, out_amounts, ext_amount, 0)?;

    let roots = sync_contract_state(
        &env,
        &contracts,
        &proven.case,
        &mut proven.leaves,
        &proven.membership_trees,
        &proven.witness,
    );

    let ext_data = proven.ext_data.clone();
    Ok(TransactFixture {
        proof: proven.into_proof(&env, &roots),
        env,
        contracts,
        ext_data,
    })
}

/// Keep only the signals that a circuit with these policy flags declares.
///
/// `policy_tx_2_2` has no ASP proofs, `_A` has the allowlist only and `_B` has
/// the blocklist only. The graph rejects a signal that its circuit does not
/// declare, so the shared input set must be reduced per stem.
fn inputs_for_flags(all: &Inputs, flags: PolicyFlags) -> Inputs {
    let mut out = Inputs::new();
    for (key, value) in all.iter() {
        let keep = if key.starts_with("nonMembership") {
            flags.requires_non_membership_proofs()
        } else if key.starts_with("membership") {
            flags.requires_membership_proofs()
        } else {
            true
        };
        if keep {
            out.set(key.clone(), value.clone());
        }
    }
    out
}

/// Deploys an empty allowlist, of the code `allowlist` runs, under a fresh
/// admin.
fn deploy_allowlist(env: &Env, curve: contract_types::Curve, allowlist: &Address) -> Address {
    deploy_same_code(
        env,
        allowlist,
        (
            Address::generate(env),
            curve,
            u32::try_from(ASP_MEMBERSHIP_LEVELS).expect("ASP_MEMBERSHIP_LEVELS fits in u32"),
        ),
    )
}

/// A deposit moves value into the pool, so `publicAmount` is not zero, which
/// covers the public amount encoding that a transfer leaves at zero.
fn transact_deposit_succeeds<C: CircomCurve>() -> Result<()> {
    let fixture = transact_fixture::<C>([0, 0], [13, 0], 13, 0, 0)?;
    assert!(fixture.transact().is_ok(), "deposit should succeed");
    Ok(())
}

/// A paused pool refuses a deposit whose proof is valid, and the same proof
/// lands once deposits resume, so the refusal spent no nullifier.
fn a_real_deposit_is_refused_while_deposits_are_paused<C: CircomCurve>() -> Result<()> {
    let fixture = transact_fixture::<C>([0, 0], [13, 0], 13, 0, 0)?;

    fixture.pool().pause_deposits();
    assert_eq!(fixture.transact(), Err(Ok(Error::DepositsPaused)));

    fixture.pool().unpause_deposits();
    assert_eq!(fixture.transact(), Ok(Ok(())));
    Ok(())
}

/// A deposit pause leaves withdrawals open.
fn a_real_withdrawal_lands_while_deposits_are_paused<C: CircomCurve>() -> Result<()> {
    let fixture = transact_fixture::<C>([13, 0], [0, 0], -13, 0, 0)?;

    fixture.pool().pause_deposits();
    assert_eq!(fixture.transact(), Ok(Ok(())));
    Ok(())
}

/// A deposit pause leaves private transfers open.
fn a_real_transfer_lands_while_deposits_are_paused<C: CircomCurve>() -> Result<()> {
    let fixture = transact_fixture::<C>([0, 13], [13, 0], 0, 0, 0)?;

    fixture.pool().pause_deposits();
    assert_eq!(fixture.transact(), Ok(Ok(())));
    Ok(())
}

/// The real verifier checks a public amount net of the fee, and a transfer's
/// is non-zero only because of the fee.
fn a_real_transfer_pays_the_fee<C: CircomCurve>() -> Result<()> {
    let fixture = transact_fixture::<C>([13, 0], [10, 0], 0, 3, 1)?;
    let env = &fixture.env;

    assert_eq!(fixture.transact(), Ok(Ok(())));
    let notes = env.as_contract(&fixture.contracts.pool, || {
        env.storage()
            .instance()
            .get::<_, i128>(&TotalsDataKey::NotesTotal)
    });
    assert_eq!(notes, Some(10));
    assert_eq!(fixture.pool().get_fees_total(), 3);
    Ok(())
}

/// After a re-point to an allowlist that never held the proof's root, the pool
/// refuses the proof.
fn a_re_point_to_an_allowlist_without_the_leaf_refuses_a_real_proof<C: CircomCurve>() -> Result<()>
{
    let fixture = transact_fixture::<C>([0, 13], [13, 0], 0, 0, 0)?;

    fixture.pool().update_asp_membership(&deploy_allowlist(
        &fixture.env,
        contract_curve::<C>(),
        &fixture.contracts.asp_membership,
    ));
    assert_eq!(fixture.transact(), Err(Ok(Error::InvalidProof)));
    Ok(())
}

/// An allowlist with the same leaves in the same order has the same root, so
/// the proof still lands after a re-point.
fn a_re_point_to_an_allowlist_with_the_same_leaves_keeps_a_real_proof_valid<C: CircomCurve>()
-> Result<()> {
    let env = test_env();
    env.mock_all_auths();
    let contracts = deploy_contracts::<C>(&env);
    let mut proven = prove_transaction(&env, &contracts, [0, 13], [13, 0], 0, 0)?;
    let roots = sync_contract_state(
        &env,
        &contracts,
        &proven.case,
        &mut proven.leaves,
        &proven.membership_trees,
        &proven.witness,
    );

    let second = deploy_allowlist(&env, contract_curve::<C>(), &contracts.asp_membership);
    let second_client = ASPMembershipClient::new(&env, &second);
    for leaf in &membership_leaves::<C>(
        &proven.membership_trees,
        &proven.witness,
        proven.case.inputs.len(),
    ) {
        second_client.insert_leaf(&scalar_to_u256(&env, *leaf));
    }
    let pool = PoolContractClient::new(&env, &contracts.pool);
    pool.update_asp_membership(&second);
    // One more leaf makes the roots differ, so this matches only if the pool
    // reads the second allowlist. The proof's root stays in its history.
    second_client.insert_leaf(&U256::from_u32(&env, 1));
    assert_eq!(pool.get_asp_membership_root(), second_client.get_root());

    let ext_data = proven.ext_data.clone();
    let proof = proven.into_proof(&env, &roots);
    assert_eq!(transact(&env, &contracts, &proof, &ext_data), Ok(Ok(())));
    Ok(())
}

/// Pools accept only the blocklist's current root, so any blocklist write
/// voids every earlier proof, even one whose keys it does not touch.
fn a_blocklist_write_voids_a_real_proof_built_before_it<C: CircomCurve>() -> Result<()> {
    let fixture = transact_fixture::<C>([0, 13], [13, 0], 0, 0, 0)?;
    let env = &fixture.env;

    ASPNonMembershipClient::new(env, &fixture.contracts.asp_non_membership).insert_leaves(
        &soroban_sdk::vec![env, (U256::from_u32(env, 7), U256::from_u32(env, 1))],
    );
    assert_eq!(fixture.transact(), Err(Ok(Error::InvalidProof)));
    Ok(())
}

/// The on-chain verifier must reject a proof whose public inputs were changed.
///
/// The pool checks the root, the nullifiers, the external data hash and the
/// public amount itself. It does not check the output commitments, so a changed
/// commitment goes to the Groth16 verifier contract, where the pairing check
/// fails.
///
/// What the caller gets back is the pool's own `Error::InvalidProof`, not the
/// verifier's `Groth16Error`. The two enums are separate and their codes do not
/// line up — `Groth16Error::InvalidProof` is 0, which is not a pool error code
/// at all — so the pool catches the call and answers for itself.
fn transact_rejects_tampered_output_commitment<C: CircomCurve>() -> Result<()> {
    let mut fixture = transact_fixture::<C>([0, 13], [13, 0], 0, 0, 0)?;

    let tampered = commitment::<C>(C::Fr::from(13u64), C::Fr::from(501u64), C::Fr::from(999u64));
    fixture.proof.output_commitment0 = scalar_to_u256(&fixture.env, tampered);

    let outcome = fixture.transact();
    assert!(
        !matches!(outcome, Err(Err(InvokeError::Contract(code))) if code == Groth16Error::InvalidProof as u32),
        "the verifier's raw error code must not cross the pool boundary, got {outcome:?}"
    );
    assert!(
        matches!(outcome, Err(Ok(Error::InvalidProof))),
        "expected the pool's own InvalidProof for a tampered output commitment, got {outcome:?}"
    );
    Ok(())
}

/// The pool refuses a settled proof sent again, and with each nullifier `n`
/// sent as `n + r`. The spent check keys on the raw value and misses the alias;
/// the canonical check stops the verifier from reducing it to a spent `n`.
fn transact_rejects_a_settled_proof_and_its_field_aliases<C: CircomCurve>() -> Result<()> {
    let mut fixture = transact_fixture::<C>([0, 13], [13, 0], 0, 0, 0)?;
    assert_eq!(fixture.transact(), Ok(Ok(())), "the first send settles");

    let err = fixture
        .transact()
        .expect_err("a settled proof must not settle again");
    assert_eq!(err, Ok(Error::AlreadySpentNullifier));

    // An unaliased nullifier would answer `AlreadySpentNullifier` first.
    let r = scalar_modulus(&fixture.env, contract_curve::<C>());
    fixture.proof.input_nullifiers = SorobanVec::from_iter(
        &fixture.env,
        fixture.proof.input_nullifiers.iter().map(|n| n.add(&r)),
    );
    let err = fixture
        .transact()
        .expect_err("an aliased nullifier must not settle");
    assert_eq!(err, Ok(Error::NonCanonicalPublicInput));
    Ok(())
}

/// Every committed transact graph must prove and verify.
///
/// The verifier contract holds one verification key only, so the other three
/// stems are checked off chain. The test is expensive (four Groth16 proofs), so
/// it stays behind `--ignored` and runs in the release CI job.
fn all_transact_graphs_prove_and_verify<C: CircomCurve>() -> Result<()> {
    let case = TxCase::new(
        vec![
            InputNote {
                leaf_index: 0,
                priv_key: C::Fr::from(101u64),
                blinding: C::Fr::from(201u64),
                amount: C::Fr::from(0u64),
            },
            InputNote {
                leaf_index: 1,
                priv_key: C::Fr::from(102u64),
                blinding: C::Fr::from(211u64),
                amount: C::Fr::from(13u64),
            },
        ],
        vec![
            OutputNote {
                pub_key: C::Fr::from(501u64),
                blinding: C::Fr::from(601u64),
                amount: C::Fr::from(13u64),
            },
            OutputNote {
                pub_key: C::Fr::from(502u64),
                blinding: C::Fr::from(602u64),
                amount: C::Fr::from(0u64),
            },
        ],
    );

    let leaves = prepopulated_prefix::<C>(
        0xDEAD_BEEFu64,
        &[case.inputs[0].leaf_index, case.inputs[1].leaf_index],
        LEAF_PREFIX,
    );
    let membership_trees =
        build_membership_trees::<C>(&case, |j| 0xFEED_FACEu64 ^ ((j as u64) << 40));
    let keys = case
        .inputs
        .iter()
        .map(|input| NonMembership {
            key_non_inclusion: scalar_to_bigint(derive_public_key::<C>(input.priv_key)),
        })
        .collect::<Vec<_>>();

    let all_inputs = build_policy_inputs::<C>(
        &case,
        leaves,
        C::Fr::from(0u64),
        &membership_trees,
        &keys,
        None,
    )?;

    for stem in TRANSACT_STEMS {
        let flags = PolicyFlags::from_stem(stem)?;
        let inputs = inputs_for_flags(&all_inputs, flags);
        let result = prove_with_graph::<C>(stem, &inputs)?;
        assert!(result.verified, "{stem}: proof should verify locally");
        assert!(
            result.num_public_inputs() > 0,
            "{stem}: proof should commit to public inputs"
        );
    }
    Ok(())
}

zk_primitives::for_each_selected_curve!(
    #[cfg_attr(miri, ignore)]
    transact_deposit_succeeds,
    a_real_deposit_is_refused_while_deposits_are_paused,
    a_real_withdrawal_lands_while_deposits_are_paused,
    a_real_transfer_lands_while_deposits_are_paused,
    a_real_transfer_pays_the_fee,
    a_re_point_to_an_allowlist_without_the_leaf_refuses_a_real_proof,
    a_re_point_to_an_allowlist_with_the_same_leaves_keeps_a_real_proof_valid,
    a_blocklist_write_voids_a_real_proof_built_before_it,
    transact_rejects_tampered_output_commitment,
    transact_rejects_a_settled_proof_and_its_field_aliases,
);

zk_primitives::for_each_selected_curve!(
    #[ignore = "expensive: proves all four transact circuits"]
    all_transact_graphs_prove_and_verify
);
