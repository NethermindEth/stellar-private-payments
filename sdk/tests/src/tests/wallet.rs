//! Wallet reads through
//! [`stellar_private_payments::blocking::PrivatePool`].

use crate::{
    pool::{test_account, test_pool},
    seed::seeded_user_public_keys,
};
use stellar_private_payments::types::NoteAmount;
use zk_primitives::ProvingCurve;

const POOL_CONTRACT_ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";

fn portfolio_zero<C: ProvingCurve>() {
    let account = test_account(C::ID, Some(&[])).expect("test account");

    let portfolio = account.portfolio().expect("portfolio");
    assert_eq!(portfolio.len(), 1);
    assert_eq!(portfolio[0].pool_contract_id, POOL_CONTRACT_ID);
    assert_eq!(portfolio[0].amount, NoteAmount::from(0u128));
    assert_eq!(portfolio[0].note_count, 0);
}

fn portfolio_some<C: ProvingCurve>() {
    let account = test_account(C::ID, Some(&[2, 3, 5])).expect("test account");

    let portfolio = account.portfolio().expect("portfolio");
    assert_eq!(portfolio.len(), 1);
    assert_eq!(portfolio[0].pool_contract_id, POOL_CONTRACT_ID);
    assert_eq!(portfolio[0].amount, NoteAmount::from(10u128));
    assert_eq!(portfolio[0].note_count, 3);
}

fn balance_zero<C: ProvingCurve>() {
    let pool = test_pool(C::ID, Some(&[])).expect("test pool");

    let balance = pool.balance().expect("balance");
    assert_eq!(balance, NoteAmount::from(0u128));
}

fn balance_some<C: ProvingCurve>() {
    let pool = test_pool(C::ID, Some(&[2, 3, 5])).expect("test pool");

    let balance = pool.balance().expect("balance");
    assert_eq!(balance, NoteAmount::from(10u128));
}

fn spendable_notes<C: ProvingCurve>() {
    let pool = test_pool(C::ID, Some(&[2, 3, 5])).expect("test pool");

    let notes = pool.spendable_notes().expect("spendable notes");
    assert_eq!(notes.len(), 3);

    let mut amounts: Vec<_> = notes.iter().map(|n| n.amount).collect();
    amounts.sort();
    assert_eq!(
        amounts,
        [
            NoteAmount::from(2u128),
            NoteAmount::from(3u128),
            NoteAmount::from(5u128),
        ]
    );
}

fn user_notes_some<C: ProvingCurve>() {
    let account = test_account(C::ID, Some(&[2, 3, 5])).expect("test account");

    let notes = account.user_notes(10).expect("user notes");
    assert_eq!(notes.len(), 3);
}

fn privacy_keys_on_account<C: ProvingCurve>() {
    let account = test_account(C::ID, Some(&[2, 3, 5])).expect("test account");

    let (note, enc) = account.privacy_keys().expect("user public keys");
    let (expected_note, expected_enc) = seeded_user_public_keys(C::ID).expect("seeded keys");

    assert_eq!(note.0, expected_note.0);
    assert_eq!(enc.0, expected_enc.0);
}

fn notes_some<C: ProvingCurve>() {
    let pool = test_pool(C::ID, Some(&[2, 3, 5])).expect("test pool");

    let notes = pool.notes().expect("notes");
    assert_eq!(notes.len(), 3);

    let spendable = pool.spendable_notes().expect("spendable notes");
    assert_eq!(notes.len(), spendable.len());

    let mut note_amounts: Vec<_> = notes.iter().map(|n| n.amount).collect();
    note_amounts.sort();
    assert_eq!(
        note_amounts,
        [
            NoteAmount::from(2u128),
            NoteAmount::from(3u128),
            NoteAmount::from(5u128),
        ]
    );
}

zk_primitives::for_each_selected_curve!(
    portfolio_zero,
    portfolio_some,
    balance_zero,
    balance_some,
    spendable_notes,
    user_notes_some,
    privacy_keys_on_account,
    notes_some,
);
