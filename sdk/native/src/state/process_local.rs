use crate::{
    error::Error,
    zk::{encryption::ENCRYPTED_OUTPUT_LEN, notes::try_decrypt_and_derive_user_note},
};

use super::{
    SqliteStorage,
    processor::{process_events, process_notes},
    storage::{AccountKeys, DerivedUserNoteRow, PoolCommitmentRow},
};

const PROCESS_FETCH_LIMIT: u32 = 50;

pub(crate) fn process_local_state(storage: &mut SqliteStorage) -> Result<(), Error> {
    while process_local_state_batch(storage)? {}
    Ok(())
}

/// Process one batch of raw events and note derivation. Returns `true` when
/// more work may remain.
pub fn process_local_state_batch(storage: &mut SqliteStorage) -> anyhow::Result<bool> {
    let did_raw = process_events(storage, PROCESS_FETCH_LIMIT)?;
    let mut derive = derive_user_note;
    let did_notes = process_notes(storage, PROCESS_FETCH_LIMIT, &mut derive)?;
    Ok(did_raw || did_notes)
}

pub(super) fn derive_user_note(
    account: &AccountKeys,
    row: &PoolCommitmentRow,
) -> anyhow::Result<Option<DerivedUserNoteRow>> {
    if row.encrypted_output.len() != ENCRYPTED_OUTPUT_LEN {
        return Ok(None);
    }
    let opt = try_decrypt_and_derive_user_note(
        account.curve,
        &account.keys.note_keypair,
        account.decryptor()?,
        &row.commitment,
        row.leaf_index,
        &row.encrypted_output,
    )?;
    Ok(opt.map(|d| DerivedUserNoteRow {
        amount: d.amount,
        blinding: d.blinding,
        expected_nullifier: d.expected_nullifier,
    }))
}
