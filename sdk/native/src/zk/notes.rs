//! Note discovery helpers (decrypt + verify + derive nullifier).
//!
//! This encapsulates the logic required to turn a pool commitment row into a
//! `user_notes` row, given an account's keypairs.

use crate::types::{Curve, Field, NoteAmount, NoteKeyPair};
use anyhow::Result;

use crate::zk::{
    crypto, encryption,
    serialization::{bytes_to_scalar, field_to_scalar, scalar_to_field},
};
use zk_primitives::{ProvingCurve, with_curve};

/// Data derived from a decryptable pool commitment for a specific user.
#[derive(Debug, Clone)]
pub struct DerivedUserNote {
    /// Decrypted note amount.
    pub amount: NoteAmount,
    /// Decrypted note blinding factor.
    pub blinding: Field,
    /// Expected nullifier for this note (matches on-chain nullifier event when
    /// spent).
    pub expected_nullifier: Field,
}

/// Try to decrypt a commitment's encrypted output for a given account on
/// `curve` and, if it is addressed to that account, derive the expected
/// nullifier.
///
/// Returns `Ok(None)` if:
/// - the ciphertext isn't for this account (decryption fails), or
/// - the ciphertext is malformed, or
/// - the decrypted plaintext doesn't match the on-chain commitment, or
/// - the note is a dummy 0-amount output.
pub fn try_decrypt_and_derive_user_note(
    curve: Curve,
    note_keypair: &NoteKeyPair,
    decryptor: &encryption::NoteDecryptor,
    commitment: &Field,
    leaf_index: u32,
    encrypted_output: &[u8],
) -> Result<Option<DerivedUserNote>> {
    let Some((amount, blinding)) = decryptor.decrypt_output_note(encrypted_output) else {
        return Ok(None);
    };

    if amount.is_zero() {
        return Ok(None);
    }

    with_curve!(curve, C => derive_note::<C>(note_keypair, commitment, leaf_index, amount, blinding))
}

fn derive_note<C: ProvingCurve>(
    note_keypair: &NoteKeyPair,
    commitment: &Field,
    leaf_index: u32,
    amount: NoteAmount,
    blinding: Field,
) -> Result<Option<DerivedUserNote>> {
    // Verify that (amount, blinding) corresponds to the claimed on-chain
    // commitment.
    let computed = crypto::commitment::<C>(
        field_to_scalar(&Field::from(amount))?,
        bytes_to_scalar(note_keypair.public.as_ref())?,
        field_to_scalar(&blinding)?,
    );
    if scalar_to_field(&computed) != *commitment {
        return Ok(None);
    }

    // Expected nullifier derivation matches the circuits: path_indices is the
    // leaf index.
    let path_indices = C::Fr::from(u64::from(leaf_index));
    let signature = crypto::signature::<C>(
        bytes_to_scalar(&note_keypair.private.0)?,
        computed,
        path_indices,
    );
    let expected_nullifier = crypto::nullifier::<C>(computed, path_indices, signature);

    Ok(Some(DerivedUserNote {
        amount,
        blinding,
        expected_nullifier: scalar_to_field(&expected_nullifier),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::KeyDerivationSignature;
    use anyhow::anyhow;
    use zk_primitives::ProvingCurve;

    /// A zero-amount output that decrypts and matches its commitment still
    /// yields no note. The same output carrying 5 yields one.
    fn zero_amount_note_is_not_a_spendable_note<C: ProvingCurve>() -> Result<()> {
        let (note_keypair, enc_keypair) = encryption::derive_encryption_and_note_keypairs(
            C::ID,
            KeyDerivationSignature(vec![1u8; 64]),
        )?;
        let blinding = Field::from(NoteAmount::from(7u128));
        let decryptor = encryption::NoteDecryptor::new(&enc_keypair.private)?;
        let derive = |amount: NoteAmount| {
            let commitment: [u8; 32] = crypto::compute_commitment(
                C::ID,
                &Field::from(amount).to_le_bytes(),
                note_keypair.public.as_ref(),
                &blinding.to_le_bytes(),
            )?
            .try_into()
            .map_err(|_| anyhow!("commitment: expected 32 bytes"))?;
            let encrypted_output =
                encryption::encrypt_output_note(&enc_keypair.public, amount, &blinding)?;
            try_decrypt_and_derive_user_note(
                C::ID,
                &note_keypair,
                &decryptor,
                &Field::try_from_le_bytes(commitment)?,
                0,
                &encrypted_output,
            )
        };

        assert!(derive(NoteAmount::ZERO)?.is_none());
        assert!(derive(NoteAmount::from(5u128))?.is_some());
        Ok(())
    }

    zk_primitives::for_each_curve!(zero_amount_note_is_not_a_spendable_note);
}
