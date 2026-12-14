//! Client-facing crypto helpers that do not require a wallet session.

use crate::{
    types::{Curve, Field, NotePublicKey},
    zk::crypto::asp_membership_leaf,
};

use crate::Error;

/// Derive the ASP membership tree leaf for a note public key and membership
/// blinding, over `curve`'s scalar field.
///
/// `leaf = poseidon2_hash2(note_pubkey, membership_blinding, domain=1)`
pub fn derive_asp_user_leaf(
    curve: Curve,
    note_public_key: &NotePublicKey,
    membership_blinding: &Field,
) -> Result<Field, Error> {
    Ok(asp_membership_leaf(
        curve,
        note_public_key,
        membership_blinding,
    )?)
}
