//! Global View Key (GVK) encryption and decryption.
//!
//! Off-chain port of `circuits/src/test/utils/global_view_key.rs`, wired to SDK
//! types in `crate::types::gvk`.
//!
//! Domain-separation tags:
//! - `0x05` — ephemeral scalar `r` derivation
//! - `0x06` — keystream KDF

#![allow(clippy::arithmetic_side_effects)]

use crate::{
    types::{
        Curve, EdwardsPoint, Field, GlobalViewKeyCiphertext, GlobalViewKeyMemo, GlobalViewKeyMode,
        GvkMode, NoteAmount,
    },
    zk::{
        crypto::{self, poseidon2_hash3_internal},
        encryption::generate_random_blinding,
        serialization::{field_to_scalar, scalar_to_field},
    },
};
use anyhow::{Result, anyhow, bail};
use ark_ff::Zero;
use serde::{Deserialize, Serialize};
use zk_primitives::{EmbeddedPoint, ProvingCurve, with_curve};

/// Domain separation for the `r` derivation chain.
const DOM_R: u64 = 0x05;
/// Domain separation for the keystream KDF.
const DOM_KDF: u64 = 0x06;

/// Plaintext note secrets encrypted under the admin view key.
///
/// `salt` seeds the ephemeral scalar derivation and is never transmitted or
/// recoverable by decryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GvkNote {
    pub pk: Field,
    pub amount: Field,
    pub blinding: Field,
    pub salt: Field,
}

/// The subset of note secrets an admin recovers by decryption.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GvkRecoveredNote {
    pub pk: Field,
    pub amount: Field,
    pub blinding: Field,
}

/// Admin-recovered note secrets verified against an on-chain commitment.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GvkAuditedNote {
    pub note: GvkRecoveredNote,
    pub commitment: Field,
}

impl GvkNote {
    pub fn new(pk: Field, amount: NoteAmount, blinding: Field, salt: Field) -> Self {
        Self {
            pk,
            amount: Field::from(amount),
            blinding,
            salt,
        }
    }

    /// Encrypt this note under authority key `D` of `curve`'s embedded
    /// curve, nonce, and per-note index.
    pub fn encrypt(
        &self,
        curve: Curve,
        admin_pub_key: &EdwardsPoint,
        nonce: &Field,
        idx: usize,
    ) -> Result<GlobalViewKeyCiphertext> {
        with_curve!(curve, C => self.encrypt_over::<C>(admin_pub_key, nonce, idx))
    }

    pub(crate) fn encrypt_over<C: ProvingCurve>(
        &self,
        admin_pub_key: &EdwardsPoint,
        nonce: &Field,
        idx: usize,
    ) -> Result<GlobalViewKeyCiphertext> {
        let d = global_view_public_key_point::<C>(admin_pub_key)?;
        let nonce = field_to_scalar::<C::Fr>(nonce)?;
        let idx = u64::try_from(idx)
            .map(C::Fr::from)
            .map_err(|_| anyhow!("note encryption index {idx} exceeds u64"))?;
        let r = self.derive_r::<C>(d, nonce, idx)?;
        let big_r = EmbeddedPoint::<C>::generator()
            .checked_mul(r)
            .ok_or_else(|| anyhow!("failed to derive ephemeral public key"))?;
        let shared = shared_secret::<C>(r, d)
            .ok_or_else(|| anyhow!("invalid admin public key for global view key encryption"))?;
        if shared.x.is_zero() {
            bail!("degenerate global view key shared secret");
        }
        let k = keystream::<C>(shared);
        Ok(GlobalViewKeyCiphertext {
            r: EdwardsPoint::from_point::<C>(big_r),
            c1: scalar_to_field(&(field_to_scalar::<C::Fr>(&self.pk)? + k[0])),
            c2: scalar_to_field(&(field_to_scalar::<C::Fr>(&self.amount)? + k[1])),
            c3: scalar_to_field(&(field_to_scalar::<C::Fr>(&self.blinding)? + k[2])),
        })
    }

    fn derive_r<C: ProvingCurve>(
        &self,
        d: EmbeddedPoint<C>,
        nonce: C::Fr,
        idx: C::Fr,
    ) -> Result<C::Fr> {
        let dom = Some(C::Fr::from(DOM_R));
        let pk = field_to_scalar::<C::Fr>(&self.pk)?;
        let amount = field_to_scalar::<C::Fr>(&self.amount)?;
        let blinding = field_to_scalar::<C::Fr>(&self.blinding)?;
        let salt = field_to_scalar::<C::Fr>(&self.salt)?;

        let h1 = poseidon2_hash3_internal::<C>(pk, amount, blinding, dom);
        let h2 = poseidon2_hash3_internal::<C>(h1, salt, d.x, dom);
        let h3 = poseidon2_hash3_internal::<C>(h2, d.y, nonce, dom);
        Ok(poseidon2_hash3_internal::<C>(h3, idx, C::Fr::zero(), dom))
    }
}

impl GvkRecoveredNote {
    /// Interprets the recovered amount field as a [`NoteAmount`]
    ///
    /// Fails if the field's upper 16 little-endian bytes are non-zero.
    pub fn amount(&self) -> Result<NoteAmount> {
        NoteAmount::try_from(self.amount)
    }

    /// Recomputed pool commitment over `curve`, or `None` for dummy
    /// (zero-amount) notes.
    pub fn commitment_field(&self, curve: Curve) -> Option<Field> {
        with_curve!(curve, C => self.commitment_over::<C>())
    }

    fn commitment_over<C: ProvingCurve>(&self) -> Option<Field> {
        if self.amount().ok()?.is_zero() {
            return None;
        }
        let commitment = crypto::commitment::<C>(
            field_to_scalar(&self.amount).ok()?,
            field_to_scalar(&self.pk).ok()?,
            field_to_scalar(&self.blinding).ok()?,
        );
        Some(scalar_to_field(&commitment))
    }
}

impl GlobalViewKeyCiphertext {
    /// Admin-side decryption using the authority private scalar `d` of
    /// `curve`'s embedded curve.
    pub fn decrypt(&self, curve: Curve, d_priv: &Field) -> Result<GvkRecoveredNote> {
        with_curve!(curve, C => self.decrypt_over::<C>(d_priv))
    }

    fn decrypt_over<C: ProvingCurve>(&self, d_priv: &Field) -> Result<GvkRecoveredNote> {
        let r = self.r.to_point::<C>()?;
        if !r.is_on_curve() {
            bail!("ephemeral public key in global view key ciphertext is not on the curve");
        }
        let k = keystream::<C>(shared_secret::<C>(field_to_scalar(d_priv)?, r).ok_or_else(
            || anyhow!("invalid ephemeral public key in global view key ciphertext"),
        )?);
        Ok(GvkRecoveredNote {
            pk: scalar_to_field(&(field_to_scalar::<C::Fr>(&self.c1)? - k[0])),
            amount: scalar_to_field(&(field_to_scalar::<C::Fr>(&self.c2)? - k[1])),
            blinding: scalar_to_field(&(field_to_scalar::<C::Fr>(&self.c3)? - k[2])),
        })
    }

    /// Decrypt and verify the recovered plaintext against
    /// `expected_commitment`.
    ///
    /// Returns `None` when decryption yields a dummy (zero-amount) note or the
    /// recomputed commitment does not match (wrong key, tampered ciphertext, or
    /// corrupt data).
    pub fn decrypt_audited_for_commitment(
        &self,
        curve: Curve,
        d_priv: &Field,
        expected_commitment: &Field,
    ) -> Option<GvkAuditedNote> {
        with_curve!(curve, C => self.decrypt_audited_over::<C>(d_priv, expected_commitment))
    }

    fn decrypt_audited_over<C: ProvingCurve>(
        &self,
        d_priv: &Field,
        expected_commitment: &Field,
    ) -> Option<GvkAuditedNote> {
        let note = self.decrypt_over::<C>(d_priv).ok()?;
        let commitment = note.commitment_over::<C>()?;
        (commitment == *expected_commitment).then_some(GvkAuditedNote { note, commitment })
    }
}

impl GlobalViewKeyMemo {
    /// Build a memo for a transaction's notes.
    ///
    /// `n_input_slots` is the circuit's input slot count (currently `2`), used
    /// to compute the per-note encryption index for outputs (`idx =
    /// n_input_slots + k`). Input `k` uses `idx = k` and is encrypted only in
    /// traceable mode.
    pub fn build(
        curve: Curve,
        gvk_mode: GvkMode,
        admin_pub_key: EdwardsPoint,
        nonce: Field,
        input_notes: &[GvkNote],
        output_notes: &[GvkNote],
        n_input_slots: usize,
    ) -> Result<Self> {
        with_curve!(curve, C => Self::build_over::<C>(
            gvk_mode,
            admin_pub_key,
            nonce,
            input_notes,
            output_notes,
            n_input_slots,
        ))
    }

    fn build_over<C: ProvingCurve>(
        gvk_mode: GvkMode,
        admin_pub_key: EdwardsPoint,
        nonce: Field,
        input_notes: &[GvkNote],
        output_notes: &[GvkNote],
        n_input_slots: usize,
    ) -> Result<Self> {
        let mode = match gvk_mode {
            GvkMode::Off => bail!("cannot build a GlobalViewKeyMemo for GvkMode::Off"),
            GvkMode::ViewOnly => GlobalViewKeyMode::ViewOnly,
            GvkMode::Traceable => GlobalViewKeyMode::Traceable,
        };

        if gvk_mode == GvkMode::Traceable && input_notes.len() != n_input_slots {
            bail!(
                "traceable GVK build: input_notes.len() ({}) must equal n_input_slots ({})",
                input_notes.len(),
                n_input_slots
            );
        }

        let outputs = output_notes
            .iter()
            .enumerate()
            .map(|(k, note)| {
                let idx = n_input_slots
                    .checked_add(k)
                    .ok_or_else(|| anyhow!("output encryption index overflow"))?;
                note.encrypt_over::<C>(&admin_pub_key, &nonce, idx)
            })
            .collect::<Result<Vec<_>>>()?;

        let inputs = if gvk_mode == GvkMode::Traceable {
            Some(
                input_notes
                    .iter()
                    .enumerate()
                    .map(|(k, note)| note.encrypt_over::<C>(&admin_pub_key, &nonce, k))
                    .collect::<Result<Vec<_>>>()?,
            )
        } else {
            if !input_notes.is_empty() {
                bail!(
                    "view-only GVK memo build received {} input notes; pass an empty input_notes slice",
                    input_notes.len()
                );
            }
            None
        };

        let memo = Self {
            version: crate::types::GLOBAL_VIEW_KEY_MEMO_VERSION,
            mode,
            admin_pub_key,
            nonce,
            outputs,
            inputs,
        };
        memo.validate(input_notes.len(), output_notes.len())?;
        Ok(memo)
    }

    /// Decrypt every ciphertext in this memo.
    ///
    /// Returns `(input_notes, output_notes)`. Input notes are `None` in
    /// view-only mode.
    pub fn decrypt(
        &self,
        curve: Curve,
        d_priv: &Field,
        n_inputs: usize,
        n_outputs: usize,
    ) -> Result<(Option<Vec<GvkRecoveredNote>>, Vec<GvkRecoveredNote>)> {
        self.validate(n_inputs, n_outputs)?;
        with_curve!(curve, C => self.decrypt_over::<C>(d_priv))
    }

    fn decrypt_over<C: ProvingCurve>(
        &self,
        d_priv: &Field,
    ) -> Result<(Option<Vec<GvkRecoveredNote>>, Vec<GvkRecoveredNote>)> {
        let outputs = self
            .outputs
            .iter()
            .map(|ct| ct.decrypt_over::<C>(d_priv))
            .collect::<Result<Vec<_>>>()?;

        let inputs = match self.inputs.as_ref() {
            None => None,
            Some(input_cts) => Some(
                input_cts
                    .iter()
                    .map(|ct| ct.decrypt_over::<C>(d_priv))
                    .collect::<Result<Vec<_>>>()?,
            ),
        };

        Ok((inputs, outputs))
    }
}

impl EdwardsPoint {
    /// Returns `scalar` times the generator of `curve`'s embedded curve.
    pub fn from_priv_scalar(curve: Curve, scalar: &Field) -> Option<Self> {
        with_curve!(curve, C => {
            let p = EmbeddedPoint::<C>::generator().checked_mul(field_to_scalar(scalar).ok()?)?;
            Some(Self::from_point::<C>(p))
        })
    }

    fn to_point<C: ProvingCurve>(&self) -> Result<EmbeddedPoint<C>> {
        Ok(EmbeddedPoint::<C>::new(
            field_to_scalar(&self.x)?,
            field_to_scalar(&self.y)?,
        ))
    }

    fn from_point<C: ProvingCurve>(p: EmbeddedPoint<C>) -> Self {
        Self {
            x: scalar_to_field(&p.x),
            y: scalar_to_field(&p.y),
        }
    }
}

/// Validates admin key `D` of `curve`'s embedded curve as the circuit does:
/// on-curve and not low-order.
pub fn validate_global_view_public_key(curve: Curve, admin_pub_key: &EdwardsPoint) -> Result<()> {
    with_curve!(curve, C => global_view_public_key_point::<C>(admin_pub_key).map(|_| ()))
}

/// Validates admin key `D` for deployment: [`validate_global_view_public_key`]
/// plus prime-order subgroup membership, which every `d·G` key satisfies.
pub fn validate_deployable_global_view_public_key(
    curve: Curve,
    admin_pub_key: &EdwardsPoint,
) -> Result<()> {
    let in_subgroup = with_curve!(curve, C => {
        global_view_public_key_point::<C>(admin_pub_key)?.is_in_prime_subgroup()
    });
    if !in_subgroup {
        bail!("admin public key is not in the prime-order subgroup");
    }
    Ok(())
}

fn global_view_public_key_point<C: ProvingCurve>(
    admin_pub_key: &EdwardsPoint,
) -> Result<EmbeddedPoint<C>> {
    let point = admin_pub_key.to_point::<C>()?;
    if !point.is_on_curve() {
        bail!("admin public key is not on the curve");
    }
    let cleared = point
        .mul_by_cofactor()
        .ok_or_else(|| anyhow!("admin public key is not a valid curve point"))?;
    if cleared.x.is_zero() {
        bail!("admin public key has low order");
    }
    Ok(point)
}

/// Generate a fresh per-note salt for GVK encryption over `curve`.
pub fn generate_gvk_salt(curve: Curve) -> Result<Field> {
    generate_random_blinding(curve)
}

/// Generate a fresh per-transaction nonce for GVK encryption over `curve`.
pub fn generate_gvk_nonce(curve: Curve) -> Result<Field> {
    generate_random_blinding(curve)
}

/// Returns `k·(h·P)` for the cofactor `h`, which equals `h·(k·P)` on the
/// curve; clearing the cofactor of the public `P` first keeps the
/// variable-time inversions off the secret `k`.
fn shared_secret<C: ProvingCurve>(k: C::Fr, p: EmbeddedPoint<C>) -> Option<EmbeddedPoint<C>> {
    p.mul_by_cofactor()?.checked_mul(k)
}

fn keystream<C: ProvingCurve>(s: EmbeddedPoint<C>) -> [C::Fr; 3] {
    let perm = C::poseidon2_t4(&[s.x, s.y, C::Fr::zero(), C::Fr::from(DOM_KDF)]);
    [perm[0], perm[1], perm[2]]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::GLOBAL_VIEW_KEY_MEMO_VERSION;
    use ark_ff::One;

    /// `P + (0, -1)`, which is `(-x, -y)`.
    fn torsion_shifted<C: ProvingCurve>(p: &EdwardsPoint) -> EdwardsPoint {
        let p = p.to_point::<C>().expect("in range");
        EdwardsPoint::from_point::<C>(EmbeddedPoint::<C>::new(-p.x, -p.y))
    }

    fn field(value: u64) -> Field {
        Field(crate::types::U256::from(value))
    }

    fn sample_note() -> GvkNote {
        GvkNote {
            pk: field(0xABCD),
            amount: field(1_000_000),
            blinding: field(0xDEAD_BEEF),
            salt: field(0xCAFE_F00D),
        }
    }

    fn decrypt_audited_for_commitment_rejects_wrong_commitment<C: ProvingCurve>() -> Result<()> {
        let d_priv = field(7);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        let note = sample_note();
        let ct = note.encrypt(C::ID, &admin, &field(5), 0)?;
        assert!(
            ct.decrypt_audited_for_commitment(C::ID, &d_priv, &field(0xBAD))
                .is_none()
        );
        Ok(())
    }

    fn decrypt_audited_for_commitment_accepts_valid_note<C: ProvingCurve>() -> Result<()> {
        let d_priv = field(7);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        let note = sample_note();
        let ct = note.encrypt(C::ID, &admin, &field(5), 0)?;
        let commitment_le = crypto::compute_commitment(
            C::ID,
            &note.amount.to_le_bytes(),
            &note.pk.to_le_bytes(),
            &note.blinding.to_le_bytes(),
        )?;
        let commitment = Field::try_from_le_bytes(
            commitment_le
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("commitment hash is not 32 bytes"))?,
        )?;
        let audited = ct
            .decrypt_audited_for_commitment(C::ID, &d_priv, &commitment)
            .expect("valid audited note");
        assert_eq!(audited.note.pk, note.pk);
        assert_eq!(audited.note.amount()?, NoteAmount::from(1_000_000u128));
        assert_eq!(audited.note.blinding, note.blinding);
        Ok(())
    }

    fn known_answer_roundtrip<C: ProvingCurve>() -> Result<()> {
        let d_priv = field(987_654_321);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        let note = sample_note();
        let ct = note.encrypt(C::ID, &admin, &field(42), 0)?;
        let recovered = ct.decrypt(C::ID, &d_priv)?;

        assert_eq!(recovered.pk, note.pk);
        assert_eq!(recovered.amount, note.amount);
        assert_eq!(recovered.amount()?, NoteAmount::from(1_000_000));
        assert_eq!(recovered.blinding, note.blinding);
        Ok(())
    }

    /// Decryption clears the cofactor, so `R` shifted by the order-2 point
    /// `(0, -1)` decrypts to the same note.
    fn decrypt_clears_the_cofactor<C: ProvingCurve>() -> Result<()> {
        // Odd, so `d·(0, -1)` is not the identity.
        let d_priv = field(987_654_321);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        let note = sample_note();
        let mut ct = note.encrypt(C::ID, &admin, &field(42), 0)?;
        ct.r = torsion_shifted::<C>(&ct.r);
        let recovered = ct.decrypt(C::ID, &d_priv)?;
        assert_eq!(recovered.pk, note.pk);
        assert_eq!(recovered.amount, note.amount);
        assert_eq!(recovered.blinding, note.blinding);
        Ok(())
    }

    #[test]
    fn amount_rejects_non_u128_field() -> Result<()> {
        let mut le = [0u8; 32];
        le[16] = 1;
        let note = GvkRecoveredNote {
            pk: field(0),
            amount: Field::try_from_le_bytes(le)?,
            blinding: field(0),
        };
        assert!(note.amount().is_err());
        Ok(())
    }

    fn keystream_no_reuse_across_idx<C: ProvingCurve>() -> Result<()> {
        let d_priv = field(11);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        let nonce = field(99);
        let note = sample_note();
        let ct0 = note.encrypt(C::ID, &admin, &nonce, 0)?;
        let ct1 = note.encrypt(C::ID, &admin, &nonce, 1)?;

        assert_ne!(ct0.r, ct1.r);
        assert_ne!(ct0.c1, ct1.c1);
        Ok(())
    }

    fn distinct_nonce_changes_ciphertext<C: ProvingCurve>() -> Result<()> {
        let d_priv = field(11);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        let note = sample_note();
        let a = note.encrypt(C::ID, &admin, &field(1), 0)?;
        let b = note.encrypt(C::ID, &admin, &field(2), 0)?;
        assert_ne!(a.r, b.r);
        assert_ne!(a.c1, b.c1);
        Ok(())
    }

    fn tampered_ciphertext_not_recovered<C: ProvingCurve>() -> Result<()> {
        let d_priv = field(7);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        let note = sample_note();
        let mut ct = note.encrypt(C::ID, &admin, &field(5), 0)?;
        ct.c1 = field(0x1234_5678);
        let recovered = ct.decrypt(C::ID, &d_priv)?;
        assert_ne!(recovered.pk, note.pk);
        Ok(())
    }

    fn decrypt_rejects_off_curve_ephemeral_key<C: ProvingCurve>() -> Result<()> {
        let d_priv = field(7);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        let note = sample_note();
        let mut ct = note.encrypt(C::ID, &admin, &field(5), 0)?;
        ct.r = EdwardsPoint {
            x: field(1),
            y: field(1),
        };
        assert!(ct.decrypt(C::ID, &d_priv).is_err());
        Ok(())
    }

    fn view_only_memo_roundtrip<C: ProvingCurve>() -> Result<()> {
        let d_priv = field(0x5EED);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        let nonce = field(0xFEED_FACE);

        let outputs = vec![
            GvkNote {
                pk: field(333),
                amount: field(60),
                blinding: field(33),
                salt: field(0xC0FFE0),
            },
            GvkNote {
                pk: field(444),
                amount: field(20),
                blinding: field(44),
                salt: field(0xC0FFE1),
            },
        ];

        let memo =
            GlobalViewKeyMemo::build(C::ID, GvkMode::ViewOnly, admin, nonce, &[], &outputs, 2)?;

        assert_eq!(memo.version, GLOBAL_VIEW_KEY_MEMO_VERSION);
        assert_eq!(memo.mode, GlobalViewKeyMode::ViewOnly);
        assert!(memo.inputs.is_none());
        assert_eq!(memo.outputs.len(), 2);

        let (dec_inputs, dec_outputs) = memo.decrypt(C::ID, &d_priv, 2, 2)?;
        assert!(dec_inputs.is_none());
        for (expected, got) in outputs.iter().zip(dec_outputs) {
            assert_eq!(got.pk, expected.pk);
            assert_eq!(got.amount, expected.amount);
            assert_eq!(got.blinding, expected.blinding);
        }
        Ok(())
    }

    fn traceable_memo_roundtrip<C: ProvingCurve>() -> Result<()> {
        let d_priv = field(0x5EED);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        let nonce = field(0xFEED_FACE);

        let inputs = vec![GvkNote {
            pk: field(111),
            amount: field(50),
            blinding: field(11),
            salt: field(0xDEADBEEF),
        }];
        let outputs = vec![GvkNote {
            pk: field(333),
            amount: field(50),
            blinding: field(33),
            salt: field(0xC0FFE0),
        }];

        let memo = GlobalViewKeyMemo::build(
            C::ID,
            GvkMode::Traceable,
            admin,
            nonce,
            &inputs,
            &outputs,
            1,
        )?;

        assert_eq!(memo.mode, GlobalViewKeyMode::Traceable);
        assert_eq!(memo.inputs.as_ref().expect("inputs").len(), 1);

        let (dec_inputs, dec_outputs) = memo.decrypt(C::ID, &d_priv, 1, 1)?;
        let dec_inputs = dec_inputs.expect("inputs");
        assert_eq!(dec_inputs.len(), 1);
        assert_eq!(dec_inputs[0].pk, inputs[0].pk);
        assert_eq!(dec_outputs[0].pk, outputs[0].pk);
        Ok(())
    }

    fn traceable_build_rejects_input_count_mismatch<C: ProvingCurve>() -> Result<()> {
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &field(1)).expect("valid admin key");
        let inputs = vec![sample_note(), sample_note()];
        let outputs = vec![sample_note()];
        assert!(
            GlobalViewKeyMemo::build(
                C::ID,
                GvkMode::Traceable,
                admin,
                field(1),
                &inputs,
                &outputs,
                1
            )
            .is_err()
        );
        Ok(())
    }

    fn validate_pub_gvk_accepts_base8_derived_key<C: ProvingCurve>() {
        let d_priv = field(987_654_321);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        validate_global_view_public_key(C::ID, &admin).expect("valid for gvk");
        validate_deployable_global_view_public_key(C::ID, &admin).expect("deployable");
    }

    /// `D + (0, -1)` is `(-x, -y)`.
    /// The circuit clears the torsion (`S = r·8·D`), so the admin still
    /// decrypts with `d`. Only deployment refuses the key.
    fn torsion_shifted_key_encrypts_but_is_not_deployable<C: ProvingCurve>() -> Result<()> {
        let d_priv = field(987_654_321);
        let admin = EdwardsPoint::from_priv_scalar(C::ID, &d_priv).expect("valid admin key");
        let shifted = torsion_shifted::<C>(&admin);
        validate_global_view_public_key(C::ID, &shifted)?;
        assert!(validate_deployable_global_view_public_key(C::ID, &shifted).is_err());

        let note = sample_note();
        let recovered = note
            .encrypt(C::ID, &shifted, &field(42), 0)?
            .decrypt(C::ID, &d_priv)?;
        assert_eq!(recovered.pk, note.pk);
        assert_eq!(recovered.amount, note.amount);
        assert_eq!(recovered.blinding, note.blinding);
        Ok(())
    }

    fn validate_pub_gvk_rejects_identity<C: ProvingCurve>() {
        let identity = EdwardsPoint {
            x: field(0),
            y: field(1),
        };
        assert!(validate_global_view_public_key(C::ID, &identity).is_err());
    }

    fn validate_pub_gvk_rejects_off_curve<C: ProvingCurve>() {
        let admin = EdwardsPoint {
            x: field(1),
            y: field(1),
        };
        assert!(validate_global_view_public_key(C::ID, &admin).is_err());
    }

    fn validate_pub_gvk_rejects_low_order<C: ProvingCurve>() -> Result<()> {
        let neg_one = -C::Fr::one();
        let admin = EdwardsPoint {
            x: field(0),
            y: scalar_to_field(&neg_one),
        };
        assert!(validate_global_view_public_key(C::ID, &admin).is_err());
        Ok(())
    }

    fn encrypt_rejects_off_curve_pub_gvk<C: ProvingCurve>() -> Result<()> {
        let note = sample_note();
        let admin = EdwardsPoint {
            x: field(1),
            y: field(1),
        };
        assert!(note.encrypt(C::ID, &admin, &field(5), 0).is_err());
        Ok(())
    }

    fn encrypt_rejects_low_order_pub_gvk<C: ProvingCurve>() -> Result<()> {
        let neg_one = -C::Fr::one();
        let note = sample_note();
        let admin = EdwardsPoint {
            x: field(0),
            y: scalar_to_field(&neg_one),
        };
        assert!(note.encrypt(C::ID, &admin, &field(5), 0).is_err());
        Ok(())
    }

    fn order_eight_admin<C: ProvingCurve>() -> EdwardsPoint {
        EdwardsPoint::from_point::<C>(
            EmbeddedPoint::<C>::order_eight().expect("rational 8-torsion"),
        )
    }

    fn validate_pub_gvk_rejects_order_eight<C: ProvingCurve>() {
        assert!(validate_global_view_public_key(C::ID, &order_eight_admin::<C>()).is_err());
    }

    fn encrypt_rejects_order_eight_pub_gvk<C: ProvingCurve>() {
        assert!(
            sample_note()
                .encrypt(C::ID, &order_eight_admin::<C>(), &field(5), 0)
                .is_err()
        );
    }

    zk_primitives::for_each_curve!(
        decrypt_audited_for_commitment_rejects_wrong_commitment,
        decrypt_audited_for_commitment_accepts_valid_note,
        known_answer_roundtrip,
        decrypt_clears_the_cofactor,
        keystream_no_reuse_across_idx,
        distinct_nonce_changes_ciphertext,
        tampered_ciphertext_not_recovered,
        decrypt_rejects_off_curve_ephemeral_key,
        view_only_memo_roundtrip,
        traceable_memo_roundtrip,
        traceable_build_rejects_input_count_mismatch,
        validate_pub_gvk_accepts_base8_derived_key,
        torsion_shifted_key_encrypts_but_is_not_deployable,
        validate_pub_gvk_rejects_identity,
        validate_pub_gvk_rejects_off_curve,
        validate_pub_gvk_rejects_low_order,
        encrypt_rejects_off_curve_pub_gvk,
        encrypt_rejects_low_order_pub_gvk,
        validate_pub_gvk_rejects_order_eight,
        encrypt_rejects_order_eight_pub_gvk,
    );
}
