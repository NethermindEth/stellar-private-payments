#[cfg(test)]
// Field arithmetic cannot overflow.
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use crate::test::utils::{
        circom_tester::{
            CircomCurve, CircuitKeys, Inputs, generate_keys, prove_and_verify_with_keys,
        },
        general::load_artifacts,
        global_view_key::{Note, admin_public_key, decrypt_note, encrypt_note},
    };
    use anyhow::Result;
    use ark_ff::{One, Zero};
    use std::{
        panic::{self, AssertUnwindSafe},
        path::Path,
    };
    use zk_primitives::EmbeddedPoint;

    fn sample_note<C: CircomCurve>() -> Note<C::Fr> {
        Note {
            pk: C::Fr::from(0xABCDu64),
            amount: C::Fr::from(1_000_000u64),
            blinding: C::Fr::from(0xDEAD_BEEFu64),
            salt: C::Fr::from(0xCAFE_F00Du64),
        }
    }

    /// Distinct sample notes so multi-note circuits exercise different
    /// plaintext.
    #[allow(clippy::arithmetic_side_effects)]
    fn sample_notes<C: CircomCurve>(n: usize) -> Vec<Note<C::Fr>> {
        (0..n)
            .map(|i| {
                let i = u64::try_from(i).expect("small note index");
                Note {
                    pk: C::Fr::from(100u64 + i),
                    amount: C::Fr::from(1_000u64 + i),
                    blinding: C::Fr::from(7u64 + i),
                    salt: C::Fr::from(0x5A17_0000u64 + i),
                }
            })
            .collect()
    }

    /// Build the circuit inputs for `GlobalViewKey(n)`: shared `D`/`nonce` and
    /// a per-note plaintext vector. The circuit assigns `idx = 0..n-1`
    /// internally.
    fn gvk_inputs<C: CircomCurve>(
        notes: &[Note<C::Fr>],
        d: (C::Fr, C::Fr),
        nonce: C::Fr,
    ) -> Inputs {
        let mut inputs = Inputs::new();
        inputs.set("D", vec![d.0, d.1]);
        inputs.set("nonce", nonce);
        inputs.set("pk", notes.iter().map(|n| n.pk).collect::<Vec<_>>());
        inputs.set("amount", notes.iter().map(|n| n.amount).collect::<Vec<_>>());
        inputs.set(
            "blinding",
            notes.iter().map(|n| n.blinding).collect::<Vec<_>>(),
        );
        inputs.set("salt", notes.iter().map(|n| n.salt).collect::<Vec<_>>());
        inputs
    }

    /// Returns `true` when the prover produced a verifying proof. Any other
    /// outcome (an `Err`, `verified == false`, or a panic in the WASM witness
    /// calculator when a constraint is violated) counts as a rejection, so
    /// negative tests can assert uniformly.
    fn proof_verifies<C: CircomCurve>(
        wasm: impl AsRef<Path>,
        r1cs: impl AsRef<Path>,
        inputs: &Inputs,
        keys: &CircuitKeys<C>,
    ) -> bool {
        let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
            prove_and_verify_with_keys::<C>(wasm.as_ref(), r1cs.as_ref(), inputs, keys)
        }));
        matches!(outcome, Ok(Ok(ref res)) if res.verified)
    }

    // Pure Rust reference checks. No proving yet
    /// The admin recovers the plaintext from the ciphertext using only the
    /// authority private scalar.
    fn known_answer_roundtrip_pure_rust<C: CircomCurve>() {
        let d_priv = C::Fr::from(987_654_321u64);
        let d = admin_public_key::<C>(d_priv);
        let note = sample_note::<C>();
        let ct = encrypt_note::<C>(&note, d, C::Fr::from(42u64), C::Fr::from(0u64));
        assert_eq!(
            decrypt_note::<C>(&ct, d_priv),
            note.recovered(),
            "decryption must recover the note"
        );
    }

    /// Notes sharing `D`/`nonce` but differing in `idx` must produce different
    /// keystreams — even for identical plaintext — so keystreams are never
    /// reused across the notes of one transaction.
    fn keystream_no_reuse_across_idx<C: CircomCurve>() {
        let d = admin_public_key::<C>(C::Fr::from(11u64));
        let nonce = C::Fr::from(99u64);
        let note = sample_note::<C>();
        let ct0 = encrypt_note::<C>(&note, d, nonce, C::Fr::from(0u64));
        let ct1 = encrypt_note::<C>(&note, d, nonce, C::Fr::from(1u64));
        assert_ne!(
            ct0.r, ct1.r,
            "different idx must yield a different ephemeral key"
        );
        assert_ne!(
            ct0.c1, ct1.c1,
            "different idx must yield a different keystream"
        );
    }

    /// A different nonce yields a different ciphertext for the same note, which
    /// is why the nonce must be unique per transaction (a reused nonce makes
    /// identical notes publicly linkable).
    fn distinct_nonce_changes_ciphertext<C: CircomCurve>() {
        let d = admin_public_key::<C>(C::Fr::from(11u64));
        let note = sample_note::<C>();
        let a = encrypt_note::<C>(&note, d, C::Fr::from(1u64), C::Fr::from(0u64));
        let b = encrypt_note::<C>(&note, d, C::Fr::from(2u64), C::Fr::from(0u64));
        assert_ne!(a.r, b.r);
        assert_ne!(a.c1, b.c1);
    }

    /// A tampered ciphertext does not decrypt back to the original note.
    fn tampered_ciphertext_not_recovered<C: CircomCurve>() {
        let d_priv = C::Fr::from(7u64);
        let d = admin_public_key::<C>(d_priv);
        let note = sample_note::<C>();
        let mut ct = encrypt_note::<C>(&note, d, C::Fr::from(5u64), C::Fr::from(0u64));
        ct.c1 = C::Fr::from(0x1234_5678u64); // overwrite with an unrelated value
        assert_ne!(
            decrypt_note::<C>(&ct, d_priv),
            note.recovered(),
            "tampered ciphertext must not decrypt to the original note",
        );
    }

    // Proving test
    /// Prove `globalViewKey_{n}`, verify, and confirm the public signals equal
    /// the reference ciphertext (order-independent multiset match), then check
    /// the admin decrypts each note back from those ciphertexts.
    fn run_gvk_roundtrip<C: CircomCurve>(n: usize) -> Result<()> {
        let circuit = format!("globalViewKey_{n}_test");
        let (wasm, r1cs) = load_artifacts::<C>(&circuit)?;
        let keys = generate_keys::<C>(&r1cs)?;

        let d_priv = C::Fr::from(0x5EEDu64);
        let d = admin_public_key::<C>(d_priv);
        let nonce = C::Fr::from(0xABCD_1234u64);
        let notes = sample_notes::<C>(n);

        let res = prove_and_verify_with_keys::<C>(
            &wasm,
            &r1cs,
            &gvk_inputs::<C>(&notes, d, nonce),
            &keys,
        )?;
        assert!(res.verified, "{circuit} proof did not verify");

        let mut expected: Vec<C::Fr> = Vec::new();
        for (i, note) in notes.iter().enumerate() {
            let idx = C::Fr::from(u64::try_from(i).expect("small note index"));
            let ct = encrypt_note::<C>(note, d, nonce, idx);
            assert_eq!(
                decrypt_note::<C>(&ct, d_priv),
                note.recovered(),
                "admin must recover note {i}"
            );
            expected.extend([ct.r.0, ct.r.1, ct.c1, ct.c2, ct.c3]);
        }
        expected.extend([d.0, d.1, nonce]);

        let mut actual: Vec<C::Fr> = res.public_inputs.clone();
        expected.sort();
        actual.sort();
        assert_eq!(
            actual, expected,
            "circuit public signals must equal the reference ciphertext",
        );
        Ok(())
    }

    fn gvk_2_view_only_proves_and_roundtrips<C: CircomCurve>() -> Result<()> {
        run_gvk_roundtrip::<C>(2)
    }

    fn gvk_4_traceable_proves_and_roundtrips<C: CircomCurve>() -> Result<()> {
        run_gvk_roundtrip::<C>(4)
    }

    fn gvk_2_off_curve_d_rejected<C: CircomCurve>() {
        let (wasm, r1cs) =
            load_artifacts::<C>("globalViewKey_2_test").expect("globalViewKey_2 artifacts");
        let keys = generate_keys::<C>(&r1cs).expect("Groth16 key generation failed");

        // (1, 1) does not satisfy the embedded curve equation, so BabyCheck
        // fails.
        let bad_d = (C::Fr::from(1u64), C::Fr::from(1u64));
        let inputs = gvk_inputs::<C>(&sample_notes::<C>(2), bad_d, C::Fr::from(3u64));

        assert!(
            !proof_verifies::<C>(&wasm, &r1cs, &inputs, &keys),
            "off-curve D unexpectedly verified; expected rejection",
        );
    }

    fn gvk_2_low_order_d_rejected<C: CircomCurve>() {
        let (wasm, r1cs) =
            load_artifacts::<C>("globalViewKey_2_test").expect("globalViewKey_2 artifacts");
        let keys = generate_keys::<C>(&r1cs).expect("Groth16 key generation failed");

        // (0, -1) is on-curve but has order 2, so 8*D is the identity and the
        // low-order guard (x(8*D) != 0) rejects it.
        let bad_d = (C::Fr::zero(), -C::Fr::one());
        let inputs = gvk_inputs::<C>(&sample_notes::<C>(2), bad_d, C::Fr::from(3u64));

        assert!(
            !proof_verifies::<C>(&wasm, &r1cs, &inputs, &keys),
            "low-order D unexpectedly verified; expected rejection",
        );
    }

    fn gvk_2_order_eight_d_rejected<C: CircomCurve>() {
        let (wasm, r1cs) =
            load_artifacts::<C>("globalViewKey_2_test").expect("globalViewKey_2 artifacts");
        let keys = generate_keys::<C>(&r1cs).expect("Groth16 key generation failed");

        // x != 0, so only the x(8*D) != 0 guard catches it.
        let order_eight = EmbeddedPoint::<C>::order_eight().expect("a rational point of order 8");
        let bad_d = (order_eight.x, order_eight.y);
        let inputs = gvk_inputs::<C>(&sample_notes::<C>(2), bad_d, C::Fr::from(3u64));

        assert!(
            !proof_verifies::<C>(&wasm, &r1cs, &inputs, &keys),
            "order-8 D unexpectedly verified; expected rejection",
        );
    }

    zk_primitives::for_each_curve!(
        known_answer_roundtrip_pure_rust,
        keystream_no_reuse_across_idx,
        distinct_nonce_changes_ciphertext,
        tampered_ciphertext_not_recovered
    );

    zk_primitives::for_each_selected_curve!(
        #[ignore]
        gvk_2_view_only_proves_and_roundtrips,
        gvk_4_traceable_proves_and_roundtrips,
        gvk_2_off_curve_d_rejected,
        gvk_2_low_order_d_rejected,
        gvk_2_order_eight_d_rejected
    );
}
