#[cfg(test)]
mod tests {
    use crate::test::utils::{
        circom_tester::{
            CircomCurve, CircuitKeys, Inputs, generate_keys, prove_and_verify_with_keys,
        },
        general::{load_artifacts, scalar_to_bigint},
        keypair::{derive_public_key, sign},
        merkle_tree::PrefixTree,
        transaction::{commitment, nullifier, prepopulated_prefix},
    };
    use anyhow::{Context, Result};
    use num_bigint::BigInt;
    use std::{
        panic::{self, AssertUnwindSafe},
        path::Path,
    };

    /// Returns `true` when the prover produced a verifying proof for the given
    /// inputs. Any other outcome (a returned `Err`, a `verified == false`
    /// result, or a panic from the WASM witness calculator) counts as a
    /// rejection and yields `false`, so negative tests can assert on this
    /// uniformly regardless of which layer trips first.
    /// Needed because the witness calculator / arkworks may panic or return
    /// `Err` depending on which layer hits the bad input.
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

    const LEVELS: usize = 20;
    const EXT_CONTEXT_HASH: u64 = 0xC0FFEE_u64;

    /// Leaves seeded into the pool tree before a case runs.
    ///
    /// Every `leaf_index` a note picks must stay inside it.
    const LEAF_PREFIX: usize = 64;

    /// Note material for a single selective-disclosure proof.
    #[derive(Clone)]
    struct DisclosureNote<F> {
        leaf_index: usize,
        priv_key: F,
        blinding: F,
        amount: F,
    }

    fn build_inputs<C: CircomCurve>(
        notes: &[DisclosureNote<C::Fr>],
        leaves: &mut [C::Fr],
        ext_context_hash: C::Fr,
    ) -> Result<Inputs> {
        let mut roots = Vec::with_capacity(notes.len());
        let mut note_commitments = Vec::with_capacity(notes.len());
        let mut output_nullifiers = Vec::with_capacity(notes.len());
        let mut in_amount = Vec::with_capacity(notes.len());
        let mut in_private_key = Vec::with_capacity(notes.len());
        let mut in_blinding = Vec::with_capacity(notes.len());
        let mut in_path_indices = Vec::with_capacity(notes.len());
        let mut in_path_elements = Vec::new();

        for note in notes {
            let pub_key = derive_public_key::<C>(note.priv_key);
            let note_commitment = commitment::<C>(note.amount, pub_key, note.blinding);

            leaves[note.leaf_index] = note_commitment;

            let tree = PrefixTree::<C>::new(leaves, LEVELS);
            let root = tree.root();
            let (siblings, path_idx_u64) = tree.proof(note.leaf_index);

            let path_indices = C::Fr::from(path_idx_u64);
            let sig = sign::<C>(note.priv_key, note_commitment, path_indices);
            let note_nullifier = nullifier::<C>(note_commitment, path_indices, sig);

            roots.push(scalar_to_bigint(root));
            note_commitments.push(scalar_to_bigint(note_commitment));
            output_nullifiers.push(scalar_to_bigint(note_nullifier));
            in_amount.push(note.amount);
            in_private_key.push(note.priv_key);
            in_blinding.push(note.blinding);
            in_path_indices.push(path_indices);
            in_path_elements.extend(siblings.into_iter().map(scalar_to_bigint));
        }

        let mut inputs = Inputs::new();
        inputs.set("roots", roots);
        inputs.set("noteCommitments", note_commitments);
        inputs.set("extContextHash", ext_context_hash);
        inputs.set("expectedNullifier", output_nullifiers);
        inputs.set("inAmount", in_amount);
        inputs.set("inPrivateKey", in_private_key);
        inputs.set("inBlinding", in_blinding);
        inputs.set("inPathIndices", in_path_indices);
        inputs.set("inPathElements", in_path_elements);
        Ok(inputs)
    }

    fn sample_note<C: CircomCurve>(
        leaf_index: usize,
        priv_key: u64,
        blinding: u64,
        amount: u64,
    ) -> DisclosureNote<C::Fr> {
        DisclosureNote {
            leaf_index,
            priv_key: C::Fr::from(priv_key),
            blinding: C::Fr::from(blinding),
            amount: C::Fr::from(amount),
        }
    }

    fn sample_leaves<C: CircomCurve>(notes: &[DisclosureNote<C::Fr>]) -> Vec<C::Fr> {
        let indices: Vec<usize> = notes.iter().map(|n| n.leaf_index).collect();
        prepopulated_prefix::<C>(0xD15C_105E_u64, &indices, LEAF_PREFIX)
    }

    #[allow(clippy::arithmetic_side_effects)]
    fn distinct_notes<C: CircomCurve>(n_notes: usize) -> Vec<DisclosureNote<C::Fr>> {
        (0..n_notes)
            .map(|i| sample_note::<C>(7 + i * 5, 4242 + i as u64, 5151 + i as u64, 17 + i as u64))
            .collect()
    }

    fn run_valid_note_test<C: CircomCurve>(n_notes: usize) -> Result<()> {
        let circuit = format!("selectiveDisclosure_{n_notes}");
        let (wasm, r1cs) = load_artifacts::<C>(&circuit).expect("Cannot find {circuit} artifacts");
        let keys = generate_keys::<C>(&r1cs).expect("Groth16 key generation failed");

        let notes = distinct_notes::<C>(n_notes);
        let mut leaves = sample_leaves::<C>(&notes);
        let inputs = build_inputs::<C>(&notes, &mut leaves, C::Fr::from(EXT_CONTEXT_HASH))?;
        let res = prove_and_verify_with_keys::<C>(&wasm, &r1cs, &inputs, &keys)
            .context("prove_and_verify failed")?;
        assert!(res.verified, "selective disclosure proof did not verify");
        Ok(())
    }

    fn test_selective_disclosure_valid_1_note<C: CircomCurve>() -> Result<()> {
        run_valid_note_test::<C>(1)
    }

    fn test_selective_disclosure_valid_2_notes<C: CircomCurve>() -> Result<()> {
        run_valid_note_test::<C>(2)
    }

    fn test_selective_disclosure_valid_3_notes<C: CircomCurve>() -> Result<()> {
        run_valid_note_test::<C>(3)
    }

    fn test_selective_disclosure_valid_4_notes<C: CircomCurve>() -> Result<()> {
        run_valid_note_test::<C>(4)
    }

    #[allow(clippy::arithmetic_side_effects)]
    fn run_repeated_note_test<C: CircomCurve>(n_notes: usize) -> Result<()> {
        let (wasm, r1cs) = load_artifacts::<C>(&format!("selectiveDisclosure_{n_notes}"))?;
        let keys = generate_keys::<C>(&r1cs)?;

        for i in 0..n_notes {
            for j in i + 1..n_notes {
                let mut notes = distinct_notes::<C>(n_notes);
                notes[j] = notes[i].clone();
                let mut leaves = sample_leaves::<C>(&notes);
                let inputs = build_inputs::<C>(&notes, &mut leaves, C::Fr::from(EXT_CONTEXT_HASH))?;

                assert!(
                    !proof_verifies::<C>(&wasm, &r1cs, &inputs, &keys),
                    "slot {j} repeating slot {i} verified on {n_notes} notes"
                );
            }
        }
        Ok(())
    }

    fn test_selective_disclosure_2_repeated_note_fails<C: CircomCurve>() -> Result<()> {
        run_repeated_note_test::<C>(2)
    }

    fn test_selective_disclosure_3_repeated_note_fails<C: CircomCurve>() -> Result<()> {
        run_repeated_note_test::<C>(3)
    }

    fn test_selective_disclosure_4_repeated_note_fails<C: CircomCurve>() -> Result<()> {
        run_repeated_note_test::<C>(4)
    }

    fn test_selective_disclosure_2_same_commitment_at_two_leaves_verifies<C: CircomCurve>()
    -> Result<()> {
        let (wasm, r1cs) = load_artifacts::<C>("selectiveDisclosure_2")?;
        let keys = generate_keys::<C>(&r1cs)?;

        let notes = [
            sample_note::<C>(7, 4242, 5151, 17),
            sample_note::<C>(12, 4242, 5151, 17),
        ];
        let mut leaves = sample_leaves::<C>(&notes);
        // The first pass fills both leaves, so the second proves both slots
        // under one root.
        build_inputs::<C>(&notes, &mut leaves, C::Fr::from(EXT_CONTEXT_HASH))?;
        let inputs = build_inputs::<C>(&notes, &mut leaves, C::Fr::from(EXT_CONTEXT_HASH))?;

        let res = prove_and_verify_with_keys::<C>(&wasm, &r1cs, &inputs, &keys)?;
        assert!(res.verified, "one commitment at two leaves did not verify");
        Ok(())
    }

    fn test_selective_disclosure_1_wrong_private_key_fails<C: CircomCurve>() {
        let (wasm, r1cs) = load_artifacts::<C>("selectiveDisclosure_1")
            .expect("Cannot find selectiveDisclosure_1 artifacts");
        let keys = generate_keys::<C>(&r1cs).expect("Groth16 key generation failed");

        let note = sample_note::<C>(14, 4242, 5151, 17);
        let mut leaves = sample_leaves::<C>(std::slice::from_ref(&note));
        let mut inputs = build_inputs::<C>(
            std::slice::from_ref(&note),
            &mut leaves,
            C::Fr::from(EXT_CONTEXT_HASH),
        )
        .expect("witness inputs");
        inputs.set("inPrivateKey", vec![C::Fr::from(9999u64)]);

        assert!(
            !proof_verifies::<C>(&wasm, &r1cs, &inputs, &keys),
            "Wrong private key case unexpectedly verified; expected rejection"
        );
    }

    fn test_selective_disclosure_1_wrong_amount_fails<C: CircomCurve>() {
        let (wasm, r1cs) = load_artifacts::<C>("selectiveDisclosure_1")
            .expect("Cannot find selectiveDisclosure_1 artifacts");
        let keys = generate_keys::<C>(&r1cs).expect("Groth16 key generation failed");

        let note = sample_note::<C>(18, 4242, 5151, 17);
        let mut leaves = sample_leaves::<C>(std::slice::from_ref(&note));
        let mut inputs = build_inputs::<C>(
            std::slice::from_ref(&note),
            &mut leaves,
            C::Fr::from(EXT_CONTEXT_HASH),
        )
        .expect("witness inputs");
        inputs.set("inAmount", vec![C::Fr::from(9999u64)]);

        assert!(
            !proof_verifies::<C>(&wasm, &r1cs, &inputs, &keys),
            "Wrong amount case unexpectedly verified; expected rejection"
        );
    }

    fn test_selective_disclosure_1_wrong_blinding_fails<C: CircomCurve>() {
        let (wasm, r1cs) = load_artifacts::<C>("selectiveDisclosure_1")
            .expect("Cannot find selectiveDisclosure_1 artifacts");
        let keys = generate_keys::<C>(&r1cs).expect("Groth16 key generation failed");

        let note = sample_note::<C>(25, 4242, 5151, 17);
        let mut leaves = sample_leaves::<C>(std::slice::from_ref(&note));
        let mut inputs = build_inputs::<C>(
            std::slice::from_ref(&note),
            &mut leaves,
            C::Fr::from(EXT_CONTEXT_HASH),
        )
        .expect("witness inputs");
        inputs.set("inBlinding", vec![C::Fr::from(8888u64)]);

        assert!(
            !proof_verifies::<C>(&wasm, &r1cs, &inputs, &keys),
            "Wrong blinding case unexpectedly verified; expected rejection"
        );
    }

    fn test_selective_disclosure_1_wrong_path_fails<C: CircomCurve>() {
        let (wasm, r1cs) = load_artifacts::<C>("selectiveDisclosure_1")
            .expect("Cannot find selectiveDisclosure_1 artifacts");
        let keys = generate_keys::<C>(&r1cs).expect("Groth16 key generation failed");

        let note = sample_note::<C>(21, 4242, 5151, 17);
        let mut leaves = sample_leaves::<C>(std::slice::from_ref(&note));
        let mut inputs = build_inputs::<C>(
            std::slice::from_ref(&note),
            &mut leaves,
            C::Fr::from(EXT_CONTEXT_HASH),
        )
        .expect("witness inputs");
        let zeros: Vec<BigInt> = (0..LEVELS).map(|_| BigInt::from(0u32)).collect();
        inputs.set("inPathElements", zeros);

        assert!(
            !proof_verifies::<C>(&wasm, &r1cs, &inputs, &keys),
            "Wrong Merkle path case unexpectedly verified; expected rejection"
        );
    }

    fn test_selective_disclosure_1_wrong_root_fails<C: CircomCurve>() {
        let (wasm, r1cs) = load_artifacts::<C>("selectiveDisclosure_1")
            .expect("Cannot find selectiveDisclosure_1 artifacts");
        let keys = generate_keys::<C>(&r1cs).expect("Groth16 key generation failed");

        let note = sample_note::<C>(28, 4242, 5151, 17);
        let mut leaves = sample_leaves::<C>(std::slice::from_ref(&note));
        let mut inputs = build_inputs::<C>(
            std::slice::from_ref(&note),
            &mut leaves,
            C::Fr::from(EXT_CONTEXT_HASH),
        )
        .expect("witness inputs");
        inputs.set("roots", vec![scalar_to_bigint(C::Fr::from(12345u64))]);

        assert!(
            !proof_verifies::<C>(&wasm, &r1cs, &inputs, &keys),
            "Wrong root case unexpectedly verified; expected rejection"
        );
    }

    fn test_selective_disclosure_1_wrong_note_commitment_fails<C: CircomCurve>() {
        let (wasm, r1cs) = load_artifacts::<C>("selectiveDisclosure_1")
            .expect("Cannot find selectiveDisclosure_1 artifacts");
        let keys = generate_keys::<C>(&r1cs).expect("Groth16 key generation failed");

        let note = sample_note::<C>(35, 4242, 5151, 17);
        let mut leaves = sample_leaves::<C>(std::slice::from_ref(&note));
        let mut inputs = build_inputs::<C>(
            std::slice::from_ref(&note),
            &mut leaves,
            C::Fr::from(EXT_CONTEXT_HASH),
        )
        .expect("witness inputs");
        inputs.set(
            "noteCommitments",
            vec![scalar_to_bigint(C::Fr::from(99999u64))],
        );

        assert!(
            !proof_verifies::<C>(&wasm, &r1cs, &inputs, &keys),
            "Wrong note commitment case unexpectedly verified; expected rejection"
        );
    }

    fn test_selective_disclosure_1_wrong_nullifier_fails<C: CircomCurve>() {
        let (wasm, r1cs) = load_artifacts::<C>("selectiveDisclosure_1")
            .expect("Cannot find selectiveDisclosure_1 artifacts");
        let keys = generate_keys::<C>(&r1cs).expect("Groth16 key generation failed");

        let note = sample_note::<C>(42, 4242, 5151, 17);
        let mut leaves = sample_leaves::<C>(std::slice::from_ref(&note));
        let mut inputs = build_inputs::<C>(
            std::slice::from_ref(&note),
            &mut leaves,
            C::Fr::from(EXT_CONTEXT_HASH),
        )
        .expect("witness inputs");
        inputs.set(
            "expectedNullifier",
            vec![scalar_to_bigint(C::Fr::from(99999u64))],
        );

        assert!(
            !proof_verifies::<C>(&wasm, &r1cs, &inputs, &keys),
            "Wrong nullifier case unexpectedly verified; expected rejection"
        );
    }

    zk_primitives::for_each_selected_curve!(
        #[ignore]
        test_selective_disclosure_valid_1_note,
        test_selective_disclosure_valid_2_notes,
        test_selective_disclosure_valid_3_notes,
        test_selective_disclosure_valid_4_notes,
        test_selective_disclosure_2_repeated_note_fails,
        test_selective_disclosure_3_repeated_note_fails,
        test_selective_disclosure_4_repeated_note_fails,
        test_selective_disclosure_2_same_commitment_at_two_leaves_verifies,
        test_selective_disclosure_1_wrong_private_key_fails,
        test_selective_disclosure_1_wrong_amount_fails,
        test_selective_disclosure_1_wrong_blinding_fails,
        test_selective_disclosure_1_wrong_path_fails,
        test_selective_disclosure_1_wrong_root_fails,
        test_selective_disclosure_1_wrong_note_commitment_fails,
        test_selective_disclosure_1_wrong_nullifier_fails
    );
}
