#[cfg(test)]
mod tests {
    use crate::{
        circom_compat::CircomReduction,
        test::utils::{
            circom_tester::{
                CircomCurve, Inputs, build_circuit, generate_keys, prove_and_verify_with_keys,
                r1cs_satisfied,
            },
            general::load_artifacts,
            keypair::derive_public_key,
        },
    };
    use anyhow::{Result, anyhow};
    use ark_groth16::Groth16;
    use ark_snark::SNARK;

    const CIRCUIT: &str = "keyOwnership";

    // Circom wire layout: constant one, outputs, public inputs, private inputs.
    const PUBLIC_KEY_WIRE: usize = 1;
    const REGISTRATION_HASH_WIRE: usize = 2;
    const PRIVATE_KEY_WIRE: usize = 3;

    fn inputs<C: CircomCurve>(
        private_key: C::Fr,
        public_key: C::Fr,
        registration_hash: C::Fr,
    ) -> Inputs {
        let mut inputs = Inputs::new();
        inputs.set("publicKey", public_key);
        inputs.set("registrationHash", registration_hash);
        inputs.set("privateKey", private_key);
        inputs
    }

    fn test_key_ownership_valid<C: CircomCurve>() -> Result<()> {
        let (wasm, r1cs) = load_artifacts::<C>(CIRCUIT)?;
        let keys = generate_keys::<C>(&r1cs)?;

        for (sk, hash) in [(1u64, 0u64), (7, 0xC0FFEE), (123_456_789, u64::MAX)] {
            let sk = C::Fr::from(sk);
            let pk = derive_public_key::<C>(sk);
            let hash = C::Fr::from(hash);

            let res =
                prove_and_verify_with_keys::<C>(&wasm, &r1cs, &inputs::<C>(sk, pk, hash), &keys)?;
            assert!(res.verified, "key ownership proof did not verify");
            assert_eq!(res.public_inputs, vec![pk, hash]);
        }
        Ok(())
    }

    fn test_key_ownership_wrong_private_key_fails<C: CircomCurve>() -> Result<()> {
        let (wasm, r1cs) = load_artifacts::<C>(CIRCUIT)?;

        let real_pk = derive_public_key::<C>(C::Fr::from(7u64));
        let wrong_sk = C::Fr::from(8u64);
        let wrong_pk = derive_public_key::<C>(wrong_sk);
        let hash = C::Fr::from(1u64);

        // Compute an honest witness for the wrong key and swap in the real
        // public key afterwards.
        let mut circuit = build_circuit(&wasm, &r1cs, &inputs::<C>(wrong_sk, wrong_pk, hash))?;
        assert!(r1cs_satisfied(circuit.clone())?);

        let witness = circuit
            .witness
            .as_mut()
            .ok_or_else(|| anyhow!("missing witness"))?;
        assert_eq!(witness[PRIVATE_KEY_WIRE], wrong_sk);
        assert_eq!(witness[PUBLIC_KEY_WIRE], wrong_pk);
        witness[PUBLIC_KEY_WIRE] = real_pk;

        assert_eq!(circuit.get_public_inputs(), Some(vec![real_pk, hash]));
        assert!(
            !r1cs_satisfied(circuit)?,
            "R1CS accepted a private key that does not derive the public key"
        );
        Ok(())
    }

    fn test_key_ownership_registration_hash_constrained<C: CircomCurve>() -> Result<()> {
        let (wasm, r1cs) = load_artifacts::<C>(CIRCUIT)?;

        let sk = C::Fr::from(7u64);
        let pk = derive_public_key::<C>(sk);
        let hash = C::Fr::from(1u64);
        let other_hash = C::Fr::from(2u64);

        let mut circuit = build_circuit(&wasm, &r1cs, &inputs::<C>(sk, pk, hash))?;
        assert!(r1cs_satisfied(circuit.clone())?);

        let witness = circuit
            .witness
            .as_mut()
            .ok_or_else(|| anyhow!("missing witness"))?;
        assert_eq!(witness[REGISTRATION_HASH_WIRE], hash);
        witness[REGISTRATION_HASH_WIRE] = other_hash;

        assert_eq!(circuit.get_public_inputs(), Some(vec![pk, other_hash]));
        assert!(
            !r1cs_satisfied(circuit)?,
            "registrationHash is not in any constraint"
        );
        Ok(())
    }

    // The verifying key rejects any changed public input, constrained or not.
    fn test_key_ownership_proof_fails_under_other_public_inputs<C: CircomCurve>() -> Result<()> {
        let (wasm, r1cs) = load_artifacts::<C>(CIRCUIT)?;
        let keys = generate_keys::<C>(&r1cs)?;

        let sk = C::Fr::from(7u64);
        let pk = derive_public_key::<C>(sk);
        let hash = C::Fr::from(1u64);
        let res = prove_and_verify_with_keys::<C>(&wasm, &r1cs, &inputs::<C>(sk, pk, hash), &keys)?;
        assert!(res.verified);

        let other_pk = derive_public_key::<C>(C::Fr::from(8u64));
        for (public_inputs, what) in [
            ([pk, C::Fr::from(2u64)], "registration hash"),
            ([other_pk, hash], "public key"),
        ] {
            let replayed = Groth16::<C::Engine, CircomReduction>::verify_with_processed_vk(
                &keys.pvk,
                &public_inputs,
                &res.proof,
            )
            .map_err(|e| anyhow!("verify_with_processed_vk failed: {e}"))?;
            assert!(!replayed, "proof verified under another {what}");
        }
        Ok(())
    }

    zk_primitives::for_each_selected_curve!(
        #[ignore]
        test_key_ownership_valid,
        test_key_ownership_wrong_private_key_fails,
        test_key_ownership_registration_hash_constrained,
        test_key_ownership_proof_fails_under_other_public_inputs
    );
}
