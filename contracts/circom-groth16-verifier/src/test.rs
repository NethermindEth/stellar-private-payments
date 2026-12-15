use super::*;
use ark_bn254::{Bn254, Fr as ArkFr};
use ark_ff::{BigInteger, Field, PrimeField};
use ark_groth16::{Groth16, Proof};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable};
use ark_std::rand::{SeedableRng, rngs::StdRng};
use circuits::circom_compat::CircomReduction;
use contract_types::Curve;
use soroban_sdk::{Bytes, Env, U256, Vec};
use soroban_utils::{
    constants::scalar_modulus, g1_bytes_from_ark, g2_bytes_from_ark, vk_bytes_from_ark,
};

/// Simple circuit that exposes eleven public inputs (as many as a tx circuit).
///
/// The circuit ties the first public input to a witness to keep the proving
/// key minimal while still exercising the fixed `ic` array length expected by
/// the contract (11 public inputs + 1 constant term).
#[derive(Clone)]
struct ElevenInputCircuit<F: Field> {
    inputs: [F; 11],
}

impl<F: Field> ConstraintSynthesizer<F> for ElevenInputCircuit<F> {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        // Register all public inputs
        let mut input_vars = alloc::vec::Vec::with_capacity(self.inputs.len());
        for value in self.inputs {
            input_vars.push(cs.new_input_variable(|| Ok(value))?);
        }

        // Constrain a witness to equal the first public input: w * 1 = input_0
        let witness = cs.new_witness_variable(|| Ok(self.inputs[0]))?;
        let a_lc = witness.into();
        let b_lc = Variable::One.into();
        let c_lc = input_vars[0].into();
        cs.enforce_r1cs_constraint(|| a_lc, || b_lc, || c_lc)?;
        Ok(())
    }
}

fn seeded_rng() -> StdRng {
    StdRng::seed_from_u64(7)
}

fn u256_from_ark(env: &Env, value: ArkFr) -> U256 {
    let bytes = value.into_bigint().to_bytes_be();
    U256::from_be_bytes(env, &Bytes::from_slice(env, &bytes))
}

fn groth16_proof_from_ark(env: &Env, proof: &Proof<Bn254>) -> Groth16Proof {
    Groth16Proof {
        a: Bytes::from_array(env, &g1_bytes_from_ark(proof.a)),
        b: Bytes::from_array(env, &g2_bytes_from_ark(proof.b)),
        c: Bytes::from_array(env, &g1_bytes_from_ark(proof.c)),
    }
}

/// A circuit with no public inputs: one witness constrained to itself.
#[derive(Clone)]
struct NoInputCircuit;

impl<F: Field> ConstraintSynthesizer<F> for NoInputCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        let witness = cs.new_witness_variable(|| Ok(F::one()))?;
        cs.enforce_r1cs_constraint(
            || witness.into(),
            || Variable::One.into(),
            || witness.into(),
        )?;
        Ok(())
    }
}

/// Generates a key for `circuit` and proves it.
fn prove<C: ConstraintSynthesizer<ArkFr> + Clone>(
    env: &Env,
    circuit: C,
) -> (VerificationKeyBytes, Groth16Proof) {
    let mut rng = seeded_rng();
    let params = Groth16::<Bn254, CircomReduction>::generate_random_parameters_with_reduction(
        circuit.clone(),
        &mut rng,
    )
    .expect("params failed to generate");
    let proof = Groth16::<Bn254, CircomReduction>::create_random_proof_with_reduction(
        circuit, &params, &mut rng,
    )
    .expect("proof failed");

    let vk_bytes_ext = vk_bytes_from_ark(env, &params.vk);
    let vk_bytes = VerificationKeyBytes {
        alpha: vk_bytes_ext.alpha,
        beta: vk_bytes_ext.beta,
        gamma: vk_bytes_ext.gamma,
        delta: vk_bytes_ext.delta,
        ic: vk_bytes_ext.ic,
    };
    (vk_bytes, groth16_proof_from_ark(env, &proof))
}

fn build_test(env: &Env) -> (VerificationKeyBytes, Groth16Proof, Vec<U256>, [ArkFr; 11]) {
    let inputs = [ArkFr::from(33u64); 11];
    let (vk_bytes, proof) = prove(env, ElevenInputCircuit { inputs });

    let mut public_inputs: Vec<U256> = Vec::new(env);
    for value in inputs {
        public_inputs.push_back(u256_from_ark(env, value));
    }

    (vk_bytes, proof, public_inputs, inputs)
}

/// Create a test environment that disables snapshot writing under Miri.
/// Miri's isolation mode blocks filesystem operations, which the Soroban SDK
/// uses for test snapshots.
fn test_env() -> Env {
    #[cfg(miri)]
    {
        use soroban_sdk::testutils::EnvTestConfig;
        Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        })
    }
    #[cfg(not(miri))]
    {
        Env::default()
    }
}

#[test]
fn reports_the_curve_of_its_key() {
    let env = test_env();
    let verifier = env.register(CircomGroth16Verifier, ());
    assert_eq!(
        CircomGroth16VerifierClient::new(&env, &verifier).get_curve(),
        Curve::Bn254
    );
}

#[test]
fn verifies_valid_proof() {
    let env = test_env();
    let (vk_bytes, proof, public_inputs, _) = build_test(&env);
    let vk = verification_key_from_bytes(&env, &vk_bytes);

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, public_inputs);

    assert_eq!(result, Ok(true));
}

#[test]
fn verifies_a_key_without_public_inputs() {
    let env = test_env();
    let (vk_bytes, proof) = prove(&env, NoInputCircuit);
    let vk = verification_key_from_bytes(&env, &vk_bytes);

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, Vec::new(&env));

    assert_eq!(result, Ok(true));
}

#[test]
fn rejects_wrong_public_input_length() {
    let env = test_env();
    let (vk_bytes, proof, _public_inputs, inputs) = build_test(&env);
    let vk = verification_key_from_bytes(&env, &vk_bytes);

    // Provide too few public inputs (length 5 instead of 11)
    let mut short_inputs: Vec<U256> = Vec::new(&env);
    for value in inputs.iter().take(5) {
        short_inputs.push_back(u256_from_ark(&env, *value));
    }

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, short_inputs);
    assert!(matches!(result, Err(Groth16Error::MalformedPublicInputs)));
}

#[test]
fn rejects_a_changed_public_input() {
    let env = test_env();
    let (vk_bytes, proof, mut public_inputs, _) = build_test(&env);
    let vk = verification_key_from_bytes(&env, &vk_bytes);
    public_inputs.set(1, u256_from_ark(&env, ArkFr::from(34u64)));

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, public_inputs);

    assert_eq!(result, Err(Groth16Error::InvalidProof));
}

/// All-zero bytes encode the point at infinity, so each point decodes and the
/// pairing fails.
#[test]
fn rejects_an_all_zero_proof() {
    let env = test_env();
    let (vk_bytes, _, public_inputs, _) = build_test(&env);
    let vk = verification_key_from_bytes(&env, &vk_bytes);
    let proof = Groth16Proof {
        a: Bytes::from_array(&env, &[0u8; 64]),
        b: Bytes::from_array(&env, &[0u8; 128]),
        c: Bytes::from_array(&env, &[0u8; 64]),
    };

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, public_inputs);

    assert_eq!(result, Err(Groth16Error::InvalidProof));
}

/// Public inputs are reduced modulo r, so the verifier reads `x + r` as `x`.
/// Callers must refuse non-canonical inputs, as the pool's
/// `validate_public_inputs` does.
#[test]
fn reduces_public_inputs_modulo_the_field_order() {
    let env = test_env();
    let (vk_bytes, proof, mut public_inputs, _) = build_test(&env);
    let vk = verification_key_from_bytes(&env, &vk_bytes);
    let first = public_inputs.get(0).expect("eleven inputs");
    public_inputs.set(0, first.add(&scalar_modulus(&env, Curve::Bn254)));

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, public_inputs);

    assert_eq!(result, Ok(true));
}

#[test]
fn rejects_a_proof_point_of_the_wrong_length() {
    let env = test_env();
    let (vk_bytes, proof, public_inputs, _) = build_test(&env);
    let vk = verification_key_from_bytes(&env, &vk_bytes);
    let truncate = |p: &Bytes| p.slice(0..p.len() - 1);

    for bad in [
        Groth16Proof {
            a: truncate(&proof.a),
            ..proof.clone()
        },
        Groth16Proof {
            b: truncate(&proof.b),
            ..proof.clone()
        },
        Groth16Proof {
            c: truncate(&proof.c),
            ..proof.clone()
        },
        Groth16Proof {
            a: Bytes::new(&env),
            b: Bytes::new(&env),
            c: Bytes::new(&env),
        },
    ] {
        let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, bad, public_inputs.clone());
        assert_eq!(result, Err(Groth16Error::MalformedProof));
    }
}
