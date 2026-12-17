use super::*;
use ark_ec::{AffineRepr, pairing::Pairing};
use ark_ff::{BigInteger, Field, PrimeField};
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable};
use ark_std::rand::{SeedableRng, rngs::StdRng};
use backend::{Bls12_381, Bn254};
use circuits::circom_compat::CircomReduction;
use contract_types::Curve;
use soroban_sdk::{Bytes, Env, U256, Vec};
use soroban_utils::constants::{scalar_modulus, zk_curve};
use zk_primitives::{
    ProvingCurve,
    soroban::{g1_bytes, g2_bytes},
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

fn u256_from_ark<F: PrimeField>(env: &Env, value: F) -> U256 {
    let bytes = value.into_bigint().to_bytes_be();
    U256::from_be_bytes(env, &Bytes::from_slice(env, &bytes))
}

fn g1<C: ProvingCurve, B: PairingBackend>(
    env: &Env,
    p: &<C::Engine as Pairing>::G1Affine,
) -> B::G1 {
    B::g1(point_bytes(&Bytes::from_slice(env, &g1_bytes::<C>(p))).expect("G1 length"))
}

fn g2<C: ProvingCurve, B: PairingBackend>(
    env: &Env,
    p: &<C::Engine as Pairing>::G2Affine,
) -> B::G2 {
    B::g2(point_bytes(&Bytes::from_slice(env, &g2_bytes::<C>(p))).expect("G2 length"))
}

fn verification_key<C: ProvingCurve, B: PairingBackend>(
    env: &Env,
    vk: &VerifyingKey<C::Engine>,
) -> VerificationKey<B> {
    let mut ic = Vec::new(env);
    for p in &vk.gamma_abc_g1 {
        ic.push_back(g1::<C, B>(env, p));
    }
    VerificationKey {
        alpha: g1::<C, B>(env, &vk.alpha_g1),
        beta: g2::<C, B>(env, &vk.beta_g2),
        gamma: g2::<C, B>(env, &vk.gamma_g2),
        delta: g2::<C, B>(env, &vk.delta_g2),
        ic,
    }
}

fn groth16_proof<C: ProvingCurve>(env: &Env, proof: &Proof<C::Engine>) -> Groth16Proof {
    Groth16Proof {
        a: Bytes::from_slice(env, &g1_bytes::<C>(&proof.a)),
        b: Bytes::from_slice(env, &g2_bytes::<C>(&proof.b)),
        c: Bytes::from_slice(env, &g1_bytes::<C>(&proof.c)),
    }
}

/// Generates a key for `circuit` and proves it.
fn prove<C: ProvingCurve, B: PairingBackend>(
    env: &Env,
    circuit: impl ConstraintSynthesizer<C::Fr> + Clone,
) -> (VerificationKey<B>, Groth16Proof) {
    assert_eq!(zk_curve(B::CURVE), C::ID);
    let mut rng = StdRng::seed_from_u64(7);
    let params = Groth16::<C::Engine, CircomReduction>::generate_random_parameters_with_reduction(
        circuit.clone(),
        &mut rng,
    )
    .expect("params failed to generate");
    let proof = Groth16::<C::Engine, CircomReduction>::create_random_proof_with_reduction(
        circuit, &params, &mut rng,
    )
    .expect("proof failed");
    (
        verification_key::<C, B>(env, &params.vk),
        groth16_proof::<C>(env, &proof),
    )
}

fn build_test<C: ProvingCurve, B: PairingBackend>(
    env: &Env,
) -> (VerificationKey<B>, Groth16Proof, Vec<U256>) {
    let inputs = [C::Fr::from(33u64); 11];
    let (vk, proof) = prove::<C, B>(env, ElevenInputCircuit { inputs });

    let mut public_inputs: Vec<U256> = Vec::new(env);
    for value in inputs {
        public_inputs.push_back(u256_from_ark(env, value));
    }

    (vk, proof, public_inputs)
}

/// Runs a test generic over the curve once per curve.
macro_rules! for_each_backend {
    ($test:ident) => {
        $test::<zk_primitives::Bn254, Bn254>();
        $test::<zk_primitives::Bls12_381, Bls12_381>();
    };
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

/// The curve the `curve` field of the `VERIFIER_VK_JSON` key names.
#[test]
fn reports_the_curve_of_its_key() {
    let (_, after) = include_str!(env!("VERIFIER_VK_JSON"))
        .split_once("\"curve\"")
        .expect("the key has a curve field");
    let prime = after.split('"').nth(1).expect("the curve is a string");
    let expected = zk_primitives::Curve::ALL
        .into_iter()
        .find(|c| c.circom_prime() == prime)
        .expect("the key names a known curve");
    let env = test_env();
    let verifier = env.register(CircomGroth16Verifier, ());
    assert_eq!(
        soroban_utils::zk_curve(CircomGroth16VerifierClient::new(&env, &verifier).get_curve()),
        expected
    );
}

fn verifies_valid_proof<C: ProvingCurve, B: PairingBackend>() {
    let env = test_env();
    let (vk, proof, public_inputs) = build_test::<C, B>(&env);

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, public_inputs);

    assert_eq!(result, Ok(true));
}

#[test]
fn verifies_a_valid_proof() {
    for_each_backend!(verifies_valid_proof);
}

fn verifies_without_public_inputs<C: ProvingCurve, B: PairingBackend>() {
    let env = test_env();
    let (vk, proof) = prove::<C, B>(&env, NoInputCircuit);

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, Vec::new(&env));

    assert_eq!(result, Ok(true));
}

#[test]
fn verifies_a_key_without_public_inputs() {
    for_each_backend!(verifies_without_public_inputs);
}

fn rejects_wrong_input_length<C: ProvingCurve, B: PairingBackend>() {
    let env = test_env();
    let (vk, proof, public_inputs) = build_test::<C, B>(&env);

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, public_inputs.slice(0..5));

    assert_eq!(result, Err(Groth16Error::MalformedPublicInputs));
}

#[test]
fn rejects_wrong_public_input_length() {
    for_each_backend!(rejects_wrong_input_length);
}

fn rejects_changed_input<C: ProvingCurve, B: PairingBackend>() {
    let env = test_env();
    let (vk, proof, mut public_inputs) = build_test::<C, B>(&env);
    public_inputs.set(1, u256_from_ark(&env, C::Fr::from(34u64)));

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, public_inputs);

    assert_eq!(result, Err(Groth16Error::InvalidProof));
}

#[test]
fn rejects_a_changed_public_input() {
    for_each_backend!(rejects_changed_input);
}

/// Each point is the curve's encoding of the point at infinity, so each
/// decodes and the pairing fails.
fn rejects_identity_proof<C: ProvingCurve, B: PairingBackend>() {
    let env = test_env();
    let (vk, _, public_inputs) = build_test::<C, B>(&env);
    let g1_zero = <C::Engine as Pairing>::G1Affine::zero();
    let g2_zero = <C::Engine as Pairing>::G2Affine::zero();
    let proof = Groth16Proof {
        a: Bytes::from_slice(&env, &g1_bytes::<C>(&g1_zero)),
        b: Bytes::from_slice(&env, &g2_bytes::<C>(&g2_zero)),
        c: Bytes::from_slice(&env, &g1_bytes::<C>(&g1_zero)),
    };

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, public_inputs);

    assert_eq!(result, Err(Groth16Error::InvalidProof));
}

#[test]
fn rejects_an_identity_proof() {
    for_each_backend!(rejects_identity_proof);
}

/// On BLS12-381 all-zero bytes are not a point, and the host traps on them.
#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn bls12_381_traps_on_an_all_zero_proof() {
    let env = test_env();
    let (vk, _, public_inputs) = build_test::<zk_primitives::Bls12_381, Bls12_381>(&env);
    let proof = Groth16Proof {
        a: Bytes::from_array(&env, &[0u8; 96]),
        b: Bytes::from_array(&env, &[0u8; 192]),
        c: Bytes::from_array(&env, &[0u8; 96]),
    };

    let _ = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, public_inputs);
}

/// Public inputs are reduced modulo r, so the verifier reads `x + r` as `x`.
/// Callers must refuse non-canonical inputs, as the pool's
/// `validate_public_inputs` does.
fn reduces_inputs<C: ProvingCurve, B: PairingBackend>() {
    let env = test_env();
    let (vk, proof, mut public_inputs) = build_test::<C, B>(&env);
    let first = public_inputs.get(0).expect("eleven inputs");
    public_inputs.set(0, first.add(&scalar_modulus(&env, B::CURVE)));

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, proof, public_inputs);

    assert_eq!(result, Ok(true));
}

#[test]
fn reduces_public_inputs_modulo_the_field_order() {
    for_each_backend!(reduces_inputs);
}

fn rejects_wrong_point_length<C: ProvingCurve, B: PairingBackend>() {
    let env = test_env();
    let (vk, proof, public_inputs) = build_test::<C, B>(&env);
    let truncate = |p: &Bytes| p.slice(0..p.len().saturating_sub(1));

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

#[test]
fn rejects_a_proof_point_of_the_wrong_length() {
    for_each_backend!(rejects_wrong_point_length);
}

/// A BN254 proof is the wrong length for a BLS12-381 key.
#[test]
fn rejects_a_proof_of_another_curve() {
    let env = test_env();
    let (_, bn254_proof, _) = build_test::<zk_primitives::Bn254, Bn254>(&env);
    let (vk, _, public_inputs) = build_test::<zk_primitives::Bls12_381, Bls12_381>(&env);

    let result = CircomGroth16Verifier::verify_with_vk(&env, &vk, bn254_proof, public_inputs);

    assert_eq!(result, Err(Groth16Error::MalformedProof));
}
