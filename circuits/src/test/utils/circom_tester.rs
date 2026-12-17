use super::general::scalar_to_bigint;
use crate::circom_compat::{
    CircomCircuit, CircomReduction, circuit_with_witness, read_r1cs, setup_circuit, witness,
};
use anyhow::{Context, Result, anyhow, bail};
use ark_ff::PrimeField;
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::CanonicalDeserialize;
use ark_snark::SNARK;
use ark_std::rand::thread_rng;
use num_bigint::BigInt;
use std::{collections::HashMap, fmt, fmt::Display, fs::File, io::BufReader, path::Path};
use zk_primitives::ProvingCurve;

#[derive(Clone, Debug)]
pub struct SignalKey(String);

/// Represents a Circom-style hierarchical signal path.
impl SignalKey {
    /// Creates a new base signal key.
    pub fn new(base: impl Into<String>) -> Self {
        Self(base.into())
    }

    /// Appends an array index (`[...]`) to the key.
    pub fn idx(mut self, i: usize) -> Self {
        self.0.push('[');
        self.0.push_str(&i.to_string());
        self.0.push(']');
        self
    }

    /// Appends a field accessor (`.field`) to the key.
    pub fn field(mut self, name: &str) -> Self {
        self.0.push('.');
        self.0.push_str(name);
        self
    }
}

impl Display for SignalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A value that can be a circuit input signal: an integer or a field element.
pub trait InputScalar {
    fn to_input(&self) -> BigInt;
}

impl InputScalar for BigInt {
    fn to_input(&self) -> BigInt {
        self.clone()
    }
}

impl InputScalar for ark_bn254::Fr {
    fn to_input(&self) -> BigInt {
        scalar_to_bigint(*self)
    }
}

impl InputScalar for ark_bls12_381::Fr {
    fn to_input(&self) -> BigInt {
        scalar_to_bigint(*self)
    }
}

/// A [`ProvingCurve`] whose field elements can be circuit inputs. Every curve
/// is one; generic tests bound on it to set inputs from `C::Fr`.
pub trait CircomCurve: ProvingCurve<Fr: InputScalar> {}

impl<C: ProvingCurve<Fr: InputScalar>> CircomCurve for C {}

impl<T: InputScalar> From<T> for InputValue {
    fn from(value: T) -> Self {
        InputValue::Single(value.to_input())
    }
}

impl<T: InputScalar> From<Vec<T>> for InputValue {
    fn from(values: Vec<T>) -> Self {
        InputValue::Array(values.iter().map(InputScalar::to_input).collect())
    }
}

/// Storage for Circom input signals.
/// Wraps a hashmap of `String → InputValue`.
///
/// Example:
///
/// ```
/// use ark_bn254::Fr;
/// use circuits::test::utils::circom_tester::{Inputs, SignalKey};
/// let mut inputs = Inputs::new();
/// inputs.set("root", Fr::from(5));
/// inputs.set_key(&SignalKey::new("arr").idx(0), Fr::from(10));
/// ```
#[derive(Default)]
pub struct Inputs {
    inner: HashMap<String, InputValue>,
}

impl Inputs {
    pub fn new() -> Self {
        Self {
            inner: HashMap::new(),
        }
    }

    /// Sets an input using a plain string key.
    pub fn set<K, V>(&mut self, key: K, value: V)
    where
        K: Into<String>,
        V: Into<InputValue>,
    {
        self.inner.insert(key.into(), value.into());
    }

    /// Set using a SignalKey path (e.g., membershipProofs\[0\]\[0\].leaf).
    pub fn set_key<V>(&mut self, key: &SignalKey, value: V)
    where
        V: Into<InputValue>,
    {
        self.inner.insert(key.to_string(), value.into());
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &InputValue)> {
        self.inner.iter()
    }

    /// Serialize the inputs as the flat JSON object that the
    /// `circom-witness-rs` graph evaluator accepts (`witness::WitnessCalculator
    /// ::compute_witness`).
    ///
    /// Keys keep their Circom signal path (`membershipProofs[0][0].leaf`),
    /// because the graph input mapping hashes that exact name. Single values
    /// become decimal strings and arrays become arrays of decimal strings;
    /// multi-dimensional signals must already be flattened row-major, which is
    /// how the WASM path pushes them too.
    ///
    /// # Errors
    ///
    /// Returns an error when a value is negative. The graph evaluator only
    /// accepts field elements in `[0, p)`.
    pub fn to_witness_json(&self) -> Result<String> {
        let mut map = serde_json::Map::with_capacity(self.inner.len());
        for (key, value) in &self.inner {
            let json = match value {
                InputValue::Single(v) => serde_json::Value::String(decimal_string(key, v)?),
                InputValue::Array(arr) => serde_json::Value::Array(
                    arr.iter()
                        .map(|v| Ok(serde_json::Value::String(decimal_string(key, v)?)))
                        .collect::<Result<Vec<_>>>()?,
                ),
            };
            map.insert(key.clone(), json);
        }
        serde_json::to_string(&serde_json::Value::Object(map))
            .context("failed to serialize circuit inputs as JSON")
    }
}

/// Render one input value as a decimal string, rejecting negative values.
fn decimal_string(key: &str, value: &BigInt) -> Result<String> {
    if value.sign() == num_bigint::Sign::Minus {
        return Err(anyhow!("input signal {key} is negative: {value}"));
    }
    Ok(value.to_str_radix(10))
}

#[cfg(test)]
mod witness_json_tests {
    use super::*;

    #[test]
    fn to_witness_json_emits_decimal_strings() {
        let mut inputs = Inputs::new();
        inputs.set("root", BigInt::from(5u32));
        inputs.set(
            "inPathElements",
            vec![BigInt::from(7u32), BigInt::from(11u32)],
        );
        inputs.set_key(
            &SignalKey::new("membershipProofs")
                .idx(0)
                .idx(0)
                .field("leaf"),
            BigInt::from(9u32),
        );

        let json: serde_json::Value =
            serde_json::from_str(&inputs.to_witness_json().expect("serialize")).expect("parse");

        assert_eq!(json["root"], serde_json::json!("5"));
        assert_eq!(json["inPathElements"], serde_json::json!(["7", "11"]));
        assert_eq!(json["membershipProofs[0][0].leaf"], serde_json::json!("9"));
    }

    #[test]
    fn to_witness_json_rejects_negative_values() {
        let mut inputs = Inputs::new();
        inputs.set("root", BigInt::from(-1i32));

        let err = inputs
            .to_witness_json()
            .expect_err("negative values are not field elements");
        assert!(
            err.to_string().contains("root"),
            "error should name the signal: {err:#}"
        );
    }
}

/// Represents a single Circom input value
#[derive(Clone, Debug)]
pub enum InputValue {
    Single(BigInt),
    Array(Vec<BigInt>),
}

/// Contains the Groth16 proving key (pk),
/// verifying key (vk), and the *processed* verifying key (pvk).
#[derive(Clone)]
pub struct CircuitKeys<C: ProvingCurve> {
    pub pk: ProvingKey<C::Engine>,
    pub vk: VerifyingKey<C::Engine>,
    pub pvk: PreparedVerifyingKey<C::Engine>,
}

/// Result of proving + verifying a Circom circuit
#[derive(Clone, Debug)]
pub struct CircomResult<C: ProvingCurve> {
    pub verified: bool,
    pub public_inputs: Vec<C::Fr>,
    pub proof: Proof<C::Engine>,
    pub vk: VerifyingKey<C::Engine>,
}

/// Generates Groth16 proving + verifying keys for a Circom circuit.
/// This operation is expensive and should be done once when testing
/// many input combinations.
pub fn generate_keys<C: ProvingCurve>(r1cs_path: impl AsRef<Path>) -> Result<CircuitKeys<C>> {
    // No inputs: just the empty circuit for setup
    let empty = setup_circuit(read_r1cs::<C::Fr>(r1cs_path)?);
    let mut rng = thread_rng();

    // Match Circom's reduction (also used in `tools/circuit-compiler` key
    // generation).
    let (pk, vk) = Groth16::<C::Engine, CircomReduction>::circuit_specific_setup(empty, &mut rng)
        .map_err(|e| anyhow!("circuit_specific_setup failed: {e}"))?;

    let pvk = Groth16::<C::Engine, CircomReduction>::process_vk(&vk)
        .map_err(|e| anyhow!("process_vk failed: {e}"))?;

    Ok(CircuitKeys { pk, vk, pvk })
}

/// Loads Groth16 keys from a binary proving key file.
///
/// The proving key file should be serialized using
/// `ark_serialize::CanonicalSerialize`. The verification key is extracted from
/// the proving key, and the prepared verification key is computed for efficient
/// verification.
///
/// # Arguments
///
/// * `pk_path` - Path to the binary proving key file
///
/// # Returns
///
/// Returns `Ok(CircuitKeys)` containing the proving key, verification key,
/// and prepared verification key, or an error if loading fails.
pub fn load_keys<C: ProvingCurve>(pk_path: impl AsRef<Path>) -> Result<CircuitKeys<C>> {
    let file = File::open(pk_path.as_ref())
        .with_context(|| format!("Failed to open proving key file: {:?}", pk_path.as_ref()))?;
    let mut reader = BufReader::new(file);

    let pk: ProvingKey<C::Engine> = ProvingKey::deserialize_compressed(&mut reader)
        .map_err(|e| anyhow!("Failed to deserialize proving key: {e}"))?;

    // Extract verification key from proving key
    let vk = pk.vk.clone();

    // Compute prepared verification key for efficient verification
    // Must use the same reduction as the proving setup / proof generation.
    let pvk = Groth16::<C::Engine, CircomReduction>::process_vk(&vk)
        .map_err(|e| anyhow!("process_vk failed: {e}"))?;

    Ok(CircuitKeys { pk, vk, pvk })
}

/// Builds a Circom circuit populated with the witness computed from `inputs`.
///
/// The witness is indexed by R1CS wire (no wire mapping), so callers can
/// tamper with individual wires before synthesizing constraints.
pub fn build_circuit<F: PrimeField>(
    wasm_path: impl AsRef<Path>,
    r1cs_path: impl AsRef<Path>,
    inputs: &Inputs,
) -> Result<CircomCircuit<F>> {
    let witness = witness::calculate_witness(wasm_path.as_ref(), &inputs.to_witness_json()?)?;
    Ok(circuit_with_witness(read_r1cs(r1cs_path)?, witness))
}

/// Returns whether the circuit's witness satisfies every R1CS constraint.
///
/// Fails on a circuit without a witness, such as the one from
/// `setup_circuit`, which assigns one to every wire.
pub fn r1cs_satisfied<F: PrimeField>(circuit: CircomCircuit<F>) -> Result<bool> {
    if circuit.witness.is_none() {
        bail!("circuit has no witness; build it with build_circuit");
    }
    let cs = ConstraintSystem::<F>::new_ref();
    circuit
        .generate_constraints(cs.clone())
        .map_err(|e| anyhow!("generate_constraints failed: {e}"))?;
    cs.is_satisfied()
        .map_err(|e| anyhow!("is_satisfied failed: {e}"))
}

/// Proves and verifies a Circom circuit using precomputed Groth16 keys.
/// This is the preferred function when repeated proofs must be generated.
///
/// Steps:
/// 1. Calculate the witness of the compiled circuit (WASM, run by Node)
/// 2. Build the circuit from the R1CS and the witness
/// 3. Generate Groth16 proof using precomputed `pk`
/// 4. Verify the proof using fast `pvk`
///
/// Returns `CircomResult`.
pub fn prove_and_verify_with_keys<C: ProvingCurve>(
    wasm_path: impl AsRef<Path>,
    r1cs_path: impl AsRef<Path>,
    inputs: &Inputs,
    keys: &CircuitKeys<C>,
) -> Result<CircomResult<C>> {
    let circuit = build_circuit::<C::Fr>(wasm_path, r1cs_path, inputs)?;

    let mut rng = thread_rng();

    let proof = Groth16::<C::Engine, CircomReduction>::prove(&keys.pk, circuit.clone(), &mut rng)
        .map_err(|e| anyhow!("prove failed: {e}"))?;

    let public_inputs = circuit
        .get_public_inputs()
        .ok_or_else(|| anyhow!("get_public_inputs returned None"))?;

    let verified = Groth16::<C::Engine, CircomReduction>::verify_with_processed_vk(
        &keys.pvk,
        &public_inputs,
        &proof,
    )
    .map_err(|e| anyhow!("verify_with_processed_vk failed: {e}"))?;

    Ok(CircomResult {
        verified,
        public_inputs,
        proof,
        vk: keys.vk.clone(),
    })
}

/// Proves and verifies a Circom circuit, generating keys on each call
///
/// Convenience function that generates Groth16 keys and then proves and
/// verifies the circuit. This is simpler to use but less efficient for repeated
/// proofs since key generation is expensive. For multiple proofs with the same
/// circuit, use `generate_keys` once and then call `prove_and_verify_with_keys`
/// repeatedly.
///
/// # Arguments
///
/// * `wasm_path` - Path to the compiled WASM file for witness generation
/// * `r1cs_path` - Path to the R1CS constraint system file
/// * `inputs` - Circuit input values to use for proving
///
/// # Returns
///
/// Returns `Ok(CircomResult)` containing the verification result, proof, public
/// inputs, and verifying key, or an error if key generation, proving, or
/// verification fails.
pub fn prove_and_verify<C: ProvingCurve>(
    wasm_path: impl AsRef<Path>,
    r1cs_path: impl AsRef<Path>,
    inputs: &Inputs,
) -> Result<CircomResult<C>> {
    let keys = generate_keys::<C>(&r1cs_path)?;
    prove_and_verify_with_keys(wasm_path, r1cs_path, inputs, &keys)
}
