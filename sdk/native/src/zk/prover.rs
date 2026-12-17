//! Groth16 proof generation
//!
//! Handles loading proving keys and generating ZK proofs from witness data.
//!
//! Witnesses are produced separately by the graph-based `witness` crate. This
//! module:
//! 1. Loads the proving key
//! 2. Parses the R1CS file to get constraint matrices (see r1cs.rs)
//! 3. Accepts pre-computed witness bytes
//! 4. Replays constraints and generates proofs using `ark-groth16` with a
//!    Circom-compatible R1CS→QAP reduction (see `circom_reduction.rs`). With
//!    the `parallel` feature the proof is assembled by `chunked_msm.rs`
//!    instead, which gives the same proofs

use crate::{
    types::correlation_id_or_new,
    zk::{
        r1cs::R1CS,
        serialization::bytes_to_scalar,
        types::{FIELD_SIZE, Groth16Proof},
    },
};
use anyhow::{Result, anyhow};
use ark_ff::PrimeField;
use ark_groth16::{PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey};
use ark_relations::{
    gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable},
    lc,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use ark_std::rand::rngs::OsRng;
use core::ops::AddAssign;
use web_time::Instant;
use zk_primitives::{Curve, ProvingCurve, soroban, with_curve};

use crate::zk::circom_reduction::CircomReduction;

/// Uncompressed proof in Soroban's encoding, `A || B || C`.
fn proof_to_uncompressed_bytes<C: ProvingCurve>(proof: &Proof<C::Engine>) -> Vec<u8> {
    soroban::proof_bytes::<C>(&proof.a, &proof.b, &proof.c)
}

fn verify_proof_with_processed_vk<C: ProvingCurve>(
    pvk: &PreparedVerifyingKey<C::Engine>,
    expected_inputs: usize,
    proof: &Proof<C::Engine>,
    public_inputs_bytes: &[u8],
) -> Result<bool> {
    if !public_inputs_bytes.len().is_multiple_of(FIELD_SIZE) {
        return Err(anyhow!("Invalid public inputs size"));
    }

    let num_inputs = public_inputs_bytes.len() / FIELD_SIZE;
    if num_inputs != expected_inputs {
        return Err(anyhow!(
            "Public input count mismatch: got {}, expected {}",
            num_inputs,
            expected_inputs
        ));
    }

    let mut public_inputs = Vec::with_capacity(num_inputs);
    for chunk in public_inputs_bytes.as_chunks::<FIELD_SIZE>().0 {
        public_inputs.push(bytes_to_scalar(chunk)?);
    }

    <Groth16<C> as SNARK<C::Fr>>::verify_with_processed_vk(pvk, &public_inputs, proof)
        .map_err(|e| anyhow!("Verification error: {}", e))
}

type Groth16<C> = ark_groth16::Groth16<<C as ProvingCurve>::Engine, CircomReduction>;

/// A circuit that replays R1CS constraints with pre-computed witness
///
/// This is used to create proofs from:
/// 1. Pre-computed witness values (from Circom's witness calculator in JS)
/// 2. Parsed R1CS constraints (from the .r1cs file)
struct R1CSCircuit<F> {
    /// The parsed R1CS constraints
    r1cs: R1CS<F>,
    /// Full witness including the "one" element at index 0
    witness: Vec<F>,
}

impl<F: PrimeField> ConstraintSynthesizer<F> for R1CSCircuit<F> {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        // The witness from Circom is structured as:
        // [0]: constant "1" (wire 0)
        // [1..=num_public]: public inputs (outputs first, then inputs)
        // [num_public+1..]: private witness values
        if self.witness.first() != Some(&F::ONE) {
            return Err(SynthesisError::Unsatisfiable);
        }
        if self
            .r1cs
            .num_public
            .checked_add(1)
            .expect("R1CS num of public inputs addition failed")
            > self.r1cs.num_wires
        {
            return Err(SynthesisError::Unsatisfiable);
        }
        let num_public = self.r1cs.num_public as usize;
        let num_wires = self.r1cs.num_wires as usize;

        // Allocate all variables and store them for constraint generation
        let mut variables: Vec<Variable> = Vec::with_capacity(num_wires);

        // Wire 0 is always the constant 1 (already exists as Variable::One in
        // arkworks)
        variables.push(Variable::One);

        // Allocate public inputs (wires 1..=num_public)
        if self.witness.len() < num_wires {
            return Err(SynthesisError::Unsatisfiable);
        }
        for i in 1..=num_public {
            let value = if i < self.witness.len() {
                self.witness[i]
            } else {
                return Err(SynthesisError::Unsatisfiable);
            };
            let var = cs.new_input_variable(|| Ok(value))?;
            variables.push(var);
        }

        // Allocate private witnesses (wires num_public+1..)
        for i in num_public
            .checked_add(1)
            .ok_or(SynthesisError::Unsatisfiable)?..num_wires
        {
            let value = if i < self.witness.len() {
                self.witness[i]
            } else {
                F::ZERO
            };
            let var = cs.new_witness_variable(|| Ok(value))?;
            variables.push(var);
        }

        // Generate all constraints from R1CS
        // Each R1CS constraint is: A * B = C
        let max_wire = self.r1cs.num_wires as usize;

        // Validate wire IDs once
        for constraint in &self.r1cs.constraints {
            for t in constraint
                .a
                .terms
                .iter()
                .chain(&constraint.b.terms)
                .chain(&constraint.c.terms)
            {
                if (t.wire_id as usize) >= max_wire {
                    return Err(SynthesisError::Unsatisfiable);
                }
            }
        }
        // Enforce constraints without per-constraint allocations
        for constraint in &self.r1cs.constraints {
            cs.enforce_r1cs_constraint(
                || {
                    let mut lc_a = lc!();
                    for t in &constraint.a.terms {
                        lc_a.add_assign((t.coefficient, variables[t.wire_id as usize]));
                    }
                    lc_a
                },
                || {
                    let mut lc_b = lc!();
                    for t in &constraint.b.terms {
                        lc_b.add_assign((t.coefficient, variables[t.wire_id as usize]));
                    }
                    lc_b
                },
                || {
                    let mut lc_c = lc!();
                    for t in &constraint.c.terms {
                        lc_c.add_assign((t.coefficient, variables[t.wire_id as usize]));
                    }
                    lc_c
                },
            )?;
        }

        Ok(())
    }
}

/// Creates a zero-knowledge Groth16 proof for `circuit`, with `r` and `s`
/// sampled from `rng`.
///
/// This is `ark-groth16`'s prover, except with the `parallel` feature: there
/// the proof is assembled by `chunked_msm.rs`, which samples `r` and `s` the
/// same way and returns the same proof for the same randomness.
fn create_random_proof<C: ProvingCurve>(
    pk: &ProvingKey<C::Engine>,
    circuit: R1CSCircuit<C::Fr>,
    rng: &mut OsRng,
) -> Result<Proof<C::Engine>, SynthesisError> {
    #[cfg(feature = "parallel")]
    {
        crate::zk::chunked_msm::create_random_proof::<C::Engine, CircomReduction, _, _>(
            pk, circuit, rng,
        )
    }
    #[cfg(not(feature = "parallel"))]
    {
        <Groth16<C> as SNARK<C::Fr>>::prove(pk, circuit, rng)
    }
}

/// Prover instance holding the loaded keys and R1CS
pub struct Prover<C: ProvingCurve> {
    /// Groth16 proving key
    pk: ProvingKey<C::Engine>,
    /// Processed verifying key (for fast verification)
    pvk: PreparedVerifyingKey<C::Engine>,
    /// Parsed R1CS constraints
    r1cs: R1CS<C::Fr>,
}

impl<C: ProvingCurve> Prover<C> {
    /// Create a new Prover instance from serialized keys and R1CS
    ///
    /// Uses unchecked deserialization since the proving key is trusted.
    /// Skips curve point validation for faster initialization.
    ///
    /// # Arguments
    /// * `pk_bytes` - Serialized proving key (compressed)
    /// * `r1cs_bytes` - R1CS binary file contents
    #[tracing::instrument(
        name = "prover_new",
        skip_all,
        fields(correlation_id = %correlation_id_or_new(), pk_len = pk_bytes.len(), r1cs_len = r1cs_bytes.len())
    )]
    pub fn new(pk_bytes: &[u8], r1cs_bytes: &[u8]) -> Result<Self> {
        let start = Instant::now();
        tracing::debug!("loading compressed proving key and R1CS");
        // Deserialize proving key. Unchecked, proving key is trusted
        let result = ProvingKey::<C::Engine>::deserialize_compressed_unchecked(pk_bytes)
            .map_err(|e| anyhow!("Failed to load proving key: {}", e))
            .and_then(|pk| Self::from_pk(pk, r1cs_bytes));
        tracing::debug!(
            elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            "prover initialized"
        );
        result
    }

    /// Create a new Prover from an arkworks-*uncompressed* proving key.
    ///
    /// Mirrors [`Prover::new`] but reads the encoding produced by
    /// [`Prover::get_uncompressed_proving_key`]. The uncompressed encoding
    /// stores full curve-point coordinates, so reloading it skips the point
    /// decompression (a modular square root per point) that `new` performs —
    /// this is the fast path for a warm circuit cache.
    ///
    /// Uses unchecked deserialization since the proving key is trusted
    /// (locally derived from the verified compressed key and integrity-checked
    /// before caching).
    ///
    /// # Arguments
    /// * `pk_bytes` - Serialized proving key (uncompressed)
    /// * `r1cs_bytes` - R1CS binary file contents
    #[tracing::instrument(
        name = "prover_new_uncompressed",
        skip_all,
        fields(correlation_id = %correlation_id_or_new(), pk_len = pk_bytes.len(), r1cs_len = r1cs_bytes.len())
    )]
    pub fn new_from_uncompressed_pk(pk_bytes: &[u8], r1cs_bytes: &[u8]) -> Result<Self> {
        let start = Instant::now();
        tracing::debug!("loading uncompressed proving key and R1CS");
        // Deserialize proving key. Unchecked, proving key is trusted.
        let result = ProvingKey::<C::Engine>::deserialize_uncompressed_unchecked(pk_bytes)
            .map_err(|e| anyhow!("Failed to load uncompressed proving key: {}", e))
            .and_then(|pk| Self::from_pk(pk, r1cs_bytes));
        tracing::debug!(
            elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            "prover initialized"
        );
        result
    }

    /// Shared construction tail for [`Prover::new`] and
    /// [`Prover::new_from_uncompressed_pk`]: derive the prepared verifying key,
    /// parse the R1CS, and validate that the key and circuit agree on the
    /// public-input count. Only the proving-key *encoding* differs between the
    /// two constructors; everything from here on is identical.
    fn from_pk(pk: ProvingKey<C::Engine>, r1cs_bytes: &[u8]) -> Result<Self> {
        // Extract verifying key from proving key
        let vk = pk.vk.clone();

        // Parse R1CS
        let r1cs = R1CS::parse(r1cs_bytes)?;

        // Check correctness of the extracted verifying key
        if vk.gamma_abc_g1.len().saturating_sub(1) != r1cs.num_public as usize {
            return Err(anyhow!("VK public input count doesn't match R1CS"));
        }

        // Process verifying key for faster verification
        let pvk = <Groth16<C> as SNARK<C::Fr>>::process_vk(&vk)
            .map_err(|e| anyhow!("Failed to process VK: {}", e))?;

        Ok(Prover { pk, pvk, r1cs })
    }

    /// Get the number of public inputs expected by this circuit
    pub fn num_public_inputs(&self) -> u32 {
        self.r1cs.num_public
    }

    /// Get the number of constraints in the circuit
    pub fn num_constraints(&self) -> usize {
        self.r1cs.num_constraints()
    }

    /// Get the number of wires (variables) in the circuit
    pub fn num_wires(&self) -> u32 {
        self.r1cs.num_wires
    }

    /// Get the serialized verifying key (for on-chain verification)
    pub fn get_verifying_key(&self) -> Result<Vec<u8>> {
        let mut vk_bytes = Vec::new();
        self.pk
            .vk
            .serialize_compressed(&mut vk_bytes)
            .map_err(|e| anyhow!("Failed to serialize VK: {}", e))?;
        Ok(vk_bytes)
    }

    /// Serialize the proving key in arkworks-*uncompressed* form.
    ///
    /// The output is the exact byte layout expected by
    /// [`Prover::new_from_uncompressed_pk`]. Storing this (larger) encoding in
    /// a cache lets subsequent loads skip point decompression. The bytes
    /// are deterministic for a given key, so callers may key/verify a cache
    /// entry by hashing them.
    pub fn get_uncompressed_proving_key(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        self.pk
            .serialize_uncompressed(&mut buf)
            .map_err(|e| anyhow!("Failed to serialize proving key: {}", e))?;
        Ok(buf)
    }

    /// Generate a Groth16 proof from witness data
    ///
    /// # Arguments
    /// * `witness_bytes` - Full witness as Little-Endian bytes (from witness
    ///   calculator)
    ///
    /// # Returns
    /// * Groth16Proof struct with proof points
    #[tracing::instrument(
        name = "prove",
        skip_all,
        fields(correlation_id = %correlation_id_or_new(), witness_len = witness_bytes.len(), num_public_inputs = self.r1cs.num_public, num_constraints = self.r1cs.num_constraints())
    )]
    pub fn prove(&self, witness_bytes: &[u8]) -> Result<Groth16Proof> {
        let start = Instant::now();
        tracing::debug!("generating Groth16 proof");
        // Validate witness size
        if !witness_bytes.len().is_multiple_of(FIELD_SIZE) {
            return Err(anyhow!(
                "Invalid witness size: {} bytes (not multiple of {})",
                witness_bytes.len(),
                FIELD_SIZE
            ));
        }

        let num_witness_elements = witness_bytes.len() / FIELD_SIZE;

        // Validate witness has enough elements
        if num_witness_elements < self.r1cs.num_wires as usize {
            return Err(anyhow!(
                "Witness too short: {} elements, circuit needs {} wires",
                num_witness_elements,
                self.r1cs.num_wires
            ));
        }

        // Parse witness elements
        let mut witness: Vec<C::Fr> = Vec::with_capacity(num_witness_elements);
        for chunk in witness_bytes.as_chunks::<FIELD_SIZE>().0 {
            witness.push(bytes_to_scalar(chunk)?);
        }

        // Create circuit with R1CS and witness
        let circuit = R1CSCircuit {
            r1cs: self.r1cs.clone(),
            witness,
        };

        // Generate proof
        let mut rng = OsRng;
        let result = create_random_proof::<C>(&self.pk, circuit, &mut rng)
            .map_err(|e| anyhow!("Proof generation failed: {}", e));
        tracing::debug!(
            elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            "proof generation completed"
        );
        let proof = result?;

        // Serialize proof points
        let mut a_bytes = Vec::new();
        proof
            .a
            .serialize_compressed(&mut a_bytes)
            .map_err(|e| anyhow!("Failed to serialize A: {}", e))?;

        let mut b_bytes = Vec::new();
        proof
            .b
            .serialize_compressed(&mut b_bytes)
            .map_err(|e| anyhow!("Failed to serialize B: {}", e))?;

        let mut c_bytes = Vec::new();
        proof
            .c
            .serialize_compressed(&mut c_bytes)
            .map_err(|e| anyhow!("Failed to serialize C: {}", e))?;

        Ok(Groth16Proof {
            a: a_bytes,
            b: b_bytes,
            c: c_bytes,
        })
    }

    /// Generate proof and return as concatenated bytes
    ///
    /// Format: [A (compressed G1) || B (compressed G2) || C (compressed G1)]
    pub fn prove_bytes(&self, witness_bytes: &[u8]) -> Result<Vec<u8>> {
        let proof = self.prove(witness_bytes)?;
        Ok(proof.to_bytes())
    }

    /// Generate proof and return as uncompressed bytes compatiblew with
    /// Soroban.
    ///
    /// Format: [A || B || C], see [`soroban::proof_bytes`].
    #[tracing::instrument(
        name = "prove_bytes_uncompressed",
        skip_all,
        fields(correlation_id = %correlation_id_or_new(), witness_len = witness_bytes.len(), num_public_inputs = self.r1cs.num_public)
    )]
    pub fn prove_bytes_uncompressed(&self, witness_bytes: &[u8]) -> Result<Vec<u8>> {
        let start = Instant::now();
        tracing::debug!("generating Groth16 proof (uncompressed output)");
        // Validate witness size
        if !witness_bytes.len().is_multiple_of(FIELD_SIZE) {
            return Err(anyhow!(
                "Invalid witness size: {} bytes (not multiple of {})",
                witness_bytes.len(),
                FIELD_SIZE
            ));
        }

        let num_witness_elements = witness_bytes.len() / FIELD_SIZE;

        if num_witness_elements < self.r1cs.num_wires as usize {
            return Err(anyhow!(
                "Witness too short: {} elements, circuit needs {} wires",
                num_witness_elements,
                self.r1cs.num_wires
            ));
        }

        let mut witness: Vec<C::Fr> = Vec::with_capacity(num_witness_elements);
        for chunk in witness_bytes.as_chunks::<FIELD_SIZE>().0 {
            witness.push(bytes_to_scalar(chunk)?);
        }

        let circuit = R1CSCircuit {
            r1cs: self.r1cs.clone(),
            witness,
        };

        let mut rng = OsRng;
        let result = create_random_proof::<C>(&self.pk, circuit, &mut rng)
            .map_err(|e| anyhow!("Proof generation failed: {}", e));
        tracing::debug!(
            elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            "proof generation completed"
        );
        let proof = result?;

        Ok(proof_to_uncompressed_bytes::<C>(&proof))
    }

    /// Convert compressed proof bytes to uncompressed Soroban format.
    ///
    /// Input: compressed proof [A || B || C]
    /// Output: uncompressed [A || B || C], see [`soroban::proof_bytes`]
    pub fn proof_bytes_to_uncompressed(&self, proof_bytes: &[u8]) -> Result<Vec<u8>> {
        let proof = Proof::<C::Engine>::deserialize_compressed(proof_bytes)
            .map_err(|e| anyhow!("Failed to load proof: {}", e))?;
        Ok(proof_to_uncompressed_bytes::<C>(&proof))
    }

    /// Get public inputs from witness
    ///
    /// Returns the public input portion of the witness as bytes
    pub fn extract_public_inputs(&self, witness_bytes: &[u8]) -> Result<Vec<u8>> {
        if !witness_bytes.len().is_multiple_of(FIELD_SIZE) {
            return Err(anyhow!("Invalid witness size"));
        }

        let num_public = self.r1cs.num_public as usize;

        // Public inputs start at index 1 (index 0 is the "one" element)
        let start = FIELD_SIZE; // Skip element 0
        let public_size = num_public
            .checked_mul(FIELD_SIZE)
            .ok_or_else(|| anyhow!("Overflow calculating public inputs size"))?;
        let end = start
            .checked_add(public_size)
            .ok_or_else(|| anyhow!("Overflow calculating end offset"))?;

        if end > witness_bytes.len() {
            return Err(anyhow!(
                "Witness too short: expected at least {} bytes for {} public inputs",
                end,
                num_public
            ));
        }

        Ok(witness_bytes[start..end].to_vec())
    }

    /// Verify a proof (for testing purposes)
    #[tracing::instrument(
        name = "prover_verify",
        skip_all,
        fields(correlation_id = %correlation_id_or_new(), proof_len = proof_bytes.len(), num_public_inputs = public_inputs_bytes.len() / FIELD_SIZE)
    )]
    pub fn verify(&self, proof_bytes: &[u8], public_inputs_bytes: &[u8]) -> Result<bool> {
        let start = Instant::now();
        tracing::debug!("verifying proof");
        let proof = Proof::<C::Engine>::deserialize_compressed(proof_bytes)
            .map_err(|e| anyhow!("Failed to load proof: {}", e))?;
        let expected_inputs = self
            .pk
            .vk
            .gamma_abc_g1
            .len()
            .checked_sub(1)
            .ok_or_else(|| anyhow!("Invalid verifying key"))?;
        let result = verify_proof_with_processed_vk::<C>(
            &self.pvk,
            expected_inputs,
            &proof,
            public_inputs_bytes,
        );
        tracing::debug!(
            elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            "proof verification completed"
        );
        let valid = result?;
        tracing::debug!(valid, "proof verification outcome");
        Ok(valid)
    }
}

/// The byte-level operations of [`Prover`], for a prover chosen at run time.
trait Groth16Ops: Send + Sync {
    fn curve(&self) -> Curve;
    fn verifying_key(&self) -> Result<Vec<u8>>;
    fn uncompressed_proving_key(&self) -> Result<Vec<u8>>;
    fn prove_bytes(&self, witness_bytes: &[u8]) -> Result<Vec<u8>>;
    fn extract_public_inputs(&self, witness_bytes: &[u8]) -> Result<Vec<u8>>;
    fn verify(&self, proof_bytes: &[u8], public_inputs_bytes: &[u8]) -> Result<bool>;
    fn proof_bytes_to_uncompressed(&self, proof_bytes: &[u8]) -> Result<Vec<u8>>;
}

impl<C: ProvingCurve> Groth16Ops for Prover<C> {
    fn curve(&self) -> Curve {
        C::ID
    }

    fn verifying_key(&self) -> Result<Vec<u8>> {
        self.get_verifying_key()
    }

    fn uncompressed_proving_key(&self) -> Result<Vec<u8>> {
        self.get_uncompressed_proving_key()
    }

    fn prove_bytes(&self, witness_bytes: &[u8]) -> Result<Vec<u8>> {
        Prover::prove_bytes(self, witness_bytes)
    }

    fn extract_public_inputs(&self, witness_bytes: &[u8]) -> Result<Vec<u8>> {
        Prover::extract_public_inputs(self, witness_bytes)
    }

    fn verify(&self, proof_bytes: &[u8], public_inputs_bytes: &[u8]) -> Result<bool> {
        Prover::verify(self, proof_bytes, public_inputs_bytes)
    }

    fn proof_bytes_to_uncompressed(&self, proof_bytes: &[u8]) -> Result<Vec<u8>> {
        Prover::proof_bytes_to_uncompressed(self, proof_bytes)
    }
}

/// A [`Prover`] over a curve chosen at run time. Proofs, keys and public
/// inputs are bytes in the encodings [`Prover`] uses.
pub struct Groth16Prover {
    inner: Box<dyn Groth16Ops>,
}

impl Groth16Prover {
    /// See [`Prover::new`].
    pub fn new(curve: Curve, pk_bytes: &[u8], r1cs_bytes: &[u8]) -> Result<Self> {
        let inner: Box<dyn Groth16Ops> =
            with_curve!(curve, C => Box::new(Prover::<C>::new(pk_bytes, r1cs_bytes)?));
        Ok(Self { inner })
    }

    /// See [`Prover::new_from_uncompressed_pk`].
    pub fn new_from_uncompressed_pk(
        curve: Curve,
        pk_bytes: &[u8],
        r1cs_bytes: &[u8],
    ) -> Result<Self> {
        let inner: Box<dyn Groth16Ops> = with_curve!(curve, C => Box::new(
            Prover::<C>::new_from_uncompressed_pk(pk_bytes, r1cs_bytes)?
        ));
        Ok(Self { inner })
    }

    pub fn curve(&self) -> Curve {
        self.inner.curve()
    }

    /// See [`Prover::get_verifying_key`].
    pub fn get_verifying_key(&self) -> Result<Vec<u8>> {
        self.inner.verifying_key()
    }

    /// See [`Prover::get_uncompressed_proving_key`].
    pub fn get_uncompressed_proving_key(&self) -> Result<Vec<u8>> {
        self.inner.uncompressed_proving_key()
    }

    /// See [`Prover::prove_bytes`].
    pub fn prove_bytes(&self, witness_bytes: &[u8]) -> Result<Vec<u8>> {
        self.inner.prove_bytes(witness_bytes)
    }

    /// See [`Prover::extract_public_inputs`].
    pub fn extract_public_inputs(&self, witness_bytes: &[u8]) -> Result<Vec<u8>> {
        self.inner.extract_public_inputs(witness_bytes)
    }

    /// See [`Prover::verify`].
    pub fn verify(&self, proof_bytes: &[u8], public_inputs_bytes: &[u8]) -> Result<bool> {
        self.inner.verify(proof_bytes, public_inputs_bytes)
    }

    /// See [`Prover::proof_bytes_to_uncompressed`].
    pub fn proof_bytes_to_uncompressed(&self, proof_bytes: &[u8]) -> Result<Vec<u8>> {
        self.inner.proof_bytes_to_uncompressed(proof_bytes)
    }
}

/// Standalone verification function
#[tracing::instrument(
    name = "verify_proof",
    skip_all,
    fields(correlation_id = %correlation_id_or_new(), vk_len = vk_bytes.len(), proof_len = proof_bytes.len(), num_public_inputs = public_inputs_bytes.len() / FIELD_SIZE)
)]
pub fn verify_proof<C: ProvingCurve>(
    vk_bytes: &[u8],
    proof_bytes: &[u8],
    public_inputs_bytes: &[u8],
) -> Result<bool> {
    let start = Instant::now();
    tracing::debug!("verifying proof with standalone verifying key");
    // Deserialize verifying key
    let vk = VerifyingKey::<C::Engine>::deserialize_compressed(vk_bytes)
        .map_err(|e| anyhow!("Failed to load VK: {}", e))?;

    let result = <Groth16<C> as SNARK<C::Fr>>::process_vk(&vk)
        .map_err(|e| anyhow!("Failed to process VK: {}", e))
        .and_then(|pvk| {
            let proof = Proof::<C::Engine>::deserialize_compressed(proof_bytes)
                .map_err(|e| anyhow!("Failed to load proof: {}", e))?;
            let expected_inputs = vk
                .gamma_abc_g1
                .len()
                .checked_sub(1)
                .ok_or_else(|| anyhow!("Invalid verifying key"))?;
            verify_proof_with_processed_vk::<C>(&pvk, expected_inputs, &proof, public_inputs_bytes)
        });
    tracing::debug!(
        elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        "proof verification completed"
    );
    let valid = result?;
    tracing::debug!(valid, "proof verification outcome");
    Ok(valid)
}

#[cfg(test)]
mod tests {
    // Tests favour `unwrap()` for brevity; the workspace-wide `unwrap_used`
    // deny targets production paths, not assertions. `lc!() + var` is the
    // idiomatic way to build a constraint in a test circuit; the
    // arithmetic-side-effects deny is aimed at production integer math, not
    // linear-combination sugar.
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::*;
    use crate::zk::{
        r1cs::{Constraint, LinearCombination, Term},
        serialization::scalar_to_bytes,
    };
    use ark_bn254::{Bn254 as Engine, Fq, Fq2, Fr, G1Affine, G2Affine};
    use ark_ff::{BigInteger, Field};
    use ark_groth16::Groth16;
    use std::vec;

    type C = zk_primitives::Bn254;

    /// Trivial one-public-input circuit (`a * 1 = a`) used only to produce a
    /// real Groth16 proving key for serialization round-trip tests. It has
    /// exactly one public input, so its verifying key has
    /// `gamma_abc_g1.len() == 2`, matching `num_public == 1` in the hand-built
    /// R1CS below.
    struct DummyCircuit;

    impl ConstraintSynthesizer<Fr> for DummyCircuit {
        fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
            let a = cs.new_input_variable(|| Ok(Fr::from(7u64)))?;
            cs.enforce_r1cs_constraint(|| lc!() + a, || lc!() + Variable::One, || lc!() + a)?;
            Ok(())
        }
    }

    /// Build a minimal, header-only Circom `.r1cs` blob (zero constraints) with
    /// the given public-input/wire counts. This is enough for `Prover`
    /// construction, which only reads the header to cross-check the
    /// public-input count against the verifying key. The real `.r1cs`
    /// artifacts are gitignored build outputs, so tests must not depend on
    /// them.
    fn minimal_r1cs(num_pub_out: u32, num_pub_in: u32, num_wires: u32) -> Vec<u8> {
        // Header section body: field_size(4) + prime(32) +
        // wires/pubout/pubin/prvin (4*4) + num_labels(8) +
        // num_constraints(4) = 64 bytes.
        let mut header = Vec::new();
        header.extend_from_slice(&32u32.to_le_bytes()); // field_size
        header.extend_from_slice(&Fr::MODULUS.to_bytes_le());
        header.extend_from_slice(&num_wires.to_le_bytes());
        header.extend_from_slice(&num_pub_out.to_le_bytes());
        header.extend_from_slice(&num_pub_in.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes()); // num_prv_in
        header.extend_from_slice(&0u64.to_le_bytes()); // num_labels
        header.extend_from_slice(&0u32.to_le_bytes()); // num_constraints

        let mut out = Vec::new();
        out.extend_from_slice(b"r1cs"); // magic
        out.extend_from_slice(&1u32.to_le_bytes()); // version
        out.extend_from_slice(&1u32.to_le_bytes()); // num_sections
        out.extend_from_slice(&1u32.to_le_bytes()); // section type: header
        out.extend_from_slice(&(header.len() as u64).to_le_bytes()); // section size
        out.extend_from_slice(&header);
        out
    }

    /// The compressed and uncompressed proving-key encodings must reload into
    /// an identical key: a `Prover` built from an uncompressed round-trip
    /// of the key yields byte-identical uncompressed bytes and an identical
    /// verifying key.
    #[test]
    fn uncompressed_proving_key_round_trips() {
        let pk = Groth16::<Engine, CircomReduction>::generate_random_parameters_with_reduction(
            DummyCircuit,
            &mut OsRng,
        )
        .expect("groth16 setup should succeed");

        let mut pk_compressed = vec![];
        pk.serialize_compressed(&mut pk_compressed)
            .expect("compressed serialization should succeed");

        // One public input => gamma_abc_g1.len() == 2 => num_public == 1.
        let r1cs_bytes = minimal_r1cs(1, 0, 2);

        let prover = Prover::<C>::new(&pk_compressed, &r1cs_bytes)
            .expect("compressed construction should work");

        let uncompressed = prover
            .get_uncompressed_proving_key()
            .expect("uncompressed export should work");

        // Uncompressed points are larger than compressed ones.
        assert!(
            uncompressed.len() > pk_compressed.len(),
            "uncompressed encoding ({}) should exceed compressed ({})",
            uncompressed.len(),
            pk_compressed.len()
        );

        let prover2 = Prover::<C>::new_from_uncompressed_pk(&uncompressed, &r1cs_bytes)
            .expect("uncompressed construction should work");

        // Full proving key survived the round trip byte-for-byte.
        assert_eq!(
            prover2
                .get_uncompressed_proving_key()
                .expect("re-export should work"),
            uncompressed,
            "proving key must round-trip identically through the uncompressed encoding"
        );

        // Derived verifying keys match too.
        assert_eq!(
            prover.get_verifying_key().expect("vk export"),
            prover2.get_verifying_key().expect("vk export"),
            "verifying keys must match after uncompressed round trip"
        );
    }

    /// In-memory R1CS for `y = x^7` with public `y` and private `x`, and a
    /// witness that satisfies it. Wires: 0 is one, 1 is `y`, 2 is `x`, 3..=7
    /// are `x^2..=x^6`.
    fn power_r1cs() -> (R1CS<Fr>, Vec<Fr>) {
        let wire = |wire_id: u32| LinearCombination {
            terms: vec![Term {
                wire_id,
                coefficient: Fr::ONE,
            }],
        };
        // x * x = x^2, x^2 * x = x^3, ..., x^6 * x = y.
        let constraints = [(2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (7, 1)]
            .into_iter()
            .map(|(a, c)| Constraint {
                a: wire(a),
                b: wire(2),
                c: wire(c),
            })
            .collect();
        let r1cs = R1CS {
            num_wires: 8,
            num_pub_out: 1,
            num_pub_in: 0,
            num_prv_in: 1,
            num_public: 1,
            constraints,
        };

        let x = Fr::from(3u64);
        let mut witness = vec![Fr::ONE, x.pow([7u64]), x];
        for power in 2..=6u64 {
            witness.push(x.pow([power]));
        }
        (r1cs, witness)
    }

    /// Decodes the Soroban proof encoding written by
    /// `proof_to_uncompressed_bytes`. `G1Affine::new` and `G2Affine::new`
    /// panic on a point that is off the curve or outside the subgroup.
    fn proof_from_uncompressed_bytes(bytes: &[u8]) -> Proof<Engine> {
        assert_eq!(bytes.len(), C::ID.proof_bytes());
        let fq = |i: usize| Fq::from_be_bytes_mod_order(&bytes[i * 32..(i + 1) * 32]);
        Proof {
            a: G1Affine::new(fq(0), fq(1)),
            // c1 || c0 for each coordinate.
            b: G2Affine::new(Fq2::new(fq(3), fq(2)), Fq2::new(fq(5), fq(4))),
            c: G1Affine::new(fq(6), fq(7)),
        }
    }

    /// `prove`, `prove_bytes` and `prove_bytes_uncompressed` return proofs
    /// that verify against the witness's public inputs and against nothing
    /// else, in every feature configuration: these are the two places that
    /// pick between `ark-groth16` and the chunked-MSM assembly.
    #[test]
    fn proofs_from_every_entry_point_verify() {
        let (r1cs, witness) = power_r1cs();
        let pk = Groth16::<Engine, CircomReduction>::generate_random_parameters_with_reduction(
            R1CSCircuit {
                r1cs: r1cs.clone(),
                witness: witness.clone(),
            },
            &mut OsRng,
        )
        .expect("groth16 setup should succeed");
        let pvk = <Groth16<Engine, CircomReduction> as SNARK<Fr>>::process_vk(&pk.vk)
            .expect("process vk");
        let prover = Prover::<C> { pk, pvk, r1cs };

        let witness_bytes: Vec<u8> = witness.iter().flat_map(scalar_to_bytes).collect();
        let public_inputs = prover
            .extract_public_inputs(&witness_bytes)
            .expect("public inputs");
        assert_eq!(public_inputs, scalar_to_bytes(&Fr::from(2187u64)));
        let wrong_inputs = scalar_to_bytes(&Fr::from(2188u64));

        let proof = prover.prove(&witness_bytes).expect("prove").to_bytes();
        let proof_bytes = prover.prove_bytes(&witness_bytes).expect("prove_bytes");
        let uncompressed = prover
            .prove_bytes_uncompressed(&witness_bytes)
            .expect("prove_bytes_uncompressed");
        let mut from_uncompressed = Vec::new();
        proof_from_uncompressed_bytes(&uncompressed)
            .serialize_compressed(&mut from_uncompressed)
            .expect("serialize proof");

        // Each proof has its own `r` and `s`.
        assert_ne!(proof, proof_bytes);
        assert_ne!(proof, from_uncompressed);
        assert_ne!(proof_bytes, from_uncompressed);

        for (name, proof) in [
            ("prove", &proof),
            ("prove_bytes", &proof_bytes),
            ("prove_bytes_uncompressed", &from_uncompressed),
        ] {
            assert!(
                prover.verify(proof, &public_inputs).expect("verify"),
                "{name}: proof must verify"
            );
            assert!(
                !prover.verify(proof, &wrong_inputs).expect("verify"),
                "{name}: proof must not verify for another public input"
            );
            assert_eq!(
                prover
                    .proof_bytes_to_uncompressed(proof)
                    .expect("uncompressed")
                    .len(),
                C::ID.proof_bytes()
            );
        }

        // A witness that breaks `x^6 * x = y` gives no proof that verifies.
        // `ark-groth16` and the chunked-MSM assembly both refuse it in builds
        // with debug assertions and return a proof otherwise.
        let mut bad_witness = witness;
        bad_witness[1] += Fr::ONE;
        let bad_bytes: Vec<u8> = bad_witness.iter().flat_map(scalar_to_bytes).collect();
        let bad_inputs = prover
            .extract_public_inputs(&bad_bytes)
            .expect("public inputs");
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prover.prove_bytes(&bad_bytes)
        }));
        if let Ok(Ok(bad_proof)) = outcome {
            assert!(!prover.verify(&bad_proof, &bad_inputs).expect("verify"));
        }
    }

    /// On the production `keyOwnership` circuit, with its committed proving
    /// key and a witness from its committed graph, the chunked-MSM assembly
    /// returns byte for byte the proof `ark-groth16` returns for the same `r`
    /// and `s`, including `r == 0`, and the proof verifies.
    ///
    /// Ignored by default because the `.r1cs` is a build output that a fresh
    /// checkout does not have: `make circuits`, or the CI circuits action,
    /// puts it in `target/circuits-artifacts/<curve>`.
    #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
    fn chunked_msm_assembly_equals_ark_groth16_on_key_ownership<P: ProvingCurve>() {
        use crate::{
            types::{Field, NotePrivateKey, NotePublicKey},
            zk::{
                chunked_msm,
                crypto::derive_public_key,
                flows::{KeyOwnershipParams, key_ownership},
                witness::WitnessCalculator,
            },
        };
        use ark_ff::AdditiveGroup;
        use ark_std::rand::{SeedableRng, rngs::StdRng};

        let read = |path: std::path::PathBuf| {
            std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        };
        let (keys, circuits) = crate::zk::test_artifact_dirs(P::ID);
        let prover = Prover::<P>::new(
            &read(keys.join("keyOwnership_proving_key.bin")),
            &read(circuits.join("keyOwnership.r1cs")),
        )
        .expect("prover");

        let mut note_private_key = [0u8; 32];
        note_private_key[0] = 7;
        let note_public_key = derive_public_key(P::ID, &note_private_key)
            .expect("derive public key")
            .try_into()
            .expect("32 bytes");
        let inputs = key_ownership(&KeyOwnershipParams {
            note_private_key: NotePrivateKey(note_private_key),
            note_public_key: NotePublicKey(note_public_key),
            registration_hash: Field::ONE,
            curve: P::ID,
        })
        .expect("circuit inputs");
        let witness_bytes =
            WitnessCalculator::from_graph(P::ID, &read(keys.join("keyOwnership.graph.bin")))
                .expect("witness graph")
                .compute_witness(&serde_json::to_string(&inputs).expect("inputs json"))
                .expect("witness");
        let public_inputs = prover
            .extract_public_inputs(&witness_bytes)
            .expect("public inputs");
        let witness: Vec<P::Fr> = witness_bytes
            .as_chunks::<FIELD_SIZE>()
            .0
            .iter()
            .map(|chunk| bytes_to_scalar(chunk).expect("scalar"))
            .collect();
        let circuit = || R1CSCircuit {
            r1cs: prover.r1cs.clone(),
            witness: witness.clone(),
        };

        let mut rng = StdRng::seed_from_u64(777);
        let (r, s) = (
            <P::Fr as ark_ff::UniformRand>::rand(&mut rng),
            <P::Fr as ark_ff::UniformRand>::rand(&mut rng),
        );
        for (r, s) in [(r, s), (P::Fr::ZERO, s)] {
            let reference = Groth16::<P::Engine, CircomReduction>::create_proof_with_reduction(
                circuit(),
                &prover.pk,
                r,
                s,
            )
            .expect("reference proof");
            let chunked = chunked_msm::create_proof::<P::Engine, CircomReduction, _>(
                circuit(),
                &prover.pk,
                r,
                s,
            )
            .expect("chunked proof");
            assert_eq!(chunked, reference);

            let (mut chunked_bytes, mut reference_bytes) = (Vec::new(), Vec::new());
            chunked
                .serialize_compressed(&mut chunked_bytes)
                .expect("serialize proof");
            reference
                .serialize_compressed(&mut reference_bytes)
                .expect("serialize proof");
            assert_eq!(chunked_bytes, reference_bytes);
            assert!(
                prover
                    .verify(&chunked_bytes, &public_inputs)
                    .expect("verify")
            );
        }
    }

    #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
    zk_primitives::for_each_selected_curve!(
        #[ignore = "needs target/circuits-artifacts/<curve>/keyOwnership.r1cs (make circuits)"]
        chunked_msm_assembly_equals_ark_groth16_on_key_ownership
    );
}
