//! Utility functions and types for end-to-end tests

use anyhow::{Context as _, Result, ensure};
use asp_membership::{ASPMembership, ASPMembershipClient};
use asp_non_membership::{ASPNonMembership, ASPNonMembershipClient};
use circom_groth16_verifier::{CircomGroth16Verifier, Groth16Proof};
use circuits::test::utils::{
    circom_tester::{CircomCurve, Inputs, SignalKey},
    general::{poseidon2_hash2, scalar_to_bigint},
    keypair::derive_public_key,
    merkle_tree::PrefixTree,
    sparse_merkle_tree::prepare_smt_proof_with_overrides,
    transaction::{commitment, prepopulated_prefix},
    transaction_case::{
        InputNote, OutputNote, TransactionWitness, TxCase, build_base_inputs,
        prepare_transaction_witness,
    },
};
use num_bigint::BigInt;
use pool::{ExtData, PoolContract, PoolContractClient, Proof, hash_ext_data};
use soroban_sdk::{
    Address, Bytes, BytesN, ConstructorArgs, ContractExecutable, Env, Executable, I256, IntoVal,
    U256, Vec as SorobanVec, testutils::Address as _,
};
use stellar_private_payments::{
    types::{PolicyFlags, SMT_DEPTH},
    zk::{prover::Prover, witness::WitnessCalculator},
};

use soroban_utils::utils::MockToken;

use ark_ff::{BigInteger, PrimeField, Zero};
use core::marker::PhantomData;
use zk_primitives::ProvingCurve;

/// Number of levels in the pool's commitment Merkle tree
pub const LEVELS: usize = 20;

/// Number of membership proofs required per input
pub const N_MEM_PROOFS: usize = 1;

/// Number of non-membership proofs required per input
pub const N_NON_PROOFS: usize = 1;

/// Number of levels in the ASP membership Merkle tree
pub const ASP_MEMBERSHIP_LEVELS: usize = 10;

/// Number of levels in the ASP non-membership sparse Merkle tree
pub const SMT_LEVELS: usize = SMT_DEPTH as usize;

/// Leaves seeded into the pool and ASP membership trees before a case runs.
///
/// Every `leaf_index` a case picks must stay inside it; `transact` appends its
/// outputs at it.
pub const LEAF_PREFIX: usize = 64;

/// Maximum deposit amount allowed per transaction
pub const MAX_DEPOSIT: u32 = 1_000_000;

/// Create a test environment that disables snapshot writing under Miri.
/// Miri's isolation mode blocks filesystem operations, which the Soroban SDK
/// uses for test snapshots.
pub fn test_env() -> Env {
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

/// Transact circuit stem the pool e2e tests prove against.
///
/// The Groth16 verifier contract embeds this circuit's verification key (see
/// `VERIFIER_VK_JSON` in `.cargo/config.toml`), so it is the only stem that can
/// be verified on chain, and only on the curve of that key.
pub const POLICY_STEM: &str = "policy_tx_2_2_AB";

/// All transact circuit stems that ship a committed witness graph.
pub const TRANSACT_STEMS: &[&str] = &[
    "policy_tx_2_2",
    "policy_tx_2_2_A",
    "policy_tx_2_2_B",
    POLICY_STEM,
];

/// Workspace root, derived from this crate's manifest directory.
///
/// `e2e-tests` sits at `<workspace>/e2e-tests`, so the parent is the root.
pub fn workspace_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("Failed to get workspace root")
        .to_path_buf()
}

/// Path of the committed `circom-witness-rs` operation graph for a circuit.
///
/// These are the same binaries the CLI, the SDK and the browser load at
/// runtime, so proving from them is what makes these tests end to end.
pub fn committed_graph_path<C: ProvingCurve>(stem: &str) -> std::path::PathBuf {
    workspace_root()
        .join("deployments/testnet/circuit_keys")
        .join(C::ID.name())
        .join(format!("{stem}.graph.bin"))
}

/// Path of the R1CS for a circuit, from `make circuits` or a circuits release.
pub fn r1cs_path<C: ProvingCurve>(stem: &str) -> std::path::PathBuf {
    workspace_root().join(format!(
        "target/circuits-artifacts/{}/{stem}.r1cs",
        C::ID.name()
    ))
}

/// Path of the locally generated Groth16 proving key for a circuit.
///
/// `tools/circuit-compiler` writes these into `testdata/<curve>/`, together
/// with the verification key that the verifier contract embeds.
pub fn proving_key_path<C: ProvingCurve>(stem: &str) -> std::path::PathBuf {
    workspace_root().join(format!("testdata/{}/{stem}_proving_key.bin", C::ID.name()))
}

/// Outcome of a Groth16 prove and verify cycle.
///
/// Holds everything the pool tests need: the local verification outcome, the
/// Soroban proof bytes, and the public inputs the proof commits to.
pub struct ProofResult {
    /// Curve the proof is over.
    pub curve: zk_primitives::Curve,
    /// True when the proof verifies locally against the proving key's own
    /// verification key.
    pub verified: bool,
    /// Uncompressed Soroban proof bytes: `A || B || C`.
    pub proof_uncompressed: Vec<u8>,
    /// Public inputs as little-endian field elements, 32 bytes each.
    pub public_inputs: Vec<u8>,
}

impl ProofResult {
    /// Number of public inputs the proof commits to.
    pub fn num_public_inputs(&self) -> usize {
        self.public_inputs.len() / 32
    }
}

/// Prove a circuit from its committed witness graph, then verify locally.
///
/// This is the production pipeline: `*.graph.bin` supplies the witness, the
/// R1CS and the proving key supply the Groth16 proof. The WASM witness path is
/// not involved.
pub fn prove_with_graph<C: ProvingCurve>(stem: &str, inputs: &Inputs) -> Result<ProofResult> {
    let graph_path = committed_graph_path::<C>(stem);
    let graph_bytes = std::fs::read(&graph_path)
        .with_context(|| format!("failed to read witness graph {}", graph_path.display()))?;
    let calculator = WitnessCalculator::from_graph(C::ID, &graph_bytes)?;
    let witness_bytes = calculator.compute_witness(&inputs.to_witness_json()?)?;

    let r1cs_path = r1cs_path::<C>(stem);
    let r1cs_bytes = std::fs::read(&r1cs_path)
        .with_context(|| format!("failed to read R1CS {}", r1cs_path.display()))?;
    let pk_path = proving_key_path::<C>(stem);
    let pk_bytes = std::fs::read(&pk_path)
        .with_context(|| format!("failed to read proving key {}", pk_path.display()))?;

    let prover = Prover::<C>::new(&pk_bytes, &r1cs_bytes)?;
    let proof_compressed = prover.prove_bytes(&witness_bytes)?;
    let public_inputs = prover.extract_public_inputs(&witness_bytes)?;
    let verified = prover.verify(&proof_compressed, &public_inputs)?;
    let proof_uncompressed = prover.proof_bytes_to_uncompressed(&proof_compressed)?;
    ensure!(
        proof_uncompressed.len() == C::ID.proof_bytes(),
        "unexpected uncompressed proof length: {}",
        proof_uncompressed.len()
    );

    Ok(ProofResult {
        curve: C::ID,
        verified,
        proof_uncompressed,
        public_inputs,
    })
}

/// Addresses of deployed contracts for E2E tests, all on curve `C`
pub struct DeployedContracts<C> {
    /// Address of the pool contract
    pub pool: Address,
    /// Address of the pool's configured token contract
    pub token: Address,
    /// Address of the ASP membership contract
    pub asp_membership: Address,
    /// Address of the ASP non-membership contract
    pub asp_non_membership: Address,
    /// Fee the pool charges on every call
    pub fee: i128,
    curve: PhantomData<C>,
}

/// The contracts' name for `C`.
pub fn contract_curve<C: ProvingCurve>() -> contract_types::Curve {
    match C::ID {
        zk_primitives::Curve::Bn254 => contract_types::Curve::Bn254,
        zk_primitives::Curve::Bls12_381 => contract_types::Curve::Bls12_381,
    }
}

/// Returns the hash of the Wasm `contract` runs.
///
/// # Panics
///
/// Panics if `contract` is not a deployed Wasm contract.
pub fn wasm_hash(contract: &Address) -> BytesN<32> {
    match contract.executable() {
        Some(Executable::Wasm(hash)) => hash,
        other => panic!("expected a Wasm contract, found {other:?}"),
    }
}

/// Deploys a contract running `contract`'s code; a natively registered contract
/// fails a pool's code check.
///
/// # Panics
///
/// Panics if `contract` is not a deployed Wasm contract or the deployer's
/// authorization is not mocked.
pub fn deploy_same_code(env: &Env, contract: &Address, args: impl ConstructorArgs) -> Address {
    env.deployer()
        .with_address(Address::generate(env), [0u8; 32])
        .deploy_contract(ContractExecutable::Wasm(wasm_hash(contract)), args)
}

/// Deploys the contracts with a pool that charges no fee and has no minimum
/// deposit.
pub fn deploy_contracts<C: ProvingCurve>(env: &Env) -> DeployedContracts<C> {
    deploy_contracts_with_fee(env, 0, 0)
}

/// Deploy all contracts required for E2E testing
///
/// Deploys and runs constructors for the Pool, ASP Membership, ASP
/// Non-Membership, and Groth16 Verifier contracts.  The verifier uses the
/// verification key embedded at compile time via `VERIFIER_VK_JSON`.
///
/// # Panics
///
/// Panics if the embedded key is not over `C`.
///
/// # Arguments
///
/// * `env` - The Soroban environment
/// * `fee` - Fee the pool charges on every call
/// * `minimum` - Smallest amount a deposit may add to notes after the fee
///
/// # Returns
///
/// A `DeployedContracts` struct containing all deployed contract addresses
pub fn deploy_contracts_with_fee<C: ProvingCurve>(
    env: &Env,
    fee: i128,
    minimum: i128,
) -> DeployedContracts<C> {
    let curve = contract_curve::<C>();
    assert!(
        circom_groth16_verifier::EMBEDDED_CURVE == curve,
        "the verifier embeds a {:?} key; run {} tests with VERIFIER_VK_JSON=testdata/{}/{POLICY_STEM}_vk.json",
        circom_groth16_verifier::EMBEDDED_CURVE,
        C::ID.name(),
        C::ID.name(),
    );
    let admin = Address::generate(env);

    let token_address = env.register(MockToken, ());

    let verifier_address = env.register(CircomGroth16Verifier, ());

    let asp_membership = env.register(
        ASPMembership,
        (
            admin.clone(),
            curve,
            u32::try_from(ASP_MEMBERSHIP_LEVELS).expect("ASP_MEMBERSHIP_LEVELS fits in u32"),
        ),
    );

    let asp_non_membership = env.register(ASPNonMembership, (admin.clone(), curve));

    let max_deposit = U256::from_u32(env, MAX_DEPOSIT);
    let pool = env.register(
        PoolContract,
        SorobanVec::<soroban_sdk::Val>::from_array(
            env,
            [
                admin.into_val(env),
                token_address.into_val(env),
                curve.into_val(env),
                verifier_address.into_val(env),
                asp_membership.into_val(env),
                asp_non_membership.into_val(env),
                wasm_hash(&asp_membership).into_val(env),
                wasm_hash(&asp_non_membership).into_val(env),
                fee.into_val(env),
                minimum.into_val(env),
                max_deposit.into_val(env),
                u32::try_from(LEVELS)
                    .expect("Failed to convert LEVELS to u32")
                    .into_val(env),
                (PolicyFlags::ALLOWLIST | PolicyFlags::BLOCKLIST)
                    .bits()
                    .into_val(env),
                soroban_sdk::String::from_str(env, "tests").into_val(env),
            ],
        ),
    );

    DeployedContracts {
        pool,
        token: token_address,
        asp_membership,
        asp_non_membership,
        fee,
        curve: PhantomData,
    }
}

/// Convert a scalar field element to Soroban U256
///
/// # Arguments
///
/// * `env` - The Soroban environment
/// * `s` - The scalar field element to convert
///
/// # Returns
///
/// The scalar as a Soroban U256 in big-endian format
pub fn scalar_to_u256<F: PrimeField>(env: &Env, s: F) -> U256 {
    let bytes = s.into_bigint().to_bytes_be();
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&bytes);
    U256::from_be_bytes(env, &Bytes::from_array(env, &buf))
}

/// Convert a Soroban U256 to a scalar field element, reduced mod its modulus
///
/// # Arguments
///
/// * `u256` - The U256 value to convert
///
/// # Returns
///
/// The value as a scalar field element
pub fn u256_to_scalar<F: PrimeField>(u256: &U256) -> F {
    let bytes: Bytes = u256.to_be_bytes();
    let mut bytes_array = [0u8; 32];
    bytes.copy_into_slice(&mut bytes_array);
    F::from_be_bytes_mod_order(&bytes_array)
}

/// Convert a 32-byte array to a BigInt
///
/// # Arguments
///
/// * `bytes` - The 32-byte array to convert
///
/// # Returns
///
/// The bytes interpreted as a positive big-endian BigInt
pub fn bytes32_to_bigint(bytes: &BytesN<32>) -> BigInt {
    let mut buf = [0u8; 32];
    bytes.copy_into_slice(&mut buf);
    BigInt::from_bytes_be(num_bigint::Sign::Plus, &buf)
}

/// Merkle tree data for membership proofs
///
/// Contains the leaves and position information needed to construct
/// membership proofs for a given public key.
pub struct MembershipTreeProof<F> {
    /// Filled leaf prefix of the membership tree
    pub leaves: Vec<F>,
    /// Index where the public key leaf is inserted
    pub index: usize,
    /// Blinding factor used in the leaf commitment
    pub blinding: F,
}

/// Data for non-membership proofs
///
/// Contains the key to prove non-inclusion in the sparse Merkle tree.
pub struct NonMembership {
    /// Key to prove is not in the tree
    pub key_non_inclusion: BigInt,
}

/// Build membership trees for all inputs in a transaction case
///
/// Creates membership trees with prepopulated leaves for each input note.
/// The seed function allows customizing the random seed per proof index.
///
/// # Arguments
///
/// * `case` - The transaction case containing input notes
/// * `seed_fn` - Function that returns a seed given the proof index
///
/// # Returns
///
/// A vector of membership trees proof information, one per input per membership
/// proof
pub fn build_membership_trees<C: CircomCurve>(
    case: &TxCase<C::Fr>,
    seed_fn: impl Fn(usize) -> u64,
) -> Vec<MembershipTreeProof<C::Fr>> {
    let n_inputs = case.inputs.len();
    let mut membership_trees = Vec::with_capacity(n_inputs * N_MEM_PROOFS);

    for j in 0..N_MEM_PROOFS {
        let seed_j = seed_fn(j);
        let base_mem_leaves_j = prepopulated_prefix::<C>(seed_j, &[], LEAF_PREFIX);

        for input in &case.inputs {
            membership_trees.push(MembershipTreeProof {
                leaves: base_mem_leaves_j.clone(),
                index: input.leaf_index,
                blinding: C::Fr::zero(),
            });
        }
    }

    membership_trees
}

/// Generate sparse merkle tree overrides from public keys
///
/// Creates key-value pairs to insert into the sparse Merkle tree for
/// non-membership proofs.
///
/// # Arguments
///
/// * `pubs` - Slice of public keys to generate overrides for
///
/// # Returns
///
/// Vector of (key, value) pairs for sparse Merkle tree insertion
pub fn non_membership_overrides_from_pubs<C: CircomCurve>(pubs: &[C::Fr]) -> Vec<(BigInt, BigInt)> {
    pubs.iter()
        .enumerate()
        .map(|(i, pk)| {
            let idx = (i as u64)
                .checked_add(1)
                .expect("Failed to calculate override index: public key index exceeds u64::MAX");
            let override_idx = idx
                .checked_mul(100_000)
                .expect("Failed to calculate override index multiplication")
                .checked_add(idx)
                .expect("Failed to calculate override index addition");
            let override_key = C::Fr::from(override_idx);
            let leaf = poseidon2_hash2::<C>(*pk, C::Fr::zero(), Some(C::Fr::from(1u64)));
            (scalar_to_bigint(override_key), scalar_to_bigint(leaf))
        })
        .collect()
}

/// Build the complete input signal set for the policy transact circuit
///
/// Covers the transaction data, the membership proofs and the non-membership
/// proofs. The same signal set feeds the graph witness calculator and, in the
/// circuits crate, the WASM one.
///
/// # Arguments
///
/// * `case` - Transaction case with input and output notes
/// * `leaves` - Current Merkle tree leaves for the pool
/// * `public_amount` - Net public amount (deposit - withdrawal)
/// * `membership_trees` - Membership tree data for each input
/// * `non_membership` - Non-membership proof data for each input
/// * `ext_data_hash` - Optional external data hash to bind to the proof
///
/// # Returns
///
/// The circuit input signals
///
/// # Errors
///
/// Returns an error if the transaction witness cannot be prepared
pub fn build_policy_inputs<C: CircomCurve>(
    case: &TxCase<C::Fr>,
    leaves: Vec<C::Fr>,
    public_amount: C::Fr,
    membership_trees: &[MembershipTreeProof<C::Fr>],
    non_membership: &[NonMembership],
    ext_data_hash: Option<BigInt>,
) -> Result<Inputs> {
    let n_inputs = case.inputs.len();
    let witness = prepare_transaction_witness::<C>(case, leaves, LEVELS)?;
    let mut inputs = build_base_inputs::<C>(case, &witness, public_amount);
    let pubs = &witness.public_keys;

    if let Some(hash) = ext_data_hash {
        inputs.set("extDataHash", hash);
    }

    let mut mp_leaf: Vec<Vec<BigInt>> = vec![Vec::new(); n_inputs];
    let mut mp_blinding: Vec<Vec<BigInt>> = vec![Vec::new(); n_inputs];
    let mut mp_path_indices: Vec<Vec<BigInt>> = vec![Vec::new(); n_inputs];
    let mut mp_path_elements: Vec<Vec<Vec<BigInt>>> = vec![Vec::new(); n_inputs];
    let mut membership_roots: Vec<BigInt> = Vec::new();

    for j in 0..N_MEM_PROOFS {
        let base_idx = j
            .checked_mul(n_inputs)
            .expect("Failed to calculate base index");
        let mut frozen_leaves = membership_trees[base_idx].leaves.clone();

        for (k, &pk_scalar) in pubs.iter().enumerate() {
            let index = k
                .checked_mul(N_MEM_PROOFS)
                .expect("Failed to calculate membership tree index multiplication")
                .checked_add(j)
                .expect("Failed to calculate membership tree index addition");
            let tree = &membership_trees[index];
            let leaf = poseidon2_hash2::<C>(pk_scalar, tree.blinding, Some(C::Fr::from(1u64)));
            frozen_leaves[tree.index] = leaf;
        }

        let membership_tree = PrefixTree::<C>::new(&frozen_leaves, ASP_MEMBERSHIP_LEVELS);
        let root_scalar = membership_tree.root();

        for i in 0..n_inputs {
            let idx = i
                .checked_mul(N_MEM_PROOFS)
                .expect("Failed to calculate membership tree index multiplication")
                .checked_add(j)
                .expect("Failed to calculate membership tree index addition");
            let t = &membership_trees[idx];
            let pk_scalar = pubs[i];
            let leaf_scalar = poseidon2_hash2::<C>(pk_scalar, t.blinding, Some(C::Fr::from(1u64)));

            let (siblings, path_idx_u64) = membership_tree.proof(t.index);

            mp_leaf[i].push(scalar_to_bigint(leaf_scalar));
            mp_blinding[i].push(scalar_to_bigint(t.blinding));
            mp_path_indices[i].push(scalar_to_bigint(C::Fr::from(path_idx_u64)));
            mp_path_elements[i].push(siblings.into_iter().map(scalar_to_bigint).collect());

            membership_roots.push(scalar_to_bigint(root_scalar));
        }
    }

    let mut nmp_key: Vec<Vec<BigInt>> = vec![Vec::new(); n_inputs];
    let mut nmp_old_key: Vec<Vec<BigInt>> = vec![Vec::new(); n_inputs];
    let mut nmp_old_value: Vec<Vec<BigInt>> = vec![Vec::new(); n_inputs];
    let mut nmp_is_old0: Vec<Vec<BigInt>> = vec![Vec::new(); n_inputs];
    let mut nmp_siblings: Vec<Vec<Vec<BigInt>>> = vec![Vec::new(); n_inputs];
    let mut non_membership_roots: Vec<BigInt> = Vec::new();

    for _ in 0..N_NON_PROOFS {
        for i in 0..n_inputs {
            let overrides = non_membership_overrides_from_pubs::<C>(pubs);
            let proof = prepare_smt_proof_with_overrides::<C>(
                &non_membership[i].key_non_inclusion,
                &overrides,
                SMT_LEVELS,
            );

            nmp_key[i].push(scalar_to_bigint(pubs[i]));

            if proof.is_old0 {
                nmp_old_key[i].push(BigInt::from(0u32));
                nmp_old_value[i].push(BigInt::from(0u32));
                nmp_is_old0[i].push(BigInt::from(1u32));
            } else {
                nmp_old_key[i].push(proof.not_found_key.clone());
                nmp_old_value[i].push(proof.not_found_value.clone());
                nmp_is_old0[i].push(BigInt::from(0u32));
            }

            nmp_siblings[i].push(proof.siblings.clone());
            non_membership_roots.push(proof.root.clone());
        }
    }

    for i in 0..n_inputs {
        for j in 0..N_MEM_PROOFS {
            let key = |field: &str| {
                SignalKey::new("membershipProofs")
                    .idx(i)
                    .idx(j)
                    .field(field)
            };
            inputs.set_key(&key("leaf"), mp_leaf[i][j].clone());
            inputs.set_key(&key("blinding"), mp_blinding[i][j].clone());
            inputs.set_key(&key("pathIndices"), mp_path_indices[i][j].clone());
            inputs.set_key(&key("pathElements"), mp_path_elements[i][j].clone());
        }
    }
    inputs.set("membershipRoots", membership_roots);

    for i in 0..n_inputs {
        for j in 0..N_NON_PROOFS {
            let key = |field: &str| {
                SignalKey::new("nonMembershipProofs")
                    .idx(i)
                    .idx(j)
                    .field(field)
            };
            inputs.set_key(&key("key"), nmp_key[i][j].clone());
            inputs.set_key(&key("oldKey"), nmp_old_key[i][j].clone());
            inputs.set_key(&key("oldValue"), nmp_old_value[i][j].clone());
            inputs.set_key(&key("isOld0"), nmp_is_old0[i][j].clone());
            inputs.set_key(&key("siblings"), nmp_siblings[i][j].clone());
        }
    }
    inputs.set("nonMembershipRoots", non_membership_roots);

    Ok(inputs)
}

/// Generate a Groth16 proof for a transaction from the committed witness graph
///
/// Builds the circuit inputs, computes the witness with
/// `stellar_private_payments::zk::witness::WitnessCalculator`, then proves and
/// verifies with `stellar_private_payments::zk::prover::Prover`. This is the
/// pipeline the CLI and the SDK use.
///
/// # Arguments
///
/// See [`build_policy_inputs`].
///
/// # Returns
///
/// The proof bytes, the public inputs, and the local verification outcome
///
/// # Errors
///
/// Returns an error if witness computation or proof generation fails
pub fn generate_proof<C: CircomCurve>(
    case: &TxCase<C::Fr>,
    leaves: Vec<C::Fr>,
    public_amount: C::Fr,
    membership_trees: &[MembershipTreeProof<C::Fr>],
    non_membership: &[NonMembership],
    ext_data_hash: Option<BigInt>,
) -> Result<ProofResult> {
    let inputs = build_policy_inputs::<C>(
        case,
        leaves,
        public_amount,
        membership_trees,
        non_membership,
        ext_data_hash,
    )?;
    prove_with_graph::<C>(POLICY_STEM, &inputs)
}

/// Result of `PoolContractClient::try_transact`.
///
/// The outer error holds the contract error, and the inner one holds a return
/// value conversion error.
pub type TransactOutcome =
    Result<Result<(), soroban_sdk::ConversionError>, Result<pool::Error, soroban_sdk::InvokeError>>;

/// Sends a proven transaction to a pool from a freshly generated sender.
pub fn transact<C>(
    env: &Env,
    contracts: &DeployedContracts<C>,
    proof: &Proof,
    ext_data: &ExtData,
) -> TransactOutcome {
    let sender = Address::generate(env);
    PoolContractClient::new(env, &contracts.pool).try_transact(proof, ext_data, &sender)
}

/// Commitment of one output note of a case.
fn output_commitment<C: CircomCurve>(case: &TxCase<C::Fr>, index: usize) -> C::Fr {
    commitment::<C>(
        case.outputs[index].amount,
        case.outputs[index].pub_key,
        case.outputs[index].blinding,
    )
}

/// A proven 2-in/2-out pool transaction, before the contracts hold the state
/// the proof was made against.
///
/// A test calls [`sync_contract_state`] and passes the roots it gets back to
/// [`ProvenTransaction::into_proof`].
pub struct ProvenTransaction<C: ProvingCurve> {
    /// The transaction the proof covers.
    pub case: TxCase<C::Fr>,
    /// Pool leaves the proof was made against. [`sync_contract_state`] writes
    /// the input commitments into them.
    pub leaves: Vec<C::Fr>,
    /// Nullifiers, public keys, and root the circuit derived.
    pub witness: TransactionWitness<C::Fr>,
    /// Frozen membership trees the proof committed to.
    pub membership_trees: Vec<MembershipTreeProof<C::Fr>>,
    /// External data the proof is bound to.
    pub ext_data: ExtData,
    result: ProofResult,
    ext_data_hash: BytesN<32>,
    public_amount: C::Fr,
}

impl<C: CircomCurve> ProvenTransaction<C> {
    /// Assembles the pool's `Proof` from the roots the contracts hold.
    pub fn into_proof(self, env: &Env, roots: &SyncedRoots) -> Proof {
        let mut input_nullifiers: SorobanVec<U256> = SorobanVec::new(env);
        for nullifier in &self.witness.nullifiers {
            input_nullifiers.push_back(scalar_to_u256(env, *nullifier));
        }

        Proof {
            proof: wrap_groth16_proof(env, self.result),
            root: roots.pool_root.clone(),
            input_nullifiers,
            output_commitment0: scalar_to_u256(env, output_commitment::<C>(&self.case, 0)),
            output_commitment1: scalar_to_u256(env, output_commitment::<C>(&self.case, 1)),
            public_amount: scalar_to_u256(env, self.public_amount),
            ext_data_hash: self.ext_data_hash,
            asp_membership_root: roots.asp_membership_root.clone(),
            asp_non_membership_root: roots.asp_non_membership_root.clone(),
        }
    }
}

/// Proves one 2-in/2-out pool transaction from the committed witness graph.
///
/// The amounts must balance: `inputs + ext_amount = outputs + fee`, with the
/// fee from `contracts`. A positive `ext_amount` is a deposit, a negative one a
/// withdrawal, and zero a private transfer. `hash_ext_data` binds the hash to
/// the pool's own address and its token, so the contracts are deployed before
/// the proof is made.
///
/// `seed` varies the note material, so two transactions proven against one
/// deployment spend different nullifiers and write different commitments.
/// Seed 0 is the original fixture. The input leaf indexes stay at 0 and 1: the
/// seed separates the notes, not their positions in the tree.
///
/// # Errors
///
/// Returns an error if `ext_amount` minus the fee overflows `i128`, or if the
/// witness cannot be computed or the proof cannot be generated.
///
/// # Panics
///
/// Panics if the proof does not verify against its own verification key, which
/// means the amounts do not describe a valid transaction.
pub fn prove_transaction<C: CircomCurve>(
    env: &Env,
    contracts: &DeployedContracts<C>,
    in_amounts: [u64; 2],
    out_amounts: [u64; 2],
    ext_amount: i32,
    seed: u64,
) -> Result<ProvenTransaction<C>> {
    // Every note constant sits below the stride, so no two seeds overlap.
    let note = |base: u64| C::Fr::from(base.wrapping_add(seed.wrapping_mul(1_000)));

    let ext_data = ExtData {
        recipient: Address::generate(env),
        ext_amount: I256::from_i32(env, ext_amount),
        encrypted_output0: Bytes::new(env),
        encrypted_output1: Bytes::new(env),
    };
    let ext_data_hash = env.as_contract(&contracts.pool, || {
        hash_ext_data(env, contract_curve::<C>(), &ext_data, &contracts.token)
    });

    let case = TxCase::new(
        vec![
            InputNote {
                leaf_index: 0,
                priv_key: note(101),
                blinding: note(201),
                amount: C::Fr::from(in_amounts[0]),
            },
            InputNote {
                leaf_index: 1,
                priv_key: note(102),
                blinding: note(211),
                amount: C::Fr::from(in_amounts[1]),
            },
        ],
        vec![
            OutputNote {
                pub_key: note(501),
                blinding: note(601),
                amount: C::Fr::from(out_amounts[0]),
            },
            OutputNote {
                pub_key: note(502),
                blinding: note(602),
                amount: C::Fr::from(out_amounts[1]),
            },
        ],
    );

    // `transact` appends its two outputs past this prefix.
    let leaves = prepopulated_prefix::<C>(
        0xDEAD_BEEFu64 ^ seed,
        &[case.inputs[0].leaf_index, case.inputs[1].leaf_index],
        LEAF_PREFIX,
    );
    let membership_trees =
        build_membership_trees::<C>(&case, |j| 0xFEED_FACEu64 ^ seed ^ ((j as u64) << 40));
    let keys = case
        .inputs
        .iter()
        .map(|input| NonMembership {
            key_non_inclusion: scalar_to_bigint(derive_public_key::<C>(input.priv_key)),
        })
        .collect::<Vec<_>>();

    let witness = prepare_transaction_witness::<C>(&case, leaves.clone(), LEVELS)?;
    let public_amount = C::Fr::from(
        i128::from(ext_amount)
            .checked_sub(contracts.fee)
            .context("ext_amount minus the fee overflows i128")?,
    );
    let result = generate_proof::<C>(
        &case,
        leaves.clone(),
        public_amount,
        &membership_trees,
        &keys,
        Some(bytes32_to_bigint(&ext_data_hash)),
    )?;
    assert!(result.verified, "Proof should verify locally");

    Ok(ProvenTransaction {
        case,
        leaves,
        witness,
        membership_trees,
        ext_data,
        result,
        ext_data_hash,
        public_amount,
    })
}

/// Merkle roots of the contracts after a state sync
pub struct SyncedRoots {
    /// Pool commitment root, which must equal the root inside the proof
    pub pool_root: U256,
    /// ASP membership (allowlist) root
    pub asp_membership_root: U256,
    /// ASP non-membership (blocklist) root
    pub asp_non_membership_root: U256,
}

/// Put the deployed contracts into the state that the proof was made from
///
/// A fresh deployment has empty trees. The proof commits to off-chain trees, so
/// the tests must insert the same leaves before they call `transact`. The
/// function inserts the membership leaves, the non-membership overrides and the
/// pool commitments, then checks that the pool root equals the circuit root.
/// It also credits the pool's notes total with the input amounts, standing for
/// the deposits that made the input notes.
///
/// The last two pool leaves stay empty, so that the tree is not full and the
/// pool accepts the two new output commitments.
///
/// # Arguments
///
/// * `env` - The Soroban environment
/// * `contracts` - Addresses from [`deploy_contracts`]
/// * `case` - The transaction case that the proof used
/// * `leaves` - Pool leaves; the input commitments are written into them
/// * `membership_trees` - Membership tree data from [`build_membership_trees`]
/// * `witness` - Transaction witness from `prepare_transaction_witness`
///
/// # Panics
///
/// Panics if the pool root does not equal the circuit root, because the
/// on-chain verification cannot succeed in that state, or if the input amounts
/// overflow the notes total.
pub fn sync_contract_state<C: CircomCurve>(
    env: &Env,
    contracts: &DeployedContracts<C>,
    case: &TxCase<C::Fr>,
    leaves: &mut [C::Fr],
    membership_trees: &[MembershipTreeProof<C::Fr>],
    witness: &TransactionWitness<C::Fr>,
) -> SyncedRoots {
    let asp_membership_client = ASPMembershipClient::new(env, &contracts.asp_membership);
    let asp_non_membership_client = ASPNonMembershipClient::new(env, &contracts.asp_non_membership);

    // Membership tree: insert the frozen leaves the proof used.
    for leaf in &membership_leaves::<C>(membership_trees, witness, case.inputs.len()) {
        asp_membership_client.insert_leaf(&scalar_to_u256(env, *leaf));
    }

    // Non-membership tree: insert the same sparse Merkle tree overrides.
    for (key, value) in non_membership_overrides_from_pubs::<C>(&witness.public_keys) {
        asp_non_membership_client
            .insert_leaf(&bigint_to_u256(env, &key), &bigint_to_u256(env, &value));
    }

    // Pool tree: write the input commitments, then insert the leaves in pairs.
    for note in &case.inputs {
        let pub_key = derive_public_key::<C>(note.priv_key);
        leaves[note.leaf_index] = commitment::<C>(note.amount, pub_key, note.blinding);
    }
    assert_eq!(leaves.len() % 2, 0, "Leaves should be even for this test");
    let pool_client = PoolContractClient::new(env, &contracts.pool);
    for pair in leaves.chunks_exact(2) {
        let leaf_1 = scalar_to_u256(env, pair[0]);
        let leaf_2 = scalar_to_u256(env, pair[1]);
        env.as_contract(&contracts.pool, || {
            let _ = pool::merkle_with_history::MerkleTreeWithHistory::insert_two_leaves(
                env,
                contract_curve::<C>(),
                leaf_1,
                leaf_2,
            );
        });
    }

    let deposited = case
        .inputs
        .iter()
        .map(|note| scalar_to_bigint(note.amount))
        .sum::<BigInt>();
    env.as_contract(&contracts.pool, || {
        let deposited = i128::try_from(&deposited).expect("input amounts fit i128");
        pool_core::totals::record(env, deposited, 0).expect("the notes total takes the credit");
    });

    let circuit_root = scalar_to_u256(env, witness.root);
    let pool_root = pool_client.get_root();
    assert_eq!(
        circuit_root, pool_root,
        "Pool root should match circuit root. Otherwise, the verification will fail"
    );

    SyncedRoots {
        pool_root,
        asp_membership_root: asp_membership_client.get_root(),
        asp_non_membership_root: asp_non_membership_client.get_root(),
    }
}

/// Moves a pool's leaf counter forward to `next_index`, as if every leaf after
/// `leaves` held the zero leaf, without inserting anything.
///
/// `leaves` are the leaves the pool already holds, in order. A real tree with
/// those leaves followed by empty ones up to `next_index` has the same root,
/// so the current root stays valid for proofs, and the left siblings written
/// here are the ones that tree would hold. The next insertion then lands at
/// `next_index` exactly as it would in a pool that got there for real, which
/// lets a test reach the end of a 20-level tree in one step.
///
/// # Panics
///
/// Panics if `next_index` is odd, past the tree's capacity, or before the
/// leaves the pool holds, or if the pool holds a different number of leaves
/// than `leaves`.
pub fn fast_forward_pool_tree<C: ProvingCurve>(
    env: &Env,
    pool: &Address,
    leaves: &[C::Fr],
    next_index: u64,
) {
    use pool::merkle_with_history::{MerkleDataKey, MerkleTreeWithHistory, TreeState};

    let leaves: std::vec::Vec<U256> = leaves
        .iter()
        .map(|leaf| scalar_to_u256(env, *leaf))
        .collect();
    let written = u64::try_from(leaves.len()).expect("the leaf count fits u64");
    assert!(
        next_index.is_multiple_of(2),
        "the pool inserts leaves in pairs"
    );
    assert!(next_index >= written, "the counter only moves forward");

    env.as_contract(pool, || {
        let levels: u32 = env
            .storage()
            .instance()
            .get(&MerkleDataKey::Levels)
            .expect("the pool stores its depth");
        assert!(
            next_index <= 1u64 << levels,
            "the counter stays within the tree"
        );
        let storage = env.storage().persistent();
        let mut state: TreeState = storage
            .get(&MerkleDataKey::State)
            .expect("the pool stores its tree");
        assert_eq!(state.next_index, written, "the pool holds exactly `leaves`");
        let root = MerkleTreeWithHistory::get_last_root(env).expect("the pool has a root");

        // An insertion at `next_index` reads a left sibling wherever its path
        // is a right child, so those are the ones that must be right.
        for level in 1..levels {
            let index = next_index >> level;
            let left = if index & 1 == 1 {
                tree_node(env, contract_curve::<C>(), &leaves, level, index ^ 1)
            } else {
                soroban_utils::zero_hash(env, contract_curve::<C>(), level)
                    .expect("a zero hash for every level")
            };
            let slot = level.checked_sub(1).expect("levels start at 1");
            state.filled_subtrees.set(slot, left);
        }
        // The root slot follows the counter, so the unchanged root moves with
        // it.
        let slot = (next_index >> 1)
            .checked_rem(u64::from(state.roots.len()))
            .expect("the root ring has slots");
        state
            .roots
            .set(u32::try_from(slot).expect("a ring slot fits u32"), root);
        state.next_index = next_index;
        storage.set(&MerkleDataKey::State, &state);
    });
}

/// The hash of the node at `level`, position `index`, of a tree holding
/// `leaves` followed by empty leaves.
fn tree_node(
    env: &Env,
    curve: contract_types::Curve,
    leaves: &[U256],
    level: u32,
    index: u64,
) -> U256 {
    let first = usize::try_from(index << level).unwrap_or(usize::MAX);
    if first >= leaves.len() {
        return soroban_utils::zero_hash(env, curve, level).expect("a zero hash for every level");
    }
    if level == 0 {
        return leaves[first].clone();
    }
    let below = level.checked_sub(1).expect("level is above the leaves");
    let left = index << 1;
    soroban_utils::poseidon2_compress(
        env,
        curve,
        tree_node(env, curve, leaves, below, left),
        tree_node(env, curve, leaves, below, left | 1),
    )
}

/// Returns the allowlist leaves a proof was made against: the frozen prefix of
/// `trees`, with the leaf of each of the first `inputs` public keys at its
/// tree's index.
///
/// # Panics
///
/// Panics if `trees` is empty, if `witness` holds fewer than `inputs` public
/// keys, or if a tree's index is outside the prefix.
pub fn membership_leaves<C: CircomCurve>(
    trees: &[MembershipTreeProof<C::Fr>],
    witness: &TransactionWitness<C::Fr>,
    inputs: usize,
) -> Vec<C::Fr> {
    let mut leaves = trees[0].leaves.clone();
    for (i, tree) in trees.iter().enumerate().take(inputs) {
        leaves[tree.index] = poseidon2_hash2::<C>(
            witness.public_keys[i],
            tree.blinding,
            Some(C::Fr::from(1u64)),
        );
    }
    leaves
}

/// Convert a non-negative `BigInt` into a Soroban `U256`
///
/// # Panics
///
/// Panics if the value needs more than 32 bytes.
pub fn bigint_to_u256(env: &Env, value: &BigInt) -> U256 {
    let bytes = value.to_bytes_be().1;
    let mut padded = [0u8; 32];
    let start = padded
        .len()
        .checked_sub(bytes.len())
        .expect("value exceeds 32 bytes");
    padded[start..].copy_from_slice(&bytes);
    U256::from_be_bytes(env, &Bytes::from_array(env, &padded))
}

/// Convert the uncompressed proof bytes into the Soroban proof type.
///
/// The SDK prover already writes Soroban point ordering: `x || y` for G1,
/// and `c1 || c0` per coordinate for G2.
pub fn wrap_groth16_proof(env: &Env, result: ProofResult) -> Groth16Proof {
    let (a, rest) = result.proof_uncompressed.split_at(result.curve.g1_bytes());
    let (b, c) = rest.split_at(result.curve.g2_bytes());

    Groth16Proof {
        a: Bytes::from_slice(env, a),
        b: Bytes::from_slice(env, b),
        c: Bytes::from_slice(env, c),
    }
}
