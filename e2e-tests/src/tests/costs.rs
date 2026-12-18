//! Resource costs of the contracts' entry points, measured in the test host.
//!
//! Each row of the table these tests print invokes one entry point against a
//! fresh deployment and records what the host metered for that invocation: the
//! ledger entries it touched, the entries it wrote, the bytes it wrote, the CPU
//! instructions and memory it consumed, and the rent it accrued on persistent
//! entries. The entry counts are exact for contract data, and every row pins
//! them, so a change to the storage layout shows up as a diff of the pinned
//! numbers.
//!
//! The entry count is the size of the footprint the host recorded: every
//! contract data and code key the call touched, present or absent, plus the
//! authorizer's nonce entry and the entry of the authorizing address itself.
//! A native test contract's code entry joins the footprint only when the call
//! extends that contract's lifetime. A live call reads the code of every
//! contract it invokes, so on a network those entries are in the footprint
//! either way.
//!
//! The `Entries` and `Disk entries` columns count different things and are
//! billed differently. Live Soroban state is held in memory, so reading it
//! lands in `Entries` and costs nothing: the host bills reads as
//! `fee_per_disk_read_entry * (disk read entries + write entries)`. `Entries`
//! still bounds the transaction, because the footprint limit the network
//! enforces is the sum of disk reads, memory reads and writes. So a change
//! that moves `Entries` changes what fits in a transaction, and a change that
//! moves `Disk entries` or `Writes` changes what it costs.
//!
//! Two cost terms are out of reach here. The contracts run as native test
//! contracts, so the contract's own arithmetic is not metered: the instruction
//! figures cover host work such as storage reads, XDR decoding, hashing, and
//! pairing checks. Transaction size, and with it the bandwidth and history
//! fees, is not modeled by the host at all.
//!
//! The ledger runs with mainnet's entry lifetimes: a fresh persistent entry
//! lives 120 days and the maximum lifetime is 180 days.
//!
//! The rows with the accepting verifier are on BN254; the real-proof rows run
//! on the curves `CURVES` selects.
//!
//! Print the table with:
//!
//! ```bash
//! cargo test -p e2e-tests costs -- --nocapture --test-threads=1
//! ```

use super::utils::{
    ASP_MEMBERSHIP_LEVELS, LEVELS, contract_curve, deploy_contracts, prove_transaction,
    sync_contract_state, test_env, wasm_hash,
};
use anyhow::Result;
use ark_bn254::Fr;
use ark_ff::{BigInteger, MontFp, PrimeField};
use asp_membership::{ASPMembership, ASPMembershipClient};
use asp_non_membership::{ASPNonMembership, ASPNonMembershipClient};
use circuits::test::utils::circom_tester::CircomCurve;
use contract_types::Groth16Proof;
use ed25519_dalek::{Signer, SigningKey};
use pool::{ExtData, PoolContract, PoolContractClient, hash_ext_data, policy};
use pool_core::merkle_with_history::MerkleDataKey;
use pool_gvk::{
    PoolGvkContract, PoolGvkContractClient,
    gvk::{self, EdwardsPoint, GvkCiphertext},
};
use public_key_registry::{
    Account, ENCRYPTION_KEY_LEN, KeyOwnershipProof, PublicKeyRegistry, PublicKeyRegistryClient,
    registration_digest, registration_message,
};
use soroban_env_host::{InvocationResources, fees::FeeConfiguration};
use soroban_sdk::{
    Address, Bytes, BytesN, Env, I256, IntoVal, U256, Val, Vec,
    address_payload::AddressPayload,
    testutils::{Address as _, Deployer as _, Ledger as _, storage::Persistent as _},
    token::StellarAssetClient,
};
use soroban_utils::{MAX_EXTENSION_LEDGERS, utils::AcceptingVerifier};

/// Mainnet's `min_persistent_ttl`, in ledgers (120 days).
const MIN_PERSISTENT_TTL: u32 = 2_073_600;

/// Mainnet's `max_entry_ttl`, in ledgers (180 days).
const MAX_ENTRY_TTL: u32 = 3_110_400;

/// Fee settings shared by testnet and mainnet, read on 2026-09-11.
const FEES: FeeConfiguration = FeeConfiguration {
    fee_per_instruction_increment: 7,
    fee_per_disk_read_entry: 1_563,
    fee_per_write_entry: 2_500,
    fee_per_disk_read_1kb: 447,
    fee_per_write_1kb: 875,
    fee_per_historical_1kb: 4_059,
    fee_per_contract_event_1kb: 5_000,
    fee_per_transaction_size_1kb: 406,
};

/// Rent per kilobyte and ledger, at the floor both networks charge while their
/// live state stays below target.
const FEE_PER_RENT_1KB: i64 = 1_000;

/// Rent rate denominators for persistent and temporary entries.
const PERSISTENT_RENT_DENOMINATOR: i64 = 1_215;
const TEMPORARY_RENT_DENOMINATOR: i64 = 2_430;

/// Pool tree depth the deployment scripts pass.
const POOL_LEVELS: u32 = 20;
const _: () = assert!(POOL_LEVELS as usize == LEVELS);

/// Membership tree depth the deployment scripts pass.
const MEMBERSHIP_LEVELS: u32 = 10;
const _: () = assert!(MEMBERSHIP_LEVELS as usize == ASP_MEMBERSHIP_LEVELS);

/// Token units minted to the sender and to the pool before a measured call.
const FUNDING: i128 = 1_000_000;

/// Deposit and withdrawal amount of the measured calls.
const AMOUNT: i32 = 100;

/// What the host metered for one invocation.
struct Row {
    path: &'static str,
    resources: InvocationResources,
}

impl Row {
    fn line(&self) -> String {
        let r = &self.resources;
        let fee = r.estimate_fees(
            &FEES,
            FEE_PER_RENT_1KB,
            PERSISTENT_RENT_DENOMINATOR,
            TEMPORARY_RENT_DENOMINATOR,
        );
        format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            self.path,
            r.memory_read_entries,
            r.disk_read_entries,
            r.write_entries,
            r.write_bytes,
            r.instructions,
            r.mem_bytes,
            r.persistent_entry_rent_bumps,
            r.persistent_rent_ledger_bytes,
            fee.persistent_entry_rent,
            fee.total,
        )
    }
}

const HEADER: &str = "| Path | Entries | Disk entries | Writes | Write bytes | Instructions | Memory | Rent bumps | Rent ledger-bytes | Rent fee | Host fee |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |";

/// Reads the resources of the last invocation on `env` into a row.
fn measure(env: &Env, path: &'static str) -> Row {
    Row {
        path,
        resources: env.cost_estimate().resources(),
    }
}

/// Creates a test environment whose ledger uses mainnet's entry lifetimes.
fn mainnet_env() -> Env {
    let env = test_env();
    env.ledger()
        .set_min_persistent_entry_ttl(MIN_PERSISTENT_TTL);
    env.ledger().set_max_entry_ttl(MAX_ENTRY_TTL);
    env.mock_all_auths();
    env
}

/// A proof with well-formed curve points that the accepting verifier waves
/// through.
fn placeholder_groth16_proof(env: &Env) -> Groth16Proof {
    let mut g1 = [0u8; 64];
    g1[31] = 1;
    g1[63] = 2;
    let mut g2 = [0u8; 128];
    g2[31] = 1;
    g2[63] = 1;
    g2[95] = 1;
    g2[127] = 1;
    Groth16Proof {
        a: Bytes::from_array(env, &g1),
        b: Bytes::from_array(env, &g2),
        c: Bytes::from_array(env, &g1),
    }
}

fn ext_data(env: &Env, recipient: &Address, ext_amount: i32) -> ExtData {
    ExtData {
        recipient: recipient.clone(),
        ext_amount: I256::from_i32(env, ext_amount),
        encrypted_output0: Bytes::new(env),
        encrypted_output1: Bytes::new(env),
    }
}

/// The nullifiers a measured `transact` spends, distinct per call.
fn nullifiers(env: &Env, seed: u32) -> Vec<U256> {
    soroban_sdk::vec![
        env,
        U256::from_u32(env, seed),
        U256::from_u32(env, seed.saturating_add(1)),
    ]
}

/// A pool wired to the accepting verifier, a Stellar asset token, and the two
/// association set providers, all with the deployment scripts' tree depths.
pub(super) struct PoolFixture {
    pub(super) env: Env,
    admin: Address,
    token: Address,
    verifier: Address,
    asp_membership: Address,
    asp_non_membership: Address,
    pub(super) pool: Address,
    pub(super) sender: Address,
}

impl PoolFixture {
    pub(super) fn new(policy_flags: u32) -> Self {
        let env = mainnet_env();
        let admin = Address::generate(&env);
        let sender = Address::generate(&env);
        let token = env
            .register_stellar_asset_contract_v2(Address::generate(&env))
            .address();
        // The pairing check this verifier skips is the one host cost a real
        // verifier adds; the real-proof row measures that separately.
        let verifier = env.register(AcceptingVerifier, (contract_types::Curve::Bn254,));
        let asp_membership = env.register(
            ASPMembership,
            (
                admin.clone(),
                contract_types::Curve::Bn254,
                MEMBERSHIP_LEVELS,
            ),
        );
        let asp_non_membership = env.register(
            ASPNonMembership,
            (admin.clone(), contract_types::Curve::Bn254),
        );
        let pool = env.register(
            PoolContract,
            Vec::<Val>::from_array(
                &env,
                [
                    admin.into_val(&env),
                    token.into_val(&env),
                    contract_types::Curve::Bn254.into_val(&env),
                    verifier.into_val(&env),
                    asp_membership.into_val(&env),
                    asp_non_membership.into_val(&env),
                    wasm_hash(&asp_membership).into_val(&env),
                    wasm_hash(&asp_non_membership).into_val(&env),
                    0i128.into_val(&env),
                    0i128.into_val(&env),
                    U256::from_u32(&env, 1_000_000).into_val(&env),
                    POOL_LEVELS.into_val(&env),
                    policy_flags.into_val(&env),
                    soroban_sdk::String::from_str(&env, "tests").into_val(&env),
                ],
            ),
        );
        let mint = StellarAssetClient::new(&env, &token);
        mint.mint(&sender, &FUNDING);
        mint.mint(&pool, &FUNDING);
        // The minted tokens stand for the deposits that made the notes a
        // withdrawal spends.
        env.as_contract(&pool, || {
            pool_core::totals::record(&env, FUNDING, 0).expect("the notes total takes the credit");
        });
        Self {
            env,
            admin,
            token,
            verifier,
            asp_membership,
            asp_non_membership,
            pool,
            sender,
        }
    }

    pub(super) fn client(&self) -> PoolContractClient<'_> {
        PoolContractClient::new(&self.env, &self.pool)
    }

    fn roots(&self) -> (U256, U256) {
        (
            ASPMembershipClient::new(&self.env, &self.asp_membership).get_root(),
            ASPNonMembershipClient::new(&self.env, &self.asp_non_membership).get_root(),
        )
    }

    pub(super) fn proof(&self, root: U256, seed: u32, ext_amount: i32) -> (pool::Proof, ExtData) {
        let ext = ext_data(&self.env, &self.sender, ext_amount);
        let (membership_root, non_membership_root) = self.roots();
        let proof = pool::Proof {
            proof: placeholder_groth16_proof(&self.env),
            root,
            input_nullifiers: nullifiers(&self.env, seed),
            output_commitment0: U256::from_u32(&self.env, seed.saturating_add(10)),
            output_commitment1: U256::from_u32(&self.env, seed.saturating_add(11)),
            public_amount: pool_core::amounts::calculate_public_amount(
                &self.env,
                contract_types::Curve::Bn254,
                I256::from_i32(&self.env, ext_amount),
            )
            .expect("amount within range"),
            ext_data_hash: self.env.as_contract(&self.pool, || {
                hash_ext_data(&self.env, contract_types::Curve::Bn254, &ext, &self.token)
            }),
            asp_membership_root: membership_root,
            asp_non_membership_root: non_membership_root,
        };
        (proof, ext)
    }

    /// Sends one transaction against the current root and returns the row.
    fn transact(&self, path: &'static str, seed: u32, ext_amount: i32) -> Row {
        let (proof, ext) = self.proof(self.client().get_root(), seed, ext_amount);
        self.client().transact(&proof, &ext, &self.sender);
        measure(&self.env, path)
    }
}

/// A GVK pool in view-only mode, wired like [`PoolFixture`].
fn gvk_transact_row() -> Row {
    let base = PoolFixture::new(policy::BLOCKLIST_BIT);
    let env = &base.env;
    let coord =
        |v: Fr| U256::from_be_bytes(env, &Bytes::from_slice(env, &v.into_bigint().to_bytes_be()));
    let view_key = EdwardsPoint {
        x: coord(MontFp!(
            "5299619240641551281634865583518297030282874472190772894086521144482721001553"
        )),
        y: coord(MontFp!(
            "16950150798460657717958625567821834550301663161624707787222815936182638968203"
        )),
    };
    let args: Vec<Val> = soroban_sdk::vec![
        env,
        base.admin.into_val(env),
        base.token.into_val(env),
        contract_types::Curve::Bn254.into_val(env),
        base.verifier.into_val(env),
        base.asp_membership.into_val(env),
        base.asp_non_membership.into_val(env),
        wasm_hash(&base.asp_membership).into_val(env),
        wasm_hash(&base.asp_non_membership).into_val(env),
        0i128.into_val(env),
        0i128.into_val(env),
        U256::from_u32(env, 1_000_000).into_val(env),
        POOL_LEVELS.into_val(env),
        policy::BLOCKLIST_BIT.into_val(env),
        soroban_sdk::String::from_str(env, "tests").into_val(env),
        view_key.into_val(env),
        gvk::VIEW_ONLY.into_val(env),
    ];
    let pool = env.register(PoolGvkContract, args);
    let client = PoolGvkContractClient::new(env, &pool);
    let ext = ext_data(env, &base.sender, 0);
    let (membership_root, non_membership_root) = base.roots();
    let ciphertext = |seed: u32| GvkCiphertext {
        r: EdwardsPoint {
            x: U256::from_u32(env, seed),
            y: U256::from_u32(env, seed.saturating_add(1)),
        },
        c1: U256::from_u32(env, seed.saturating_add(2)),
        c2: U256::from_u32(env, seed.saturating_add(3)),
        c3: U256::from_u32(env, seed.saturating_add(4)),
    };
    let proof = pool_gvk::Proof {
        proof: placeholder_groth16_proof(env),
        root: client.get_root(),
        input_nullifiers: nullifiers(env, 1),
        output_commitment0: U256::from_u32(env, 11),
        output_commitment1: U256::from_u32(env, 12),
        public_amount: U256::from_u32(env, 0),
        ext_data_hash: env.as_contract(&pool, || {
            hash_ext_data(env, contract_types::Curve::Bn254, &ext, &base.token)
        }),
        asp_membership_root: membership_root,
        asp_non_membership_root: non_membership_root,
        output_gvk_ciphertexts: soroban_sdk::vec![env, ciphertext(20), ciphertext(30)],
        input_gvk_ciphertexts: Vec::new(env),
    };
    client.transact(&proof, &ext, &base.sender);
    measure(env, "pool-gvk transact, transfer, view-only")
}

fn membership_insert_row() -> Row {
    let env = mainnet_env();
    let admin = Address::generate(&env);
    let id = env.register(
        ASPMembership,
        (admin, contract_types::Curve::Bn254, MEMBERSHIP_LEVELS),
    );
    ASPMembershipClient::new(&env, &id).insert_leaf(&U256::from_u32(&env, 7));
    measure(&env, "asp-membership insert_leaf, first leaf")
}

/// Inserts eight keys, then measures the ninth insert, one delete, and, with
/// the deleted key back, three keys inserted in one call.
fn non_membership_rows() -> [Row; 3] {
    let env = mainnet_env();
    let admin = Address::generate(&env);
    let id = env.register(ASPNonMembership, (admin, contract_types::Curve::Bn254));
    let client = ASPNonMembershipClient::new(&env, &id);
    for key in 1..=8u32 {
        client.insert_leaf(&U256::from_u32(&env, key), &U256::from_u32(&env, 1));
    }
    client.insert_leaf(&U256::from_u32(&env, 9), &U256::from_u32(&env, 1));
    let insert = measure(&env, "asp-non-membership insert_leaf, ninth key");
    client.delete_leaf(&U256::from_u32(&env, 3));
    let delete = measure(&env, "asp-non-membership delete_leaf, one of nine");
    client.insert_leaf(&U256::from_u32(&env, 3), &U256::from_u32(&env, 1));
    let entries = [10, 11, 12].map(|key| (U256::from_u32(&env, key), U256::from_u32(&env, 1)));
    client.insert_leaves(&Vec::from_array(&env, entries));
    let batch = measure(
        &env,
        "asp-non-membership insert_leaves, three keys into nine",
    );
    [insert, delete, batch]
}

fn registry_row() -> Row {
    let env = mainnet_env();
    let verifier = env.register(AcceptingVerifier, (contract_types::Curve::Bn254,));
    let id = env.register(
        PublicKeyRegistry,
        (
            contract_types::Curve::Bn254,
            soroban_sdk::String::from_str(&env, "tests"),
            verifier,
        ),
    );
    let owner_key = SigningKey::from_bytes(&[1u8; 32]);
    let owner_payload = AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(
        &env,
        &owner_key.verifying_key().to_bytes(),
    ));
    let account = Account {
        owner: owner_payload.to_address(&env),
        encryption_key: Bytes::from_slice(&env, &[2u8; ENCRYPTION_KEY_LEN as usize]),
        note_key: Bytes::from_array(&env, &[2u8; 32]),
    };
    let digest = registration_digest(&env, &registration_message(&env, &id, &account));
    let proof = KeyOwnershipProof {
        note_key_proof: placeholder_groth16_proof(&env),
        owner_signature: BytesN::from_array(&env, &owner_key.sign(&digest.to_array()).to_bytes()),
    };
    PublicKeyRegistryClient::new(&env, &id).register(&account, &proof);
    measure(&env, "public-key-registry register, first registration")
}

/// What every row must report.
///
/// A change to what a contract stores updates these in the same commit.
///
/// Entries and writes count the footprint; the write bytes and the rent fields
/// are what the entry and rent fees are charged on, so packing several small
/// entries into one large one shows up here rather than only in the counts.
struct Pinned {
    path: &'static str,
    entries: u32,
    writes: u32,
    write_bytes: u32,
    rent_bumps: u32,
    rent_ledger_bytes: i64,
}

/// Builds [`EXPECTED`] from a row per line.
///
/// Each row reads `path => entries, writes, write bytes, rent bumps, rent
/// ledger-bytes`, the order the table prints them in. The macro keeps the
/// table legible: a call per row is wrapped over six lines by rustfmt.
macro_rules! expected {
    ($($path:literal => $entries:literal, $writes:literal, $write_bytes:literal,
       $rent_bumps:literal, $rent_ledger_bytes:literal;)*) => {
        &[$(Pinned {
            path: $path,
            entries: $entries,
            writes: $writes,
            write_bytes: $write_bytes,
            rent_bumps: $rent_bumps,
            rent_ledger_bytes: $rent_ledger_bytes,
        }),*]
    };
}

const EXPECTED: &[Pinned] = expected! {
    "pool transact, deposit, blocklist, fresh tree" => 14, 7, 6088, 3, 787_967_620;
    "pool transact, transfer, blocklist, fresh tree" => 11, 5, 5640, 3, 787_967_620;
    "pool transact, withdrawal, blocklist, fresh tree" => 14, 7, 6088, 3, 787_967_620;
    "pool transact, transfer, root one transaction old" => 11, 5, 5640, 2, 530_841_344;
    "pool transact, transfer, allowlist and blocklist, fresh tree" => 14, 5, 5640, 3, 787_967_620;
    "pool transact, transfer, membership root one insert old" => 14, 5, 5640, 3, 787_967_620;
    "pool get_root" => 2, 0, 0, 0, 0;
    "pool-gvk transact, transfer, view-only" => 11, 5, 5816, 3, 787_967_620;
    "asp-membership insert_leaf, first leaf" => 6, 4, 4192, 0, 0;
    "asp-non-membership insert_leaf, ninth key" => 13, 10, 1332, 5, 2_148_248_564;
    "asp-non-membership delete_leaf, one of nine" => 11, 8, 696, 2, 829_439_600;
    "asp-non-membership insert_leaves, three keys into nine" => 28, 23, 2804, 12, 5_200_586_292;
    "public-key-registry register, first registration" => 6, 3, 684, 2, 680_140_472;
};

/// Rows that read entries from disk, and how many. An account authorizer's
/// entry is a classic entry.
const DISK_READS: &[(&str, u32)] = &[("public-key-registry register, first registration", 1)];

/// Checks every measured row against [`EXPECTED`], in both directions.
///
/// Counting the rows is not enough on its own: a duplicated row paired with a
/// dropped one keeps the totals equal while leaving an entry point unmeasured.
/// So each pinned path must be measured exactly once, each measured path must
/// be pinned, and [`EXPECTED`] must name each path only once.
fn assert_pinned(rows: &[Row]) {
    let mut mismatches = std::vec::Vec::new();

    // A path pinned twice would let one row satisfy both entries.
    for (i, pinned) in EXPECTED.iter().enumerate() {
        if EXPECTED[..i].iter().any(|seen| seen.path == pinned.path) {
            mismatches.push(format!("{}: pinned twice", pinned.path));
        }
    }

    for pinned in EXPECTED {
        let path = pinned.path;
        let measured = rows
            .iter()
            .filter(|row| row.path == path)
            .collect::<std::vec::Vec<_>>();
        match measured.as_slice() {
            [] => mismatches.push(format!("{path}: not measured")),
            [row] => {
                let r = &row.resources;
                let got = (
                    r.memory_read_entries,
                    r.write_entries,
                    r.write_bytes,
                    r.persistent_entry_rent_bumps,
                    r.persistent_rent_ledger_bytes,
                );
                let want = (
                    pinned.entries,
                    pinned.writes,
                    pinned.write_bytes,
                    pinned.rent_bumps,
                    pinned.rent_ledger_bytes,
                );
                if got != want {
                    mismatches.push(format!(
                        "{path}: pinned {want:?}, measured {got:?} \
                         (entries, writes, write bytes, rent bumps, rent ledger-bytes)"
                    ));
                }
            }
            many => mismatches.push(format!("{path}: measured {} times", many.len())),
        }
    }

    for row in rows {
        if !EXPECTED.iter().any(|pinned| pinned.path == row.path) {
            mismatches.push(format!("{}: no pinned expectation", row.path));
        }
    }

    // The harness runs against live entries, so only the rows in `DISK_READS`
    // reach disk. A disk read is what the fee model bills, so it must not
    // appear unnoticed.
    for row in rows {
        let expected = DISK_READS
            .iter()
            .find(|(path, _)| *path == row.path)
            .map_or(0, |(_, reads)| *reads);
        if row.resources.disk_read_entries != expected {
            mismatches.push(format!(
                "{}: {} disk read entries, expected {expected}",
                row.path, row.resources.disk_read_entries
            ));
        }
    }

    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// Asserts that two rows touched the same number of entries and wrote the
/// same number of entries and bytes.
///
/// A transaction declares its footprint at simulation, so a call whose
/// footprint depended on the tree's state would fail once another call
/// landed first. The row against a root one transaction old is that call.
fn assert_same_footprint(rows: &[Row], left: &str, right: &str) {
    let footprint = |path: &str| {
        let r = &rows
            .iter()
            .find(|row| row.path == path)
            .unwrap_or_else(|| panic!("{path}: row not measured"))
            .resources;
        (r.memory_read_entries, r.write_entries, r.write_bytes)
    };
    assert_eq!(footprint(left), footprint(right), "{left} vs {right}");
}

fn print_table(rows: &[Row]) {
    println!("{HEADER}");
    for row in rows {
        println!("{}", row.line());
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn every_entry_point_reports_its_pinned_entry_counts() {
    let mut rows = std::vec::Vec::new();

    let deposit = PoolFixture::new(policy::BLOCKLIST_BIT);
    rows.push(deposit.transact("pool transact, deposit, blocklist, fresh tree", 1, AMOUNT));

    let transfer = PoolFixture::new(policy::BLOCKLIST_BIT);
    let transfer_row = "pool transact, transfer, blocklist, fresh tree";
    rows.push(transfer.transact(transfer_row, 1, 0));

    let withdrawal = PoolFixture::new(policy::BLOCKLIST_BIT);
    rows.push(withdrawal.transact(
        "pool transact, withdrawal, blocklist, fresh tree",
        1,
        -AMOUNT,
    ));

    let stale = PoolFixture::new(policy::BLOCKLIST_BIT);
    let stale_row = "pool transact, transfer, root one transaction old";
    let old_root = stale.client().get_root();
    stale.transact("unmeasured", 1, 0);
    let (proof, ext) = stale.proof(old_root, 3, 0);
    stale.client().transact(&proof, &ext, &stale.sender);
    rows.push(measure(&stale.env, stale_row));

    let both = PoolFixture::new(policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT);
    let both_row = "pool transact, transfer, allowlist and blocklist, fresh tree";
    rows.push(both.transact(both_row, 1, 0));

    let stale_member = PoolFixture::new(policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT);
    let stale_member_row = "pool transact, transfer, membership root one insert old";
    let (old_membership_root, _) = stale_member.roots();
    ASPMembershipClient::new(&stale_member.env, &stale_member.asp_membership)
        .insert_leaf(&U256::from_u32(&stale_member.env, 7));
    let (mut proof, ext) = stale_member.proof(stale_member.client().get_root(), 1, 0);
    proof.asp_membership_root = old_membership_root;
    stale_member
        .client()
        .transact(&proof, &ext, &stale_member.sender);
    rows.push(measure(&stale_member.env, stale_member_row));

    let read = PoolFixture::new(policy::BLOCKLIST_BIT);
    read.client().get_root();
    rows.push(measure(&read.env, "pool get_root"));

    rows.push(gvk_transact_row());
    rows.push(membership_insert_row());
    rows.extend(non_membership_rows());
    rows.push(registry_row());

    print_table(&rows);
    assert_pinned(&rows);
    assert_same_footprint(&rows, transfer_row, stale_row);
    assert_same_footprint(&rows, both_row, stale_member_row);
}

/// Ledgers the renewal test lets pass before its `transact`: 100 days, enough
/// for mainnet's 120-day entries to fall below the 30-day target.
const IDLE_LEDGERS: u32 = 1_728_000;

/// After an idle stretch, a `transact` renews the entries it reads by a day
/// each.
#[test]
#[cfg_attr(miri, ignore)]
fn a_transact_renews_its_entries_by_a_day() {
    let fixture = PoolFixture::new(policy::ALLOWLIST_BIT | policy::BLOCKLIST_BIT);
    let env = &fixture.env;
    env.ledger()
        .set_sequence_number(env.ledger().sequence().saturating_add(IDLE_LEDGERS));
    let ttls = || {
        let instance = |id: &Address| env.deployer().get_contract_instance_ttl(id);
        let code = |id: &Address| env.deployer().get_contract_code_ttl(id);
        [
            instance(&fixture.pool),
            code(&fixture.pool),
            env.as_contract(&fixture.pool, || {
                env.storage().persistent().get_ttl(&MerkleDataKey::State)
            }),
            code(&fixture.verifier),
            instance(&fixture.verifier),
            instance(&fixture.asp_membership),
            instance(&fixture.asp_non_membership),
        ]
    };
    // Building the proof reads the blocklist's root, which renews it too.
    let (proof, ext) = fixture.proof(fixture.client().get_root(), 1, 0);
    let before = ttls();

    fixture.client().transact(&proof, &ext, &fixture.sender);

    assert_eq!(
        ttls(),
        before.map(|ttl| ttl.saturating_add(MAX_EXTENSION_LEDGERS))
    );
}

/// Entries and writes of a transfer whose proof the real verifier checks.
const EXPECTED_REAL_PROOF: (u32, u32) = (14, 5);

/// The same transfer with a real Groth16 proof and the compiled verifier, so
/// the instruction column shows what the pairing check adds.
///
/// The fixture uses the allowlist-and-blocklist policy and a placeholder token
/// whose transfers touch no balance entries.
fn a_real_proof_transfer_reports_its_pinned_entry_counts<C: CircomCurve>() -> Result<()> {
    let env = mainnet_env();
    let contracts = deploy_contracts::<C>(&env);
    let mut proven = prove_transaction(&env, &contracts, [0, 13], [13, 0], 0, 0)?;
    let roots = sync_contract_state(
        &env,
        &contracts,
        &proven.case,
        &mut proven.leaves,
        &proven.membership_trees,
        &proven.witness,
    );
    let ext = proven.ext_data.clone();
    let proof = proven.into_proof(&env, &roots);
    PoolContractClient::new(&env, &contracts.pool).transact(&proof, &ext, &Address::generate(&env));

    let row = measure(
        &env,
        "pool transact, transfer, allowlist and blocklist, real proof, 64-leaf tree",
    );
    print_table(std::slice::from_ref(&row));
    assert_eq!(
        (
            row.resources.memory_read_entries,
            row.resources.write_entries
        ),
        EXPECTED_REAL_PROOF,
        "{}",
        row.path
    );
    Ok(())
}

/// A withdrawal's public amount must carry the same field encoding on both
/// sides of the proof.
///
/// The e2e helper wraps a negative `ext_amount` through the scalar field,
/// `FIELD_SIZE - |ext_amount|`, and the contract reaches the same value by
/// subtracting from the modulus. Nothing else covers a negative amount through
/// `prove_transaction`: the withdrawal row above builds its proof from the
/// contract helper directly, so the two encodings could drift apart unnoticed.
fn a_withdrawal_encodes_the_public_amount_the_contract_computes<C: CircomCurve>() -> Result<()> {
    // The amounts balance: 13 + (-10) = 3.
    const WITHDRAWAL: i32 = -10;

    let env = mainnet_env();
    let contracts = deploy_contracts::<C>(&env);
    let mut proven = prove_transaction(&env, &contracts, [13, 0], [3, 0], WITHDRAWAL, 0)?;
    let roots = sync_contract_state(
        &env,
        &contracts,
        &proven.case,
        &mut proven.leaves,
        &proven.membership_trees,
        &proven.witness,
    );
    let proof = proven.into_proof(&env, &roots);

    assert_eq!(
        proof.public_amount,
        pool_core::amounts::calculate_public_amount(
            &env,
            contract_curve::<C>(),
            I256::from_i32(&env, WITHDRAWAL)
        )
        .expect("amount within range"),
        "the proof and the contract must agree on a withdrawal's public amount"
    );
    Ok(())
}

zk_primitives::for_each_selected_curve!(
    #[cfg_attr(miri, ignore)]
    a_real_proof_transfer_reports_its_pinned_entry_counts,
    a_withdrawal_encodes_the_public_amount_the_contract_computes,
);
