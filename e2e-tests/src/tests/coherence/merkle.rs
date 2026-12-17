//! Circuits merkle helpers must stay bit-identical to the SDK prover copy.
//! Dense helpers are compared over a full depth-10 tree, padded ones over a
//! depth-20 prefix.

use ark_ff::{BigInteger, PrimeField};
use circuits::{
    core::merkle as circuits_merkle,
    test::utils::{circom_tester::CircomCurve, general::poseidon2_hash3},
};
use soroban_sdk::Env;
use soroban_utils::{ZERO_HASH_LEVELS, zero_hash};
use stellar_private_payments::{types::Field, zk::merkle as prover_merkle};

use super::super::utils::{contract_curve, u256_to_scalar};

fn scalar_to_field<F: PrimeField>(s: F) -> Field {
    let bytes = s.into_bigint().to_bytes_be();
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&bytes);
    Field::try_from_be_bytes(buf).expect("valid field element")
}

fn merkle_helpers_match_prover<C: CircomCurve>() {
    let leaves: Vec<C::Fr> = (0..1024).map(C::Fr::from).collect();

    assert_eq!(
        circuits_merkle::merkle_root::<C>(leaves.clone()),
        prover_merkle::merkle_root::<C>(leaves.clone()),
        "merkle_root diverged between circuits copy and prover over a full depth-10 tree"
    );

    // Proof generation across representative leaf indices of the full tree
    let test_indices = [0, 1, 7, 511, 512, 1023];
    for idx in test_indices {
        let (c_path, c_indices, c_levels) = circuits_merkle::merkle_proof::<C>(&leaves, idx);
        let (p_path, p_indices, p_levels) = prover_merkle::merkle_proof_internal::<C>(&leaves, idx);
        assert_eq!(c_levels, 10, "expected a full depth-10 tree at idx={idx}");
        assert_eq!(c_levels, p_levels, "levels diverged at idx={idx}");
        assert_eq!(c_indices, p_indices, "path indices diverged at idx={idx}");
        assert_eq!(c_path, p_path, "path elements diverged at idx={idx}");
    }

    let a = C::Fr::from(11u64);
    let b = C::Fr::from(22u64);
    assert_eq!(
        circuits_merkle::poseidon2_compression::<C>(a, b),
        prover_merkle::poseidon2_compression::<C>(a, b),
        "poseidon2_compression diverged"
    );
}

fn prefix_tree_matches_prover<C: CircomCurve>() {
    const DEPTH: usize = 20;

    let leaves: Vec<C::Fr> = (1..=37).map(C::Fr::from).collect();
    let fields: Vec<Field> = leaves.iter().copied().map(scalar_to_field).collect();

    let tree = circuits_merkle::PrefixTree::<C>::new(&leaves, DEPTH);
    let prover = prover_merkle::MerklePrefixTree::new(
        C::ID,
        u32::try_from(DEPTH).expect("depth fits in u32"),
        &fields,
    )
    .expect("prover prefix tree")
    .into_built();

    assert_eq!(
        scalar_to_field(tree.root()),
        prover.root().expect("prover root"),
        "prefix root diverged between circuits copy and prover at depth {DEPTH}"
    );

    for idx in [0usize, 1, 2, 17, 36] {
        let (path, indices) = tree.proof(idx);
        let expected = prover
            .proof(u32::try_from(idx).expect("index fits in u32"))
            .expect("prover proof");

        assert_eq!(
            path.into_iter().map(scalar_to_field).collect::<Vec<_>>(),
            expected.path_elements(),
            "path elements diverged at idx={idx}"
        );
        assert_eq!(
            scalar_to_field(C::Fr::from(indices)),
            expected.path_indices(),
            "path indices diverged at idx={idx}"
        );
    }
}

/// The root a freshly deployed pool reports.
fn empty_prefix_tree_matches_prover<C: CircomCurve>() {
    const DEPTH: usize = 20;

    let tree = circuits_merkle::PrefixTree::<C>::new(&[], DEPTH);
    let prover = prover_merkle::MerklePrefixTree::new(
        C::ID,
        u32::try_from(DEPTH).expect("depth fits in u32"),
        &[],
    )
    .expect("prover prefix tree")
    .into_built();

    assert_eq!(
        scalar_to_field(tree.root()),
        prover.root().expect("prover root"),
        "empty-tree root diverged at depth {DEPTH}"
    );
}

/// The zero hashes the contracts compile in must match the circuits'.
///
/// `soroban-utils` carries the table as constants and checks it only against
/// itself: each entry is derived from its neighbour, so a table regenerated
/// from the wrong seed satisfies every one of those checks. `circuits` derives
/// the leaf itself in `zero_leaf`, with nothing tying the two crates together.
/// Both are anchored here against the Poseidon2 implementation the circuits
/// use, which is a separate implementation from the host function the
/// contracts call.
fn contract_zero_hashes_match_circuits<C: CircomCurve>() {
    let env = Env::default();

    // poseidon2("XLM"): the t=4 permutation over the three ASCII bytes with a
    // zero domain separator.
    let xlm = poseidon2_hash3::<C>(
        C::Fr::from(u64::from(b'X')),
        C::Fr::from(u64::from(b'L')),
        C::Fr::from(u64::from(b'M')),
        None,
    );
    assert_eq!(
        circuits_merkle::zero_leaf::<C>(),
        xlm,
        "the circuits' zero leaf is not poseidon2(\"XLM\")"
    );

    let mut expected = xlm;
    for level in 0..ZERO_HASH_LEVELS {
        let stored =
            zero_hash(&env, contract_curve::<C>(), level).expect("zero hash within the table");
        assert_eq!(
            u256_to_scalar::<C::Fr>(&stored),
            expected,
            "contract zero hash diverged from the circuits at level {level}"
        );
        expected = circuits_merkle::poseidon2_compression::<C>(expected, expected);
    }
}

zk_primitives::for_each_curve!(
    merkle_helpers_match_prover,
    prefix_tree_matches_prover,
    empty_prefix_tree_matches_prover,
    contract_zero_hashes_match_circuits,
);
