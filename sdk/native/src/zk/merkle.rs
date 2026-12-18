//! Merkle tree utilities for proof generation
//!
//! Provides merkle tree operations matching the Circom circuit implementations.
//!
//! `circuits` crate keeps a duplicated copy of this logic
//! (`circuits/src/core/merkle.rs`), so we can avoid inter-dependency.
//! Bit-identical synchronization is enforced by
//! `e2e-tests/src/tests/coherence/merkle.rs`, over both a full tree and the
//! padded prefix the pool actually holds.

use core::ops::Add;

use crate::{
    types::{Curve, Field},
    zk::{
        crypto,
        serialization::{field_to_scalar, scalar_to_field},
    },
};
use anyhow::{Result, anyhow};
use zk_primitives::{ProvingCurve, with_curve};

/// Poseidon2 compression for merkle tree nodes.
///
/// Computes `P(left, right)[0] + left` where P is the Poseidon2 permutation.
#[inline]
pub fn poseidon2_compression<C: ProvingCurve>(left: C::Fr, right: C::Fr) -> C::Fr {
    let perm = C::poseidon2_t2(&[left, right]);
    perm[0].add(left)
}

/// Build a Merkle root from a full power-of-two leaf list.
pub fn merkle_root<C: ProvingCurve>(mut leaves: Vec<C::Fr>) -> C::Fr {
    assert!(!leaves.is_empty(), "leaves cannot be empty");
    assert!(
        leaves.len().is_power_of_two(),
        "leaves length must be a power of 2"
    );
    while leaves.len() > 1 {
        let mut next = Vec::with_capacity(leaves.len() / 2);
        for pair in leaves.as_chunks::<2>().0 {
            next.push(poseidon2_compression::<C>(pair[0], pair[1]));
        }
        leaves = next;
    }
    leaves[0]
}

/// Merkle proof: sibling path, path-index bits, and tree depth.
pub fn merkle_proof_internal<C: ProvingCurve>(
    leaves: &[C::Fr],
    mut index: usize,
) -> (Vec<C::Fr>, u64, usize) {
    assert!(!leaves.is_empty() && leaves.len().is_power_of_two());
    let mut level_nodes = leaves.to_vec();
    let levels = level_nodes.len().ilog2() as usize;

    let mut path_elems = Vec::with_capacity(levels);
    let mut path_indices_bits_lsb = Vec::with_capacity(levels);

    for _level in 0..levels {
        let sib_index = if index.is_multiple_of(2) {
            index.checked_add(1).expect("sibling index overflow")
        } else {
            index.checked_sub(1).expect("sibling index underflow")
        };

        path_elems.push(level_nodes[sib_index]);
        path_indices_bits_lsb.push((index & 1) as u64);

        let mut next = Vec::with_capacity(leaves.len() / 2);
        for pair in level_nodes.as_chunks::<2>().0 {
            next.push(poseidon2_compression::<C>(pair[0], pair[1]));
        }
        level_nodes = next;
        index /= 2;
    }

    let mut path_indices: u64 = 0;
    for (i, b) in path_indices_bits_lsb.iter().copied().enumerate() {
        path_indices |= b << i;
    }

    (path_elems, path_indices, levels)
}

/// Merkle proof data
pub struct MerkleProof {
    /// Path elements
    pub path_elements: Vec<Field>,
    /// Path indices as a single scalar
    pub path_indices: Field,
    /// Computed root
    pub root: Field,
    /// Number of levels
    pub levels: usize,
}

impl MerkleProof {
    /// Get path elements, one field element per level.
    pub fn path_elements(&self) -> Vec<Field> {
        self.path_elements.clone()
    }

    /// Get path indices packed into a field element.
    pub fn path_indices(&self) -> Field {
        self.path_indices
    }

    /// Get computed root as a field element.
    pub fn root(&self) -> Field {
        self.root
    }

    /// Get number of levels
    pub fn levels(&self) -> usize {
        self.levels
    }
}

/// Memory-efficient Merkle helper for an append-only prefix of leaves.
///
/// Does **not** allocate the full `2^depth` leaf
/// array. It treats all missing leaves as the contract's `zero_leaf` value and
/// computes:
/// - the full-depth Merkle root, and
/// - Merkle proofs for any existing leaf index `< leaves.len()`.
pub struct MerklePrefixTree {
    inner: Box<dyn PrefixTreeOps>,
}

/// Built/cached prefix Merkle tree for efficiently computing multiple proofs.
///
/// Stores the computed node values for each level, but only for the provided
/// prefix width (missing nodes are still treated as `empty[level]`).
pub struct MerklePrefixTreeBuilt {
    inner: Box<dyn BuiltPrefixTreeOps>,
}

impl Clone for MerklePrefixTreeBuilt {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone_box(),
        }
    }
}

impl MerklePrefixTree {
    /// Construct a prefix Merkle tree over `curve`'s scalar field of the given
    /// `depth` from `leaves`.
    ///
    /// - `depth` is the full Merkle depth used by the contract/circuit.
    /// - `leaves` must be ordered by `leaf_index` with no gaps: index
    ///   `0..leaves.len()-1`.
    ///
    /// Missing leaves (i.e., indices `>= leaves.len()`) are treated as the
    /// contract's `zero_leaf` value, and the computed root/proofs match the
    /// circuit's Poseidon2 merkle implementation.
    pub fn new(curve: Curve, depth: u32, leaves: &[Field]) -> Result<Self> {
        let inner: Box<dyn PrefixTreeOps> =
            with_curve!(curve, C => Box::new(PrefixTree::<C>::new(depth, leaves)?));
        Ok(Self { inner })
    }

    /// Return the number of provided leaves in this prefix.
    pub fn leaf_count(&self) -> usize {
        self.inner.leaf_count()
    }

    /// Build and cache all internal levels for this prefix tree.
    ///
    /// This is intended for per-operation use: build once, then compute a root
    /// and multiple membership proofs without re-hashing the entire prefix for
    /// each proof.
    pub fn build(&self) -> MerklePrefixTreeBuilt {
        MerklePrefixTreeBuilt {
            inner: self.inner.build(),
        }
    }

    /// Consume this tree and build the cached variant without cloning leaves.
    pub fn into_built(self) -> MerklePrefixTreeBuilt {
        MerklePrefixTreeBuilt {
            inner: self.inner.into_built(),
        }
    }

    /// Compute the full-depth Merkle root for this prefix.
    ///
    /// This hashes up to `depth` levels, using `zero_leaf`-derived empty
    /// subtree nodes for all missing leaves.
    pub fn root(&self) -> Result<Field> {
        Ok(self.inner.root())
    }
}

impl MerklePrefixTreeBuilt {
    /// Return the number of provided leaves in this prefix.
    pub fn leaf_count(&self) -> usize {
        self.inner.leaf_count()
    }

    /// Compute the full-depth Merkle root for this built prefix.
    pub fn root(&self) -> Result<Field> {
        Ok(self.inner.root())
    }

    /// Append `leaves` after the current prefix, re-hashing only the nodes
    /// they change.
    ///
    /// The result is identical to rebuilding the tree from the old prefix
    /// followed by `leaves`, but costs about `leaves.len() + depth` hashes
    /// instead of one hash per node of the whole prefix. Fails without
    /// changing the tree if the new prefix would not fit in `2^depth` leaves.
    pub fn append(&mut self, leaves: &[Field]) -> Result<()> {
        self.inner.append(leaves)
    }

    /// Compute a Merkle proof for `index` for the provided prefix.
    ///
    /// `index` must be `< leaf_count()`.
    pub fn proof(&self, index: u32) -> Result<MerkleProof> {
        self.inner.proof(index)
    }
}

/// [`PrefixTree`] with its curve erased.
trait PrefixTreeOps: Send + Sync {
    fn leaf_count(&self) -> usize;
    fn root(&self) -> Field;
    fn build(&self) -> Box<dyn BuiltPrefixTreeOps>;
    fn into_built(self: Box<Self>) -> Box<dyn BuiltPrefixTreeOps>;
}

/// [`BuiltPrefixTree`] with its curve erased.
trait BuiltPrefixTreeOps: Send + Sync {
    fn leaf_count(&self) -> usize;
    fn root(&self) -> Field;
    fn append(&mut self, leaves: &[Field]) -> Result<()>;
    fn proof(&self, index: u32) -> Result<MerkleProof>;
    fn clone_box(&self) -> Box<dyn BuiltPrefixTreeOps>;
}

struct PrefixTree<C: ProvingCurve> {
    depth: usize,
    leaves: Vec<C::Fr>,
    /// `empty[level]` is the node value of a completely-empty subtree at
    /// `level`, where level 0 is the leaf level and level `depth` is the
    /// root.
    empty: Vec<C::Fr>,
}

#[derive(Clone)]
struct BuiltPrefixTree<C: ProvingCurve> {
    depth: usize,
    /// See [`PrefixTree::empty`].
    empty: Vec<C::Fr>,
    /// `levels[level]` contains the computed nodes for that level for the
    /// provided prefix. `levels[0]` are the leaves; `levels[depth][0]` is the
    /// root (after padding with `empty` as needed).
    levels: Vec<Vec<C::Fr>>,
}

impl<C: ProvingCurve> PrefixTree<C> {
    fn new(depth: u32, leaves: &[Field]) -> Result<Self> {
        let depth = usize::try_from(depth).map_err(|_| anyhow!("tree depth too large"))?;
        if depth == 0 || depth > 32 {
            return Err(anyhow!("Depth must be between 1 and 32"));
        }

        // Build the empty-subtree chain using the same zero leaf as the
        // contract.
        let zero = crypto::zero_leaf_internal::<C>();

        let empty_cap = depth
            .checked_add(1)
            .ok_or_else(|| anyhow!("depth overflow"))?;
        let mut empty = Vec::with_capacity(empty_cap);
        empty.push(zero);
        for i in 0..depth {
            empty.push(poseidon2_compression::<C>(empty[i], empty[i]));
        }

        Ok(Self {
            depth,
            leaves: leaves.iter().map(field_to_scalar).collect::<Result<_>>()?,
            empty,
        })
    }

    fn build_from_parts(depth: usize, leaves: Vec<C::Fr>, empty: Vec<C::Fr>) -> BuiltPrefixTree<C> {
        let levels_cap = depth.checked_add(1).expect("depth overflow");
        let mut levels = Vec::with_capacity(levels_cap);
        levels.push(leaves);

        // An empty prefix keeps every level empty rather than padding it with
        // `empty[level]`, so `leaf_count()` stays 0. `root()` and `proof()`
        // already fall back to `empty` for missing nodes.
        for level in 0..depth {
            let level_len = levels[level].len();
            let next_len = level_len.div_ceil(2);
            let mut next = Vec::with_capacity(next_len);
            for i in 0..next_len {
                let left_idx = i.checked_mul(2).expect("index overflow");
                let right_idx = left_idx.checked_add(1).expect("index overflow");
                let left = levels[level].get(left_idx).copied().unwrap_or(empty[level]);
                let right = levels[level]
                    .get(right_idx)
                    .copied()
                    .unwrap_or(empty[level]);
                next.push(poseidon2_compression::<C>(left, right));
            }
            levels.push(next);
        }

        BuiltPrefixTree {
            depth,
            empty,
            levels,
        }
    }
}

impl<C: ProvingCurve> PrefixTreeOps for PrefixTree<C> {
    fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    fn root(&self) -> Field {
        let mut nodes = self.leaves.clone();

        for level in 0..self.depth {
            if nodes.is_empty() {
                nodes.push(self.empty[level]);
            }

            let nodes_len = nodes.len();
            let next_len = nodes_len.div_ceil(2);
            let mut next = Vec::with_capacity(next_len);
            for i in 0..next_len {
                let left_idx = i.checked_mul(2).expect("index overflow");
                let right_idx = left_idx.checked_add(1).expect("index overflow");
                let left = nodes.get(left_idx).copied().unwrap_or(self.empty[level]);
                let right = nodes.get(right_idx).copied().unwrap_or(self.empty[level]);
                next.push(poseidon2_compression::<C>(left, right));
            }
            nodes = next;
        }

        scalar_to_field(&nodes.first().copied().unwrap_or(self.empty[self.depth]))
    }

    fn build(&self) -> Box<dyn BuiltPrefixTreeOps> {
        Box::new(Self::build_from_parts(
            self.depth,
            self.leaves.clone(),
            self.empty.clone(),
        ))
    }

    fn into_built(self: Box<Self>) -> Box<dyn BuiltPrefixTreeOps> {
        let Self {
            depth,
            leaves,
            empty,
        } = *self;
        Box::new(Self::build_from_parts(depth, leaves, empty))
    }
}

impl<C: ProvingCurve> BuiltPrefixTreeOps for BuiltPrefixTree<C> {
    fn leaf_count(&self) -> usize {
        self.levels.first().map(|v| v.len()).unwrap_or(0)
    }

    fn root(&self) -> Field {
        let root = self
            .levels
            .get(self.depth)
            .and_then(|v| v.first())
            .copied()
            .unwrap_or(self.empty[self.depth]);
        scalar_to_field(&root)
    }

    fn append(&mut self, leaves: &[Field]) -> Result<()> {
        if leaves.is_empty() {
            return Ok(());
        }

        let start = self.leaf_count();
        let end = start
            .checked_add(leaves.len())
            .ok_or_else(|| anyhow!("leaf count overflow"))?;
        // `depth <= 32`, so the capacity fits in a u64 even on wasm32.
        let capacity = u32::try_from(self.depth)
            .ok()
            .and_then(|d| 1u64.checked_shl(d))
            .ok_or_else(|| anyhow!("tree depth too large"))?;
        let end_u64 = u64::try_from(end).map_err(|_| anyhow!("leaf count overflow"))?;
        if end_u64 > capacity {
            return Err(anyhow!(
                "tree is full: {} leaves + {} new > capacity {}",
                start,
                leaves.len(),
                capacity
            ));
        }

        let leaves = leaves
            .iter()
            .map(field_to_scalar::<C::Fr>)
            .collect::<Result<Vec<_>>>()?;
        self.levels[0].extend(leaves);

        // `[lo, hi)` is the range of nodes at `level` that changed. Their
        // parents are the only nodes one level up that need re-hashing.
        let mut lo = start;
        let mut hi = end;
        for level in 0..self.depth {
            let parent_lo = lo / 2;
            let parent_hi = hi.div_ceil(2);
            let (below, above) = self
                .levels
                .split_at_mut(level.checked_add(1).expect("level overflow"));
            let (children, parents) = (&below[level], &mut above[0]);

            for p in parent_lo..parent_hi {
                let left_idx = p.checked_mul(2).expect("index overflow");
                let right_idx = left_idx.checked_add(1).expect("index overflow");
                let left = children[left_idx];
                let right = children
                    .get(right_idx)
                    .copied()
                    .unwrap_or(self.empty[level]);
                let node = poseidon2_compression::<C>(left, right);
                match parents.get_mut(p) {
                    Some(slot) => *slot = node,
                    None => parents.push(node),
                }
            }

            lo = parent_lo;
            hi = parent_hi;
        }

        Ok(())
    }

    fn proof(&self, index: u32) -> Result<MerkleProof> {
        let idx_usize = usize::try_from(index).map_err(|_| anyhow!("index too large"))?;
        if idx_usize >= self.leaf_count() {
            return Err(anyhow!(
                "leaf index out of range: index={}, leaves={}",
                idx_usize,
                self.leaf_count()
            ));
        }

        let mut path_elements: Vec<Field> = Vec::with_capacity(self.depth);
        let mut path_indices_bits: u64 = 0;
        let mut current_index = idx_usize;

        for level in 0..self.depth {
            let sib_index = current_index ^ 1;
            let sib = self.levels[level]
                .get(sib_index)
                .copied()
                .unwrap_or(self.empty[level]);

            path_elements.push(scalar_to_field(&sib));

            if !current_index.is_multiple_of(2) {
                path_indices_bits |= 1u64 << level;
            }
            current_index /= 2;
        }

        let mut path_indices_le = [0u8; 32];
        path_indices_le[..8].copy_from_slice(&path_indices_bits.to_le_bytes());
        let path_indices = Field::try_from_le_bytes(path_indices_le)?;

        Ok(MerkleProof {
            path_elements,
            path_indices,
            root: self.root(),
            levels: self.depth,
        })
    }

    fn clone_box(&self) -> Box<dyn BuiltPrefixTreeOps> {
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zk::serialization::scalar_to_bytes;
    use ark_ff::{BigInteger, PrimeField, Zero};

    fn prefix_built_root_matches_prefix_root<C: ProvingCurve>() {
        let depth = 8u32;
        let leaves = [
            Field::try_from_le_bytes([7u8; 32]).expect("field"),
            Field::try_from_le_bytes([9u8; 32]).expect("field"),
            Field::try_from_le_bytes([11u8; 32]).expect("field"),
        ];

        let tree = MerklePrefixTree::new(C::ID, depth, &leaves).expect("new");
        let built = tree.build();

        assert_eq!(tree.root().expect("root"), built.root().expect("root"));
    }

    fn prefix_built_proof_matches_circuits_full_tree<C: ProvingCurve>() {
        let depth = 4u32;
        let leaves = [
            Field::try_from_le_bytes([1u8; 32]).expect("field"),
            Field::try_from_le_bytes([2u8; 32]).expect("field"),
            Field::try_from_le_bytes([3u8; 32]).expect("field"),
        ];

        let tree = MerklePrefixTree::new(C::ID, depth, &leaves)
            .expect("new")
            .into_built();

        let zero = crypto::zero_leaf(C::ID);

        let depth_usize = usize::try_from(depth).expect("depth");
        let expected_leaves = 1usize << depth_usize;
        let mut full: Vec<C::Fr> = vec![field_to_scalar(&zero).expect("in range"); expected_leaves];
        for (i, leaf) in leaves.iter().enumerate() {
            full[i] = field_to_scalar(leaf).expect("in range");
        }

        let root_scalar = merkle_root::<C>(full.clone());
        let root_le = scalar_to_bytes(&root_scalar);
        let root_le: [u8; 32] = root_le.try_into().expect("32");
        let root_field = Field::try_from_le_bytes(root_le).expect("field");
        assert_eq!(tree.root().expect("root"), root_field);

        for idx in 0..leaves.len() {
            let (path, indices, levels) = merkle_proof_internal::<C>(&full, idx);
            assert_eq!(levels, depth_usize);

            let proof = tree
                .proof(u32::try_from(idx).expect("idx fits in u32"))
                .expect("proof");
            assert_eq!(proof.levels, depth_usize);
            assert_eq!(proof.root, root_field);

            let mut proof_indices = [0u8; 8];
            proof_indices.copy_from_slice(&proof.path_indices.to_le_bytes()[..8]);
            let proof_indices = u64::from_le_bytes(proof_indices);
            assert_eq!(proof_indices, indices, "indices mismatch at idx={idx}");

            let expected_path: Vec<Field> = path.into_iter().map(|s| scalar_to_field(&s)).collect();
            assert_eq!(
                proof.path_elements, expected_path,
                "path mismatch at idx={idx}"
            );
        }
    }

    fn empty_built_tree_has_no_leaves<C: ProvingCurve>() {
        let tree = MerklePrefixTree::new(C::ID, 8, &[]).expect("new");
        let unbuilt_root = tree.root().expect("root");
        let built = tree.into_built();

        assert_eq!(built.leaf_count(), 0);
        assert!(built.proof(0).is_err());
        assert_eq!(built.root().expect("root"), unbuilt_root);
    }

    fn leaf(i: u64) -> Field {
        let mut le = [0u8; 32];
        le[..8].copy_from_slice(&i.to_le_bytes());
        Field::try_from_le_bytes(le).expect("field")
    }

    fn leaves(from: u64, to: u64) -> Vec<Field> {
        (from..to).map(leaf).collect()
    }

    /// Root and every proof of `tree` equal a fresh build over `all`.
    fn assert_matches_rebuild(
        curve: Curve,
        depth: u32,
        tree: &MerklePrefixTreeBuilt,
        all: &[Field],
    ) {
        let rebuilt = MerklePrefixTree::new(curve, depth, all)
            .expect("new")
            .into_built();
        let n = all.len();

        assert_eq!(tree.leaf_count(), n, "leaf count at n={n}");
        assert_eq!(
            tree.root().expect("root"),
            rebuilt.root().expect("root"),
            "root at n={n}"
        );
        for idx in 0..u32::try_from(n).expect("n fits in u32") {
            let got = tree.proof(idx).expect("proof");
            let want = rebuilt.proof(idx).expect("proof");
            assert_eq!(got.path_elements, want.path_elements, "path at {idx}/{n}");
            assert_eq!(got.path_indices, want.path_indices, "indices at {idx}/{n}");
            assert_eq!(got.root, want.root, "proof root at {idx}/{n}");
            assert_eq!(got.levels, want.levels, "levels at {idx}/{n}");
        }
        assert!(tree.proof(u32::try_from(n).expect("n")).is_err());
    }

    fn append_to_empty_tree_matches_rebuild<C: ProvingCurve>() {
        let mut tree = MerklePrefixTree::new(C::ID, 8, &[])
            .expect("new")
            .into_built();
        tree.append(&leaves(1, 2)).expect("append");
        assert_matches_rebuild(C::ID, 8, &tree, &leaves(1, 2));

        let mut tree = MerklePrefixTree::new(C::ID, 8, &[])
            .expect("new")
            .into_built();
        tree.append(&leaves(1, 4)).expect("append");
        assert_matches_rebuild(C::ID, 8, &tree, &leaves(1, 4));
    }

    /// Every split of every prefix of a depth-5 tree, so appends start and
    /// end on and across each power-of-two boundary up to full capacity.
    fn append_every_split_matches_rebuild<C: ProvingCurve>() {
        const DEPTH: u32 = 5;
        let cap = 1u64 << DEPTH;
        for start in 0..=cap {
            for end in start..=cap {
                let mut tree =
                    MerklePrefixTree::new(C::ID, DEPTH, &leaves(1, start.saturating_add(1)))
                        .expect("new")
                        .into_built();
                tree.append(&leaves(start.saturating_add(1), end.saturating_add(1)))
                    .expect("append");
                assert_matches_rebuild(C::ID, DEPTH, &tree, &leaves(1, end.saturating_add(1)));
            }
        }
    }

    fn many_single_appends_match_rebuild<C: ProvingCurve>() {
        const DEPTH: u32 = 7;
        let mut tree = MerklePrefixTree::new(C::ID, DEPTH, &[])
            .expect("new")
            .into_built();
        for n in 1..=(1u64 << DEPTH) {
            tree.append(&[leaf(n)]).expect("append");
            assert_matches_rebuild(C::ID, DEPTH, &tree, &leaves(1, n.saturating_add(1)));
        }
    }

    fn append_past_capacity_fails_and_leaves_tree_unchanged<C: ProvingCurve>() {
        let mut tree = MerklePrefixTree::new(C::ID, 3, &leaves(1, 7))
            .expect("new")
            .into_built();

        assert!(tree.append(&leaves(7, 10)).is_err());
        assert_matches_rebuild(C::ID, 3, &tree, &leaves(1, 7));

        tree.append(&leaves(7, 9)).expect("fill to capacity");
        assert_matches_rebuild(C::ID, 3, &tree, &leaves(1, 9));

        assert!(tree.append(&[leaf(9)]).is_err());
        assert_matches_rebuild(C::ID, 3, &tree, &leaves(1, 9));
    }

    fn append_at_min_and_max_depth_matches_rebuild<C: ProvingCurve>() {
        let mut tree = MerklePrefixTree::new(C::ID, 1, &[])
            .expect("new")
            .into_built();
        tree.append(&[leaf(1)]).expect("append");
        tree.append(&[leaf(2)]).expect("append");
        assert_matches_rebuild(C::ID, 1, &tree, &leaves(1, 3));
        assert!(tree.append(&[leaf(3)]).is_err());

        let mut tree = MerklePrefixTree::new(C::ID, 32, &leaves(1, 4))
            .expect("new")
            .into_built();
        tree.append(&leaves(4, 6)).expect("append");
        tree.append(&[leaf(6)]).expect("append");
        assert_matches_rebuild(C::ID, 32, &tree, &leaves(1, 7));
    }

    fn field_to_scalar_roundtrip_zero_and_one<C: ProvingCurve>() {
        let zero = Field::ZERO;
        let one = Field::ONE;

        assert_eq!(
            field_to_scalar::<C::Fr>(&zero).expect("in range"),
            C::Fr::from(0u64)
        );
        assert_eq!(
            field_to_scalar::<C::Fr>(&one).expect("in range"),
            C::Fr::from(1u64)
        );
    }

    #[allow(clippy::arithmetic_side_effects)] // arithmetic next to the modulus
    fn field_to_scalar_roundtrip_modulus_minus_one<C: ProvingCurve>() {
        let mut modulus_le = C::Fr::MODULUS.to_bytes_le();
        let mut borrow = 1u8;
        for byte in &mut modulus_le {
            if *byte >= borrow {
                *byte -= borrow;
                borrow = 0;
                break;
            } else {
                *byte = 0xFF;
                borrow = 1;
            }
        }
        assert_eq!(borrow, 0, "modulus should be > 0");

        let scalar = C::Fr::from_le_bytes_mod_order(&modulus_le);
        let field = scalar_to_field(&scalar);

        assert_eq!(field_to_scalar::<C::Fr>(&field).expect("in range"), scalar);
    }

    fn field_to_scalar_modulus_reduces_to_zero<C: ProvingCurve>() {
        let modulus_le = C::Fr::MODULUS.to_bytes_le();
        let modulus_le: [u8; 32] = modulus_le
            .try_into()
            .expect("modulus bytes should be 32 bytes");
        let reduced = C::Fr::from_le_bytes_mod_order(&modulus_le);

        assert!(reduced.is_zero());

        let field = scalar_to_field(&reduced);
        assert_eq!(
            field_to_scalar::<C::Fr>(&field).expect("in range"),
            C::Fr::from(0u64)
        );
    }

    zk_primitives::for_each_curve!(
        prefix_built_root_matches_prefix_root,
        prefix_built_proof_matches_circuits_full_tree,
        empty_built_tree_has_no_leaves,
        append_to_empty_tree_matches_rebuild,
        append_every_split_matches_rebuild,
        many_single_appends_match_rebuild,
        append_past_capacity_fails_and_leaves_tree_unchanged,
        append_at_min_and_max_depth_matches_rebuild,
        field_to_scalar_roundtrip_zero_and_one,
        field_to_scalar_roundtrip_modulus_minus_one,
        field_to_scalar_modulus_reduces_to_zero,
    );
}
