//! What `build_membership_proof` and `build_pool_inputs` actually cost.
//!
//! Both call `MerklePrefixTree::new(curve, depth, &leaves).into_built()` once
//! per transaction (`sdk/native/src/transact.rs:236` for the ASP membership
//! tree, `:313` for the pool tree), so the whole prefix is re-hashed every
//! time. Issue #167 asks how many leaves correspond to how much build time
//! before deciding whether to build once and append.
//!
//! Depths are the ones the SDK actually uses, not round numbers.

use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use stellar_private_payments::{
    types::{Curve, Field},
    zk::merkle::MerklePrefixTree,
};

/// Distinct leaves. Values do not affect the shape of the work, only the count
/// does, but making them distinct avoids any chance of a hash cache flattering
/// the result.
fn leaves(n: usize) -> Vec<Field> {
    (1..=n as u64)
        .map(|i| {
            let mut le = [0u8; 32];
            le[..8].copy_from_slice(&i.to_le_bytes());
            Field::try_from_le_bytes(le).expect("field element")
        })
        .collect()
}

fn bench_build(c: &mut Criterion) {
    // ASP membership tree and pool tree depths, read from the SDK rather than
    // assumed. Depths as actually deployed, from
    // `deployments/scripts/deploy.sh`: --asp-levels 10, --pool-levels 20. Not
    // the 8 and 10 the contract and e2e tests use.
    for (label, depth) in [("asp_membership_d10", 10u32), ("pool_d20", 20u32)] {
        let mut group = c.benchmark_group(format!("prefix_tree_build/{label}"));
        for n in [0usize, 1, 16, 256, 1_024, 4_096, 16_384] {
            let l = leaves(n);
            group.throughput(Throughput::Elements(n.max(1) as u64));
            group.bench_with_input(BenchmarkId::from_parameter(n), &l, |b, l| {
                b.iter(|| {
                    MerklePrefixTree::new(Curve::Bn254, depth, l)
                        .expect("new")
                        .into_built()
                })
            });
        }
        group.finish();
    }
}

/// `new` on its own, to separate the empty-subtree chain from the level walk.
/// If `new` is flat and `into_built` is linear then caching the built tree is
/// the only thing worth doing.
fn bench_new_only(c: &mut Criterion) {
    let mut group = c.benchmark_group("prefix_tree_new_only");
    for n in [0usize, 1_024, 16_384] {
        let l = leaves(n);
        group.bench_with_input(BenchmarkId::from_parameter(n), &l, |b, l| {
            b.iter(|| MerklePrefixTree::new(Curve::Bn254, 20, l).expect("new"))
        });
    }
    group.finish();
}

/// Adding a transaction's two output commitments to a pool tree of `n` leaves,
/// by rebuilding from scratch versus appending to an already built tree. The
/// append side clones the built tree outside the timed section so every
/// iteration starts from the same `n`.
fn bench_append_vs_rebuild(c: &mut Criterion) {
    const DEPTH: u32 = 20;
    const NEW: usize = 2;

    let mut group = c.benchmark_group("prefix_tree_append_vs_rebuild/pool_d20");
    for n in [256usize, 1_024, 16_384] {
        let all = leaves(n.checked_add(NEW).expect("leaf count"));
        let (old, new) = all.split_at(n);
        let built = MerklePrefixTree::new(Curve::Bn254, DEPTH, old)
            .expect("new")
            .into_built();

        group.bench_with_input(BenchmarkId::new("rebuild", n), &all, |b, all| {
            b.iter(|| {
                MerklePrefixTree::new(Curve::Bn254, DEPTH, all)
                    .expect("new")
                    .into_built()
            })
        });
        group.bench_with_input(BenchmarkId::new("append", n), &new, |b, new| {
            b.iter_batched_ref(
                || built.clone(),
                |tree| tree.append(new).expect("append"),
                BatchSize::LargeInput,
            )
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_build,
    bench_new_only,
    bench_append_vs_rebuild
);
criterion_main!(benches);
