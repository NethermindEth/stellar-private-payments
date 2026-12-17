#!/usr/bin/env bash
# The same checks run locally and in CI. Compiler selection applies to child commands.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
export RUSTUP_TOOLCHAIN
RUSTUP_TOOLCHAIN=$(bash scripts/msrv.sh)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
# Compile the verifier with a committed key; MSRV checks need no new ceremony.
export VERIFIER_VK_JSON="$ROOT/deployments/testnet/circuit_keys/bls12-381/policy_tx_2_2_AB_vk.json"

case "${1:-}" in
  native)
    cargo build --locked --workspace --all-targets
    cargo build --locked -p stellar-private-payments --lib
    cargo build --locked -p stellar-private-payments --lib --features parallel
    cargo build --locked --manifest-path integration-tests/Cargo.toml --all-targets
    cargo test --locked --manifest-path tools/bootnode/Cargo.toml
    ;;
  browser)
    rustup target add --toolchain "$RUSTUP_TOOLCHAIN" wasm32-unknown-unknown
    cargo build --locked --release --target wasm32-unknown-unknown -p stellar-private-payments-web --lib --bins
    # The shipped threaded prover worker is built with atomics, which takes
    # RUSTC_BOOTSTRAP and a std rebuilt from the pinned toolchain's sources;
    # neither is part of the MSRV promise, so build.sh's threaded build is not
    # repeated here. The `threads` feature without atomics, which carries the
    # SDK's `parallel`, must still compile on the minimum compiler.
    cargo check --locked --target wasm32-unknown-unknown -p stellar-private-payments-web --bins --features threads
    cargo check --locked --target wasm32-unknown-unknown -p stellar-private-payments --tests
    # The e2e suite embeds this file at compile time. These checks never run
    # against a network; use a committed fixture only if no local deployment exists.
    fixture="$ROOT/deployments/local/deployments.json"
    if [[ ! -e "$fixture" && ! -L "$fixture" ]]; then
      created_directory=false
      [[ -d "$(dirname "$fixture")" ]] || created_directory=true
      mkdir -p "$(dirname "$fixture")"
      cp "$ROOT/deployments/testnet/deployments.json" "$fixture"
      trap 'rm -f "$fixture"; if $created_directory; then rmdir "$(dirname "$fixture")" 2>/dev/null || true; fi' EXIT
    fi
    cargo check --locked --target wasm32-unknown-unknown --manifest-path integration-tests-web/Cargo.toml --all-targets
    ;;
  contracts)
    rustup target add --toolchain "$RUSTUP_TOOLCHAIN" wasm32v1-none
    for package in asp-membership asp-non-membership circom-groth16-verifier pool pool-gvk public-key-registry; do
      stellar contract build --package "$package" --locked
    done
    ;;
  consumer)
    # Exercise the published form with a fresh graph outside the workspace.
    consumer=$(mktemp -d)
    trap 'rm -rf "$consumer"' EXIT
    # The SDK is published with stellar-private-payments-zk at the same version.
    cargo package --locked --allow-dirty --no-verify -p stellar-private-payments-zk \
      -p stellar-private-payments --target-dir "$consumer/package"
    sdk_version=$(cargo metadata --locked --offline --no-deps --format-version 1 |
      jq -er '.packages[] | select(.name == "stellar-private-payments") | .version')
    for crate in stellar-private-payments stellar-private-payments-zk; do
      tar -xzf "$consumer/package/package/$crate-$sdk_version.crate" -C "$consumer"
    done
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}/msrv-consumer"
    mkdir "$consumer/src"
    cat > "$consumer/Cargo.toml" <<EOF
[package]
name = "msrv-sdk-consumer"
version = "0.0.0"
edition = "2024"
rust-version = "$RUSTUP_TOOLCHAIN"

[dependencies]
stellar-private-payments = { path = "$consumer/stellar-private-payments-$sdk_version" }

[patch.crates-io]
stellar-private-payments-zk = { path = "$consumer/stellar-private-payments-zk-$sdk_version" }
EOF
    echo 'pub use stellar_private_payments::*;' > "$consumer/src/lib.rs"
    cd "$consumer"
    cargo generate-lockfile
    cargo build --locked
    cargo build --locked --features stellar-private-payments/parallel
    ;;
  *)
    echo "Usage: $0 {native|browser|contracts|consumer}" >&2
    exit 2
    ;;
esac
