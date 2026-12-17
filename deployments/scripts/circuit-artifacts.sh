#!/usr/bin/env sh
# Hash, verify, or pack one curve's production circuit artifacts (r1cs, graph, proving key).
# The lock holds one section of circuits per curve; lock rewrites CURVE's and keeps the others.
# seed copies CURVE's committed keys into testdata/, so the compiler skips the trusted setup.
# Usage: $0 lock [VERSION] | verify | pack DIR | seed
# VERSION=major.minor  SETUP=local|ceremony  CURVE=bn254|bls12-381
set -eu

case "${SPP_NETWORK:-testnet}" in
  *[!a-zA-Z0-9_-]*) echo "invalid SPP_NETWORK" >&2; exit 1 ;;
esac

case "${CURVE:=bls12-381}" in
  bn254 | bls12-381) ;;
  *) echo "unknown curve: $CURVE" >&2; exit 1 ;;
esac

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ARTIFACTS="$ROOT/target/circuits-artifacts/$CURVE"
KEYS="$ROOT/deployments/${SPP_NETWORK:-testnet}/circuit_keys/$CURVE"
LOCK="$ROOT/deployments/${SPP_NETWORK:-testnet}/circuits.json"
CRATE_LOCK="$ROOT/sdk/native/circuits.json"
GITHUB_REPO="NethermindEth/stellar-private-payments"
KINDS="r1cs graph.bin proving_key.bin"

STEMS="
policy_tx_2_2
policy_tx_2_2_A
policy_tx_2_2_B
policy_tx_2_2_AB
policy_tx_2_2_gvk_V
policy_tx_2_2_gvk_T
policy_tx_2_2_A_gvk_V
policy_tx_2_2_A_gvk_T
policy_tx_2_2_B_gvk_V
policy_tx_2_2_B_gvk_T
policy_tx_2_2_AB_gvk_V
policy_tx_2_2_AB_gvk_T
selectiveDisclosure_1
selectiveDisclosure_2
selectiveDisclosure_3
selectiveDisclosure_4
keyOwnership
"

file_for() {
  stem="$1"
  kind="$2"
  case "$kind" in
    r1cs) printf '%s/%s.r1cs\n' "$ARTIFACTS" "$stem" ;;
    graph.bin) printf '%s/%s.graph.bin\n' "$KEYS" "$stem" ;;
    proving_key.bin) printf '%s/%s_proving_key.bin\n' "$KEYS" "$stem" ;;
    *) echo "unknown kind: $kind" >&2; exit 2 ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

require_files() {
  for stem in $STEMS; do
    for kind in $KINDS; do
      path="$(file_for "$stem" "$kind")"
      [ -f "$path" ] || {
        echo "missing $path" >&2
        echo "run: make circuits" >&2
        exit 1
      }
    done
  done
}

trim_file() {
  tr -d '[:space:]' <"$1"
}

json_version() {
  [ -f "$LOCK" ] || return 0
  jq -r '.version // empty' "$LOCK"
}

meta_field() {
  [ -f "$LOCK" ] || return 0
  jq -r --arg key "$1" '.meta[$key] // empty' "$LOCK"
}

stem_field() {
  [ -f "$LOCK" ] || return 0
  jq -r --arg curve "$CURVE" --arg stem "$1" --arg key "$2" \
    '.curves[$curve][$stem][$key] // empty' "$LOCK"
}

check_meta() {
  key="$1"
  want="$2"
  got="$(meta_field "$key")"
  if [ -z "$got" ]; then
    echo "missing meta.$key in $LOCK" >&2
    return 1
  fi
  if [ "$got" != "$want" ]; then
    printf 'mismatch meta.%s\n  want %s\n  got  %s\n' "$key" "$want" "$got" >&2
    return 1
  fi
}

normalize_version() {
  ver="${1#v}"
  case "$ver" in
    *.*.*) echo "version must be major.minor (got $1)" >&2; return 1 ;;
    [0-9]*.[0-9]*) printf '%s\n' "$ver" ;;
    *) echo "version must be major.minor (got $1)" >&2; return 1 ;;
  esac
}

normalize_setup() {
  case "$1" in
    local|ceremony) printf '%s\n' "$1" ;;
    *) echo "setup must be local or ceremony (got $1)" >&2; return 1 ;;
  esac
}

stem_setup() {
  if [ -n "${SETUP:-}" ]; then
    normalize_setup "$SETUP"
    return 0
  fi
  existing="$(stem_field "$1" setup)"
  if [ -n "$existing" ]; then
    normalize_setup "$existing"
    return 0
  fi
  printf 'local\n'
}

default_version() {
  ver="$(json_version)"
  if [ -n "$ver" ]; then
    normalize_version "$ver"
    return 0
  fi
  printf '0.1\n'
}

is_git_commit() {
  case "$1" in
    *[!0-9a-fA-F]* | "") return 1 ;;
  esac
  [ "${#1}" -eq 40 ]
}

# The vendored circom-witness-rs, whose version the lock records.
WITNESS_MANIFEST="$ROOT/vendor/circom-witness-rs/Cargo.toml"

witness_version() {
  sed -n 's/^version = "\([^"]*\)"/\1/p' "$WITNESS_MANIFEST" | head -1
}

write_lock() {
  require_files
  version="${1:-}"
  if [ -z "$version" ]; then
    version="$(default_version)"
  else
    version="$(normalize_version "$version")"
  fi
  witness="$(witness_version)"
  [ -n "$witness" ] || { echo "could not read the circom-witness-rs version from $WITNESS_MANIFEST" >&2; exit 1; }
  commit="$(git -C "$ROOT" rev-parse HEAD)"
  is_git_commit "$commit" || { echo "could not read git commit at $ROOT" >&2; exit 1; }
  section="$(for stem in $STEMS; do
    jq -n --arg stem "$stem" --arg setup "$(stem_setup "$stem")" \
      --arg r1cs "$(sha256_file "$(file_for "$stem" r1cs)")" \
      --arg graph "$(sha256_file "$(file_for "$stem" graph.bin)")" \
      --arg pk "$(sha256_file "$(file_for "$stem" proving_key.bin)")" \
      '{($stem): {setup: $setup, r1cs: $r1cs, "graph.bin": $graph, "proving_key.bin": $pk}}'
  done | jq -s add)"
  curves="{}"
  [ ! -f "$LOCK" ] || curves="$(jq '.curves // {}' "$LOCK")"
  tmp="$LOCK.tmp"
  jq -n --arg version "$version" --arg repository "$GITHUB_REPO" --arg commit "$commit" \
    --arg circom "$(trim_file "$ROOT/circuits/circom.lock")" \
    --arg circomlib "$(trim_file "$ROOT/circuits/circomlib.lock")" --arg witness "$witness" \
    --arg curve "$CURVE" --argjson curves "$curves" --argjson section "$section" \
    '{version: $version,
      meta: {repository: $repository, commit: $commit, circom: $circom, circomlib: $circomlib,
        "circom-witness-rs": $witness},
      curves: ($curves + {($curve): $section})}' >"$tmp"
  mv "$tmp" "$LOCK"
  if [ "${SPP_NETWORK:-testnet}" = testnet ]; then cp "$LOCK" "$CRATE_LOCK"; fi
  echo "wrote $CURVE circuits to $LOCK and $CRATE_LOCK (version $version)"
}

verify_lock() {
  [ -f "$LOCK" ] || { echo "missing $LOCK" >&2; exit 1; }
  [ -f "$CRATE_LOCK" ] || { echo "missing $CRATE_LOCK" >&2; exit 1; }
  if [ "${SPP_NETWORK:-testnet}" = testnet ] && [ "$(sha256_file "$LOCK")" != "$(sha256_file "$CRATE_LOCK")" ]; then
    echo "$CRATE_LOCK does not match $LOCK" >&2
    echo "run: make circuits-lock" >&2
    exit 1
  fi
  version="$(normalize_version "$(json_version)")" || exit 1
  failed=0
  check_meta repository "$GITHUB_REPO" || failed=1
  check_meta circom "$(trim_file "$ROOT/circuits/circom.lock")" || failed=1
  check_meta circomlib "$(trim_file "$ROOT/circuits/circomlib.lock")" || failed=1
  check_meta circom-witness-rs "$(witness_version)" || failed=1
  commit="$(meta_field commit)"
  if ! is_git_commit "$commit"; then
    echo "missing or invalid meta.commit in $LOCK" >&2
    failed=1
  fi
  for stem in $STEMS; do
    if ! normalize_setup "$(stem_field "$stem" setup)" >/dev/null; then
      echo "missing or invalid $stem setup in $LOCK" >&2
      failed=1
    fi
    for kind in $KINDS; do
      want="$(stem_field "$stem" "$kind")"
      if [ -z "$want" ]; then
        echo "missing $stem $kind in $LOCK" >&2
        failed=1
        continue
      fi
      path="$(file_for "$stem" "$kind")"
      if [ ! -f "$path" ]; then
        echo "missing $path" >&2
        failed=1
        continue
      fi
      got="$(sha256_file "$path")"
      if [ "$got" != "$want" ]; then
        printf 'mismatch %s %s\n  want %s\n  got  %s\n' "$stem" "$kind" "$want" "$got" >&2
        failed=1
      fi
    done
  done
  [ "$failed" = 0 ] || exit 1
  echo "ok $CURVE circuits in $LOCK (version $version)"
}

pack_dir() {
  dest="${1:-}"
  [ -n "$dest" ] || { echo "usage: $0 pack DIR" >&2; exit 2; }
  require_files
  mkdir -p "$dest"
  for stem in $STEMS; do
    for kind in $KINDS; do
      cp "$(file_for "$stem" "$kind")" "$dest/"
    done
  done
  cp "$LOCK" "$dest/circuits.json"
}

seed_keys() {
  testdata="$ROOT/testdata/$CURVE"
  mkdir -p "$testdata"
  cp "$KEYS"/*.bin "$KEYS"/*.json "$testdata/"
  echo "seeded $testdata from $KEYS"
}

cmd="${1:-}"
case "$cmd" in
  lock) write_lock "${2:-}" ;;
  verify) verify_lock ;;
  pack) pack_dir "${2:-}" ;;
  seed) seed_keys ;;
  *)
    echo "usage: $0 lock [VERSION] | verify | pack DIR | seed" >&2
    exit 2
    ;;
esac
