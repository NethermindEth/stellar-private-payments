#!/usr/bin/env bash
# Deploy all Stellar private transaction contracts and optionally run constructors.
# Usage: deploy.sh <network> [options]

set -euo pipefail

die() { echo "deploy.sh: $*" >&2; exit 1; }
warn() { echo "deploy.sh: warning: $*" >&2; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing '$1'"; }
step() { echo "==> $*" >&2; }

# bash 3.2 + `set -u` errors on "${arr[@]}" when arr is empty; this form is safe.
array_values() {
  eval "echo \"\${$1[@]+\"\${$1[@]}\"}\""
}

array_len() {
  eval "echo \${#${1}[@]}"
}

usage() {
  cat >&2 <<'USAGE'
Usage: deploy.sh <network> [OPTIONS]

Deploys and runs constructors for the ASP membership, ASP non-membership,
one Circom Groth16 verifier per (policy, GVK mode) combination used, the public
key registry with its own keyOwnership verifier, and one or more Pool / pool-gvk
contracts.

After writing the manifest, runs verify-deployment.sh against it (skipped with
--skip-init) and exits with its status. On mainnet a failed custody check fails
the deploy.

Arguments:
  network               Network name from Stellar CLI config (e.g. testnet, futurenet)

Options:
  --deployer NAME       Stellar identity or secret key used to deploy (required)
  --admin ADDRESS       Admin address (G... or C...). Defaults to deployer address
  --pool SPEC           Pool spec (repeatable). Optional prefixes per pool:
                        [policy:][gvk-mode:][fee=N:][min=N:][max=N:]<ASSET-SPEC>
                        policy: none | allowlist | blocklist | allowlist-blocklist
                        gvk-mode: gvk-off | gvk-viewonly | gvk-traceable
                        fee=N, min=N, max=N: this pool's fee, smallest deposit and
                        maximum deposit, in its token's smallest unit, in any order.
                        One left out takes --fee, --min-deposit or --max-deposit.
                        <ASSET-SPEC>:
                        native:<TOKEN_CONTRACT_ID>
                        classic:<CODE>:<ISSUER>:<TOKEN_CONTRACT_ID>
                        <TOKEN_CONTRACT_ID> must be the asset's own Stellar asset contract.
                        The script warns about each power a classic issuer's
                        flags give it over the pool's balance.
  --curve NAME          Proving curve of every contract: bls12-381 (the default) or bn254. Each
                        verification key must be over it
  --gvk-authority-pubkey JSON
                        Admin public key {"x":"0x..","y":"0x.."} on the curve embedded
                        in --curve, for every pool with gvk-viewonly or gvk-traceable
  --gvk-authority-pubkey-file PATH
                        File containing the same JSON object
  --asp-levels N        Levels of the allowlist (asp-membership); must match the circuits
                        (required)
  --pool-levels N       Levels of each pool's commitment tree; must match the circuits
                        (required)
  --fee N               Fee every transaction pays, in the token's smallest unit, in a
                        pool whose spec sets no fee= (required)
  --min-deposit N       Smallest amount a deposit may leave in notes after the fee,
                        in the token's smallest unit, in a pool whose spec sets no min=
                        (required)
  --max-deposit U256    Most a single deposit sends, fee included, in the token's smallest
                        unit, in a pool whose spec sets no max= (required)
  --kdf-domain STRING   Privacy key derivation domain (required)
  --policy-flags SPEC   Default pool ASP policy when a --pool spec omits the prefix:
                        none, allowlist, blocklist, or allowlist-blocklist (required when
                        running constructors unless every --pool spec includes a policy prefix)
  --vk-json JSON        Verification key as a JSON string (snarkjs or repo format).
                        Applies to allowlist-blocklist (AB suffix) verifier builds only.
  --vk-file PATH        Path to a verification key JSON file (allowlist-blocklist only)
  --skip-init           Deploy Wasm only (no constructors). Writes verifiers under their
                        key name ("", A, B, AB, B_gvk_T, ...); use --policy-flags or
                        per-pool prefixes when the key name is not otherwise known.
  --release-dir DIR     Deploy the Wasm of a contracts release downloaded with
                        `gh release download` instead of building. Checks that
                        contracts-release.yml attested its SHA256SUMS and that every
                        file used matches SHA256SUMS, and picks each verifier whose
                        contracts.json entry and Wasm meta name this network's key
                        file. Cannot be combined with --vk-json, --vk-file, or
                        --skip-init
  --release-repo OWNER/REPO
                        Repository whose contracts-release.yml must have attested the
                        release (default: NethermindEth/stellar-private-payments)
  --allow-unverified    With --release-dir, print a warning instead of failing when the
                        attestation cannot be verified. On mainnet, also allow building
                        the contracts locally instead of passing --release-dir
  --yes                 Skip confirmation for mainnet
  -h, --help            Show this help

Examples:
  # Plain blocklist pool (legacy two-part spec still works)
  deployments/scripts/deploy.sh futurenet \
    --deployer alice \
    --pool blocklist:native:CB... \
    --pool allowlist-blocklist:classic:ABC:GA...:CC... \
    --asp-levels 10 \
    --pool-levels 20 \
    --fee 1000000 \
    --min-deposit 10000000 \
    --max-deposit 1000000000 \
    --kdf-domain Nethermind

  # GVK view-only blocklist pool
  deployments/scripts/deploy.sh futurenet \
    --deployer alice \
    --gvk-authority-pubkey '{"x":"0x..","y":"0x.."}' \
    --pool blocklist:gvk-viewonly:native:CB... \
    --asp-levels 10 \
    --pool-levels 20 \
    --fee 1000000 \
    --min-deposit 10000000 \
    --max-deposit 1000000000 \
    --kdf-domain Nethermind

  # Mixed plain + GVK in one deployment
  deployments/scripts/deploy.sh futurenet \
    --deployer alice \
    --gvk-authority-pubkey-file ./admin-pub.json \
    --pool blocklist:gvk-off:native:CB... \
    --pool blocklist:gvk-traceable:native:CB... \
    --asp-levels 10 \
    --pool-levels 20 \
    --fee 1000000 \
    --min-deposit 10000000 \
    --max-deposit 1000000000 \
    --kdf-domain Nethermind

  # A classic-asset pool with its own fee and deposit limits beside a native pool
  deployments/scripts/deploy.sh futurenet \
    --deployer alice \
    --pool blocklist:native:CB... \
    --pool blocklist:fee=100000:min=10000000:max=1000000000:classic:ABC:GA...:CC... \
    --asp-levels 10 \
    --pool-levels 20 \
    --fee 1000000 \
    --min-deposit 10000000 \
    --max-deposit 1000000000 \
    --kdf-domain Nethermind

Notes:
  - Each (policy, GVK mode) pair needs its own verifier contract (the verifying key is built
    into the Wasm).
  - The registry's verifier is built from, or with --release-dir picked by the hash of,
    deployments/<network>/circuit_keys/<curve>/keyOwnership_vk.json.
  - Per-pool policyFlags / gvkMode are written to deployments/<network>/deployments.json.
  - Provide --vk-file/--vk-json only for ceremony allowlist-blocklist (AB) keys; other VKs
    are taken from deployments/<network>/circuit_keys/<curve>/ automatically.
  - If no --pool is provided, one native XLM pool is deployed by default.
USAGE
  exit 2
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
source "$SCRIPT_DIR/circuit-levels.sh"
WASM_DIR="$ROOT_DIR/target/stellar"

NETWORK="${1:-}"
case "$NETWORK" in -h|--help) usage ;; esac
shift || true

DEPLOYER=""
ADMIN=""
POOL_SPECS=()
ASP_LEVELS=""
POOL_LEVELS=""
FEE=""
MIN_DEPOSIT=""
MAX_DEPOSIT=""
KDF_DOMAIN=""
CURVE="bls12-381"
VK_JSON=""
VK_FILE=""
POLICY_FLAGS_SUFFIX=""
POLICY_FLAGS_EXPLICIT=false
GVK_AUTHORITY_PUB_KEY_JSON=""
GVK_AUTHORITY_PUB_KEY_FILE=""
SKIP_INIT=false
YES=false
RELEASE_DIR=""
RELEASE_REPO="NethermindEth/stellar-private-payments"
ALLOW_UNVERIFIED=false

policy_suffix_label() {
  if [[ -z "$1" ]]; then
    printf '%s' "none"
  else
    printf '%s' "$1"
  fi
}

parse_policy_flags_spec() {
  local raw="$1" normalized allow=0 block=0 part
  normalized="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]')"
  case "$normalized" in
    none) printf '%s' ""; return ;;
    allowlist) printf '%s' "A"; return ;;
    blocklist) printf '%s' "B"; return ;;
    allowlist-blocklist|blocklist-allowlist) printf '%s' "AB"; return ;;
  esac
  IFS='-' read -ra PARTS <<< "$normalized"
  for part in "${PARTS[@]}"; do
    case "$part" in
      allowlist) allow=1 ;;
      blocklist) block=1 ;;
      *) die "invalid policy flag '$part' in '$raw' (use allowlist and/or blocklist)" ;;
    esac
  done
  if [[ "$allow" == "1" && "$block" == "1" ]]; then printf '%s' "AB"
  elif [[ "$allow" == "1" ]]; then printf '%s' "A"
  elif [[ "$block" == "1" ]]; then printf '%s' "B"
  else die "empty policy flags in '$raw'"
  fi
}

parse_gvk_mode_spec() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
    gvk-off|off) printf '%s' "off" ;;
    gvk-viewonly|viewonly|view-only) printf '%s' "viewonly" ;;
    gvk-traceable|traceable) printf '%s' "traceable" ;;
    *) die "invalid GVK mode '$1' (use gvk-off, gvk-viewonly, or gvk-traceable)" ;;
  esac
}

gvk_mode_to_json() {
  case "$1" in
    viewonly) printf '%s' "viewOnly" ;;
    traceable) printf '%s' "traceable" ;;
    *) die "internal error: gvk_mode_to_json called with '$1'" ;;
  esac
}

gvk_mode_constructor_arg() {
  case "$1" in
    viewonly) echo 1 ;;
    traceable) echo 2 ;;
    *) die "internal error: gvk_mode_constructor_arg called with '$1'" ;;
  esac
}

# Dies unless verification key file $1 is over $CURVE.
check_vk_curve() {
  local got
  got="$(jq -r '.curve // "no curve"' "$1" 2>/dev/null || echo unreadable)"
  [[ "$got" == "$CURVE_PRIME" ]] \
    || die "$1 is over $got, not $CURVE ($CURVE_PRIME); pass --curve for its curve or" \
      "use keys made for $CURVE"
}

policy_flags_constructor_arg() {
  case "$1" in
    "") echo 0 ;;
    A) echo 1 ;;
    B) echo 2 ;;
    AB) echo 3 ;;
    *) die "internal error: unknown policy suffix '$1'" ;;
  esac
}

policy_flags_to_json_array() {
  case "$1" in
    "") printf '[]' ;;
    A) printf '["allowlist"]' ;;
    B) printf '["blocklist"]' ;;
    AB) printf '["allowlist","blocklist"]' ;;
    *) die "internal error: unknown policy suffix '$1'" ;;
  esac
}

verifier_key_for() {
  local policy_suffix="$1" gvk_mode="$2"
  case "$gvk_mode" in
    off) printf '%s' "$policy_suffix" ;;
    viewonly)
      if [[ -z "$policy_suffix" ]]; then printf '%s' "gvk_V"
      else printf '%s_gvk_V' "$policy_suffix"
      fi
      ;;
    traceable)
      if [[ -z "$policy_suffix" ]]; then printf '%s' "gvk_T"
      else printf '%s_gvk_T' "$policy_suffix"
      fi
      ;;
    *) die "internal error: unknown gvk mode '$gvk_mode'" ;;
  esac
}

default_vk_file() {
  local network="$1" verifier_key="$2"
  local base="$ROOT_DIR/deployments/$network/circuit_keys/$CURVE/policy_tx_2_2"
  if [[ -z "$verifier_key" ]]; then
    printf '%s_vk.json' "$base"
  else
    printf '%s_%s_vk.json' "$base" "$verifier_key"
  fi
}

verifier_wasm_name_for_key() {
  local key="$1"
  if [[ -z "$key" ]]; then
    printf 'circom_groth16_verifier_none.wasm'
  else
    printf 'circom_groth16_verifier_%s.wasm' "$key"
  fi
}

is_policy_flags_prefix() {
  local prefix="$1"
  case "$(printf '%s' "$prefix" | tr '[:upper:]' '[:lower:]')" in
    none|allowlist|blocklist) return 0 ;;
    native|classic|contract) return 1 ;;
  esac
  local part
  IFS='-' read -ra PARTS <<< "$(printf '%s' "$prefix" | tr '[:upper:]' '[:lower:]')"
  for part in "${PARTS[@]}"; do
    case "$part" in
      allowlist|blocklist) ;;
      *) return 1 ;;
    esac
  done
  return 0
}

is_gvk_mode_prefix() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
    gvk-off|gvk-viewonly|gvk-traceable|off|viewonly|view-only|traceable) return 0 ;;
    *) return 1 ;;
  esac
}

is_asset_spec_prefix() {
  case "$1" in
    contract|native|classic) return 0 ;;
    *) return 1 ;;
  esac
}

# Sets POOL_SPEC_POLICY_SUFFIX, POOL_SPEC_GVK_MODE, POOL_SPEC_BODY, POOL_SPEC_HAS_POLICY_PREFIX,
# POOL_SPEC_HAS_GVK_PREFIX for a --pool spec, and POOL_SPEC_FEE, POOL_SPEC_MIN_DEPOSIT,
# POOL_SPEC_MAX_DEPOSIT to what its fee=, min=, max= prefixes set, each empty when left out.
resolve_pool_spec() {
  local spec="$1"
  local first="${spec%%:*}"
  local key seen=""
  POOL_SPEC_POLICY_SUFFIX=""
  POOL_SPEC_GVK_MODE="off"
  POOL_SPEC_BODY=""
  POOL_SPEC_HAS_POLICY_PREFIX=false
  POOL_SPEC_HAS_GVK_PREFIX=false
  POOL_SPEC_FEE=""
  POOL_SPEC_MIN_DEPOSIT=""
  POOL_SPEC_MAX_DEPOSIT=""

  local rest="$spec"
  if [[ "$rest" == *:* ]] && is_policy_flags_prefix "$first"; then
    POOL_SPEC_HAS_POLICY_PREFIX=true
    POOL_SPEC_POLICY_SUFFIX="$(parse_policy_flags_spec "$first")"
    rest="${rest#*:}"
  fi

  if [[ "$rest" == *:* ]]; then
    first="${rest%%:*}"
    if is_gvk_mode_prefix "$first"; then
      POOL_SPEC_HAS_GVK_PREFIX=true
      POOL_SPEC_GVK_MODE="$(parse_gvk_mode_spec "$first")"
      rest="${rest#*:}"
    fi
  fi

  while [[ "$rest" == *:* ]]; do
    first="${rest%%:*}"
    case "$first" in
      fee=*|min=*|max=*) ;;
      *) break ;;
    esac
    key="${first%%=*}"
    [[ " $seen " != *" $key "* ]] || die "invalid pool spec '$spec': $key= is set twice"
    [[ -n "${first#*=}" ]] || die "invalid pool spec '$spec': $key= needs a value"
    seen+=" $key"
    case "$key" in
      fee) POOL_SPEC_FEE="${first#*=}" ;;
      min) POOL_SPEC_MIN_DEPOSIT="${first#*=}" ;;
      max) POOL_SPEC_MAX_DEPOSIT="${first#*=}" ;;
    esac
    rest="${rest#*:}"
  done

  POOL_SPEC_BODY="$rest"
}

# Dies unless FEE, MIN and MAX are whole numbers within the pool constructor's bounds, which this
# mirrors before anything deploys. WHAT names the pool in the message.
check_pool_amounts() {
  local what="$1" fee="$2" min="$3" max="$4"
  [[ "$fee" =~ ^[0-9]+$ && "$min" =~ ^[0-9]+$ && "$max" =~ ^[0-9]+$ ]] \
    || die "$what: the fee, smallest deposit and maximum deposit must be whole numbers in the token's smallest unit"
  # bc prints a negative difference.
  [[ "$(bc <<<"2^256 - 1 - $max")" != -* ]] \
    || die "$what: the maximum deposit $max must be at most 2^256 - 1"
  [[ "$(bc <<<"2^127 - 1 - $fee - $min")" != -* ]] \
    || die "$what: the fee $fee plus the smallest deposit $min must be at most 2^127 - 1"
  [[ "$(bc <<<"$max - $fee - $min")" != -* ]] \
    || die "$what: the fee $fee plus the smallest deposit $min must not exceed the maximum deposit $max"
}

# Stellar CLI sometimes prints contract ids wrapped in one or more layers of quotes.
strip_surrounding_quotes() {
  local s="$1"
  while [[ "$s" == \"*\" && "$s" == *\" ]]; do
    s="${s#\"}"
    s="${s%\"}"
  done
  printf '%s' "$s"
}

trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

# Dies unless TOKEN is the Stellar asset contract of ASSET (`native` or CODE:ISSUER).
require_asset_contract() {
  local spec="$1" asset="$2" token="$3" expected
  expected="$(stellar contract id asset --asset "$asset" --network "$NETWORK" 2>/dev/null || true)"
  expected="$(strip_surrounding_quotes "$expected")"
  [[ -n "$expected" ]] || die "failed to resolve the Stellar asset contract of $asset on '$NETWORK'"
  [[ "$token" == "$expected" ]] \
    || die "invalid pool spec '$spec': $token is not the Stellar asset contract of $asset ($expected)"
}

# Prints the token contract id, then the manifest's asset JSON. Refuses a contract token, whose own
# code could freeze or take the pool's balance, and warns about each power a classic issuer holds.
parse_pool_spec() {
  local spec="$1"
  local kind token code issuer rest flags
  kind="${spec%%:*}"
  rest="${spec#*:}"

  case "$kind" in
    contract)
      die "invalid pool spec '$spec': a token contract's own code could move or freeze the pool's balance; use native: or classic:"
      ;;
    native)
      token="$(strip_surrounding_quotes "$rest")"
      [[ -n "$token" ]] || die "invalid pool spec '$spec': missing native token contract id"
      require_asset_contract "$spec" native "$token"
      printf '%s\n' "$token"
      printf '%s\n' "{\"kind\":\"native\"}"
      ;;
    classic)
      code="${rest%%:*}"
      rest="${rest#*:}"
      issuer="${rest%%:*}"
      token="${rest#*:}"
      token="$(strip_surrounding_quotes "$token")"
      if [[ -z "$code" || -z "$issuer" || -z "$token" || "$token" == "$rest" ]]; then
        die "invalid pool spec '$spec': expected classic:<CODE>:<ISSUER>:<TOKEN_CONTRACT_ID>"
      fi
      require_asset_contract "$spec" "$code:$issuer" "$token"
      flags="$(stellar ledger entry fetch account --account "$issuer" --network "$NETWORK" --output json 2>/dev/null \
        | jq '.entries[0].val.account.flags' || true)"
      if [[ "$flags" =~ ^[0-9]+$ ]]; then
        (( flags & 1 )) && warn "issuer $issuer has AUTH_REQUIRED set: deposits fail until it authorizes the pool's balance"
        (( flags & 2 )) && warn "issuer $issuer has AUTH_REVOCABLE set: it can freeze the pool's balance, and with it every user's notes at once"
        (( flags & 8 )) && warn "issuer $issuer has AUTH_CLAWBACK_ENABLED set: it can claw back the pool's balance, and the users who withdraw last lose"
        (( flags & 4 )) || warn "issuer $issuer does not have AUTH_IMMUTABLE set: it can still set AUTH_REQUIRED, AUTH_REVOCABLE, or AUTH_CLAWBACK_ENABLED"
      else
        warn "could not read the account flags of issuer $issuer, so its powers over the pool's balance are unknown"
      fi
      printf '%s\n' "$token"
      printf '%s\n' "{\"kind\":\"classic\",\"code\":\"$code\",\"issuer\":\"$issuer\"}"
      ;;
    *)
      die "invalid pool spec '$spec': expected native:<id> | classic:<code>:<issuer>:<id>"
      ;;
  esac
}

VERIFIER_KEY_LIST=()
VERIFIER_ID_LIST=()

set_verifier_id() {
  local key="$1" id="$2" i len
  len="$(array_len VERIFIER_KEY_LIST)"
  i=0
  while [[ "$i" -lt "$len" ]]; do
    if [[ "${VERIFIER_KEY_LIST[$i]}" == "$key" ]]; then
      VERIFIER_ID_LIST[$i]="$id"
      return
    fi
    i=$((i + 1))
  done
  VERIFIER_KEY_LIST+=("$key")
  VERIFIER_ID_LIST+=("$id")
}

get_verifier_id() {
  local key="$1" i len
  len="$(array_len VERIFIER_KEY_LIST)"
  i=0
  while [[ "$i" -lt "$len" ]]; do
    if [[ "${VERIFIER_KEY_LIST[$i]}" == "$key" ]]; then
      printf '%s' "${VERIFIER_ID_LIST[$i]}"
      return
    fi
    i=$((i + 1))
  done
}

load_gvk_authority_pub_key() {
  local raw=""
  if [[ -n "$GVK_AUTHORITY_PUB_KEY_FILE" ]]; then
    [[ -f "$GVK_AUTHORITY_PUB_KEY_FILE" ]] || die "gvk authority pub key file not found: $GVK_AUTHORITY_PUB_KEY_FILE"
    raw="$(<"$GVK_AUTHORITY_PUB_KEY_FILE")"
  else
    raw="$GVK_AUTHORITY_PUB_KEY_JSON"
  fi
  [[ -n "$raw" ]] || return 1
  jq -e '.x and .y' >/dev/null <<<"$raw" || die "gvk authority pub key must be JSON with x and y fields"

  need cargo
  printf '%s' "$raw" \
    | cargo run --manifest-path "$ROOT_DIR/Cargo.toml" -p gvkey-gen --quiet -- validate --curve "$CURVE" \
      >/dev/null \
    || die "gvk authority pub key is not a valid subgroup point of the curve embedded in $CURVE" \
      "(see gvkey-gen error above)"

  GVK_AUTHORITY_PUB_KEY_COMPACT="$(jq -c . <<<"$raw")"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --deployer) DEPLOYER="$2"; shift 2 ;;
    --admin) ADMIN="$2"; shift 2 ;;
    --pool) POOL_SPECS+=("$(strip_surrounding_quotes "$2")"); shift 2 ;;
    --asp-levels) ASP_LEVELS="$2"; shift 2 ;;
    --pool-levels) POOL_LEVELS="$2"; shift 2 ;;
    --fee) FEE="$2"; shift 2 ;;
    --min-deposit) MIN_DEPOSIT="$2"; shift 2 ;;
    --max-deposit) MAX_DEPOSIT="$2"; shift 2 ;;
    --kdf-domain) KDF_DOMAIN="$(trim "$2")"; shift 2 ;;
    --curve) CURVE="$2"; shift 2 ;;
    --policy-flags) POLICY_FLAGS_SUFFIX="$(parse_policy_flags_spec "$2")"; POLICY_FLAGS_EXPLICIT=true; shift 2 ;;
    --gvk-authority-pubkey) GVK_AUTHORITY_PUB_KEY_JSON="$2"; shift 2 ;;
    --gvk-authority-pubkey-file) GVK_AUTHORITY_PUB_KEY_FILE="$2"; shift 2 ;;
    --vk-json) VK_JSON="$2"; shift 2 ;;
    --vk-file) VK_FILE="$2"; shift 2 ;;
    --skip-init) SKIP_INIT=true; shift ;;
    --release-dir) RELEASE_DIR="$2"; shift 2 ;;
    --release-repo) RELEASE_REPO="$2"; shift 2 ;;
    --allow-unverified) ALLOW_UNVERIFIED=true; shift ;;
    --yes) YES=true; shift ;;
    -h|--help) usage ;;
    *) die "unknown option: $1" ;;
  esac
done

need stellar
need jq

[[ -n "$NETWORK" ]] || usage
[[ "$NETWORK" =~ ^[a-zA-Z0-9_-]+$ ]] || die "invalid network folder name"
NETWORK_METADATA="$(stellar network ls --long | jq -Rs --arg name "$NETWORK" '
  split("\n\n") | map(split("\n") | map(
    capture("^\\s*(?<key>Name|RPC url|Network passphrase):\\s*(?<value>.*)$")? ) |
    map({key: .key, value: .value}) | from_entries) |
  map(select(.Name == $name)) | first |
  if .["RPC url"] == null or .["Network passphrase"] == null then error("network metadata missing")
  else {rpcUrl: .["RPC url"], networkPassphrase: .["Network passphrase"]} end')" || die "failed to resolve network metadata"
IS_MAINNET="$(jq '.networkPassphrase == "Public Global Stellar Network ; September 2015"' \
  <<<"$NETWORK_METADATA")"

need stellar
need jq
need bc

[[ -n "$DEPLOYER" ]] || die "--deployer is required"
LEVELS_CHANGE="Changes are possible but require changing the circuits' component main parameters \
and circuit-levels.sh, generating new keys, and redeploying the verifiers"
[[ "$ASP_LEVELS" == "$CIRCUIT_ASP_LEVELS" ]] \
  || die "--asp-levels must match the allowlist depth in the circuits, $CIRCUIT_ASP_LEVELS. $LEVELS_CHANGE"
[[ "$POOL_LEVELS" == "$CIRCUIT_POOL_LEVELS" ]] \
  || die "--pool-levels must match the commitment tree depth in the circuits, $CIRCUIT_POOL_LEVELS. $LEVELS_CHANGE"
[[ "$FEE" =~ ^[0-9]+$ ]] || die "--fee must be a whole number in the token's smallest unit"
[[ "$MIN_DEPOSIT" =~ ^[0-9]+$ ]] || die "--min-deposit must be a whole number in the token's smallest unit"
[[ "$MAX_DEPOSIT" =~ ^[0-9]+$ ]] || die "--max-deposit must be a whole number in the token's smallest unit"
[[ -n "$KDF_DOMAIN" ]] || die "--kdf-domain is required"
# The contracts' `Curve` variant, and the `curve` a snarkjs verification key names.
case "$CURVE" in
  bn254) CURVE_VARIANT=Bn254; CURVE_PRIME=bn128 ;;
  bls12-381) CURVE_VARIANT=Bls12_381; CURVE_PRIME=bls12381 ;;
  *) die "unknown --curve '$CURVE' (use bn254 or bls12-381)" ;;
esac
# The text of zk_primitives::Curve::warning.
[[ "$CURVE" != bn254 ]] \
  || warn "BN254 is deprecated: tower number field sieve attacks put its security below 100 bits, short of the 128 it was designed for. Use BLS12-381 unless you need BN254."

if [[ -n "$VK_JSON" && -n "$VK_FILE" ]]; then
  die "use only one of --vk-json or --vk-file"
fi
if [[ -n "$GVK_AUTHORITY_PUB_KEY_JSON" && -n "$GVK_AUTHORITY_PUB_KEY_FILE" ]]; then
  die "use only one of --gvk-authority-pubkey or --gvk-authority-pubkey-file"
fi

if [[ "$IS_MAINNET" == "true" ]]; then
  [[ "$YES" == "true" ]] || die "mainnet requires --yes"
  if [[ -z "$RELEASE_DIR" ]]; then
    [[ "$ALLOW_UNVERIFIED" == "true" ]] \
      || die "mainnet deploys only the contracts of a release; pass --release-dir, or" \
        "--allow-unverified to build them locally"
    warn "building the contracts locally instead of deploying a release," \
      "because of --allow-unverified"
  fi
fi

if [[ ${#POOL_SPECS[@]} -eq 0 ]]; then
  NATIVE_TOKEN_ID="$(stellar contract id asset --asset native --network "$NETWORK" 2>/dev/null || true)"
  NATIVE_TOKEN_ID="$(strip_surrounding_quotes "$NATIVE_TOKEN_ID")"
  [[ -n "$NATIVE_TOKEN_ID" ]] || die "failed to resolve native XLM token contract id for network '$NETWORK'"
  POOL_SPECS+=("native:$NATIVE_TOKEN_ID")
fi

POOL_BODY_SPECS=()
POOL_POLICY_SUFFIXES=()
POOL_GVK_MODES=()
POOL_VERIFIER_KEYS=()
POOL_TOKEN_IDS=()
POOL_ASSET_JSONS=()
POOL_FEES=()
POOL_MIN_DEPOSITS=()
POOL_MAX_DEPOSITS=()
NEEDS_GVK_POOL=false

_ps_i=0
_ps_len="$(array_len POOL_SPECS)"
while [[ "$_ps_i" -lt "$_ps_len" ]]; do
  spec="$(strip_surrounding_quotes "${POOL_SPECS[$_ps_i]}")"
  resolve_pool_spec "$spec"
  policy_suffix="$POOL_SPEC_POLICY_SUFFIX"
  gvk_mode="$POOL_SPEC_GVK_MODE"
  body="$(strip_surrounding_quotes "$POOL_SPEC_BODY")"
  pool_fee="${POOL_SPEC_FEE:-$FEE}"
  pool_min_deposit="${POOL_SPEC_MIN_DEPOSIT:-$MIN_DEPOSIT}"
  pool_max_deposit="${POOL_SPEC_MAX_DEPOSIT:-$MAX_DEPOSIT}"
  check_pool_amounts "pool spec '$spec'" "$pool_fee" "$pool_min_deposit" "$pool_max_deposit"

  if [[ "$POOL_SPEC_HAS_POLICY_PREFIX" == "false" ]]; then
    policy_suffix="$POLICY_FLAGS_SUFFIX"
  fi
  if [[ "$SKIP_INIT" != "true" && "$POOL_SPEC_HAS_POLICY_PREFIX" == "false" && "$POLICY_FLAGS_EXPLICIT" != "true" ]]; then
    die "pool spec '$spec' has no policy flags; prefix with none:/allowlist:/blocklist:/allowlist-blocklist:, or pass --policy-flags"
  fi

  asset_kind="${body%%:*}"
  if ! is_asset_spec_prefix "$asset_kind"; then
    die "invalid pool spec '$spec': expected asset spec native:|classic: after optional policy:/gvk-mode:/fee=:/min=:/max=: prefixes"
  fi
  # Checks every token before deploying anything; `set -e` stops the script on a refusal.
  token_and_asset="$(parse_pool_spec "$body")"

  verifier_key="$(verifier_key_for "$policy_suffix" "$gvk_mode")"
  if [[ "$gvk_mode" != "off" ]]; then
    NEEDS_GVK_POOL=true
  fi

  POOL_BODY_SPECS+=("$body")
  POOL_POLICY_SUFFIXES+=("$policy_suffix")
  POOL_GVK_MODES+=("$gvk_mode")
  POOL_VERIFIER_KEYS+=("$verifier_key")
  POOL_TOKEN_IDS+=("${token_and_asset%%$'\n'*}")
  POOL_ASSET_JSONS+=("${token_and_asset#*$'\n'}")
  POOL_FEES+=("$pool_fee")
  POOL_MIN_DEPOSITS+=("$pool_min_deposit")
  POOL_MAX_DEPOSITS+=("$pool_max_deposit")
  _ps_i=$((_ps_i + 1))
done

UNIQUE_VERIFIER_KEYS=()
_ps_i=0
_ps_len="$(array_len POOL_VERIFIER_KEYS)"
while [[ "$_ps_i" -lt "$_ps_len" ]]; do
  key="${POOL_VERIFIER_KEYS[$_ps_i]}"
  found=false
  _u_i=0
  _u_len="$(array_len UNIQUE_VERIFIER_KEYS)"
  while [[ "$_u_i" -lt "$_u_len" ]]; do
    if [[ "${UNIQUE_VERIFIER_KEYS[$_u_i]}" == "$key" ]]; then
      found=true
      break
    fi
    _u_i=$((_u_i + 1))
  done
  if [[ "$found" == "false" ]]; then
    UNIQUE_VERIFIER_KEYS+=("$key")
  fi
  _ps_i=$((_ps_i + 1))
done

GVK_AUTHORITY_PUB_KEY_COMPACT=""
if [[ "$NEEDS_GVK_POOL" == "true" ]]; then
  load_gvk_authority_pub_key \
    || die "gvk-viewonly/gvk-traceable pools require --gvk-authority-pubkey or --gvk-authority-pubkey-file"
elif [[ -n "$GVK_AUTHORITY_PUB_KEY_JSON" || -n "$GVK_AUTHORITY_PUB_KEY_FILE" ]]; then
  die "gvk authority pub key was provided but no pool uses gvk-viewonly or gvk-traceable"
fi

resolve_address() {
  local input="$1"
  if [[ "$input" =~ ^[GC][A-Z0-9]{55}$ ]]; then
    echo "$input"
    return
  fi
  if addr="$(stellar keys address "$input" 2>/dev/null)"; then
    echo "$addr"
    return
  fi
  echo "$input"
}

DEPLOYER_ADDR="$(resolve_address "$DEPLOYER")"
if [[ -z "$ADMIN" ]]; then
  ADMIN_ADDR="$DEPLOYER_ADDR"
else
  ADMIN_ADDR="$(resolve_address "$ADMIN")"
fi

get_latest_ledger_seq() {
  local out seq
  out="$(stellar ledger latest --network "$NETWORK" 2>&1)" || {
    echo "$out" >&2
    die "failed to query latest ledger via 'stellar ledger latest' (is your Stellar CLI up to date?)"
  }
  seq="$(grep -Eo '^Sequence:[[:space:]]*[0-9]+' <<<"$out" | grep -Eo '[0-9]+' | head -1 || true)"
  [[ -n "$seq" ]] || { echo "$out" >&2; die "failed to parse ledger sequence from 'stellar ledger latest' output"; }
  echo "$seq"
}

build_verifier_wasm_for_key() {
  local key="$1"
  local wasm_name vk_path tmp_vk=""
  wasm_name="$(verifier_wasm_name_for_key "$key")"

  if [[ "$key" == AB* && -n "$VK_FILE" ]]; then
    [[ -f "$VK_FILE" ]] || die "vk file not found: $VK_FILE"
    vk_path="$VK_FILE"
  elif [[ "$key" == AB* && -n "$VK_JSON" ]]; then
    tmp_vk="$(mktemp "${TMPDIR:-/tmp}/deploy-vk.XXXXXX.json")"
    printf '%s' "$VK_JSON" > "$tmp_vk"
    vk_path="$tmp_vk"
  else
    vk_path="$(default_vk_file "$NETWORK" "$key")"
    [[ -f "$vk_path" ]] || die "VK not found for verifier key '$key': $vk_path (pass --vk-file for AB or AB_gvk_*)"
  fi
  check_vk_curve "$vk_path"

  step "building verifier WASM for $(policy_suffix_label "$key") from $vk_path"
  "$SCRIPT_DIR/../../scripts/build-verifier-with-vk.sh" \
    "$vk_path" --out-dir "$WASM_DIR" --wasm-name "$wasm_name"
  [[ -z "$tmp_vk" ]] || rm -f "$tmp_vk"
}

# The network names uploaded code by the SHA-256 of its bytes.
wasm_hash() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Dies unless release file $1 has the hash the release's SHA256SUMS lists for it.
release_summed() {
  [[ -f "$RELEASE_DIR/$1" && "$(wasm_hash "$RELEASE_DIR/$1")" \
    == "$(awk -v f="$1" '$2 == f { print $1 }' "$RELEASE_DIR/SHA256SUMS")" ]] \
    || die "$1 is missing from $RELEASE_DIR or does not match its SHA256SUMS; download the" \
      "release again into a new directory"
}

# Copies release Wasm $1 to $2, dying unless its own meta builds exactly one package, $3, and,
# for a verifier, with exactly one feature, $4.
release_wasm() {
  local opts held
  release_summed "$1"
  opts="$(stellar contract info meta --quiet --wasm "$RELEASE_DIR/$1" --output json \
    | jq -r '.[].sc_meta_v0 | select(.key == "bldopt") | .val')" \
    || die "cannot read the meta of $RELEASE_DIR/$1"
  held="${opts//$'\n'/ }"
  [[ "$(grep '^--package=' <<<"$opts")" == "--package=$3" ]] \
    && [[ -z "${4:-}" || "$(grep '^--features=' <<<"$opts")" == "--features=$4" ]] \
    || die "$1 is not the build of $3${4:+ with --features=$4} that contracts.json lists: its" \
      "meta must hold exactly one bldopt=--package=$3${4:+ and one bldopt=--features=$4}, but" \
      "holds: ${held:-no bldopt}; do not deploy this release"
  cp "$RELEASE_DIR/$1" "$2"
}

# Copies the release's Wasm of package $1 to $2.
release_contract() {
  local file
  file="$(jq -r --arg p "$1" 'first(.contracts[] | select(.package == $p) | .file) // empty' \
    "$RELEASE_JSON")"
  [[ -n "$file" ]] || die "$RELEASE_JSON has no Wasm for package $1"
  release_wasm "$file" "$2" "$1"
}

if [[ -n "$RELEASE_DIR" ]]; then
  [[ -z "$VK_JSON$VK_FILE" && "$SKIP_INIT" != "true" ]] \
    || die "--release-dir cannot be combined with --vk-json, --vk-file, or --skip-init"
  [[ -f "$RELEASE_DIR/SHA256SUMS" ]] \
    || die "$RELEASE_DIR/SHA256SUMS not found; pass the directory gh release download wrote the" \
      "release to"

  step "verify the attestation of $RELEASE_DIR/SHA256SUMS"
  unverified="cannot verify that contracts-release.yml in $RELEASE_REPO attested $RELEASE_DIR/SHA256SUMS"
  next="gh's error above says why. For a release from another repository, pass --release-repo OWNER/REPO"
  if ! command -v gh >/dev/null 2>&1; then
    unverified+=": gh is not installed"
    next="install the GitHub CLI and run gh auth login"
  elif gh attestation verify "$RELEASE_DIR/SHA256SUMS" \
    --repo "$RELEASE_REPO" --source-ref refs/heads/main --deny-self-hosted-runners \
    --cert-identity "https://github.com/$RELEASE_REPO/.github/workflows/contracts-release.yml@refs/heads/main" \
    >&2; then
    unverified=""
  fi
  if [[ -n "$unverified" ]]; then
    [[ "$ALLOW_UNVERIFIED" == "true" ]] \
      || die "$unverified; $next. --allow-unverified deploys it without this check"
    warn "$unverified; deploying it anyway because of --allow-unverified"
  fi

  release_summed contracts.json
  RELEASE_JSON="$RELEASE_DIR/contracts.json"
  release_repo="$(jq -r '.repo // empty' "$RELEASE_JSON")"
  [[ -n "$release_repo" ]] \
    || die "$RELEASE_JSON names no repository, because build-contracts.sh ran without --tag and" \
      "--repo; run it again with both, or download a published release"
  [[ "$release_repo" == "$RELEASE_REPO" ]] \
    || die "$RELEASE_JSON names repository $release_repo, not $RELEASE_REPO;" \
      "pass --release-repo for a release from another repository"
  # A fresh directory, so no file from an earlier local build can be deployed.
  WASM_DIR="$(mktemp -d)"
  trap 'rm -rf "$WASM_DIR"' EXIT
fi

ASP_MEMBERSHIP_WASM="$WASM_DIR/asp_membership.wasm"
ASP_NON_MEMBERSHIP_WASM="$WASM_DIR/asp_non_membership.wasm"
PUBLIC_KEY_REGISTRY_WASM="$WASM_DIR/public_key_registry.wasm"
POOL_WASM="$WASM_DIR/pool.wasm"
POOL_GVK_WASM="$WASM_DIR/pool-gvk.wasm"
REGISTRY_VERIFIER_WASM="$WASM_DIR/$(verifier_wasm_name_for_key keyOwnership)"
REGISTRY_VK="$ROOT_DIR/deployments/$NETWORK/circuit_keys/$CURVE/keyOwnership_vk.json"

if [[ -n "$RELEASE_DIR" ]]; then
  step "check the release's Wasm"
  RELEASE_NETWORK=""
  for key in "${UNIQUE_VERIFIER_KEYS[@]}" keyOwnership; do
    if [[ "$key" == keyOwnership ]]; then
      vk="$REGISTRY_VK"
    else
      vk="$(default_vk_file "$NETWORK" "$key")"
    fi
    [[ -f "$vk" ]] || die "no key file for key name $(policy_suffix_label "$key"): $vk"
    check_vk_curve "$vk"
    # Two networks can share a key file; prefer this network's build of it.
    entry="$(jq -c --arg h "$(wasm_hash "$vk")" --arg n "$NETWORK" '
      [.contracts[] | select(.package == "circom-groth16-verifier" and .vk_sha256 == $h)]
      | (map(select(.network == $n)) + .)[0] // empty' "$RELEASE_JSON")"
    [[ -n "$entry" ]] \
      || die "the release has no verifier for key name $(policy_suffix_label "$key") built from" \
        "$vk; deploy from a release published after this key file was committed, as DEPLOY.md's" \
        "Deploy from a release describes"
    file="$(jq -r .file <<<"$entry")"
    net="$(jq -r .network <<<"$entry")"
    [[ "$(jq -r .key_name <<<"$entry")" == "$key" && "$(jq -r .curve <<<"$entry")" == "$CURVE" ]] \
      || die "contracts.json lists $file as built from $vk, but not with key name" \
        "$(policy_suffix_label "$key") and curve $CURVE"
    [[ -z "$RELEASE_NETWORK" || "$net" == "$RELEASE_NETWORK" ]] \
      || die "the release's verifiers for this deployment were built for both $RELEASE_NETWORK and $net"
    [[ "$IS_MAINNET" != "true" || "$net" == "$NETWORK" ]] \
      || die "$file was built for network $net, and mainnet deploys only verifiers built for" \
        "$NETWORK; commit $NETWORK's key files and features, then deploy from a release" \
        "published after them, as DEPLOY.md's Deploy from a release describes"
    RELEASE_NETWORK="$net"
    release_wasm "$file" "$WASM_DIR/$(verifier_wasm_name_for_key "$key")" circom-groth16-verifier \
      "$(printf 'vk-%s-%s-%s' "$net" "$CURVE" "${key:-none}" | tr '[:upper:]' '[:lower:]' | tr _ -)"
  done
  release_contract asp-membership "$ASP_MEMBERSHIP_WASM"
  release_contract asp-non-membership "$ASP_NON_MEMBERSHIP_WASM"
  release_contract public-key-registry "$PUBLIC_KEY_REGISTRY_WASM"
  release_contract pool "$POOL_WASM"
  release_contract pool-gvk "$POOL_GVK_WASM"
else
  step "build contracts"
  mkdir -p "$WASM_DIR"
  for pkg in asp-membership asp-non-membership public-key-registry pool; do
    stellar contract build --manifest-path "$ROOT_DIR/Cargo.toml" --out-dir "$WASM_DIR" --optimize \
      --package "$pkg" >/dev/null
  done
  if [[ "$NEEDS_GVK_POOL" == "true" ]]; then
    stellar contract build --manifest-path "$ROOT_DIR/Cargo.toml" --out-dir "$WASM_DIR" --optimize \
      --package pool-gvk >/dev/null
    cp "$WASM_DIR/pool_gvk.wasm" "$WASM_DIR/pool-gvk.wasm"
  fi

  if [[ "$SKIP_INIT" != "true" ]]; then
    _u_i=0
    _u_len="$(array_len UNIQUE_VERIFIER_KEYS)"
    while [[ "$_u_i" -lt "$_u_len" ]]; do
      build_verifier_wasm_for_key "${UNIQUE_VERIFIER_KEYS[$_u_i]}"
      _u_i=$((_u_i + 1))
    done

    [[ -f "$REGISTRY_VK" ]] || die "VK not found for the registry verifier: $REGISTRY_VK"
    check_vk_curve "$REGISTRY_VK"
    step "building verifier WASM for the public key registry from $REGISTRY_VK"
    "$SCRIPT_DIR/../../scripts/build-verifier-with-vk.sh" \
      "$REGISTRY_VK" --out-dir "$WASM_DIR" --wasm-name "$(basename "$REGISTRY_VERIFIER_WASM")"
    [[ -f "$REGISTRY_VERIFIER_WASM" ]] || die "missing wasm: $REGISTRY_VERIFIER_WASM"
  fi
fi

[[ -f "$ASP_MEMBERSHIP_WASM" ]] || die "missing wasm: $ASP_MEMBERSHIP_WASM"
[[ -f "$ASP_NON_MEMBERSHIP_WASM" ]] || die "missing wasm: $ASP_NON_MEMBERSHIP_WASM"
[[ -f "$PUBLIC_KEY_REGISTRY_WASM" ]] || die "missing wasm: $PUBLIC_KEY_REGISTRY_WASM"
[[ -f "$POOL_WASM" ]] || die "missing wasm: $POOL_WASM"
if [[ "$NEEDS_GVK_POOL" == "true" ]]; then
  [[ -f "$POOL_GVK_WASM" ]] || die "missing wasm: $POOL_GVK_WASM"
fi

ASP_MEMBERSHIP_WASM_HASH="$(wasm_hash "$ASP_MEMBERSHIP_WASM")"
ASP_NON_MEMBERSHIP_WASM_HASH="$(wasm_hash "$ASP_NON_MEMBERSHIP_WASM")"
REGISTRY_VERIFIER_WASM_HASH=""
[[ "$SKIP_INIT" == "true" ]] || REGISTRY_VERIFIER_WASM_HASH="$(wasm_hash "$REGISTRY_VERIFIER_WASM")"

deploy_contract() {
  local name="$1"
  local wasm="$2"
  shift 2
  local output
  if [[ $# -gt 0 ]]; then
    output="$(stellar contract deploy --wasm "$wasm" --source-account "$DEPLOYER" --network "$NETWORK" -- "$@" 2>&1)"
  else
    output="$(stellar contract deploy --wasm "$wasm" --source-account "$DEPLOYER" --network "$NETWORK" 2>&1)"
  fi
  local id
  id="$(grep -Eo 'C[A-Z0-9]{55}' <<<"$output" | head -1 || true)"
  [[ -n "$id" ]] || { echo "$output" >&2; die "failed to parse contract id for $name"; }
  echo "$id"
}

verify_deployed_gvk() {
  local id="$1" expected_mode key coord hex expected actual mode
  expected_mode="$(gvk_mode_constructor_arg "$2")"
  key="$(stellar contract invoke --id "$id" --source-account "$DEPLOYER" --network "$NETWORK" --send=no -- get_admin_view_key)" \
    || die "failed to read AdminViewKey from pool $id"
  # The CLI prints U256 as decimal, the config as hex.
  for coord in x y; do
    hex="$(jq -r ".$coord | ltrimstr(\"0x\") | ascii_upcase" <<<"$GVK_AUTHORITY_PUB_KEY_COMPACT")"
    expected="$(BC_LINE_LENGTH=0 bc <<<"ibase=16; $hex")"
    actual="$(jq -r ".$coord" <<<"$key" 2>/dev/null)"
    [[ "$actual" == "$expected" ]] || die "pool $id AdminViewKey.$coord mismatch: chain=$actual expected=$expected"
  done
  mode="$(stellar contract invoke --id "$id" --source-account "$DEPLOYER" --network "$NETWORK" --send=no -- get_gvk_mode)" \
    || die "failed to read GvkMode from pool $id"
  [[ "$mode" == "$expected_mode" ]] || die "pool $id GvkMode mismatch: chain=$mode expected=$expected_mode"
}

step "deploy asp-membership"
if [[ "$SKIP_INIT" != "true" ]]; then
  ASP_MEMBERSHIP_ID="$(deploy_contract asp-membership "$ASP_MEMBERSHIP_WASM" --admin "$ADMIN_ADDR" \
    --curve "$CURVE_VARIANT" --levels "$ASP_LEVELS")"
else
  ASP_MEMBERSHIP_ID="$(deploy_contract asp-membership "$ASP_MEMBERSHIP_WASM")"
fi

step "deploy asp-non-membership"
if [[ "$SKIP_INIT" != "true" ]]; then
  ASP_NON_MEMBERSHIP_ID="$(deploy_contract asp-non-membership "$ASP_NON_MEMBERSHIP_WASM" --admin "$ADMIN_ADDR" \
    --curve "$CURVE_VARIANT")"
else
  ASP_NON_MEMBERSHIP_ID="$(deploy_contract asp-non-membership "$ASP_NON_MEMBERSHIP_WASM")"
fi

if [[ "$SKIP_INIT" == "true" ]]; then
  _uniq_len="$(array_len UNIQUE_VERIFIER_KEYS)"
  if [[ "$_uniq_len" -gt 1 ]]; then
    die "--skip-init supports at most one verifier key; deploy without --skip-init for mixed verifiers"
  fi

  if [[ "$_uniq_len" -eq 1 ]]; then
    skip_init_verifier_key="${UNIQUE_VERIFIER_KEYS[0]}"
  elif [[ "$POLICY_FLAGS_EXPLICIT" == "true" ]]; then
    skip_init_verifier_key="$(verifier_key_for "$POLICY_FLAGS_SUFFIX" "off")"
  else
    die "--skip-init requires policy flags (--policy-flags or pool prefix none:/allowlist:/blocklist:/allowlist-blocklist:)"
  fi

  verifier_wasm="$WASM_DIR/$(verifier_wasm_name_for_key "$skip_init_verifier_key")"
  [[ -f "$verifier_wasm" ]] \
    || die "missing verifier wasm for $(policy_suffix_label "$skip_init_verifier_key") (run build-verifier-with-vk.sh or deploy without --skip-init)"
  step "deploy circom-groth16-verifier ($(policy_suffix_label "$skip_init_verifier_key"))"
  set_verifier_id "$skip_init_verifier_key" "$(deploy_contract circom-groth16-verifier "$verifier_wasm")"
else
  _u_i=0
  _u_len="$(array_len UNIQUE_VERIFIER_KEYS)"
  while [[ "$_u_i" -lt "$_u_len" ]]; do
    key="${UNIQUE_VERIFIER_KEYS[$_u_i]}"
    verifier_wasm="$WASM_DIR/$(verifier_wasm_name_for_key "$key")"
    [[ -f "$verifier_wasm" ]] || die "missing wasm: $verifier_wasm"
    step "deploy circom-groth16-verifier ($(policy_suffix_label "$key"))"
    set_verifier_id "$key" "$(deploy_contract circom-groth16-verifier "$verifier_wasm")"
    _u_i=$((_u_i + 1))
  done
fi

REGISTRY_VERIFIER_ID=""
if [[ "$SKIP_INIT" != "true" ]]; then
  step "deploy circom-groth16-verifier (public key registry)"
  REGISTRY_VERIFIER_ID="$(deploy_contract circom-groth16-verifier "$REGISTRY_VERIFIER_WASM")"
fi

step "deploy public-key-registry"
if [[ "$SKIP_INIT" != "true" ]]; then
  PUBLIC_KEY_REGISTRY_ID="$(deploy_contract public-key-registry "$PUBLIC_KEY_REGISTRY_WASM" \
    --curve "$CURVE_VARIANT" --kdf-domain "$KDF_DOMAIN" --verifier "$REGISTRY_VERIFIER_ID")"
else
  PUBLIC_KEY_REGISTRY_ID="$(deploy_contract public-key-registry "$PUBLIC_KEY_REGISTRY_WASM")"
fi

POOL_IDS=()
POOL_DEPLOYMENT_LEDGERS=()

_pool_i=0
_pool_len="$(array_len POOL_BODY_SPECS)"
while [[ "$_pool_i" -lt "$_pool_len" ]]; do
  body="$(strip_surrounding_quotes "${POOL_BODY_SPECS[$_pool_i]}")"
  policy_suffix="${POOL_POLICY_SUFFIXES[$_pool_i]}"
  gvk_mode="${POOL_GVK_MODES[$_pool_i]}"
  verifier_key="${POOL_VERIFIER_KEYS[$_pool_i]}"
  token_id="${POOL_TOKEN_IDS[$_pool_i]}"
  pool_fee="${POOL_FEES[$_pool_i]}"
  pool_min_deposit="${POOL_MIN_DEPOSITS[$_pool_i]}"
  pool_max_deposit="${POOL_MAX_DEPOSITS[$_pool_i]}"

  pool_deployment_ledger="$(get_latest_ledger_seq)"
  step "deploy pool ($(policy_suffix_label "$verifier_key"), gvk=$gvk_mode, fee=$pool_fee," \
    "min=$pool_min_deposit, max=$pool_max_deposit) for spec '$body'"
  if [[ "$SKIP_INIT" != "true" ]]; then
    verifier_id="$(get_verifier_id "$verifier_key")"
    [[ -n "$verifier_id" ]] || die "internal error: missing verifier id for key '$verifier_key'"
    if [[ "$gvk_mode" == "off" ]]; then
      pool_id="$(deploy_contract pool "$POOL_WASM" \
        --admin "$ADMIN_ADDR" --token "$token_id" --curve "$CURVE_VARIANT" \
        --verifier "$verifier_id" \
        --asp-membership "$ASP_MEMBERSHIP_ID" --asp-non-membership "$ASP_NON_MEMBERSHIP_ID" \
        --asp-membership-wasm-hash "$ASP_MEMBERSHIP_WASM_HASH" \
        --asp-non-membership-wasm-hash "$ASP_NON_MEMBERSHIP_WASM_HASH" \
        --fee "$pool_fee" --minimum-deposit-amount "$pool_min_deposit" \
        --maximum-deposit-amount "$pool_max_deposit" --levels "$POOL_LEVELS" \
        --policy-flags "$(policy_flags_constructor_arg "$policy_suffix")" \
        --kdf-domain "$KDF_DOMAIN")"
    else
      pool_id="$(deploy_contract pool-gvk "$POOL_GVK_WASM" \
        --admin "$ADMIN_ADDR" --token "$token_id" --curve "$CURVE_VARIANT" \
        --verifier "$verifier_id" \
        --asp-membership "$ASP_MEMBERSHIP_ID" --asp-non-membership "$ASP_NON_MEMBERSHIP_ID" \
        --asp-membership-wasm-hash "$ASP_MEMBERSHIP_WASM_HASH" \
        --asp-non-membership-wasm-hash "$ASP_NON_MEMBERSHIP_WASM_HASH" \
        --fee "$pool_fee" --minimum-deposit-amount "$pool_min_deposit" \
        --maximum-deposit-amount "$pool_max_deposit" --levels "$POOL_LEVELS" \
        --policy-flags "$(policy_flags_constructor_arg "$policy_suffix")" \
        --kdf-domain "$KDF_DOMAIN" \
        --admin-view-key "$GVK_AUTHORITY_PUB_KEY_COMPACT" \
        --gvk-mode "$(gvk_mode_constructor_arg "$gvk_mode")")"
      verify_deployed_gvk "$pool_id" "$gvk_mode"
    fi
  else
    if [[ "$gvk_mode" == "off" ]]; then
      pool_id="$(deploy_contract pool "$POOL_WASM")"
    else
      pool_id="$(deploy_contract pool-gvk "$POOL_GVK_WASM")"
    fi
  fi

  POOL_IDS+=("$pool_id")
  POOL_DEPLOYMENT_LEDGERS+=("$pool_deployment_ledger")
  _pool_i=$((_pool_i + 1))
done

{
  cat >&2 <<__DEPLOY_SUMMARY__

  ┌─────────────────────────────────────────────────────────────────┐
  │                    ✅ DEPLOYMENT SUCCESSFUL                      │
  └─────────────────────────────────────────────────────────────────┘

Deployment complete
  Network:             $NETWORK
  Deployer:            $DEPLOYER_ADDR
  Admin:               $ADMIN_ADDR
  KDF domain:          $KDF_DOMAIN
  ASP membership:      $ASP_MEMBERSHIP_ID
  ASP non-membership:  $ASP_NON_MEMBERSHIP_ID
  Public key registry: $PUBLIC_KEY_REGISTRY_ID
  Registry verifier:   ${REGISTRY_VERIFIER_ID:-none}
  Pools deployed:      ${#POOL_IDS[@]}
  Constructed:         $([[ "$SKIP_INIT" == "true" ]] && echo "no" || echo "yes")
__DEPLOY_SUMMARY__
  _vi=0
  _vlen="$(array_len VERIFIER_KEY_LIST)"
  while [[ "$_vi" -lt "$_vlen" ]]; do
    printf '  Verifier (%s):     %s\n' "$(policy_suffix_label "${VERIFIER_KEY_LIST[$_vi]}")" "${VERIFIER_ID_LIST[$_vi]}" >&2
    _vi=$((_vi + 1))
  done
  _pi=0
  _plen="$(array_len POOL_IDS)"
  while [[ "$_pi" -lt "$_plen" ]]; do
    printf '  Pool[%s] (%s/%s):   %s\n' "$_pi" \
      "$(policy_suffix_label "${POOL_VERIFIER_KEYS[$_pi]}")" \
      "${POOL_GVK_MODES[$_pi]}" \
      "${POOL_IDS[$_pi]}" >&2
    _pi=$((_pi + 1))
  done
}

verifiers_json="\"verifiers\":{"
_vi=0
_vlen="$(array_len VERIFIER_KEY_LIST)"
while [[ "$_vi" -lt "$_vlen" ]]; do
  key="${VERIFIER_KEY_LIST[$_vi]}"
  id="${VERIFIER_ID_LIST[$_vi]}"
  [[ "$_vi" -gt 0 ]] && verifiers_json+=","
  verifiers_json+="\"$key\":\"$id\""
  _vi=$((_vi + 1))
done
verifiers_json+="}"

pools_json="["
_pi=0
_plen="$(array_len POOL_IDS)"
while [[ "$_pi" -lt "$_plen" ]]; do
  policy_suffix="${POOL_POLICY_SUFFIXES[$_pi]}"
  gvk_mode="${POOL_GVK_MODES[$_pi]}"
  flags_json="$(policy_flags_to_json_array "$policy_suffix")"
  entry="{\"poolContractId\":\"${POOL_IDS[$_pi]}\",\"tokenContractId\":\"${POOL_TOKEN_IDS[$_pi]}\",\"deploymentLedger\":${POOL_DEPLOYMENT_LEDGERS[$_pi]},\"enabled\":true,\"policyFlags\":${flags_json},\"asset\":${POOL_ASSET_JSONS[$_pi]}"
  if [[ "$gvk_mode" != "off" ]]; then
    entry+=",\"gvkMode\":\"$(gvk_mode_to_json "$gvk_mode")\",\"gvkAuthorityPubKey\":$GVK_AUTHORITY_PUB_KEY_COMPACT"
  fi
  entry+="}"
  [[ "$_pi" -gt 0 ]] && pools_json+=","
  pools_json+="$entry"
  _pi=$((_pi + 1))
done
pools_json+="]"

registry_verifier_json=""
[[ -z "$REGISTRY_VERIFIER_ID" ]] \
  || registry_verifier_json=",\"public_key_registry_verifier\":\"$REGISTRY_VERIFIER_ID\",\"public_key_registry_verifier_wasm_hash\":\"$REGISTRY_VERIFIER_WASM_HASH\""

contracts_release_json=""
if [[ -n "$RELEASE_DIR" ]]; then
  code_json="$({
    printf '%s %s\n' "$ASP_MEMBERSHIP_ID" "$ASP_MEMBERSHIP_WASM_HASH" \
      "$ASP_NON_MEMBERSHIP_ID" "$ASP_NON_MEMBERSHIP_WASM_HASH" \
      "$PUBLIC_KEY_REGISTRY_ID" "$(wasm_hash "$PUBLIC_KEY_REGISTRY_WASM")" \
      "$REGISTRY_VERIFIER_ID" "$REGISTRY_VERIFIER_WASM_HASH"
    _vi=0
    while [[ "$_vi" -lt "$(array_len VERIFIER_KEY_LIST)" ]]; do
      printf '%s %s\n' "${VERIFIER_ID_LIST[$_vi]}" \
        "$(wasm_hash "$WASM_DIR/$(verifier_wasm_name_for_key "${VERIFIER_KEY_LIST[$_vi]}")")"
      _vi=$((_vi + 1))
    done
    _pi=0
    while [[ "$_pi" -lt "$(array_len POOL_IDS)" ]]; do
      pool_wasm="$POOL_WASM"
      [[ "${POOL_GVK_MODES[$_pi]}" == "off" ]] || pool_wasm="$POOL_GVK_WASM"
      printf '%s %s\n' "${POOL_IDS[$_pi]}" "$(wasm_hash "$pool_wasm")"
      _pi=$((_pi + 1))
    done
  } | jq -Rn '[inputs | split(" ") | {key: .[0], value: .[1]}] | from_entries')"
  contracts_release_json=",\"contracts_release\":$(jq -c --arg repo "$RELEASE_REPO" \
    --arg network "$RELEASE_NETWORK" --argjson code "$code_json" \
    '{tag, repo: $repo, network: $network, commit, release_url, source_sha256: .source.sha256,
      code: $code}' "$RELEASE_JSON")"
fi

DEPLOY_JSON="{\"network\":\"$NETWORK\",\"kdf_domain\":$(jq -Rn --arg d "$KDF_DOMAIN" '$d'),\"curve\":\"$CURVE\",\"deployer\":\"$DEPLOYER_ADDR\",\"admin\":\"$ADMIN_ADDR\",\"asp_membership\":\"$ASP_MEMBERSHIP_ID\",\"added_asp_memberships\":[],\"asp_non_membership\":\"$ASP_NON_MEMBERSHIP_ID\",\"asp_membership_wasm_hash\":\"$ASP_MEMBERSHIP_WASM_HASH\",\"asp_non_membership_wasm_hash\":\"$ASP_NON_MEMBERSHIP_WASM_HASH\",${verifiers_json},\"public_key_registry\":\"$PUBLIC_KEY_REGISTRY_ID\"${registry_verifier_json},\"pools\":$pools_json${contracts_release_json}}"

DEPLOYMENTS_DIR="$ROOT_DIR/deployments/$NETWORK"
mkdir -p "$DEPLOYMENTS_DIR"
DEPLOY_JSON_PRETTY="$(printf '%s\n' "$DEPLOY_JSON" | jq --argjson metadata "$NETWORK_METADATA" '. + $metadata')"
printf '%s\n' "$DEPLOY_JSON_PRETTY" > "$DEPLOYMENTS_DIR/deployments.json"
printf '%s\n' "$DEPLOY_JSON_PRETTY"

# A --skip-init deployment runs no constructors, so it stores no admin and every check would fail.
if [[ "$SKIP_INIT" != "true" ]]; then
  step "verify the deployment against its manifest"
  verify=("$SCRIPT_DIR/verify-deployment.sh" "$NETWORK" \
    --manifest "$DEPLOYMENTS_DIR/deployments.json")
  [[ "$ALLOW_UNVERIFIED" != "true" ]] || verify+=(--allow-unverified)
  "${verify[@]}" >&2
fi
