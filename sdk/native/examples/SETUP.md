# SDK Examples Setup Guide

This guide walks through the one-time setup needed to run the examples in
[`sdk/native/examples/`](./). It targets the checked-in **Stellar testnet**
deployment by default.

The examples use a shared environment-variable contract defined in
[`common/mod.rs`](./common/mod.rs). All transact examples (`deposit`,
`transfer`, `withdraw`) must be run in **release mode**. Circuit artifacts
download automatically (see [Circuit artifacts](#circuit-artifacts)).

## Table of contents

1. [Prerequisites](#prerequisites)
2. [Create two testnet accounts](#create-two-testnet-accounts)
3. [Fund the accounts](#fund-the-accounts)
4. [Circuit artifacts](#circuit-artifacts)
5. [Onboard the wallets](#onboard-the-wallets)
6. [Local bootnode](#local-bootnode)
7. [ASP membership for allowlist pools](#asp-membership-for-allowlist-pools) (allowlist pools only — no testnet pool needs it)
8. [Environment variables](#environment-variables)
9. [Run the examples](#run-the-examples)
10. [Troubleshooting](#troubleshooting)

---

## Prerequisites

- A working Rust toolchain with `cargo`.
- The Stellar CLI (`stellar`) installed and on your `PATH`, **version 27.0 or
  later**. The `spp onboard --register` command uses `stellar tx sign
  --auto-sign`, which is not available in older releases. Run `stellar
  --version` to check.
- The `spp` CLI uses `stellar keys` to resolve accounts and sign the
  key-derivation message.
- Network access to the public Soroban testnet RPC endpoint
  (`https://soroban-testnet.stellar.org`).

## Create two testnet accounts

Most examples need one funded, onboarded account. The `transfer` example needs a
second account as the recipient, and the easiest path is to use a registered
Stellar address looked up via `SPP_RECIPIENT_ADDRESS`.

Create two keypairs and store them as aliases in the Stellar CLI. If `alice`
or `bob` already exist, pick any unused aliases and use those everywhere below
(e.g., `alice_spp` and `bob_spp`):

```bash
stellar keys generate alice --network testnet
stellar keys generate bob   --network testnet
```

> If you prefer not to use the Stellar CLI, you can generate keypairs with the
> [Stellar Laboratory](https://laboratory.stellar.org/) and export the secret
> keys. The examples themselves read the raw secret from `STELLAR_SECRET_KEY`,
> so any testnet keypair works.

Record the public addresses:

```bash
stellar keys address alice
stellar keys address bob
```

Also extract the raw secret keys for use with the examples:

```bash
stellar keys secret alice
stellar keys secret bob
```

Export Alice's secret in your shell (the examples sign with it directly):

```bash
export STELLAR_SECRET_KEY="S..."   # Alice's secret key
export SPP_RECIPIENT_ADDRESS="G..." # Bob's public address
```

> Use a throwaway testnet key only — never export a secret that controls real
> mainnet funds.

## Fund the accounts

Request testnet XLM from friendbot for both addresses:

```bash
# Replace with the actual public addresses from the previous step.
curl "https://friendbot.stellar.org/?addr=<ALICE_ADDRESS>"
curl "https://friendbot.stellar.org/?addr=<BOB_ADDRESS>"
```

## Circuit artifacts

`deposit`, `transfer`, and `withdraw` use `target/circuits-artifacts/<curve>` (the
same directory as `make circuits`). On first run they download a hashed GitHub
release there if the artifacts are not already present. No extra environment
variables.

## Onboard the wallets

The examples require the local SQLite wallet to contain derived privacy keys.
Use the `spp` CLI to onboard each account. From the repository root:

The CLI requires a runtime deployment configuration. The commands below select
the checked-in testnet deployment explicitly with
`--deployment deployments/testnet`; the CLI has no embedded deployment fallback.

```bash
# Onboard Alice's wallet. The default data dir writes the encrypted SQLite
# wallet and its key envelope to ~/.local/share/stellar-private-payments/spp.db
# (and spp.db.key).
cargo run --release -p stellar-private-payments-cli -- \
  --deployment deployments/testnet onboard \
  --account alice --accept --register

# Onboard Bob's wallet into a separate database so the examples can use it as a
# recipient without overwriting Alice's wallet.
cargo run --release -p stellar-private-payments-cli -- \
  --deployment deployments/testnet onboard \
  --account bob --accept --register \
  --data-dir ./spp-bob-wallet
```

What `spp onboard` does:

1. Unlocks or initializes the encrypted SQLite database (`spp.db`) and its
   wallet key envelope (`spp.db.key`) using `--storage-account` (defaulting to
   `--account`) via `stellar message sign`.
2. Accepts the disclaimer.
3. When privacy keys are missing, signs the key-derivation message with
   `stellar message sign` under the account alias, so the Stellar secret key
   never enters the `spp` process. The message is
   `Privacy Pool Key Derivation [v1] (<kdf_domain>) on <network> (<network_passphrase>)`,
   where `<network>` is `Mainnet` or `Testnet` (other networks show only the
   passphrase), and its second line warns that the signature gives full control of the
   account's private funds.
4. Strictly verifies the SEP-53 signature against the account's own public key,
   then derives and stores the privacy note/encryption keys and ASP blinding.
   An invalid signature or one made by another account aborts onboarding
   without saving privacy keys. Existing keys skip signing, verification, and
   derivation.
5. Optionally registers the public keys on-chain so other accounts can transfer
   to this address without knowing the raw keys.

> The `spp` CLI and the examples use different default wallet paths. The `spp`
> CLI uses the path above; the examples default to `./spp-example-wallet.sqlite`.
> Set `SPP_WALLET_PATH` to the actual wallet when running each example, as shown
> in the next section.

### Non-interactive onboarding

For unattended or CI setups, pass the bootnode and explorer URLs explicitly so
`spp onboard` does not prompt:

```bash
cargo run --release -p stellar-private-payments-cli -- \
  --deployment deployments/testnet onboard \
  --account alice --accept --register \
  --bootnode-url http://127.0.0.1:8080 \
  --explorer-url https://stellar.expert/explorer/testnet
```

If you are using the public bootnode, replace the `--bootnode-url` value with
`https://bootnode.dev-nethermind.xyz` or omit the flag and set
`SPP_BOOTNODE_URL` later for the examples.

## Local bootnode

The checked-in testnet deployment is older than the public Soroban RPC retention
window. A local bootnode is the most reliable way to keep the examples' inline
sync working:

### Docker (recommended)

```bash
cd tools/bootnode
docker compose -f docker-compose.yml -f docker-compose.no-https.yml up --build
```

The local bootnode URL is `http://127.0.0.1:8080`. Check health with:

```bash
curl http://127.0.0.1:8080/healthz
```

### Cargo

Run from the repository root:

```bash
cargo build --manifest-path tools/bootnode/Cargo.toml
export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/bootnode'
# Start Postgres first, then:
./tools/bootnode/target/debug/bootnode \
  --deployment deployments/testnet \
  --dev --insecure-http --bind 127.0.0.1:8080 \
  --upstream-rpc-url https://soroban-testnet.stellar.org \
  --database-url "$DATABASE_URL"
```

Use the local bootnode during onboarding (`--bootnode-url
http://127.0.0.1:8080`) and when running the examples by setting
`SPP_BOOTNODE_URL=http://127.0.0.1:8080`.

## ASP membership for allowlist pools

> **You can skip this section on testnet.** Every testnet pool, the default
> native XLM pool and the EURC pool included, is configured with only a
> `blocklist` policy flag, so none needs ASP membership setup. This step applies
> only to a pool deployed with the `allowlist` flag.

Before a wallet can `deposit` or `transfer` through an allowlist pool, the
pool admin must insert that wallet's ASP membership leaf into the
`asp_membership` contract.

1. Obtain the ASP membership contract ID from the deployment config:

   ```bash
   jq -r '.asp_membership' deployments/testnet/deployments.json
   ```

2. Compute the leaf for each account. The examples do not expose this directly,
   but the SDK provides `Account::derive_asp_user_leaf`. The shortest route is a
   throwaway example file under `sdk/native/examples/`, reusing the shared
   bootstrap so it picks up the same `SPP_WALLET_PATH` / `STELLAR_SECRET_KEY`
   environment as everything else:

   ```rust
   mod common;

   fn main() -> Result<(), Box<dyn std::error::Error>> {
       let config = common::load_contract_config()?;
       let storage = common::open_storage()?;
       let client = common::build_readonly_client(storage, config)?;
       let account = common::build_account(&client)?;
       common::require_onboarded(&account)?;
       println!("{}", account.derive_asp_user_leaf()?);
       Ok(())
   }
   ```

   Run it with `cargo run --release --example <name>`, once per wallet with that
   wallet's `SPP_WALLET_PATH` and `STELLAR_SECRET_KEY` exported, then delete the
   file. Note there is no `Client::account_for_secret`; an account session is
   opened with `Client::account(user_address, signer)`, which
   is what `common::build_account` wraps.

3. As the pool admin, invoke `insert_leaf` once per participant:

   ```bash
   ASP_MEMBERSHIP=$(jq -r '.asp_membership' deployments/testnet/deployments.json)
   stellar contract invoke --id "$ASP_MEMBERSHIP" \
     --source <ADMIN_IDENTITY> --network testnet -- insert_leaf --leaf <LEAF_HEX>
   ```

## Environment variables

The examples share a single env-var contract. Only `STELLAR_SECRET_KEY` is
required by most examples; everything else has a sensible default.

| Variable | Default | Required by |
| --- | --- | --- |
| `STELLAR_SECRET_KEY` | — | `account_pool`, `estimate`, `deposit`, `transfer`, `withdraw`, `plan` (also unlocks wallets created by `spp onboard` when `SPP_STORAGE_ACCOUNT` is unset) |
| `SPP_STORAGE_ACCOUNT` | unset | optional `stellar keys` alias used to unlock an encrypted `SPP_WALLET_PATH` database when `STELLAR_SECRET_KEY` is unset or differs from the storage identity |
| `SPP_RPC_URL` | `https://soroban-testnet.stellar.org` | all examples |
| `SPP_WALLET_PATH` | `./spp-example-wallet.sqlite` | all examples |
| `SPP_DEPLOYMENT_JSON` | `deployments/testnet/deployments.json` | all examples |
| `SPP_POOL_CONTRACT_ID` | first enabled pool in deployment config | account/pool/transact examples |
| `SPP_TOKEN_AMOUNT_BASE_UNITS` | `10000000` token base units | `estimate`, `deposit`, `transfer`, `withdraw`, `plan` |
| `SPP_BOOTNODE_URL` | `https://bootnode.dev-nethermind.xyz` | all examples |
| `SPP_NETWORK_PASSPHRASE` | derived from `network` in `deployments.json` | account/pool/transact examples |
| `SPP_RECIPIENT_ADDRESS` | — for `transfer`; the wallet's own address for `withdraw`/`plan` | `transfer` (or use `SPP_RECIPIENT_NOTE_KEY` + `SPP_RECIPIENT_ENCRYPTION_KEY`); **also read by `withdraw` and `plan`** |
| `SPP_REGISTER` | unset | `account_pool` (set to `1` to call `register_public_keys`) |

`SPP_TOKEN_AMOUNT_BASE_UNITS` is in the selected pool token's base units;
`10000000` equals 1 token only when the token has 7 decimals.

> **Wallet encryption and `sync` / `gvk-audit`:** `common::open_storage`
> unlocks `SPP_WALLET_PATH` via `SPP_STORAGE_ACCOUNT` first, then
> `STELLAR_SECRET_KEY`, and falls back to a fixed example key only when neither
> is set. If you point `SPP_WALLET_PATH` at a database created by `spp onboard`,
> keep `STELLAR_SECRET_KEY` (or `SPP_STORAGE_ACCOUNT`) exported even when
> running `sync` or `gvk-audit`; without one of them, the fallback example key
> cannot unlock the CLI-enrolled database.

> `SPP_BOOTNODE_URL` is read directly by the examples and overrides the default
> public bootnode. Every example that opens a client reads it, not just `sync`.
> Set it to an empty string to disable the bootnode fallback entirely. It is
> independent of the bootnode URL stored in the wallet by `spp onboard`; if you
> onboarded with a local bootnode, set the same URL here when running the
> examples.

> `SPP_NETWORK_PASSPHRASE` only needs setting if `deployments.json` names a
> network other than `testnet`, `public`, or `futurenet`; those three are mapped
> automatically. An unrecognized network fails with a message telling you to set
> it explicitly.

The most convenient way to run the examples is to export the variables you need
in your shell. Use the wallet paths that match the onboarding commands above:

```bash
# Alice's wallet (created by the default spp CLI data dir).
export STELLAR_SECRET_KEY="S..."
export SPP_WALLET_PATH="$HOME/.local/share/stellar-private-payments/spp.db"
export SPP_RECIPIENT_ADDRESS="G..."  # Bob's public address
```

For the few steps that use Bob's wallet:

```bash
export STELLAR_SECRET_KEY="S..."     # Bob's secret key
export SPP_WALLET_PATH="./spp-bob-wallet/spp.db"
```

## Run the examples

All examples are built and run in **release mode**. Each command below assumes
Alice's wallet path; adjust `SPP_WALLET_PATH` if you onboarded elsewhere:

```bash
# Read-only account and pool state.
cargo run --release --example account_pool

# Deployment-level sync and operational feed.
cargo run --release --example sync

# Transaction-count estimation.
cargo run --release --example estimate

# Deposit SPP_TOKEN_AMOUNT_BASE_UNITS token base units into the selected pool (default: 10000000).
cargo run --release --example deposit

# Transfer one deposit less the pool fee privately to Bob's registered address.
SPP_TOKEN_AMOUNT_BASE_UNITS=9000000 SPP_RECIPIENT_ADDRESS="<BOB_ADDRESS>" cargo run --release --example transfer

# Withdraw one deposit less the pool fee to the wallet's public address.
# `env -u` clears the recipient exported for `transfer` above, which
# `withdraw` would otherwise use as the withdrawal destination.
SPP_TOKEN_AMOUNT_BASE_UNITS=9000000 env -u SPP_RECIPIENT_ADDRESS cargo run --release --example withdraw

# Lower-level prepare_*/PreparedTransactionPlan walkthrough (deposits its own
# 4 notes, then withdraws all of them step by step).
env -u SPP_RECIPIENT_ADDRESS cargo run --release --example plan
```

Run order for a full demo:

1. `account_pool` to confirm the wallet is onboarded and read the pool config.
2. `sync` to catch the wallet state up to chain tip.
3. `deposit` — **run it twice**, so the wallet holds two notes.
4. `estimate` to inspect the expected transaction count after the deposit.
5. `transfer` to send private value to the recipient (spends one note).
6. `withdraw` to move funds back to a public address (spends the other).
7. `plan` for the lower-level `prepare_*` API (deposits and withdraws its own notes).

> **Each spend pays the pool fee from the notes it spends.** One `deposit`
> creates one note of `SPP_TOKEN_AMOUNT_BASE_UNITS` and sends the fee on top, so a
> spend of the same amount needs more than the note holds. The commands above
> spend 9000000 token base units, the 10000000 default less testnet's 1000000
> (0.1 XLM) pool fee, so `transfer` and `withdraw` each spend exactly one note.
> At the default amount, `transfer` spends both notes, and `withdraw` finds
> only the change note, prints `Skipping: requested amount ... exceeds the
> most one spend can send after the pool fees ...`, and exits 0 without
> demonstrating anything.

> `transfer` and `withdraw` require spendable notes. If the wallet has none,
> they print a skip message and exit 0. Run `deposit` first.

> **Timing:** `deposit`, `transfer`, `withdraw`, and `plan` invoke the local
> Groth16 prover. Measured on testnet, a single-transaction operation completes in
> roughly 5–10 seconds end to end: about 2 seconds of proving, with most of the
> remainder spent waiting for the ledger to close. If one of these runs takes
> substantially longer, suspect the build rather than the prover —
> `cargo run` performs build work before the example starts, and `--quiet`
> hides it. Run `cargo build --release -p stellar-private-payments
> --examples` first to separate build time from run time.

> **`withdraw` and `SPP_RECIPIENT_ADDRESS`:** the run order above exports
> `SPP_RECIPIENT_ADDRESS` for `transfer`, and `withdraw` reads the *same*
> variable. If it is still exported, `withdraw` sends the funds to that address
> instead of back to your own account. Unset it first:
>
> ```bash
> env -u SPP_RECIPIENT_ADDRESS cargo run --release --example withdraw
> ```
>
> `withdraw` prints `(Using self-withdrawal; funds will return to the wallet's
> public address.)` when the destination is your own account. If that line is
> missing, the funds are going elsewhere.

## Troubleshooting

### Missing privacy keys

If an example prints:

```text
Skipping: wallet at ./spp-example-wallet.sqlite does not contain privacy keys ...
Onboard the wallet first (e.g. with the `spp` CLI) and re-run.
```

From the repository root, run
`spp --deployment deployments/testnet onboard --account <alias> --accept`
for the account you are using.

### No trustline for the pool's token

A pool on a classic asset, such as the testnet EURC pool, takes a deposit from
the paying account's trustline and pays a withdrawal into the recipient's. An
account without the trustline gets `TrustlineMissing` on deposit, and a
recipient without it gets `RecipientTrustlineMissing` on withdrawal, both before
any proof is built. A trustline that holds less than the deposit and its pool
fee gets `InsufficientBalance`.

Select the EURC pool and read its asset from the deployment config:

```bash
export SPP_POOL_CONTRACT_ID=$(jq -r '.pools[] | select(.asset.code == "EURC") | .poolContractId' deployments/testnet/deployments.json)
jq -r '.pools[] | select(.asset.code == "EURC") | .asset.issuer' deployments/testnet/deployments.json
```

Add the trustline with the issuer that prints, then get testnet EURC for the
account from Circle's testnet faucet (<https://faucet.circle.com>):

```bash
stellar tx new change-trust --source-account <alias> --line EURC:<issuer> --network testnet
```

### Missing circuit artifacts

The examples download into `target/circuits-artifacts/<curve>`. If that fails, run
`make circuits` or check network access to GitHub Releases.

### Retention gap / sync gap — the deployment expires after ~7 days

The public Soroban testnet RPC serves a rolling window of 120 960 ledgers,
about **7 days** at ~5 s per ledger. Every example syncs from the pool's
`deploymentLedger`, so roughly a week after the contracts were last deployed
that ledger drops out of the window and a wallet with no prior sync history can
no longer catch up. This is a scheduled expiry, not an intermittent glitch.

Check the remaining margin before you start:

```bash
jq -r '.pools[0].deploymentLedger' deployments/testnet/deployments.json
curl -s -X POST https://soroban-testnet.stellar.org \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' | jq '.result.oldestLedger'
```

If `deploymentLedger` is below `oldestLedger`, the deployment has expired.

Past the cliff, the SDK returns `Error::RetentionGap` — with no bootnode
configured, or with one configured that also can't close the gap — and the
examples exit 0 with a note and a remedy list. **The graceful message is not a
workaround** — the examples still cannot sync, so they cannot show you real
state. To actually run them you need one of:

- A bootnode holding the missing range — see [Local bootnode](#local-bootnode) —
  pointed at by both `spp onboard --bootnode-url` and `SPP_BOOTNODE_URL`.
- A full-history `SPP_RPC_URL`.
- A fresh contract deployment, which resets the 7-day clock.

Retrying later does **not** help: the window moves forward, not back. Except
for `RetentionGap::BootnodeNotReady`: retry once the bootnode is ready.

An already-synced wallet is unaffected, because it syncs incrementally and never
needs the missing history. This is specifically a first-run problem.

> **Implementation note for maintainers:** `common::is_retention_gap_error`
> matches on `Error::RetentionGap(_)`, except `RetentionGap::BootnodeNotReady`.

### Insufficient funds

`deposit` checks that the account holds enough of the pool asset. If the
balance is too low, fund the address with testnet XLM via friendbot and retry.

### `NoSpendableNotes` from `deposit` (fixed)

Earlier versions of the `deposit` example called `pool.estimate(amount)` before
`pool.deposit(amount)` to print the expected transaction count, which failed
with `NoSpendableNotes` on a wallet that had never deposited. `estimate` is a
*spend*-side estimator: it loads the wallet's spendable notes and asks the
planner to cover the amount from them. A deposit is input-only and needs no
existing notes.

The example now calls `pool.prepare_deposit(amount)` and reads
`plan.tx_count()`, which is the deposit-shaped equivalent and takes no wallet at
all. A first-time deposit on an empty wallet works. If you see this error, your
checkout predates the fix.
