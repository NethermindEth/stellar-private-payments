# Deploying pools

`deployments/scripts/deploy.sh` provides support for deploying pools.
It deploys the contracts of a release, as
[Deploy from a release](#deploy-from-a-release) describes. Without one, it
builds the contracts first; see [CONTRIBUTING.md](CONTRIBUTING.md) for build
prerequisites.

## Usage

```sh
deployments/scripts/deploy.sh <network> [OPTIONS]
```

Run `deployments/scripts/deploy.sh --help` for the full, authoritative option
list; this file explains the pool spec syntax and walks through common cases.

## Pool spec syntax

```
--pool [<policy>:][<gvk-mode>:][fee=<N>:][min=<N>:][max=<N>:]<asset-spec>
```

`--pool` is repeatable — a single deployment can mix policies and GVK modes
across pools. Each (policy, GVK mode) combination actually used gets its own
verifier contract, since the verifying key is baked into the WASM.

| Placeholder | Values |
|---|---|
| `<policy>` | See [ASP policies](#asp-policies) below. |
| `<gvk-mode>` | Omit for `gvk-off`. See [Global View Key (GVK)](#global-view-key-gvk) below. |
| `fee=<N>`, `min=<N>`, `max=<N>` | Optional, in any order. This pool's own fee, smallest deposit and maximum deposit, in its token's smallest unit. A pool that leaves one out takes `--fee`, `--min-deposit` or `--max-deposit` for it. See [Pool fee and smallest deposit](#pool-fee-and-smallest-deposit) below. |
| `<asset-spec>` | `native:<TOKEN_CONTRACT_ID>` \| `classic:<CODE>:<ISSUER>:<TOKEN_CONTRACT_ID>`. `<TOKEN_CONTRACT_ID>` must be the asset's own Stellar asset contract. `deploy.sh` warns about each flag that gives a classic issuer a power over the pool's balance. |

If no `--pool` is given, one native XLM pool deploys by default.

## Required options

| Option | Meaning |
|---|---|
| `--deployer <NAME>` | Stellar identity or secret key used to deploy |
| `--asp-levels <N>` | Levels of the allowlist (`asp-membership`). Must match the depth specified in the circuits |
| `--pool-levels <N>` | Levels of each pool's commitment tree. Must match the depth specified in the circuits |
| `--fee <N>` | Fee every transaction pays, in the token's smallest unit. Applies to each pool whose spec sets no `fee=` |
| `--min-deposit <N>` | Smallest amount a deposit may leave in notes after the fee, in the token's smallest unit. Applies to each pool whose spec sets no `min=` |
| `--max-deposit <N>` | Most a single deposit sends, fee included, in the token's smallest unit. Applies to each pool whose spec sets no `max=` |
| `--kdf-domain <STRING>` | Privacy key derivation domain. Any chosen string. Shows in the message signed by users for key derivation |
| `--policy-flags <SPEC>` | Default `<policy>` for `--pool` specs that omit one; required unless every spec includes its own |

Changing either level is possible but requires changing the circuits' `component main` parameters and `deployments/scripts/circuit-levels.sh`, generating new keys, and redeploying the verifiers.

## Other options

| Option | Meaning |
|---|---|
| `--curve <NAME>` | Proving curve of every contract: `bls12-381` (the default) or `bn254`. Every verification key, and the GVK public key's embedded curve, must match it |
| `--admin <ADDRESS>` | Admin address (`G...` or `C...`); defaults to the deployer's. For the multisig admin account a shared deployment needs, see the [governance runbook](https://github.com/NethermindEth/stellar-private-payments/blob/main/docs/src/governance.md) |
| `--gvk-authority-pubkey <JSON>` / `--gvk-authority-pubkey-file <PATH>` | Admin Baby JubJub public key (`{"x":"0x..","y":"0x.."}`), required by any pool using `gvk-viewonly` or `gvk-traceable` |
| `--vk-json <JSON>` / `--vk-file <PATH>` | Verification key for allowlist-blocklist (AB) ceremony builds only — other VKs load automatically from `deployments/<network>/circuit_keys/<curve>/` |
| `--skip-init` | Deploy Wasm only, no constructors |
| `--release-dir <DIR>` | Deploy the contracts of a release downloaded to `<DIR>` instead of building them. Cannot be combined with `--vk-json`, `--vk-file`, or `--skip-init` |
| `--release-repo <OWNER/REPO>` | Repository whose `contracts-release.yml` workflow must have attested the release; defaults to `NethermindEth/stellar-private-payments` |
| `--allow-unverified` | Warn instead of stopping when the release's attestation cannot be verified, or, on mainnet, when the contracts are built locally |
| `--yes` | Skip the confirmation prompt on mainnet |

Per-pool `policyFlags` and `gvkMode` are recorded in
`deployments/<network>/deployments.json`.

## ASP policies

The Association Set Provider (ASP) membership/non-membership trees let a pool
screen who is transacting without compromising privacy: proofs show
the user belongs to an approved set or avoids a blocked one.

| `<policy>` | Meaning |
|---|---|
| `none` | Unrestricted — no ASP membership or non-membership proof required. |
| `allowlist` | User must prove membership in the ASP membership tree (approved public keys only). |
| `blocklist` | User must prove non-membership in the ASP non-membership tree (excluded public keys are rejected). |
| `allowlist-blocklist` | Both checks: membership in the allowlist and non-membership in the blocklist. |

## Global View Key (GVK)

A Global View Key lets the pool admin decrypt and view notes — see [Global
View Key](https://github.com/NethermindEth/stellar-private-payments/blob/main/docs/src/global_view_key.md) for the full scheme.

| `<gvk-mode>` | Meaning |
|---|---|
| `gvk-off` (default) | Deploys plain `pool`, no encryption or admin visibility. |
| `gvk-viewonly` | Deploys `pool-gvk`; admin can decrypt note outputs only. |
| `gvk-traceable` | Deploys `pool-gvk`; admin can decrypt both inputs and outputs. |

Any pool spec using `gvk-viewonly` or `gvk-traceable` needs the admin's Baby
JubJub public key via `--gvk-authority-pubkey-file`.

`tools/gvkey-gen` generates and validates one such key:

```sh
cargo run -p gvkey-gen -- generate --out-file admin-d.json > admin-pub.json
```

`deploy.sh` runs `gvkey-gen validate` on the key before deploying anything: it
must be on the Baby JubJub curve and in the prime-order subgroup, as every
generated key is. To check a key from elsewhere:

```sh
cargo run -p gvkey-gen -- validate --file admin-pub.json
```

`gvkey-gen generate` and `validate` take `--curve` like `deploy.sh`, with the
same default; a key made for one curve is not valid on another.

**Back up `admin-d.json` — the private key cannot be recovered.** `gvkey-gen
generate` can also save the key into an encrypted client SDK wallet database via
`--db PATH --storage-account <identity>`.

## Selective disclosure

[Selective disclosure](https://github.com/NethermindEth/stellar-private-payments/blob/main/docs/src/disclosure.md)
needs no deployment option and works with every pool, whatever its policy and
GVK mode. Receipts are verified off chain, so no contract is deployed for it.
Its circuits, `selectiveDisclosure_1` to `selectiveDisclosure_4`, are listed in
`deployments/<network>/circuits.json` and published with the other circuit
artifacts.

## Pool fee and smallest deposit

Every `transact` pays the pool fee: a deposit sends it on top of what it leaves
in notes, and a transfer or withdrawal pays it from the notes it spends. The SDK
spends three or more notes as a chain of transactions, one fewer than the notes,
and each one pays the fee. The pool's `get_fee` returns the fee. No entry point
changes the fee or the smallest deposit after deployment. The examples below set
a fee of 0.1 XLM (1,000,000 stroops) and a smallest deposit of 1 XLM.

When you choose the values, weigh these effects:

- The smallest deposit applies to what a deposit leaves in notes after the fee,
  which is the amount a user types in the app's Deposit form or in
  `spp deposit`. Withdrawals have no minimum.
- The maximum deposit caps what a deposit sends, fee included, so a deposit
  leaves at most the maximum deposit less the fee in notes. The fee plus the
  smallest deposit must not exceed it. `deploy.sh` refuses values that break
  this before it deploys anything, and the pool constructor refuses them with
  `Error(Contract, #6)`.
- A note worth the fee or less can't move any value on its own, since the fee
  takes all of it or more. Its owner can use it only together with a second
  note, when the two add up to more than the fee, or with a deposit. The higher
  the fee, the more small notes, such as change, are worthless alone.
- With a fee of 0, anyone the pool admits can add two commitments to its
  commitment tree for the network fee alone, bringing the pool closer to a full
  tree, after which it takes no more transactions. A fee above 0 makes each
  such call pay it.

### Different amounts per pool

`--fee`, `--min-deposit` and `--max-deposit` are numbers in the smallest unit
of whichever token a pool holds, and every pool of the deployment takes them
unless its spec says otherwise. That is enough while all the pools hold one
asset. Once a deployment has pools on two assets, the same number is a
different amount of value in each: `--fee 1000000` charges 0.1 XLM in a native
pool and 0.1 EURC in a EURC pool, because both tokens have seven decimals, and
the two are not worth the same.

To give a pool its own amounts, put `fee=`, `min=` or `max=` in front of its
asset spec, after the policy and the GVK mode:

```sh
--fee 1000000 --min-deposit 10000000 --max-deposit 1000000000 \
--pool blocklist:native:<XLM_TOKEN_ID> \
--pool blocklist:fee=100000:min=1000000:classic:EURC:<ISSUER>:<EURC_TOKEN_ID>
```

The native pool takes the three options as they are. The EURC pool charges
0.01 EURC and accepts deposits from 0.1 EURC. Its spec sets no `max=`, so it
keeps `--max-deposit`, which is 100 EURC there. A spec can set any of the three,
each at most once and in any order.

The three options stay required when every spec sets its own amounts.
`deploy.sh` applies the checks above to each pool's resulting amounts, the
options and the spec's own values together: a pool that sets only `max=` is
refused when `--fee` plus `--min-deposit` exceeds it. Each `deploy pool` step
prints the amounts it deploys with. The manifest doesn't record them; a
deployed pool's `get_fee` returns its fee.

## Template

Every option in its generic `<placeholder>` form:

```sh
deployments/scripts/deploy.sh <network> \
  --deployer <identity> \
  --policy-flags <policy> \
  --asp-levels <n> \
  --pool-levels <n> \
  --fee <n> \
  --min-deposit <n> \
  --max-deposit <n> \
  --kdf-domain <string> \
  --pool <policy>:<gvk-mode>:fee=<n>:min=<n>:max=<n>:<asset-spec> \
  --gvk-authority-pubkey-file <path>   # only if any pool uses gvk-viewonly/gvk-traceable
```

## Examples

Single native XLM pool, blocklist only (uses the committed key at
`deployments/testnet/circuit_keys/bls12-381/policy_tx_2_2_B_vk.json`, no `--vk-file`
needed):

```sh
deployments/scripts/deploy.sh testnet \
  --deployer <identity> \
  --policy-flags blocklist \
  --asp-levels 10 \
  --pool-levels 20 \
  --fee 1000000 \
  --min-deposit 10000000 \
  --max-deposit 1000000000 \
  --kdf-domain Nethermind \
  --pool native:$(stellar contract id asset --asset native --network testnet)
```

Single native XLM pool, blocklist with a view-only GVK. `admin-pub.json` is the
public key `gvkey-gen generate` writes, as
[Global View Key (GVK)](#global-view-key-gvk) shows. Use `gvk-traceable`
instead to let the admin decrypt inputs too:

```sh
deployments/scripts/deploy.sh testnet \
  --deployer <identity> \
  --gvk-authority-pubkey-file ./admin-pub.json \
  --asp-levels 10 \
  --pool-levels 20 \
  --fee 1000000 \
  --min-deposit 10000000 \
  --max-deposit 1000000000 \
  --kdf-domain Nethermind \
  --pool blocklist:gvk-viewonly:native:$(stellar contract id asset --asset native --network testnet)
```

Mixed-policy: a blocklist pool alongside an allowlist-blocklist pool, both
native XLM:

```sh
deployments/scripts/deploy.sh testnet \
  --deployer <identity> \
  --asp-levels 10 \
  --pool-levels 20 \
  --fee 1000000 \
  --min-deposit 10000000 \
  --max-deposit 1000000000 \
  --kdf-domain Nethermind \
  --pool blocklist:native:$(stellar contract id asset --asset native --network testnet) \
  --pool allowlist-blocklist:native:$(stellar contract id asset --asset native --network testnet)
```

Mixing a plain pool with a GVK-traceable one in one deployment:

```sh
deployments/scripts/deploy.sh testnet \
  --deployer <identity> \
  --gvk-authority-pubkey-file ./admin-pub.json \
  --asp-levels 10 \
  --pool-levels 20 \
  --fee 1000000 \
  --min-deposit 10000000 \
  --max-deposit 1000000000 \
  --kdf-domain Nethermind \
  --pool blocklist:native:$(stellar contract id asset --asset native --network testnet) \
  --pool allowlist-blocklist:gvk-traceable:native:$(stellar contract id asset --asset native --network testnet)
```

A native XLM pool beside a pool on a classic asset that sets its own fee and
smallest deposit, as [Different amounts per pool](#different-amounts-per-pool)
describes. `<issuer>` is the account that issues the asset:

```sh
deployments/scripts/deploy.sh testnet \
  --deployer <identity> \
  --policy-flags blocklist \
  --asp-levels 10 \
  --pool-levels 20 \
  --fee 1000000 \
  --min-deposit 10000000 \
  --max-deposit 1000000000 \
  --kdf-domain Nethermind \
  --pool native:$(stellar contract id asset --asset native --network testnet) \
  --pool fee=100000:min=1000000:classic:EURC:<issuer>:$(stellar contract id asset --asset EURC:<issuer> --network testnet)
```

## Deploy from a release

A contracts release is the GitHub release `contracts-v<version>`, where
`<version>` is the contracts version, the `version` under `[workspace.package]`
in the root `Cargo.toml`. It holds the Wasm of every contract, a verifier Wasm
for each `policy_tx_2_2*_vk.json` and `keyOwnership_vk.json` file in
`deployments/*/circuit_keys/*/`, the source archive they were built from,
`contracts.json`, which says what each Wasm is, and `SHA256SUMS`. Bumping the
contracts version on `main` publishes a release, as
[CONTRIBUTING.md](CONTRIBUTING.md) describes: the `contracts-release.yml`
workflow builds the files, rebuilds them on a second runner, and attests each
Wasm and `SHA256SUMS`, signing a GitHub record that this run built the file,
before publishing the release.

Download a release into a new directory and pass that directory to
`--release-dir`:

```sh
gh release download contracts-v<version> \
  --repo NethermindEth/stellar-private-payments --dir <release-dir>
deployments/scripts/deploy.sh testnet \
  --deployer <identity> \
  --policy-flags blocklist \
  --asp-levels 10 \
  --pool-levels 20 \
  --fee 1000000 \
  --min-deposit 10000000 \
  --max-deposit 1000000000 \
  --kdf-domain Nethermind \
  --pool native:$(stellar contract id asset --asset native --network testnet) \
  --release-dir <release-dir>
```

Before any transaction, `deploy.sh` checks the release:

1. It runs `gh attestation verify` on `SHA256SUMS`, which passes only when
   `contracts-release.yml` on the `main` branch of `--release-repo` attested
   the file on a GitHub-hosted runner. `gh` must be installed and logged in.
2. It checks `contracts.json` and every file it deploys against `SHA256SUMS`,
   and stops when `contracts.json` names a repository other than
   `--release-repo`.
3. It picks each verifier by the SHA-256 of this network's key file, and
   checks the build options each Wasm records in its meta, the contract
   metadata `stellar contract info meta` prints: the package it was built
   from and, for a verifier, the feature that embeds its key. On mainnet, it
   stops when a verifier was built for another network.

It then deploys the files it picked, and records the release and each
contract's Wasm hash in the manifest under `contracts_release`.

When the attestation check fails, `deploy.sh` stops. `--allow-unverified`
turns that stop into a warning and relaxes no other check, but those checks
then rest only on what the release says about itself, including which key
each verifier holds.

A fork publishes its own releases the same way, from its own `main` with
GitHub Actions turned on. Pass the fork as `--repo` to `gh release download`
and as `--release-repo` to `deploy.sh`.

`scripts/build-contracts.sh --out <dir>` builds the same files locally, with
no attestation, so its output is for checking a release. `deploy.sh` deploys
it only with `--allow-unverified`, and only when it was built with `--tag` and
`--repo`, because `deploy.sh` compares the repository its `contracts.json`
names with `--release-repo`.

Without `--release-dir`, `deploy.sh` builds the contracts with your own
Stellar CLI and Rust toolchain. That code matches no release, and the manifest
records none. On mainnet, which `deploy.sh` detects by the network
passphrase, it refuses such a run unless `--allow-unverified` is passed.

A release holds verifiers only for the key files committed when it was made.
Before a network with keys of its own, such as mainnet, can deploy from a
release, commit its key files under `deployments/<network>/circuit_keys/<curve>/`,
add a feature for each one to `contracts/circom-groth16-verifier/Cargo.toml`,
named as the `vk-testnet-<curve>-*` features are, and then bump the contracts version.
Off mainnet, a network whose key files are copies of testnet's deploys the
release's testnet verifiers.

## Claim collected fees

A pool keeps two totals: the value of its unspent notes, and the fees it has
collected and not paid out. Its token balance is their sum, plus any tokens sent
to it directly, which belong to neither total and no call can pay out.
`claim_fees` pays only from the fees collected, never from the value in users'
notes. It returns `Error(Contract, #23)` for a negative amount or an amount
above the fees collected, and `Error(Contract, #24)` for a claim paid to the
pool or its token contract. A claim needs the admin's authorization, works while
deposits are paused, and publishes a `FeesClaimed` event. An M-of-N admin claims
with the admin page's Claim fees button or with the CLI, as the [governance
runbook](https://github.com/NethermindEth/stellar-private-payments/blob/main/docs/src/governance.md#claim-collected-fees)
describes. For a classic asset, the admin account needs a trustline to the
asset, authorized by the issuer if the asset requires authorization, before a
claim can pay it.

A single-key admin can read a pool's collected fees and pay 0.1 XLM of them to
itself with these commands:

```bash
NETWORK=testnet
ADMIN_ID=deployer
POOL=$(jq -r '.pools[0].poolContractId' "deployments/$NETWORK/deployments.json")
stellar contract invoke --id "$POOL" --source-account "$ADMIN_ID" --network "$NETWORK" \
  --send=no -- get_fees_total
stellar contract invoke --id "$POOL" --source-account "$ADMIN_ID" --network "$NETWORK" \
  -- claim_fees --to "$(stellar keys address "$ADMIN_ID")" --amount 1000000
```

Replace the following:

- `testnet`: the network the deployment is on.
- `deployer`: the `stellar keys` identity of the pool's admin.
- `.pools[0]`: the manifest entry of the pool to claim from.
- `1000000`: the amount to claim, in the token's smallest unit.

## Keep a deployment alive

The network archives a contract entry when its lifetime runs out, and
rewriting an entry does not extend it. Each user call extends the entries it
depends on by at most a day, so a pool with steady traffic stays alive while a
quiet one runs down. An archived entry is restored inside the next transaction
that needs it, and that transaction's sender pays for a full minimum lifetime,
which is several XLM for a contract's code.

To keep the entries user calls depend on alive and spare users that cost,
extend the deployment from an operator account at least every 150 days. User
calls then add nothing to an entry until it falls below 30 days, and pay no
rent for it. The loop below leaves nullifiers, registrations, and the
blocklist's `Node` entries to archive. The next call that needs one of them
restores it.

Without that upkeep, a user call extends an entry once the entry has lost an
hour. A transaction simulated just before that point and applied just after
it owes an hour of rent that its simulation did not include. The SDK adds
that hour to the refundable fee of every transaction it builds. The sender
needs just over 0.6 XLM more balance to submit a `transact`, and the network
refunds whatever rent the transaction does not owe.

For each contract in the deployment, the following loop extends its instance,
its `State`, `Admin`, and `NextIndex` entries, and its Wasm. It also reads the
trees from each pool, since a re-pointed pool can read a blocklist the manifest
does not name:

```bash
NETWORK=testnet
OPERATOR=deployer
MANIFEST="deployments/$NETWORK/deployments.json"
STATE=AAAAEAAAAAEAAAABAAAADwAAAAVTdGF0ZQAAAA==
ADMIN=AAAAEAAAAAEAAAABAAAADwAAAAVBZG1pbgAAAA==
NEXT_INDEX=AAAAEAAAAAEAAAABAAAADwAAAAlOZXh0SW5kZXgAAAA=
IDS="$(
  jq -r '.asp_membership, .asp_non_membership, .public_key_registry, .verifiers[],
    .pools[].poolContractId, (.added_asp_memberships // [])[].contractId' "$MANIFEST"
  for pool in $(jq -r '.pools[].poolContractId' "$MANIFEST"); do
    stellar ledger entry fetch contract-data --contract "$pool" --network "$NETWORK" --key-xdr AAAAFA== \
      | jq -r '.entries[0].val.contract_data.val.contract_instance.storage[]
        | select(.key.vec[0].symbol == "ASPMembership" or .key.vec[0].symbol == "ASPNonMembership")
        | .val.address'
  done
)"
for id in $(sort -u <<<"$IDS"); do
  args=(--ledgers-to-extend 3110399 --source-account "$OPERATOR" --network "$NETWORK")
  stellar contract extend --id "$id" "${args[@]}"
  stellar contract extend --id "$id" --key-xdr "$STATE" --key-xdr "$ADMIN" \
    --key-xdr "$NEXT_INDEX" "${args[@]}"
  stellar contract extend --wasm-hash "$(stellar contract info hash --id "$id" --network "$NETWORK")" "${args[@]}"
done
```

Replace the following:

- `testnet`: the network the deployment is on.
- `deployer`: the `stellar keys` identity that pays for the extensions.

The extension skips a key the contract does not have. The value 3,110,399 is
the longest extension the network accepts, one ledger less than its maximum
entry lifetime. An extension also skips an entry that has already archived.
Restore that entry first with `stellar contract restore` and the same
arguments.

The Wasm is most of the cost. At mainnet's rate on 2026-10-07, keeping the
code of two pools, their two verifiers, and both trees alive costs about
1.4 XLM a day.
