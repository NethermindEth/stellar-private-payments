# Testnet circuit keys

This directory contains the Groth16 key material used by the testnet deployment.

- `policy_tx_2_2` — unrestricted pools (no ASP policy flags).
- `policy_tx_2_2_A` — allowlist-only pools (`PolicyFlags::ALLOWLIST`).
- `policy_tx_2_2_B` — blocklist-only pools (`PolicyFlags::BLOCKLIST`).
- `policy_tx_2_2_AB` — allowlist + blocklist pools (`PolicyFlags::ALLOWLIST | PolicyFlags::BLOCKLIST`).
- `policy_tx_2_2_gvk_{V,T}` — GVK-enabled unrestricted pools (`GvkMode::ViewOnly` / `GvkMode::Traceable`; `V` / `T`).
- `policy_tx_2_2_{A,B,AB}_gvk_{V,T}` — GVK-enabled pools for each ASP policy variant.
- `selectiveDisclosure_{1,2,3,4}_*` — off-chain selective-disclosure receipt circuits.
- `keyOwnership` — note key ownership proofs for the public key registry.

## Witness graphs (`*.graph.bin`)

Native and browser witness generation uses committed `circom-witness-rs` operation
graphs (not Circom WASM / Wasmer). Regenerate with `make circuits GRAPHS=1`, then
copy the `*.graph.bin` files from `target/circuits-artifacts/` into this
directory to update the committed artifacts. File hashes and bundle metadata
are in `../circuits.json` (`make circuits-lock`).
The Circom CLI must match `circuits/circom.lock` (pinned to the same release as
the Rust circom crates used for R1CS), and graph generation requires a C++
toolchain.

Committed for all production stems: `policy_tx_2_2`, `policy_tx_2_2_{A,B,AB}`,
`policy_tx_2_2_*_gvk_*`, `selectiveDisclosure_{1..4}`, and `keyOwnership`.

Policy entry points (`policy_tx_2_2*.circom`) compose a shared base transact circuit
(`policyTransaction.circom`) with optional ASP modules (`aspMembership.circom`,
`aspNonMembership.circom`).

**Do not use `policyTransaction.circom` as a main component.** The base
template exposes `inPublicKey` outputs for ASP wiring; when embedded as a
subcomponent they remain private, but promoting `PolicyTransaction` to `component main`
would make those note public keys public inputs. Always use a wrapper entry point
(`policy_tx_2_2*.circom` / `policyTransactionOpen.circom`, etc.).

## Policy transact keys (`policy_tx_2_2*`, `policy_tx_2_2*_gvk_*`)

All committed `policy_tx_2_2*` key pairs come from the
[trusted ceremony](#trusted-ceremony) run on the current R1CS. `../circuits.json`
marks each stem with `"setup": "ceremony"`.

Notes:

- `testdata/` remains a local/generated workspace directory (and is ignored by git). Tests may still read keys from there.
- Changing any `policy_tx_2_2_*` keys requires redeploying the matching on-chain verifier.
- The ceremony was small and best-effort. Before mainnet, run a larger, more
  decentralized one (see `tools/ceremony-cli/README.md`) and replace the artifacts here.

## Selective disclosure circuits (`selectiveDisclosure_1` through `selectiveDisclosure_4`)

Files (one set per supported note count):

- `selectiveDisclosure_1_proving_key.bin` — compressed arkworks Groth16 proving key for one-note receipts.
- `selectiveDisclosure_1_vk.json` — snarkjs-compatible verifying key exported from the proving key above.
- `selectiveDisclosure_2_proving_key.bin` — proving key for two-note receipts.
- `selectiveDisclosure_3_proving_key.bin` — proving key for three-note receipts.
- `selectiveDisclosure_4_proving_key.bin` — proving key for four-note receipts.

**Provenance:** The `selectiveDisclosure_*` key pairs come from the same
[trusted ceremony](#trusted-ceremony). It was small and best-effort, so they are
suitable for testnet/off-chain disclosure receipts only.

- Changing any `selectiveDisclosure_N` keys requires a web app rebuild and an updated pinned `vk_hash`; it does **not** require a pool contract redeploy.

**Canonical `vk_hash` values (one per supported note count):**

| Circuit | `vk_hash` |
|---|---|
| `selectiveDisclosure_1` | `0x2a42364021aec5cf50ad9e4208ab46e030e291265034858db1b1b5722595a3f6` |
| `selectiveDisclosure_2` | `0xbbe01e47a2d541a63c27385c1d7fdf190c24b86aa5d66764d6fd9e1b2432cab6` |
| `selectiveDisclosure_3` | `0x83b8ede8385f79021514606e889da1aab2afcaf8fc347b0981bb9ec0ea790e98` |
| `selectiveDisclosure_4` | `0x43b20ff4c51c2c6a665b70f1e7daddd1f1a953d3475cd6ff0de3c621c8de2bba` |

Each hash is `disclosure::vk_hash_hex` over the **compressed arkworks verifying-key bytes** (`VerifyingKey::serialize_compressed`) for that circuit, not the SHA-256 of the JSON file. The same values are pinned in `app/js/disclosure.js` and `docs/src/disclosure.md`.

**Operational note:** Disclosure proof verification is entirely off-chain. Rotating any `selectiveDisclosure_N` key requires rebuilding the web app and updating the pinned `vk_hash` in the UI/docs; it does **not** require a pool contract redeploy.

## Key ownership circuit (`keyOwnership`)

Proves knowledge of the private key behind a registered note public key.
Public inputs, in order: `publicKey`, `registrationHash`.

**Provenance:** The `keyOwnership` key pair comes from the same
[trusted ceremony](#trusted-ceremony).

## Trusted ceremony

All 17 key pairs in this directory come from a Groth16 phase 2 ceremony run on
30 November 2026 with `tools/ceremony-cli` in batch mode. The ceremony is
tracked in [issue 801](https://github.com/NethermindEth/stellar-private-payments/issues/801), and the round bundles and final artifacts are
on the [ceremony page](https://app.notion.com/p/nethermind/30th-November-ceremony-428360fc38d0803da032d1cd4e9118d8?t=428360fc38d080e5873e00a9042285e3).

**This was a small, best-effort ceremony.** It had four contributors and one
coordinator. The keys are sound as long as at least one contributor generated
their randomness securely and discarded it. Anything that runs on mainnet needs
a larger, more decentralized ceremony.

Inputs:

- **Circuits:** the 17 stems in `../circuits.json`, compiled at commit
  `1f3b70d582753dd4c84535208a4ba41a33765ea3`. The lock records the SHA-256 of
  each `.r1cs`.
- **Phase 1:** the Hermez `powersOfTau28_hez_final_16.ptau`
  ([download](https://circom.info/powersOfTau28_hez_final_16.ptau)), listed in
  the [snarkjs README](https://github.com/iden3/snarkjs#7-prepare-phase-2) with
  BLAKE2b-512
  `6a6277a2f74e1073601b4f9fed6e1e55226917efb0f0db8a07d98ab01df1ccf43eb0e8c3159432acd4960e2f29fe84a4198501fa54c8dad9e43297453efec125`.

Rounds, with the SHA-256 of each round's `ceremony.json` manifest:

| Round | Participant | Manifest SHA-256 |
|---|---|---|
| 0000 (init) | `cupicmarko` (coordinator) | `b5045f9cd884da4575cbed1ffebe69d0f180ce685c594e9853543eec5a950555` |
| 0001 | `dkgoutham` | `20c80c4d815e1a0c5d63f9c3d0cebb6e3be050cef0b8148acc020197a0a593ce` |
| 0002 | `Oghma` | `287aab747aebf8a0845a1f0cfc42ee8ecc70907bef93f6a092daf269d60636d0` |
| 0003 | `maksimryndin` | `e7921a88d4bc72a1b74ed401e094569494010d738d6c651145b73f2180b8860a` |
| 0004 | `Fantoni0` | `d79078cbc92f2dbc938026d35fb6b516893d77112d7b4b23f7dce7f05044d807` |
| Final (beacon) | `cupicmarko` (coordinator) | `22fb5b7b9d09fe0a7eca1526e471e56bb63933bfd217b7fb2c8787326c87fe6a` |

Beacon: the hash of Stellar testnet ledger 6007958, the 7th ledger closed after
2026-11-30T18:30:00Z, applied with beacon power 10:
`ed71d72ca34fa68d94a029b3dec85865da90df707bbe889faf3ba8a470b09a93`.

To check a final key, download its `_final.zkey` from the ceremony page and run:

```bash
snarkjs zkey verify <circuit>.r1cs powersOfTau28_hez_final_16.ptau <circuit>_final.zkey
```

### Earlier ceremony

- **Issue #177** ([NethermindEth/stellar-private-payments#177](https://github.com/NethermindEth/stellar-private-payments/issues/177)): trusted setup for the **pre-refactor monolithic** `policy_tx_2_2` circuit (single `PolicyTransaction` template with inline ASP proofs).

That ceremony output does **not** apply to the current composed circuits or to the keys
committed here. Treat it as historical transcript only.
