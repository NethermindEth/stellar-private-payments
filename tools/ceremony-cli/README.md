# ceremony-cli

`ceremony-cli` is a Rust wrapper around [`snarkjs`](https://github.com/iden3/snarkjs) focused on a Groth16 BN254 trusted setup workflow for Stellar deployments. It does not run BLS12-381 ceremonies; the BLS12-381 keys under `deployments/testnet/circuit_keys/bls12-381/` are development keys from a single-party setup.

It abstracts ceremony complexity into three commands:

- `init`
- `contribute`
- `finalize`

The tool logs every executed `snarkjs` command, validates input/output paths, refuses overwrites unless `--force` is set, and redacts sensitive parameters in logs.

For full app compatibility after a ceremony, `ceremony-cli` can also export the
repo-specific deployment key formats directly.

Every command also has a [batch mode](#batch-mode) that runs the ceremony for
every circuit in the circuit lock at once, with each round shipped as one `.tar`.

## Security model and guarantees

- Contribution entropy is generated automatically from OS CSPRNG (`getrandom`) inside the CLI.
- Entropy is never printed to the console.
- Logged commands redact sensitive entropy arguments (`-e=[REDACTED]`).
- Entropy buffer is wrapped with `zeroize` and wiped from Rust-managed memory after contribution command execution.

> Note: no software can guarantee removal of all transient copies made by external processes/OS internals. This tool performs best-effort in-process secret hygiene.

## Prerequisites

- `snarkjs` installed and available in `PATH` (e.g. `npm install -g snarkjs`).
- Compiled circuit (`.r1cs`). If `--circuit` is omitted the CLI auto-discovers the compiled `policy_tx_2_2_AB.r1cs` from `target/circuits-artifacts/bn254/`. Run `make circuits` to compile.
- A compatible Powers of Tau (`.ptau`) file (see below).

## Powers of Tau

The ceremony requires a Phase 1 Powers of Tau file large enough for the circuit's constraint count.

**Use ptau power 16** (2^16 = 65,536). It covers every circuit in the lock; the
largest, `policy_tx_2_2_AB_gvk_T`, has 52,406 constraints.

Pick the right power: `ceil(log2(num_constraints))`. If unsure, run `npx snarkjs r1cs info $PATH.r1cs` to check.

**Download** from the [Hermez ceremony](https://github.com/iden3/snarkjs#7-prepare-phase-2) (54 contributions + beacon, recommended by snarkjs):

```bash
curl -L -o powersOfTau28_hez_final_16.ptau \
  https://circom.info/powersOfTau28_hez_final_16.ptau
```

This is the file the 30 November 2026 testnet ceremony used. The same snarkjs README section lists the download link and BLAKE2b hash for every other power (8–28).

Alternative source: [PSE Perpetual Powers of Tau](https://github.com/privacy-scaling-explorations/perpetualpowersoftau) (80 contributions).

Every command checks the ptau's blake2b-512 hash against the Hermez hashes published in the snarkjs README, and refuses to run with any other file. `zkey verify` only proves a zkey is consistent with the ptau it is given, so an unpinned ptau could come from a setup whose secrets are known. Pass `--allow-unpinned-ptau` to skip the check, for a test ceremony or another Phase-1 source you verified yourself.

---

## Coordinator runbook

The coordinator initializes the ceremony and finalizes outputs.

### 1) Build and prepare

```bash
make circuits           # compile circuit → produces .r1cs
cargo install --path tools/ceremony-cli    # install CLI to ~/.cargo/bin/

# Download ptau (~72 MB)
curl -L -o powersOfTau28_hez_final_16.ptau \
  https://circom.info/powersOfTau28_hez_final_16.ptau
```

### 2) Initialize the ceremony

```bash
ceremony-cli init \
  --ptau powersOfTau28_hez_final_16.ptau \
  --output circuit_0000.zkey
```

The CLI auto-discovers the compiled `.r1cs` from the build output. You can override with `--circuit <path>` if needed.

Every command checks the `.r1cs` sha256 against the hash recorded for its file stem in the `bn254` section of `deployments/testnet/circuits.json`, and refuses to run on a mismatch. Pass `--circuits-lock <path>` to use another lock, for example when running outside the repository.

This executes:

- `snarkjs groth16 setup ...`
- `snarkjs zkey verify ...`

Share `circuit_0000.zkey` and the `.ptau` file (or its download URL) with the first contributor.

### 3) Collect contributions

Each contributor returns a new `.zkey` to pass to the next contributor.

### 4) Finalize ceremony artifacts

```bash
ceremony-cli finalize \
  --zkey circuit_final_contrib.zkey \
  --ptau powersOfTau28_hez_final_16.ptau \
  --beacon-hash $BEACON_HASH \
  --beacon-power 10 \
  --out-dir ./artifacts
```

This executes:

- `snarkjs zkey beacon ...`
- `snarkjs zkey verify ...` (verifies the final zkey)
- `snarkjs zkey export verificationkey ...`

Outputs:

- `artifacts/policy_tx_2_2_AB_final.zkey`
- `artifacts/policy_tx_2_2_AB_verification_key.json`

Outputs are named after the `.r1cs` file; `--basename` overrides that.

Publish these with the ceremony transcript and beacon parameters.

### 5) Generate repo deployment artifacts

If you want the web prover and deployment files to use the final ceremony key material, convert the final `.zkey` into the repo-specific formats:

```bash
ceremony-cli export-deployment \
  --zkey ./artifacts/policy_tx_2_2_AB_final.zkey \
  --ptau powersOfTau28_hez_final_16.ptau \
  --out-dir ./deployments/testnet/circuit_keys/bn254 \
  --force
```

This generates:

- `deployments/testnet/circuit_keys/bn254/policy_tx_2_2_AB_proving_key.bin`
- `deployments/testnet/circuit_keys/bn254/policy_tx_2_2_AB_vk.json`
- `deployments/testnet/circuit_keys/bn254/policy_tx_2_2_AB_vk_soroban.bin`
- `deployments/testnet/circuit_keys/bn254/policy_tx_2_2_AB_vk_const.rs`

Why this step exists:

- `artifacts/policy_tx_2_2_AB_verification_key.json` is enough to redeploy the verifier contract.
- the app prover also needs `policy_tx_2_2_AB_proving_key.bin`, which is an arkworks-serialized `ProvingKey<Bn254>`, not a `snarkjs` `.zkey`
- `vk_soroban.bin` and `vk_const.rs` are alternate verifier encodings used by this repo

The helper first parses the `.zkey` directly, so a malformed key fails before
the slow verify. Parsing rejects verification keys with identity points and
keys whose delta equals gamma, which is what `init` produces before any
contribution and would let anyone forge proofs. It then runs `snarkjs zkey verify` against the circuit and ptau and
refuses to export a zkey that fails it. Only then does it write
`proving_key.bin` and emit the verifier artifacts in the same formats as
`tools/circuit-compiler`. As with the other commands, `--circuit` defaults to
the compiled `policy_tx_2_2_AB.r1cs`, pass it explicitly when exporting keys for
another circuit.

---

## Contributor runbook

Each contributor receives an input `.zkey` and produces a new `.zkey`.

### Quick start

```bash
# One-time setup
make circuits           # compile circuit (for verification)
cargo install --path tools/ceremony-cli    # install CLI to ~/.cargo/bin/

# Download ptau (~72 MB, if not provided by coordinator)
curl -L -o powersOfTau28_hez_final_16.ptau \
  https://circom.info/powersOfTau28_hez_final_16.ptau

# Contribute (only 3 required args)
ceremony-cli contribute \
  --zkey circuit_0000.zkey \
  --ptau powersOfTau28_hez_final_16.ptau \
  --output circuit_0001.zkey \
  --name "$NAME"
```

The CLI auto-discovers the compiled `.r1cs` from the build output. No need to locate it manually.

This executes:

- `snarkjs zkey verify ...` (pre-verifies the input zkey before contribution)
- `snarkjs zkey contribute ... -e=[generated entropy]`
- `snarkjs zkey verify ...` (verifies your output zkey)

What to share with coordinator:

- only your output `.zkey` (for example `circuit_0001.zkey`)

What not to share:

- any local environment details, shell history snapshots, recordings, or logs beyond normal CLI output.

The CLI already keeps entropy internal, redacted, and zeroized after use.

## Batch mode

Batch mode runs each step for every BN254 circuit in the circuit lock
(`deployments/testnet/circuits.json`, or `--circuits-lock`). It is selected by
passing a `.tar` to `init`, `contribute` and `finalize`, and a directory to
`export-deployment`. The `.r1cs` files are read from
`target/circuits-artifacts/bn254/`, or from the directory given with `--circuit`.

Each round is a single `round_NNNN.tar` holding `<circuit>.zkey` for every
circuit and a `ceremony.json` manifest:

```json
{
  "round": 1,
  "name": "alice",
  "previous": "<sha256 of the previous round's ceremony.json>",
  "circuits": { "<circuit>": { "r1cs": "<sha256>", "zkey": "<sha256>" } }
}
```

Every command that reads a bundle rejects it unless it holds exactly that
manifest and one zkey per locked circuit, as plain regular files, with hashes
matching the manifest and the lock. Each command prints the sha256 of the
manifest it wrote; contributors publish it as their attestation.

Coordinator:

```bash
ceremony-cli init --ptau powersOfTau28_hez_final_16.ptau --output round_0000.tar

# after the last contribution
ceremony-cli finalize --zkey round_NNNN.tar --ptau powersOfTau28_hez_final_16.ptau \
  --beacon-hash $BEACON_HASH --beacon-power 10 --out-dir ./artifacts

ceremony-cli export-deployment --zkey ./artifacts --ptau powersOfTau28_hez_final_16.ptau \
  --out-dir ./deployments/testnet/circuit_keys/bn254 --force
SETUP=ceremony make circuits-lock
```

`finalize` writes `<circuit>_final.zkey`, `<circuit>_verification_key.json` and
a final `ceremony.json` recording the beacon. `export-deployment` only accepts
final zkeys matching that manifest. `SETUP=ceremony make circuits-lock` then
records the new proving key hashes in the lock and marks every circuit as
coming from the ceremony.

Contributor:

```bash
ceremony-cli contribute --zkey round_0003.tar --ptau powersOfTau28_hez_final_16.ptau \
  --output round_0004.tar --name "$NAME"
```

Each circuit gets its own entropy. Send only the output `.tar` to the
coordinator.

`--jobs N` (`-j N`) processes up to `N` circuits at once, each in its own
`snarkjs` process, so memory grows with it. The default is 1. The time each
circuit took is printed as it finishes, and every command ends with its total
wall time.

Work happens in a directory next to the output (`round_0004.work/`, or
`finalize.work/` and `export.work/` inside `--out-dir`). If a run stops,
rerunning the same command skips the circuits already done. Outputs are only
moved into place once every circuit succeeded, and the directory is then
removed.

## Force overwrite

Add `--force` to overwrite existing output files if needed.
