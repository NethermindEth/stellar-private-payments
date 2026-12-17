# Global View Key

The Global View Key (GVK) lets a pool administrator audit notes on demand. The
administrator publishes a public key `D` on the curve embedded in the proving
curve (Baby JubJub on BN254, Jubjub on BLS12-381), and each note is
accompanied by an in-circuit encryption of its secrets `(pk, amount, blinding)`
under `D`. Only the holder of the administrator's private scalar `d` can decrypt
the memo.

Encryption is performed **inside the circuit** as an ECIES-style one-time pad
over that embedded curve (whose base field is the proving curve's scalar field,
so point operations are cheap) with Poseidon2 as the KDF. This avoids the foreign-field arithmetic
that verifying an off-circuit X25519 ciphertext would require.

> **Scope**: This page documents the circuits, the cryptographic scheme, the
> `pool-gvk` contract, deployment, and the admin audit tools. The app shows
> a pool's GVK mode as an admin view key control (view-only or traceable)
> under its token selectors. The Rust reference used by circuit tests lives in
> `circuits/src/test/utils/global_view_key.rs`.

---

## Modes

| Mode | What is encrypted |
|---|---|
| **View-only** | output notes only |
| **Traceable** | input **and** output notes |

Encrypting input notes as well lets the administrator link a transaction's
inputs to the outputs of earlier transactions, tracing a note across hops.

GVK composes with the policy transaction, so every ASP policy configuration is
available in both modes:

| Policy config | View-only entry | Traceable entry |
|---|---|---|
| Open (no ASP proofs) | `policy_tx_2_2_gvk_V` | `policy_tx_2_2_gvk_T` |
| Allowlist | `policy_tx_2_2_A_gvk_V` | `policy_tx_2_2_A_gvk_T` |
| Blocklist | `policy_tx_2_2_B_gvk_V` | `policy_tx_2_2_B_gvk_T` |
| Allowlist + Blocklist | `policy_tx_2_2_AB_gvk_V` | `policy_tx_2_2_AB_gvk_T` |

All entry points are 2-in/2-out. An output note's ciphertext is identical in
both modes (outputs are always encrypted at `idx = nIns + k`), so switching
modes never changes what an output memo looks like.

## Circuit inventory

| Circuit | Description |
|---|---|
| `globalViewKey.circom` | `GlobalViewKeyEncryption()` (single-note primitive), `GlobalViewKey(nNotes)` (flat batch, used by the test circuits) and `GvkNotes(nIns, nOuts, encryptInputs)` (grouped batch used by the policy wrappers). |
| `policyTransaction{Open,Allowlist,Blocklist,Both}Gvk.circom` | Policy transaction + GVK wrappers: each instantiates the `PolicyTransaction` core, its ASP module(s) and `GvkNotes`, feeding the encryptors the same note signals the transaction constrains (input public keys are reused from the core, not recomputed). |
| `policy_tx_2_2*_gvk_*` | The 8 entry points listed above. |
| `test/circuits/globalViewKey_{2,4}_test.circom` | Standalone encryption-only circuits for the known-answer/roundtrip tests (built with `--tests`). |

`D` and `nonce` are public inputs. The note plaintexts and a per-note `salt`
stay private. `R, c1, c2, c3` are public outputs.

---

## Cryptographic scheme

For a note `(pk, amount, blinding)`, a random per-note `salt`, public key `D`,
`nonce`, and per-note index `idx`:

1. **Validate `D`.** `BabyCheck(D)` enforces that the untrusted public input `D`
   is on the curve.
2. **Derive the ephemeral scalar `r`** by a chained Poseidon2 absorb (Poseidon2
   supports at most `t = 4`, so a single wide hash is not possible):
   - `h1 = Poseidon2(pk, amount, blinding)`
   - `h2 = Poseidon2(h1, salt, D.x)`
   - `h3 = Poseidon2(h2, D.y, nonce)`
   - `r  = Poseidon2(h3, idx, 0)`

   The salt makes `r` independent of the note fields. `r` is decomposed
   canonically, so `r < p`.
3. **Ephemeral key** `R = r · BASE8`.
4. **Shared secret** `S = r · (8·D)`. The cofactor `8` is cleared on the possibly
   untrusted `D` (three doublings) so `S` lands in the prime-order subgroup.
   - **Low-order guard:** `x(8·D) ≠ 0` is enforced. `8·D` is always in the
     prime-order subgroup, so `x(8·D) = 0` iff `8·D` is the identity, i.e. `D`
     has order dividing 8. Without this guard circomlib's `EscalarMulAny` would
     silently return `S = (0, 1)` and the keystream would be publicly
     computable. `BabyCheck` does not catch this — low-order points are on-curve.
   - **Degenerate secret guard:** `S.x ≠ 0` is enforced. This rules out
     `r ≡ 0 (mod l)`, which would also give `S = (0, 1)`.
5. **Keystream (KDF):** a single width-4 Poseidon2 permutation over
   `(S.x, S.y, 0, 0x06)`. The three rate lanes are the pads `k1, k2, k3`; the
   fourth (capacity) lane is never exposed.
6. **Encrypt:** `c1 = pk + k1`, `c2 = amount + k2`, `c3 = blinding + k3`.

### Domain-separation tags

Extends the existing `0x01`–`0x04` registry (commitment, nullifier, keypair,
signature):

| Tag | Use |
|---|---|
| `0x05` | ephemeral scalar `r` derivation chain |
| `0x06` | keystream KDF |

---

## Admin decryption (cofactor `8d`)

The circuit computes `S = r · (8·D)`. With `D = d · BASE8` this equals
`8dr · BASE8`, so the administrator recovers the shared secret with the
**effective scalar `8d`**, not `d`:

```
S = 8d · R          (equivalently 8 · (d · R))
```

The reference `decrypt_note` computes `8 · (d · R)` to keep `d` in range, then
re-derives the keystream and subtracts it from `c1, c2, c3`. Any decryption
tooling built on top of these circuits must use `8d`, not `d`. This is asserted
by the round-trip tests.

---

## Security notes

- **The contract binds `D` to the pool's key.** `D` is a public *input*: the
  circuit proves the memos are encrypted under whatever `D` the prover
  supplied. `pool-gvk` always passes its stored key, and `Proof` has no `D`
  field, so a prover cannot swap in their own key to evade the audit.
- **`nonce` is the transaction's `extDataHash`.** The contract passes it, which
  binds the ciphertexts to the transaction. It is not unique: two transactions
  with the same `ExtData` share it. The per-note `salt` keeps `r` distinct.
- **Every encryptor sharing a nonce must get a distinct `idx`.** In the combined
  circuit, inputs use `idx = 0..nIns-1` and outputs use `idx = nIns..nIns+nOuts-1`
  so keystreams never collide (in particular, never two encryptors at `idx = 0`).
- **`salt` must be fresh and secret.** `r` is deterministic given the note,
  `salt` and context. The SDK draws a fresh random salt for every note, dummies included.
- **Keystream lanes.** The KDF uses one width-4 Poseidon2 permutation as a
  sponge with rate 3 and capacity 1: it absorbs `(S.x, S.y)` under the `0x06`
  tag and squeezes `out[0..2]` as the pads, keeping `out[3]` hidden. Other call
  sites read one lane because they hash, this one generates a stream. Getting
  `S` back from known pads means inverting the permutation with one lane
  unknown, and the generic bound for a one-element (254- or 255-bit) capacity is about
  2^127. Each note has its own `S`, since `r` binds the note, `salt`, `nonce`,
  and `idx`, so known pads for one note reveal nothing about another.

---

## The `pool-gvk` Contract

`contracts/pool-gvk` is a fork of `contracts/pool` that always encrypts every
output note and, in `TRACEABLE` mode, every input note too. GVK mode is
mutually exclusive with plain `pool`: to turn GVK off, deploy `pool` instead —
there is no runtime toggle.

- **`admin_view_key` (`D`) and `gvk_mode` are constructor arguments**, validated
  once (see [Key validation](#key-validation)) and stored immutably. **There
  is no setter for either.** A rotated-out admin therefore
  keeps the ability to decrypt every future note, and a leaked private `d`
  retroactively deanonymizes the pool's whole history — the only recovery is
  deploying a new pool and migrating.
- **`transact` rejects a proof whose ciphertext counts don't match the mode**:
  `output_gvk_ciphertexts` must cover every output always; `input_gvk_ciphertexts`
  must be empty in `VIEW_ONLY` and cover every input in `TRACEABLE`.
- **Events carry the ciphertext directly.** `NewCommitmentEvent.gvk_ciphertext`
  is mandatory (every output is always encrypted), and
  `NewNullifierEvent.gvk_ciphertext` is `Some` only in `TRACEABLE` mode.
- `get_admin_view_key` / `get_gvk_mode` are unauthenticated reads: `D` is a
  circuit public input published in every proof, so it isn't secret.

### Key validation

| Where | Checks on `D` |
|---|---|
| Circuit, every proof; SDK before encrypting | on the curve, `8·D` not the identity |
| `pool-gvk` constructor | canonical coordinates, on the curve, `8·D` not the identity |
| `gvkey-gen validate`, run by `deploy.sh` | on the curve, `8·D` not the identity, `l·D` the identity |

`l` is the order of the subgroup generated by `BASE8`. `gvkey-gen generate`
returns `d·BASE8`, which passes every check. A key with a torsion component
still works with the circuit and the SDK, since `S = r·(8·D)` clears it, but it
cannot come from `gvkey-gen`, so `deploy.sh` refuses it.

---

## Deployment

`deployments/scripts/deploy.sh` deploys one Groth16 verifier per
**(policy, GVK mode)** combination actually used — the verifying key is baked
into the WASM, so a pool with a different mode needs a different verifier
contract — and one `pool-gvk` (or plain `pool`) contract per `--pool` spec.
GVK mode is an optional `[policy:][gvk-mode:]` prefix on a `--pool` spec; see
[Deploy](./deploy.md#global-view-key-gvk) for the full syntax, required
options, and worked examples.

Per-pool `gvkMode` and `gvkAuthorityPubKey` are recorded in
`deployments/<network>/deployments.json` alongside `policyFlags`, and the
verifier map is keyed by circuit suffix (e.g. `B_gvk_T` for a blocklist +
traceable pool):

```json
{
  "verifiers": { "B_gvk_T": "CB53..." },
  "pools": [{
    "poolContractId": "CBPFL2...",
    "policyFlags": ["blocklist"],
    "gvkMode": "traceable",
    "gvkAuthorityPubKey": { "x": "0x0003...", "y": "0x2f12..." }
  }]
}
```

`gvkMode` is `viewOnly` or `traceable`. All GVK pools in one `deploy.sh` run
use the same `D`, passed with `--gvk-authority-pubkey` or
`--gvk-authority-pubkey-file`. Before deploying, `deploy.sh` checks `D` with
`gvkey-gen validate` (on the curve, not low order). After deploying, it reads
`get_admin_view_key` and `get_gvk_mode` back from each pool.

**Never lose the private scalar `d`.** `deploy.sh` stores only the public `D`.
`gvkey-gen generate` writes `d` to `--out-file` and can also save it to an
encrypted wallet database (`--db`, `--storage-account`). Losing `d`
permanently disables auditing for that pool; there is no recovery path.

---

## Admin Audit

Three tools decrypt a pool's notes with `d`:

- **Admin page:** the **Global View** tab of `/admin.html`, with CSV export.
- **CLI:** `spp gvk audit --pool <C…> --key-file <gvkey-gen JSON> [--limit N]`.
  With `--json` it prints one JSON object per transaction.
- **SDK:** `client.gvk_authority(d)?.audit(pool).await?` returns a `GvkAudit`.

`audit` checks that the pool is a GVK pool in the deployment config and that
`d` matches its `gvkAuthorityPubKey`, then syncs local storage. `GvkAudit`
reads the synced events, groups each `transact` call's commitment and
nullifier events into one record, and decrypts each ciphertext using `8d` per
[Admin decryption](#admin-decryption-cofactor-8d):

```rust
let mut audit = client.gvk_authority(d_priv)?.audit(pool_contract_id).await?;
while let Some(tx) = audit.next_tx().await? {
    // tx: GvkTxAudit { ledger, outputs: Vec<GvkOutputSlot>, inputs: Vec<GvkSpentInput> }
}
```

- `GvkOutputSlot { commitment, note: Option<GvkAuditedNote> }` — `note` is
  `None` for a dummy output or a ciphertext that fails to decrypt/verify.
- `GvkSpentInput { nullifier, note: Option<GvkAuditedNote> }` — `note` is
  `None` for a dummy input, a `VIEW_ONLY` pool (inputs carry no ciphertext),
  or a decrypt/verify failure. A decrypted input counts only if its recomputed
  commitment is in the pool.

---

## Key material provenance

The BN254 testnet proving/verifying keys for the GVK circuits, committed under
`deployments/testnet/circuit_keys/bn254/`, come from the small, best-effort trusted
ceremony run on 30 November 2026. The BLS12-381 keys under
`deployments/testnet/circuit_keys/bls12-381/` are development keys from a
single-party setup. `make circuits REGEN_KEYS=1` generates local keys into the
gitignored `testdata/<curve>/`. As with the other circuits, a larger, more
decentralized ceremony is required before any mainnet deployment. Each key
directory's `README.md` records how its keys were made.
