# Run an ASP

An ASP decides who may spend from a pool by maintaining its allowlist, its blocklist, or both.
Being an ASP means being the admin of a tree. `deploy.sh` makes the deployment's admin account the
admin of both trees, so by default the operator is also the ASP.

Every write to a tree is an admin call: the admin page or `spp` builds it, and the admin's signers
sign it. For the signing flow, see [Make an admin call](../governance.md#make-an-admin-call).

## Allowlist and blocklist

| | Allowlist | Blocklist |
| --- | --- | --- |
| Contract | `asp-membership` | `asp-non-membership` |
| Entry | A leaf: the hash of the user's note public key and ASP secret | The user's note public key itself |
| Public on chain | The leaf, which nobody can link to the user without their ASP secret | The note public key |
| Add | `insert_leaf` | `insert_leaf`, or `insert_leaves` for several keys at once |
| Remove | No delete. Re-point the pools to a new allowlist. | `delete_leaf`, one key per call |
| Capacity | 1,024 leaves | No fixed limit |
| Roots a pool accepts | Any of the last 90 | Only the current one |

The accepted roots matter to users. A client proves against the roots it reads when it builds the
proof. An allowlist write leaves that proof valid for the next 89 writes. A blocklist write voids
it in every pool that reads the blocklist, and the client has to prove again.

## Add a member to the allowlist

```mermaid
sequenceDiagram
    actor User
    participant ASP as ASP (admin page)
    participant Allowlist
    User->>ASP: Note public key and ASP secret
    Note over ASP: Checks the user and confirms<br/>they hold the note private key
    ASP->>ASP: Derives the leaf from both values
    ASP->>Allowlist: insert_leaf(leaf), signed by the admin
    Allowlist-->>User: LeafAdded event
    Note over User: The client rebuilds the allowlist from events<br/>and can now prove membership
```

1. The user sends their note public key and ASP secret. The app shows both under Settings, and
   the CLI prints them with `spp keys` and `spp asp-secret`.
2. Check the user through your own process, and confirm that they hold the note private key for
   the note public key they send. The allowlist takes any leaf you insert, so a user you approved
   could send someone else's note public key, and you would add a person you never checked. How
   you confirm it is up to you, but don't ask users to sign a message with their wallet outside
   the app or the CLI. Both derive a user's keys from their wallet's signature of a fixed message,
   and whoever gets that signature can read and spend their notes. Users who sign messages for
   you are easier to trick into signing that message.

   The ASP secret lets you link the user's leaf to them, so treat it as personal data.
3. On the admin page's Allowlist tab, enter both values and press Add to Allowlist. The page
   derives the leaf and builds the admin call. With the CLI, derive the leaf, then add it:

   ```bash
   spp allowlist leaf --note-key NOTE_KEY --asp-secret-file -
   spp allowlist add --leaf LEAF --account ASP_ADMIN
   ```

   Replace `NOTE_KEY` with the user's note public key, `LEAF` with the printed leaf, and
   `ASP_ADMIN` with the tree admin's `stellar keys` identity. `leaf` reads the ASP secret from
   stdin, which keeps it out of the shell history: paste it and press Ctrl-D, or pass a file
   instead of `-`. For a multisig admin, pass
   `--out tx.xdr` instead of `--account`. Without `--tree`, `add` writes to the allowlist the
   deployment's enabled pools use, and stops if they use none or several.
4. Once the call lands, the user can deposit. Before then, the app tells them to share their keys
   with the ASP.

The ASP secret depends on the user's wallet, the KDF domain, the network passphrase, and the
manifest's network name, so a user needs a separate leaf in each deployment.

## Remove a member from the allowlist

An allowlist can't delete a leaf. To remove a member, build a new allowlist with every leaf except
theirs and re-point each pool that reads the old one, as [Re-point a
pool](../governance.md#re-point-a-pool) describes. Once a pool reads the new allowlist, the removed
member's notes in it can't move, so ask them to withdraw first.

A pool reads one allowlist, and its depth is fixed at 10 levels, so a pool has at most 1,024
members. A full allowlist can only be replaced by one that drops members.

## Block and release keys

On the admin page's Blocklist tab, paste note public keys in the form the app shows them, one per
line, and press Add to Blocklist. Several keys become one call. Remove from Blocklist takes one key
per call. The CLI takes the keys the same way:

```bash
spp blocklist add NOTE_KEY... --account ASP_ADMIN
spp blocklist remove NOTE_KEY --account ASP_ADMIN
```

Without `--tree`, both write to the blocklist the deployment's enabled pools use. After a re-point
that is not the manifest's `asp_non_membership`, which keeps the old tree.

Write to the blocklist through the admin page or `spp blocklist`. Both convert each key to the byte
order the contract expects; a key passed raw to `insert_leaf` through the Stellar CLI is stored
reversed, and its owner stays unblocked.

Blocking keys can also lock out a key that isn't listed. If two blocked keys share the lowest 31
bits of a user's key, the user can't spend or deposit until you remove one of them. This is rare,
and the funds stay safe. Deeper circuits would make it rarer, at the cost of slower proofs. See [A
key the blocklist can't clear](features-and-limits.md#a-key-the-blocklist-cant-clear).

## Run a compliance contract for another operator's pool

A pool accepts only allowlists and blocklists of its tree code, the Wasm hashes of the trees it was
deployed with. Each [contracts release](../deploy.md#deploy-from-a-release) gives every contract a
new Wasm hash, because each Wasm records the hash of the source it was built from, so deploy your
tree from the code already on chain with `--wasm-hash`, never from a fresh build. Don't deploy it
as an executable reference either: its owner could point it at other code later, so the admin app,
`spp pool-admin repoint` and `verify-deployment.sh` reject it, and clients refuse to prove
against it. A pool stops calling such a tree while its code differs, which doesn't make the tree
safe: see [Re-point a pool](../governance.md#re-point-a-pool). To run a tree for another
operator's pool:

1. For an allowlist, record the output of `stellar ledger latest --network testnet` as the tree's
   deployment ledger. Read the tree code and the curve the pool accepts and deploy your tree from
   them:

   ```bash
   stellar contract invoke --id POOL --source-account DEPLOYER --network testnet --send=no \
     -- get_asp_wasm_hashes
   stellar contract invoke --id POOL --source-account DEPLOYER --network testnet --send=no \
     -- get_curve
   stellar contract deploy --wasm-hash HASH --source-account DEPLOYER --network testnet \
     -- --admin ASP_ADMIN --curve CURVE --levels 10
   ```

   Replace the following:

   - `POOL`: the pool's address.
   - `DEPLOYER`: a funded Stellar CLI identity that pays for the deployment.
   - `HASH`: the first hash printed for an allowlist, or the second for a blocklist.
   - `ASP_ADMIN`: the address of the account that will administer your tree.
   - `CURVE`: the curve `get_curve` prints, such as `Bls12_381`.

   A blocklist takes only `--admin` and `--curve`, so drop `--levels 10` for one.
2. Enter your tree's address in the admin page's Overview tab, and load the entries on the
   Allowlist or Blocklist tab, signing as `ASP_ADMIN`. With the CLI, pass `--tree TREE` to
   `spp allowlist add` or `spp blocklist add`, with `TREE` your tree's address. Both ask before
   writing to a tree no pool uses, which is expected for a new one; `--yes` answers for scripts.
3. Send the pool's operator the tree's address, your records of its entries, and, for an
   allowlist, its deployment ledger. They check the tree on the Switch allowlist or blocklist panel
   and re-point their pool. For an allowlist, they first add it to `added_asp_memberships` in their
   manifest with `ASP_ADMIN` as its admin, because clients refuse an allowlist the manifest doesn't
   name.

Clients replay an allowlist from its deployment ledger, and the Switch allowlist or blocklist panel
reads its entries from its events to compare them with a file, so for an allowlist step 3 has to
finish while the tree is younger than the RPC's event retention, about seven days on the public
testnet RPC. After the re-point, you edit the tree and the pool's operator decides whether their
pool keeps reading it.
