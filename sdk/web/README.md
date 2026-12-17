# Stellar Private Payments Browser SDK

Transact Stellar assets privately, from JavaScript/TypeScript. See the project
[README](../../README.md) for how the protocol works.

> **Work in progress**: not audited and not production-ready.

[![npm](https://img.shields.io/npm/v/stellar-private-payments.svg)](https://www.npmjs.com/package/stellar-private-payments)

```bash
npm install stellar-private-payments
```

## Quick start

```js
import init, { Storage, Client, bootnodeRequired } from 'stellar-private-payments';
import { VarialSigner } from 'stellar-private-payments/varial';

const networkPassphrase = 'Test SDF Network ; September 2015';
const rpcUrl = 'https://soroban-testnet.stellar.org';
const contractConfig = await fetch('/deployments.json').then((r) => r.json());
const circuitsBaseUrl = new URL('./circuits/', import.meta.url).href;
// Bundle trusted fingerprints with your application using your bundler's JSON loader.
import circuitLock from './trusted-deployment/circuits.json';
// Fetching the lock beside the artifacts only detects corruption or mismatches;
// it cannot authenticate artifacts if that server can replace both.
const signer = new VarialSigner();

await init();

// keyProvider must return the same recoverable 32-byte key on later opens.
const storage = await Storage.open({ keyProvider, createNew: false });

if (await bootnodeRequired(rpcUrl, storage, { contractConfig })) {
  // load or prompt for a bootnode URL, then pass it to Client.new
}

const client = await Client.new({ rpcUrl, storage, contractConfig, circuitsBaseUrl, circuitLock });
await client.backgroundSync();
client.prepareProvers().catch(console.warn); // decompress proving keys ahead of the first proof

const account = await client.account({ networkPassphrase }, signer);
await account.derivePrivacyKeys(); // idempotent; prompts the wallet only the first time

const pool = await account.pool({ poolContract: 'CA2TZ...' });
await pool.deposit(10_000_000n); // token base units (1 token if its decimals are 7)
const balance = await pool.balance(); // bigint token base units
await pool.transfer('G...', 5_000_000n);
await pool.withdraw(3_000_000n); // defaults to connected wallet
```

### Walletless verification

Verify a selective-disclosure receipt without a `Storage` / `Client` session:

```js
import { verifySelectiveDisclosure } from 'stellar-private-payments';

const report = await verifySelectiveDisclosure(rpcUrl, receiptJson, expectedVkHash, {
  contractConfig,
  circuitsBaseUrl,
  circuitLock,
});
```

The same package supports any compatible deployment. Supply its configuration,
artifact base URL, and expected fingerprints at runtime; no network-specific
package build is required. Each prover worker uses one bundle. To change bundles,
create a new client/prover instead of reconfiguring an active worker.

## Operator API

Admins reach their contracts through one handle per contract, as in the
[Rust SDK](../native/README.md#operator-api). None needs a `Storage` or a
`Client`:

```js
import init, { AllowlistOperator, BlocklistOperator, PoolAdmin } from 'stellar-private-payments';

await init();
const tree = AllowlistOperator.open(rpcUrl, contractConfig, contractConfig.asp_membership);
const { admin, pendingAdmin } = await tree.admin();
const leaf = tree.deriveUserLeaf(notePublicKey, aspSecret);
const { envelopeXdr, call } = await tree.insertLeaf(leaf);
// Each signer of call.source adds a signature to envelopeXdr, then anyone sends it.
```

`BlocklistOperator` builds `insertKeys(noteKeys)` and `deleteKey(noteKey)`, and
`PoolAdmin` builds `pauseDeposits()`, `unpauseDeposits()`,
`claimFees(to, amount)`, `repointAllowlist(tree)`, and `repointBlocklist(tree)`. All three build
`proposeAdmin(newAdmin)`, `cancelAdminTransfer()`, and `acceptAdmin()`, and
report `listed`: whether the deployment config names the contract. A builder
that refuses a call over entries about to archive throws an `Error` whose
`extendCommands` holds the `stellar contract extend` commands that fix it.

A `Client` opens the same handles with `allowlistOperator(id)`,
`blocklistOperator(id)`, and `poolAdmin(id)`, lists the deployment's contracts
with `allowlistIds()`, `blocklistIds()`, and `poolIds()`, and opens a GVK audit
with `gvkAuthority(keyHex).audit(poolContractId)`.

Migrating:

| Removed | Use |
| --- | --- |
| `deriveAspUserLeaf(noteKey, secret)` | `tree.deriveUserLeaf(noteKey, secret)` on an `AllowlistOperator` |
| `AllowlistOperator.deriveUserLeaf(noteKey, secret)` | `tree.deriveUserLeaf(noteKey, secret)` on an `AllowlistOperator` |
| `client.aspState()` | `client.allowlistOperator(id).state()` and `client.blocklistOperator(id).state()` |
| `pool.audit(keyHex)` | `client.gvkAuthority(keyHex).audit(poolContractId)` |

## API reference

Method names mirror the [Rust SDK](../native/README.md). Full signatures live in
the generated types: [`js/types/api-types.d.ts`](./js/types/api-types.d.ts)
(`Client`, `Account`, `PrivatePool`, options) and
[`js/types/index.d.ts`](./js/types/index.d.ts) (package entry).

### Errors

When the SDK refuses a deposit or a spend before proving, the call rejects with
an `Error` that carries a `code` and the amounts the refusal names (`PoolRefusal`
in `api-types.d.ts`). Amounts are `bigint` base units.

| `code` | Amount properties |
| --- | --- |
| `DEPOSITS_PAUSED` | none |
| `DEPOSIT_BELOW_MINIMUM` | `minimum` |
| `DEPOSIT_ABOVE_MAXIMUM` | `maximum`, `largestDeposit` |
| `NO_COMBINATION` | `maxSpend` |
| `NO_SPENDABLE_NOTES` | none |
| `NOT_BALANCED` | `gap`, negative when more goes out than comes in |
| `WITHDRAWAL_TO_CONTRACT` | none |
| `TRUSTLINE_MISSING` | none; the paying account has no trustline for the pool's classic asset |
| `INSUFFICIENT_BALANCE` | `needed`, `available` |
| `RECIPIENT_TRUSTLINE_MISSING` | none; the withdrawal recipient has no trustline for the pool's classic asset |

A refusal after a payment's first transaction has confirmed resolves as a failed
result instead, so the confirmed transaction's hash is not lost.

## Signer

Bound at `client.account()`. Must implement `signMessage`, `signTransaction`,
and `signAuthEntry` (see [`js/types/signer.d.ts`](./js/types/signer.d.ts)).
Optional Varial adapter: `stellar-private-payments/varial` (requires
peer `@stellar/varial-sdk@^7.0.0`). Use `VarialSigner` from this entrypoint;
the previous `stellar-private-payments/freighter` entrypoint and
`FreighterSigner` alias have been removed.

## Logging & Diagnostics

The SDK emits `tracing` spans and events in Rust, controllable from JS:

```js
import { configureTelemetry, dump_recent_logs, set_log_level } from 'stellar-private-payments';

configureTelemetry({
  level: 'debug',             // 'info' | 'debug' | 'trace'
  sink: 'both',               // 'console' | 'ringBuffer' | 'both'
  ringBufferBytes: 256 * 1024,
  revealSensitive: true,      // reveal Tier-1 values (debug profile only)
});

const logs = await dump_recent_logs(); // main thread + storage/prover workers
set_log_level('info');
```

A Rust panic on the main thread fires `PANIC_EVENT` on `globalThis`, then the
WASM instance traps without running destructors, so secrets that were live
stay in its memory. Apps holding open storage should reload the page.
Listeners must not call back into the SDK.

## TypeScript

Public types live under [`js/types/`](./js/types/): `api-types.d.ts` (JS
facade), `index.d.ts` (package entry), and the gitignored, build-staged
`crates/stellar_private_payments_web.d.ts` (wasm-bindgen domain types). The
package entry re-exports the low-level wasm types as `WasmClient`,
`WasmAccount`, and `WasmStorage` (types only); import the runtime classes from
`stellar-private-payments/wasm`.

After building WASM:

```bash
npm run build
npm run check:bindgen   # wasm exports ⊆ public .d.ts; staged crates/ === dist/
npm run check:types
```

Both checks need a full build first — `crates/stellar_private_payments_web.d.ts`
only exists once `scripts/stage-wasm-types.sh` has staged it from `dist/`.

## Workers

Web Workers run the OPFS SQLite storage backend and Groth16 prover off the main thread. `Storage.open()` and `Client.new()` resolve default worker URLs relative to `import.meta.url` (overridable via `workerUrl`, `storageWorkerUrl`, and `proverWorkerUrl`). When `Client.new()` opens storage itself instead of receiving a `storage` handle, pass `keyProvider` in its options.

Proving keys ship compressed, and the first proof on a circuit decompresses its key, which takes seconds; the uncompressed copy is kept in the circuit cache for later page loads. `client.prepareProvers()` does this ahead of time for the circuits of the deployment's enabled pools and for key registration, on a separate prover worker that closes when it is done; when every key is already in the cache, it starts no worker. It is best-effort: it rejects if a circuit could not be prepared, and that circuit is then decompressed on its first proof as before. A Web Lock per key makes sure each key is decompressed once: a proof that needs a key still being decompressed waits for it, then reads it from the cache.

### Multi-threaded proving

The package ships two prover workers. The serial one (`dist/workers/prover-worker.js`) proves on a single thread. The threaded one (`dist/workers/prover-worker-threads.js`) proves on a pool of Web Workers that share one `SharedArrayBuffer`, and browsers allow that memory only on cross-origin isolated pages. `Client.new()` therefore picks the threaded worker only when `crossOriginIsolated` is `true`, which takes both of these response headers, on the page and on its workers:

```
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
```

Once they are set, everything the page loads must be same-origin or opt in through CORS or `Cross-Origin-Resource-Policy`.

The serial worker stays the fallback, and threads never change the result of a proof. `Client.new()` keeps to it on a page that is not isolated, in a build made with `SPP_WEB_THREADS=0`, and when the threaded worker's pool does not start, in which case the SDK logs a warning. If a request to the threaded worker times out later, for example because a pool thread crashed, the SDK replaces it with the serial worker for the rest of the client's life.

`proverThreads` on `Client.new()` sets how many threads proofs may use. Omitted or `true` means one per logical core, `false` or `1` forces the serial worker, and a larger number caps the pool after the SDK clamps it to the logical cores. `verifySelectiveDisclosure()` uses the serial worker unless `proverThreads` asks for threads, because checking one proof does not need a pool. An explicit `proverWorkerUrl` is spawned as given, without any of this selection. `client.proverInfo()` reports what runs, as `{ mode: 'serial' | 'threaded' | 'custom', threads }`, and `client.dispose()` frees the prover worker together with its pool.

## Build & publish (maintainers)

Browser builds compile SQLite3MC through `sqlite-wasm-rs` (`sqlite3mc` feature), which requires Clang and `llvm-ar` (or `ar`). Building the npm package from source also requires `wasm-bindgen-cli` and [Binaryen](https://github.com/WebAssembly/binaryen) `wasm-opt` (see [CONTRIBUTING.md](../../CONTRIBUTING.md)). The threaded prover worker needs more: it is compiled with atomics against a std rebuilt from the toolchain's `rust-src` component, which `rust-toolchain.toml` installs, and it builds in a target directory of its own, `target/web-threads`. `SPP_WEB_THREADS=0` skips it for a quicker local build, but a published package must include it, and `npm run check:package` fails without it.

```bash
make circuits
npm run build
npm pack
```

Published tarball: `dist/` (WASM, workers, **bundled circuits** + LGPL source bundle) and `js/` (entry + types).

After a build, two scripts exercise the prover workers in a real browser. `node scripts/test-prover-threads.js --artifacts <dir>` proves on the threaded worker of an isolated page and on the serial worker of a page that is not, in headless Chromium, or in Firefox with `--browser firefox`. `node scripts/bench-prover-threads.js --artifacts <dir>` times both workers at several pool sizes. Each script builds the `prover-driver` binary first, and takes `--binary` and `--driver` to point at the browser and its WebDriver.

CI publishes from `main` when `version` in `package.json` is bumped (see `.github/workflows/release.yml`).

### Storage features

OPFS storage is selected with Cargo features; at least one must be enabled.

- `encrypted-storage` (default): SQLite3MC-encrypted storage in `spp.encrypted.db`, opened with `Storage.open({ keyProvider })`.
- `unencrypted-storage`: plaintext storage in `spp.db` under `.opfs-sahpool-plaintext`, separate from the encrypted storage directories, opened with `Storage.openPlaintext()`. No SQLite3MC is compiled when it is the only storage feature.

`Storage.openPlaintext()` throws on a build without `unencrypted-storage`, and `Storage.open()` throws before calling `keyProvider` on a build without `encrypted-storage`. In a build with only `unencrypted-storage`, the WASM `Storage.open` opens plaintext storage when no key is supplied. Pass the features to the build through `SPP_WEB_CARGO_FEATURES`:

```bash
SPP_WEB_CARGO_FEATURES="--features unencrypted-storage" npm run build
SPP_WEB_CARGO_FEATURES="--no-default-features --features unencrypted-storage" npm run build
```

### Binaryen / `wasm-opt`

The build script (`scripts/build.sh`) optimizes every shipped circuit witness
module with `wasm-opt -Os`. It pins Binaryen `version_131` and downloads the
matching release tarball for `x86_64-linux`, `aarch64-linux`, `x86_64-macos`,
or `arm64-macos` when `wasm-opt` isn't already on `PATH` (needs `curl`, `tar`,
`sha256sum`/`shasum`).

To skip the download, install Binaryen 131 locally and set `WASM_OPT`:

```bash
export WASM_OPT=/usr/local/bin/wasm-opt
npm run build
```

The optimization cache lives under `target/tmp/witness-opt-cache/`, keyed by
the `wasm-opt` version, cargo profile, and enabled feature flags — safe to
delete at any time.

## Licensing (compiled circuits)

Compiled `.graph.bin` / `.r1cs` files incorporate [iden3/circomlib](https://github.com/iden3/circomlib) (LGPL-3.0). The npm package includes:

| Path | Purpose |
|------|---------|
| `dist/circuits/NOTICE.txt` | Circuit licensing notice |
| `dist/circuits/source-bundle.tar.gz` | Corresponding source to rebuild artifacts |
| `dist/licenses/LGPL-3.0.txt`, `GPL-3.0.txt` | License texts |
| `dist/LICENSE.txt` | Apache-2.0 (this SDK) |

The Pool Stellar web app uses the same legal layout via Trunk (`deployments/scripts/stage-dist-legal.sh`). If you redistribute the compiled circuits, comply with LGPL-3.0 (see NOTICE).

## Mandatory storage encryption

In the default build, `Storage.open` requires a `keyProvider` before starting the storage worker. Passing `createNew: true` initializes a fresh encrypted database in OPFS (`spp.encrypted.db`), while `createNew: false` opens an existing one and fails if it is missing. Every table, including synced chain events and app settings, lives inside that encrypted database; there is no plaintext fallback or automatic browser migration.

In the web app, `keyProvider` seals a random 32-byte database key in `localStorage` under `AES-256-GCM`, using a wrapping key derived via `HKDF-SHA-256` from a verified Varial signature in a dedicated storage domain. Enrolling a new database requests two signatures over the unlock message to confirm the wallet signs deterministically before sealing the key; later opens need one signature. When the user locks storage manually or the inactivity timer expires, the app closes the storage worker and reloads the page so decrypted state in WASM and JavaScript memory is discarded.

### Encrypted backups and recovery

Because the database key is random and only its wrapped envelope lives in `localStorage`, the OPFS database files and the `localStorage` envelope depend on each other. The **Local storage backup and recovery** controls in the app's settings drawer package both together into a single backup archive (up to 256 MiB). Export, import, and reset work whether storage is locked or unlocked. When it is unlocked, the app first closes the worker so the files are consistent, and the tab then reloads into the locked state. Exporting locked storage copies the files without a signature or reload. The archive holds only ciphertext and the wrapped key envelope, so restoring it still requires signing with the original unlocking wallet account.

Importing accepts backups from the same origin (`scheme`, `host`, and `port`). Rather than overwriting the live database in place, the app stages the archive into a fresh OPFS directory, asks the enrolled wallet to unlock it, and runs SQLite integrity and foreign-key checks against the staged files. Only after those checks pass does a single `localStorage` write switch the active envelope and directory pointer; if anything fails along the way, the existing storage remains untouched. After a successful import, the reloaded tab asks the wallet to unlock the restored storage. Restoring a backup replaces local state with the snapshot from export time and does not merge later local changes.

If `localStorage` is cleared while encrypted OPFS files remain on disk, signing again with Varial cannot reconstruct the lost random key. In that state, the app stops before enrollment so the user can either import a backup or wipe local storage cleanly. **Reset local storage** (confirmed by typing `DELETE` with other app tabs closed) removes this origin's encrypted OPFS directories and key envelope without affecting on-chain funds. The next wallet connection then enrolls new storage.

To run the browser backup round-trip test after building the SDK:

```sh
node integration-tests-app/scripts/test-storage-backup.mjs
```

The test drives a temporary Chromium profile with ephemeral signing keys (`E2E_CHROMIUM_PATH` overrides the browser binary) and does not need a Stellar network.

### Token amounts

Transaction methods accept `bigint` base units. After SDK initialization, use
`parseTokenAmount` with the pool token's precision:

```js
import { parseTokenAmount } from 'stellar-private-payments';
const decimals = await pool.tokenDecimals();
await pool.deposit(parseTokenAmount('1.25', decimals));
```

The parser rejects invalid input, excess precision, negative nonzero values, and
`u128` overflow. It never rounds or converts through JavaScript `Number`.
