/**
 * Public JS facade types (`js/index.js`).
 *
 * Domain types are wasm-bindgen classes from `./crates/…` (re-exported via
 * `./index.d.ts`). This module adds facade options and wrapped entry points.
 */
import type {
  Account as WasmAccount,
  AllowlistOperator,
  BlocklistOperator,
  ContractConfig,
  ContractsStateData,
  DisclosureVerificationReport,
  GvkAuthority,
  NoteKeyOwnerLookup,
  OperationalFeedItem,
  PoolAdmin,
  ProverBridge,
  RecipientLookup,
} from './crates/stellar_private_payments_web.js';
import type { WalletSigner } from './signer.js';

/** Asset descriptor in deployments.json (`asset` field). */
export interface AssetDescriptorInput {
  kind: 'native' | 'classic' | 'contract';
  code?: string;
  issuer?: string;
  contractId?: string;
  symbol?: string;
}

/** Pool entry in deployments.json (`pools` array). */
export interface PoolConfigInput {
  poolContractId: string;
  tokenContractId: string;
  deploymentLedger: number;
  enabled: boolean;
  policyFlags?: string[];
  gvkMode?: string;
  gvkAuthorityPubKey?: unknown;
  asset: AssetDescriptorInput;
}

/**
 * Plain deployment config (`deployments.json` shape).
 *
 * Accepted by {@link Client.new} and parsed at the wasm boundary via serde.
 */
export interface ContractConfigInput {
  network: string;
  /** Required for privacy-key operations. */
  networkPassphrase?: string;
  rpcUrl?: string;
  kdf_domain: string;
  curve: 'bn254' | 'bls12-381';
  deployer: string;
  admin: string;
  asp_membership: string;
  /** ASP membership contracts deployed after `asp_membership`. */
  added_asp_memberships?: { contractId: string; deploymentLedger: number }[];
  asp_non_membership: string;
  verifiers: Record<string, string>;
  public_key_registry: string;
  pools: PoolConfigInput[];
}

/** Log sink targets for {@link configureTelemetry}. */
export type TelemetrySink = 'console' | 'ringBuffer' | 'both';

/** Options for {@link configureTelemetry}. */
export interface TelemetryConfig {
  level?: string;
  sink?: TelemetrySink;
  ringBufferBytes?: number;
  revealSensitive?: boolean;
}

/** Options for {@link Storage.open}. */
export interface StorageOpenOptions {
  keyProvider: DatabaseKeyProvider;
  /** Refuse an existing database when true; require an existing one otherwise. */
  createNew?: boolean;
  /** Isolated encrypted OPFS directory used for validated backup restoration. */
  directory?: string;
  workerUrl?: string;
}

/** Options for {@link Storage.openPlaintext}. */
export interface StoragePlaintextOpenOptions {
  workerUrl?: string;
}

/** Supply a random 256-bit key; preserve a recoverable wrapped copy before
 * creating the database. Do not return a wallet signature or a SEP-53 key.
 */
export type DatabaseKeyProvider = (
  databaseId: string,
  purpose: 'create' | 'open',
) => Uint8Array | Promise<Uint8Array>;

/**
 * Worker-backed local persistence (`spp.encrypted.db` on OPFS).
 *
 * Open once per page via {@link Storage.open}. Call {@link Storage.fork} for
 * additional handles (e.g. app code alongside {@link Client.new}).
 */
export interface Storage {
  fork(): Storage;
  /** Releases the database for this handle and all forks. Reopen with Storage.open. */
  close(): Promise<void>;
  call(request: unknown, timeoutMs?: number): Promise<unknown>;
}

/** Encrypted storage lives in its own OPFS directory, separate from `spp.db`. */
export declare const Storage: {
  open(options: StorageOpenOptions): Promise<Storage>;
  /**
   * Open plaintext `spp.db` in the `.opfs-sahpool-plaintext` OPFS directory.
   * Throws unless the package was built with the `unencrypted-storage` Cargo
   * feature.
   */
  openPlaintext(options?: StoragePlaintextOpenOptions): Promise<Storage>;
};

/** Options for {@link Client.new}. */
export interface ClientNewOptions {
  rpcUrl: string;
  /** Bindgen class or plain `deployments.json` object (round-trip safe). */
  contractConfig: ContractConfig | ContractConfigInput;
  /** Required unless `prover` is supplied (an already-configured prover skips this). */
  circuitsBaseUrl?: string;
  /** Expected circuit fingerprints from the selected deployment; required unless prover is supplied. */
  circuitLock?: CircuitLockInput;
  storage?: Storage;
  /** Required when storage is not supplied. */
  keyProvider?: DatabaseKeyProvider;
  createNew?: boolean;
  storageWorkerUrl?: string;
  prover?: ProverBridge;
  /** Absolute URL of a prover worker. Used as given: no thread selection. */
  proverWorkerUrl?: string;
  proverThreads?: ProverThreads;
  bootnodeUrl?: string;
}

/**
 * How many threads proofs may use. Omitted or `true`: one per logical core when
 * the SDK build has a threaded prover worker and the page is cross-origin
 * isolated, and one otherwise. `false` or `1`: the serial prover worker. A
 * larger number caps the pool once it is clamped to the logical cores. For
 * `verifySelectiveDisclosure()`, omitted means the serial worker.
 */
export type ProverThreads = boolean | number;

/** How a client's proofs run, see {@link Client.proverInfo}. */
export interface ProverInfo {
  /**
   * `serial`: the serial prover worker. `threaded`: the threaded worker, on
   * `threads` threads. `custom`: a `prover` or `proverWorkerUrl` the caller
   * supplied, whose thread count is not known (`threads` is null). A threaded
   * client whose worker timed out runs on the serial worker from then on, and
   * reports `serial`.
   */
  mode: 'serial' | 'threaded' | 'custom';
  threads: number | null;
}

/** Options for {@link Client.account}. */
export interface AccountOptions {
  networkPassphrase: string;
  userAddress?: string;
  /**
   * Defaults to `userAddress`. May name a different signing account; the
   * owner still holds the notes.
   */
  signerAddress?: string;
}

/** Options for {@link Account.pool}. */
export interface PoolOptions {
  poolContract: string;
}

/**
 * The error a pool call rejects with when the SDK refuses a deposit or a spend
 * before proving. Amounts are `bigint` base units.
 */
export interface PoolRefusal extends Error {
  code:
    | 'DEPOSITS_PAUSED'
    | 'DEPOSIT_BELOW_MINIMUM'
    | 'DEPOSIT_ABOVE_MAXIMUM'
    | 'NO_COMBINATION'
    | 'NO_SPENDABLE_NOTES'
    | 'NOT_BALANCED'
    | 'WITHDRAWAL_TO_CONTRACT'
    | 'TRUSTLINE_MISSING'
    | 'INSUFFICIENT_BALANCE'
    | 'RECIPIENT_TRUSTLINE_MISSING';
  /** With `INSUFFICIENT_BALANCE`: what the deposit sends, pool fee included. */
  needed?: bigint;
  /** With `INSUFFICIENT_BALANCE`: what the paying account holds of the pool's token. */
  available?: bigint;
  /** With `DEPOSIT_BELOW_MINIMUM`: the least a deposit leaves in notes after the pool fee. */
  minimum?: bigint;
  /** With `DEPOSIT_ABOVE_MAXIMUM`: the most a deposit sends, pool fee included. */
  maximum?: bigint;
  /** With `DEPOSIT_ABOVE_MAXIMUM`: the most a deposit leaves in notes, `maximum` less the pool fee. */
  largestDeposit?: bigint;
  /** With `NO_COMBINATION`: the most one spend can send after pool fees. */
  maxSpend?: bigint;
  /** With `NOT_BALANCED`: in less out; negative when more goes out than comes in. */
  gap?: bigint;
}

/** Options for {@link verifySelectiveDisclosure}. */
export interface VerifyDisclosureOptions {
  contractConfig: ContractConfig | ContractConfigInput;
  circuitsBaseUrl: string;
  circuitLock: CircuitLockInput;
  proverWorkerUrl?: string;
  proverThreads?: ProverThreads;
}

/** Options for {@link bootnodeRequired}. */
export interface BootnodeRequiredOptions {
  contractConfig: ContractConfig | ContractConfigInput;
}

/** Wallet session returned by {@link Client.account}. Call `.free()` when done with it. */
export type Account = WasmAccount;

/** Deployment runtime returned by {@link Client.new}. */
export interface Client {
  /** The mode proofs run in, and with how many threads. */
  proverInfo(): ProverInfo;
  backgroundSync(): Promise<void>;
  stopBackgroundSync(): void;
  sync(): Promise<void>;
  prepareProvers(): Promise<void>;
  operationalFeed(limit: number): Promise<OperationalFeedItem[]>;
  contractConfig(): ContractConfig;
  account(options: AccountOptions, signer: WalletSigner): Promise<Account>;
  recipientLookup(address: string): Promise<RecipientLookup>;
  allowlistIds(): string[];
  blocklistIds(): string[];
  poolIds(): string[];
  allowlistOperator(contractId: string): AllowlistOperator;
  blocklistOperator(contractId: string): BlocklistOperator;
  poolAdmin(contractId: string): PoolAdmin;
  gvkAuthority(globalViewPrivateKeyHex: string): GvkAuthority;
  /** Addresses that registered each note key (`0x` big-endian hex, as GVK `note.pk`) in the configured registry; complete once `registryFullySynced`. */
  noteKeyOwnerLookup(noteKeys: string[]): Promise<NoteKeyOwnerLookup>;
  allContractsData(): Promise<ContractsStateData>;
  poolContractsData(poolContractId: string): Promise<ContractsStateData>;
  verifySelectiveDisclosure(
    receiptJson: string,
    expectedVkHash: string,
  ): Promise<DisclosureVerificationReport>;
  dispose(): void;
}

/** Public SDK entry — worker URL defaults and optional `userAddress` resolution. */
export declare const Client: {
  new: (options: ClientNewOptions) => Promise<Client>;
};

export declare function bootnodeRequired(
  rpcUrl: string,
  storage: Storage,
  options: BootnodeRequiredOptions,
): Promise<boolean>;

export declare function verifySelectiveDisclosure(
  rpcUrl: string,
  receiptJson: string,
  expectedVkHash: string,
  options: VerifyDisclosureOptions,
): Promise<DisclosureVerificationReport>;

export declare function configureTelemetry(config?: TelemetryConfig): void;
export declare function set_log_level(level: string): void;
export declare function debugLogsEnabled(): boolean;
export declare function dump_recent_logs(): Promise<string>;

/** DOM event name emitted during in-flight pool transactions. */
export declare const TX_PROGRESS_EVENT: 'stellar-private-payments:tx-progress';

/** DOM event fired on `globalThis` when Rust panics, just before the WASM instance traps. */
export declare const PANIC_EVENT: 'stellar-private-payments:panic';

/** Payload on {@link TX_PROGRESS_EVENT} `CustomEvent.detail`. */
export interface TxProgressDetail {
  flow: string;
  stage: string;
  message: string;
  current?: number;
  total?: number;
}

/** Admin-recovered note secrets (BN254 field elements as `0x` hex). */
export interface GvkRecoveredNote {
  pk: string;
  amount: string;
  blinding: string;
}

/** Recovered note verified against an on-chain commitment. */
export interface GvkAuditedNote {
  note: GvkRecoveredNote;
  commitment: string;
}

/** One output slot from a private `transact` call. */
export interface GvkOutputSlot {
  commitment: string;
  note: GvkAuditedNote | null;
}

/** One input slot from a private `transact` call. */
export interface GvkSpentInput {
  nullifier: string;
  note: GvkAuditedNote | null;
}

/** Decrypted notes aligned with on-chain input/output slots for one private `transact` call. */
export interface GvkTxAudit {
  ledger: number;
  outputs: GvkOutputSlot[];
  inputs: GvkSpentInput[];
}

export declare function readTokenDecimals(rpcUrl: string, tokenContract: string): Promise<number>;

/** SHA-256 hashes of one circuit's artifacts. */
export interface CircuitLockEntry {
  setup: string;
  r1cs: string;
  'graph.bin': string;
  'proving_key.bin': string;
}

/** Contents of the deployment's circuits.json; supplied by the application. */
export interface CircuitLockInput {
  version: string;
  meta: {
    repository: string;
    commit: string;
    circom: string;
    circomlib: string;
    'circom-witness-rs': string;
  };
  /** Circuits by curve name, then stem; the SDK uses the deployment's curve. */
  curves: Record<string, Record<string, CircuitLockEntry>>;
}
