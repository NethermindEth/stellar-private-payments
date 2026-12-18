mod account;
mod artifacts;
mod cmd;
mod config;
mod explorer;
mod logging;
mod onboard;
mod output;
mod session;
mod signer;
mod stellar_cli;

use std::{path::PathBuf, process::ExitCode};

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::{
    CliConfig, CliConfigOverrides, default_config_path, load_file_config, resolve_config_path,
};
use onboard::OnboardArgs;

#[derive(Debug, Parser)]
#[command(
    name = "spp",
    about = "CLI for Stellar Private Payments",
    long_about = "CLI for Stellar Private Payments.\n\n\
        Accounts are managed by the Stellar CLI (`stellar keys`) and passed with \
        --account <alias>; the network (RPC + passphrase) is resolved from the Stellar CLI \
        (`stellar network`). Run `spp onboard` first to accept the disclaimer and derive your keys.\n\n\
        --account names the account that owns the notes. By default it also sources and pays for \
        every transaction; pass --sign-as <alias> to hand those to a separate payer. Deriving keys \
        and registering them need the owner's own signature and refuse a separate payer.\n\n\
        Repository: https://github.com/NethermindEth/stellar-private-payments",
    version
)]
struct Cli {
    /// Config file path (default: ~/.config/spp/config.toml when present)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Deployment directory or deployments.json (required unless
    /// configured/provisioned)
    #[arg(long, global = true)]
    deployment: Option<PathBuf>,

    /// Stellar CLI network name (default: the deployment's network, e.g.
    /// testnet)
    #[arg(long, global = true)]
    network: Option<String>,

    /// Local wallet and indexer data directory
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    /// Config directory for the `stellar` CLI (passed as --config-dir)
    #[arg(long, global = true)]
    stellar_config_dir: Option<PathBuf>,

    /// Directory with policy_tx_2_2[_{A,B,AB}].{graph.bin,r1cs}
    /// and selectiveDisclosure_{1,2,3,4}.{graph.bin,r1cs}
    /// Defaults to packaged circuits/ or repository
    /// target/circuits-artifacts/<curve>; missing files fall back to the
    /// selected deployment's circuit_keys/<curve>/.
    #[arg(long, global = true)]
    circuits_dir: Option<PathBuf>,

    /// `stellar keys` alias that owns the notes (required by account commands)
    #[arg(long, global = true, env = "STELLAR_ACCOUNT")]
    account: Option<String>,

    /// `stellar keys` alias that sources, signs and pays for every envelope and
    /// acts as the pool sender (default: --account)
    #[arg(long, global = true)]
    sign_as: Option<String>,

    /// Stellar CLI identity that unlocks storage (defaults to --account).
    #[arg(long, global = true, env = "SPP_STORAGE_ACCOUNT")]
    storage_account: Option<String>,

    /// Emit JSON instead of human-readable output
    #[arg(long, global = true)]
    json: bool,

    /// Increase log verbosity (-v debug, -vv trace)
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Accept the disclaimer, derive keys, and configure
    /// bootnode/explorer/registration
    Onboard {
        /// Accept the disclaimer non-interactively
        #[arg(long)]
        accept: bool,
        /// Set the bootnode archive URL
        #[arg(long)]
        bootnode_url: Option<String>,
        /// Disable the bootnode fallback
        #[arg(long)]
        no_bootnode: bool,
        /// Set the explorer base URL
        #[arg(long)]
        explorer_url: Option<String>,
        /// Register public keys on-chain during onboarding (permanent)
        #[arg(long)]
        register: bool,
        /// Skip public-key registration
        #[arg(long)]
        no_register: bool,
    },
    /// Pools, balances, fees and limits, contracts, network, and registration
    /// status
    ///
    /// Omit the pool to show all enabled pools, or pass one pool contract id.
    Overview {
        /// Pool contract id (C…); omit for all enabled pools
        pool: Option<String>,
    },
    /// Notes owned by this account, newest first
    ///
    /// Omit the pool to show notes across all enabled pools. Use --spent /
    /// --unspent to narrow by status, and --limit to cap the rows shown.
    Notes {
        /// Pool contract id (C…); omit for all enabled pools
        pool: Option<String>,
        /// Show only notes that have been spent
        #[arg(long)]
        spent: bool,
        /// Show only notes that are still unspent
        #[arg(long, conflicts_with = "spent")]
        unspent: bool,
        /// Maximum number of notes to show (default: all)
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Latest operational events
    Feed {
        /// Number of items to show (default 5)
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Inspect config and update explorer / bootnode settings
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
    /// Show your note and encryption public keys
    Keys,
    /// Reveal the ASP secret (keep it private)
    AspSecret,
    /// Print the CLI version
    Version,
    /// Register your public keys in the on-chain address book (permanent)
    Register,
    /// Deposit public tokens into a pool
    Deposit {
        /// Pool contract id (C…)
        pool: String,
        /// Amount in token units (e.g. 1 or 0.0001)
        amount: String,
    },
    /// Private transfer to a recipient
    Transfer {
        /// Pool contract id (C…)
        pool: String,
        /// Amount in token units (e.g. 1 or 0.0001)
        amount: String,
        /// Recipient Stellar address (G…); looked up in the registry
        #[arg(long)]
        to: Option<String>,
        /// Recipient note public key (hex)
        #[arg(long)]
        note_key: Option<String>,
        /// Recipient encryption public key (hex)
        #[arg(long)]
        encryption_key: Option<String>,
    },
    /// Withdraw to a public Stellar address
    Withdraw {
        /// Pool contract id (C…)
        pool: String,
        /// Amount in token units (e.g. 1 or 0.0001)
        amount: String,
        /// Public recipient (G…); defaults to the note owner (--account), not
        /// the payer
        #[arg(long)]
        to: Option<String>,
    },
    /// Compose one explicit 2-input / 2-output pool transaction
    Transact(cmd::pool::transact::TransactArgs),
    /// Generate or verify selective-disclosure receipts
    Disclosure {
        #[command(subcommand)]
        command: DisclosureCommands,
    },
    /// Read and update the membership trees, as their admin (ASP)
    Allowlist {
        #[command(subcommand)]
        command: cmd::operator::allowlist::AllowlistCommands,
    },
    /// Read and update the non-membership trees, as their admin (ASP)
    Blocklist {
        #[command(subcommand)]
        command: cmd::operator::blocklist::BlocklistCommands,
    },
    /// Read and update the pools, as their admin
    PoolAdmin {
        #[command(subcommand)]
        command: cmd::operator::pool_admin::PoolAdminCommands,
    },
    /// Sign, inspect and send admin call envelopes written with --out
    Envelope {
        #[command(subcommand)]
        command: cmd::operator::envelope::EnvelopeCommands,
    },
    /// Audit pool-gvk pools with a Global View Key
    Gvk {
        #[command(subcommand)]
        command: cmd::operator::gvk::GvkCommands,
    },
    /// Show the operating disclaimer and acceptance status
    Disclaimer,
    /// Show the license / distribution notice
    License,
}

#[derive(Debug, Subcommand)]
enum DisclosureCommands {
    /// Prove ownership of 1–4 selected notes and write a receipt
    Generate {
        pool: String,
        /// Note commitment to disclose
        #[arg(long = "commitment", required = true, action = clap::ArgAction::Append)]
        commitments: Vec<String>,
        /// Authority name
        #[arg(long)]
        authority_label: String,
        /// Authority identity payload
        #[arg(long)]
        authority_identity: String,
        /// Purpose bound into the disclosure proof
        #[arg(long)]
        purpose: String,
        /// Field nonce
        #[arg(long)]
        nonce: Option<String>,
        /// Receipt JSON path
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Verify a receipt's proof, context, roots, and nullifier status
    Verify {
        /// Receipt JSON path
        receipt: PathBuf,
        /// Expected pool contract address (C…)
        #[arg(long)]
        pool: String,
        /// Expected authority identity payload as 0x-prefixed hex
        #[arg(long)]
        authority: Option<String>,
        /// Override the canonical verifying-key hash pinned by the CLI
        #[arg(long)]
        expected_vk_hash: Option<String>,
        /// Return failure when any disclosed note has already been spent
        #[arg(long)]
        require_unspent: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommands {
    /// Print deployment, network, local paths, and settings
    Show,
    /// Write a commented config template to the config file path
    Init,
    /// Set the explorer base URL (stored in the local database)
    SetExplorer {
        /// Explorer base URL, e.g. https://stellar.expert/explorer/testnet
        url: String,
    },
    /// Set or disable the bootnode archive URL (stored in the local database)
    SetBootnode {
        /// Bootnode archive URL
        url: Option<String>,
        /// Disable the bootnode fallback
        #[arg(long)]
        disable: bool,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err:?}");
            if let Some(commands) = extend_commands(&err) {
                eprintln!(
                    "\nExtend commands, with ACCOUNT a funded `stellar keys` identity that pays \
                     for them:"
                );
                for command in commands {
                    eprintln!("  {command}");
                }
            }
            ExitCode::FAILURE
        }
    }
}

/// The commands that extend the entries an admin call was refused for.
fn extend_commands(err: &anyhow::Error) -> Option<&[String]> {
    err.chain().find_map(|cause| match cause.downcast_ref() {
        Some(stellar_private_payments::Error::EntriesArchiveSoon { extend_commands }) => {
            Some(extend_commands.as_slice())
        }
        _ => None,
    })
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    logging::init(cli.verbose, cli.json);
    let json = cli.json;
    let config_flag = cli.config;

    if let Commands::Config {
        command: ConfigCommands::Init,
    } = &cli.command
    {
        return cmd::config::init(&config_flag.unwrap_or_else(default_config_path), json);
    }
    let config_path = resolve_config_path(config_flag.clone());
    let file_config = match config_path.as_deref() {
        Some(path) => Some(load_file_config(path)?),
        None => None,
    };
    let config = CliConfig::load(
        config_path,
        file_config,
        CliConfigOverrides {
            storage_account: cli.storage_account,
            deployment_path: cli.deployment,
            network: cli.network,
            data_dir: cli.data_dir,
            account: cli.account,
            sign_as: cli.sign_as,
            stellar_config_dir: cli.stellar_config_dir,
            circuits_dir: cli.circuits_dir,
        },
    )?;
    if let Some(warning) = config.deployment.curve.warning() {
        tracing::warn!("{warning}");
    }

    match cli.command {
        Commands::Onboard {
            accept,
            bootnode_url,
            no_bootnode,
            explorer_url,
            register,
            no_register,
        } => onboard::run(
            &config,
            &OnboardArgs {
                accept,
                bootnode_url,
                no_bootnode,
                explorer_url,
                register,
                no_register,
            },
            json,
        ),
        Commands::Overview { pool } => cmd::overview::run(&config, pool.as_deref(), json),
        Commands::Notes {
            pool,
            spent,
            unspent,
            limit,
        } => cmd::notes::run(
            &config,
            pool.as_deref(),
            cmd::notes::NotesStatus::from_flags(spent, unspent),
            limit,
            json,
        ),
        Commands::Feed { limit } => cmd::feed::run(&config, limit, json),
        Commands::Config { command } => match command {
            ConfigCommands::Show => cmd::config::show(&config, json),
            ConfigCommands::Init => {
                let path = config_flag.unwrap_or_else(default_config_path);
                cmd::config::init(&path, json)
            }
            ConfigCommands::SetExplorer { url } => cmd::config::set_explorer(&config, &url, json),
            ConfigCommands::SetBootnode { url, disable } => {
                cmd::config::set_bootnode(&config, url.as_deref(), disable, json)
            }
        },
        Commands::Keys => cmd::keys::show(&config, json),
        Commands::AspSecret => cmd::keys::asp_secret(&config, json),
        Commands::Version => cmd::version::run(json),
        Commands::Register => cmd::register::run(&config, json),
        Commands::Deposit { pool, amount } => cmd::pool::deposit(&config, &pool, &amount, json),
        Commands::Transfer {
            pool,
            amount,
            to,
            note_key,
            encryption_key,
        } => cmd::pool::transfer(
            &config,
            &pool,
            &amount,
            to.as_deref(),
            note_key.as_deref(),
            encryption_key.as_deref(),
            json,
        ),
        Commands::Withdraw { pool, amount, to } => {
            cmd::pool::withdraw(&config, &pool, &amount, to.as_deref(), json)
        }
        Commands::Transact(args) => cmd::pool::transact::run(&config, args, json),
        Commands::Disclosure {
            command: disclosure,
        } => match disclosure {
            DisclosureCommands::Generate {
                pool,
                commitments,
                authority_label,
                authority_identity,
                purpose,
                nonce,
                output,
            } => cmd::disclosure::generate(
                &config,
                &pool,
                &commitments,
                &authority_label,
                &authority_identity,
                &purpose,
                nonce.as_deref(),
                output.as_deref(),
                json,
            ),
            DisclosureCommands::Verify {
                receipt,
                pool,
                authority,
                expected_vk_hash,
                require_unspent,
            } => cmd::disclosure::verify(
                &config,
                &receipt,
                &pool,
                authority.as_deref(),
                expected_vk_hash.as_deref(),
                require_unspent,
                json,
            ),
        },
        Commands::Allowlist { command } => cmd::operator::allowlist::run(&config, command, json),
        Commands::Blocklist { command } => cmd::operator::blocklist::run(&config, command, json),
        Commands::PoolAdmin { command } => cmd::operator::pool_admin::run(&config, command, json),
        Commands::Envelope { command } => cmd::operator::envelope::run(&config, command, json),
        Commands::Gvk { command } => cmd::operator::gvk::run(&config, command, json),
        Commands::Disclaimer => cmd::disclaimer::run(&config, json),
        Commands::License => cmd::license::run(&config, json),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deploy_script_prints_the_curve_warning() {
        let script = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../deployments/scripts/deploy.sh"
        ))
        .expect("read deploy.sh");
        let warning = zk_primitives::Curve::Bn254
            .warning()
            .expect("BN254 warning");
        assert!(script.contains(&format!("warn \"{warning}\"")));
    }

    #[test]
    fn operator_groups_parse_their_reads() {
        for args in [
            vec!["spp", "allowlist", "show"],
            vec!["spp", "allowlist", "show", "--tree", "C1"],
            vec![
                "spp",
                "allowlist",
                "leaf",
                "--note-key",
                "0x01",
                "--asp-secret-file",
                "-",
            ],
            vec!["spp", "blocklist", "show", "--tree", "C2"],
            vec!["spp", "pool-admin", "show", "--pool", "C3"],
            vec![
                "spp",
                "gvk",
                "audit",
                "--pool",
                "C3",
                "--key-file",
                "key.json",
            ],
        ] {
            Cli::try_parse_from(&args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        }
    }

    #[test]
    fn operator_groups_parse_their_writes() {
        for args in [
            "spp allowlist add --leaf 0x01 --out call.xdr",
            "spp allowlist admin --tree C1 propose --new-admin G1",
            "spp blocklist add 0x01 0x02 --tree C2",
            "spp blocklist add 0x01 --tree C2 --yes",
            "spp blocklist remove 0x01",
            "spp blocklist admin accept --out call.xdr",
            "spp envelope describe call.xdr",
            "spp envelope sign call.xdr --as signer",
            "spp envelope sign call.xdr --yes",
            "spp envelope submit call.xdr",
            "spp pool-admin repoint --pool C3 --allowlist C1",
            "spp pool-admin repoint --pool C3 --blocklist C2 --out call.xdr",
            "spp pool-admin repoint --pool C3 --allowlist C1 --yes",
            "spp pool-admin pause --pool C3",
            "spp pool-admin unpause --pool C3 --out call.xdr",
            "spp pool-admin admin --pool C3 cancel",
        ] {
            Cli::try_parse_from(args.split(' ')).unwrap_or_else(|e| panic!("{args}: {e}"));
        }
        assert!(Cli::try_parse_from(["spp", "blocklist", "add"]).is_err());
        for args in [
            "spp pool-admin repoint --pool C3",
            "spp pool-admin repoint --pool C3 --allowlist C1 --blocklist C2",
            "spp pool-admin pause",
        ] {
            assert!(
                Cli::try_parse_from(args.split(' ')).is_err(),
                "{args} must be rejected"
            );
        }
    }

    #[test]
    fn extend_commands_are_found_under_context() {
        let refused = anyhow::Error::from(stellar_private_payments::Error::EntriesArchiveSoon {
            extend_commands: vec!["stellar contract extend --id C1".to_string()],
        })
        .context("build the call");
        assert_eq!(
            extend_commands(&refused),
            Some(["stellar contract extend --id C1".to_string()].as_slice())
        );
        assert_eq!(extend_commands(&anyhow::anyhow!("other")), None);
    }

    #[test]
    fn gvk_audit_requires_a_key_file() {
        let err = Cli::try_parse_from(["spp", "gvk", "audit", "--pool", "C3"])
            .expect_err("an audit without a key must be rejected");
        assert!(err.to_string().contains("--key-file"), "{err}");
    }

    #[test]
    fn disclosure_verify_requires_pool() {
        let err = Cli::try_parse_from(["spp", "disclosure", "verify", "receipt.json"])
            .expect_err("missing --pool should be rejected");
        assert!(
            err.to_string().contains("--pool"),
            "expected error to mention missing --pool, got: {err}"
        );
    }

    #[test]
    fn disclosure_verify_accepts_pool() {
        let cli = Cli::try_parse_from([
            "spp",
            "disclosure",
            "verify",
            "receipt.json",
            "--pool",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ])
        .expect("valid disclosure verify arguments should parse");

        match cli.command {
            Commands::Disclosure {
                command:
                    DisclosureCommands::Verify {
                        receipt,
                        pool,
                        authority,
                        expected_vk_hash,
                        require_unspent,
                    },
            } => {
                assert_eq!(receipt, PathBuf::from("receipt.json"));
                assert_eq!(
                    pool,
                    "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                );
                assert_eq!(authority, None);
                assert_eq!(expected_vk_hash, None);
                assert!(!require_unspent);
            }
            _ => panic!("unexpected command parsed"),
        }
    }

    #[test]
    fn disclosure_verify_accepts_pool_and_authority() {
        let cli = Cli::try_parse_from([
            "spp",
            "disclosure",
            "verify",
            "receipt.json",
            "--pool",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "--authority",
            "010203",
        ])
        .expect("valid disclosure verify arguments should parse");

        match cli.command {
            Commands::Disclosure {
                command:
                    DisclosureCommands::Verify {
                        receipt,
                        pool,
                        authority,
                        expected_vk_hash,
                        require_unspent,
                    },
            } => {
                assert_eq!(receipt, PathBuf::from("receipt.json"));
                assert_eq!(
                    pool,
                    "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                );
                assert_eq!(authority.as_deref(), Some("010203"));
                assert_eq!(expected_vk_hash, None);
                assert!(!require_unspent);
            }
            _ => panic!("unexpected command parsed"),
        }
    }
}
