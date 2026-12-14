//! Onboarding wizard + the readiness gate for account commands.
//!
//! Mirrors the web app's onboarding, in this order: tooling check → resolve the
//! Stellar CLI account → consent (disclaimer) → derive privacy keys → bootnode
//! → explorer → optional public-key registration. Consent gates every protocol
//! operation; resolving an address via `stellar keys` is not itself an
//! operation. Step texts are reused from the app.
//!
//! Every step here belongs to the note owner, so onboarding refuses a
//! `--sign-as` payer outright instead of running as the owner anyway.

use std::io::Write;

use anyhow::{Context, Result, bail};
use stellar_private_payments::{
    state::{DEFAULT_BOOTNODE_URL, SqliteStorage},
    types::{ContractConfig, Curve, KeyDerivationSignature},
    zk::encryption::{
        derive_encryption_and_note_keypairs, derive_membership_blinding, verify_owner_signature,
    },
};

use crate::{account::Account, cmd::register, config::CliConfig, explorer, stellar_cli};

// Reused from the web app onboarding wizard / index.html.
const KEYS_TEXT: &str = "Your wallet is requested to sign one message. That signature derives your \
    privacy keys locally plus your ASP secret. It does not move funds, but it gives full control \
    of your private funds, so only sign it in the Stellar Private Payments app or CLI.";
const BOOTNODE_TEXT: &str = "Choose whether this operator station keeps a bootnode archive URL. You \
    can change bootnode settings later.";
const BOOTNODE_RISKS: &str = "Trust assumptions when using a bootnode:\n\
    - Integrity risk: a bootnode can omit or forge event history.\n\
    - Availability risk: it can be down or rate limit requests.\n\
    - Privacy risk: the operator can observe IP address and sync timing.\n\
    - Handoff risk: it can provide an incorrect ledger handoff point.";
const EXPLORER_TEXT: &str =
    "The UI uses a single explorer base URL across transaction feedback and address shortcuts.";
const REGISTRATION_TEXT: &str = "If you register now, other users can transfer to your Stellar \
    address without asking for note and encryption public keys out of band. \
    Once registered, the keys for this address can't be changed. \
    Note: this is different from an ASP provider registration which should be handled separately \
    according to the procedures of a specific provider.";

/// Non-interactive overrides for `onboard`.
#[derive(Debug, Default)]
pub struct OnboardArgs {
    pub accept: bool,
    pub bootnode_url: Option<String>,
    pub no_bootnode: bool,
    pub explorer_url: Option<String>,
    pub register: bool,
    pub no_register: bool,
}

/// Gate for account commands: stellar-cli present, disclaimer accepted, keys
/// derived. Bails with a pointer to `spp onboard` when not ready.
pub fn ensure_ready(config: &CliConfig, account: &Account) -> Result<()> {
    stellar_cli::ensure_installed()?;
    let mut storage = config.open_storage()?;
    ensure_account_ready(&mut storage, account, &config.deployment)
}

fn ensure_account_ready(
    storage: &mut SqliteStorage,
    account: &Account,
    deployment: &ContractConfig,
) -> Result<()> {
    if !storage.get_disclaimer_state(&account.address)?.accepted {
        bail!(
            "You must accept the disclaimer first. Run: spp onboard --account {}",
            account.alias
        );
    }
    if storage
        .get_private_keys(
            &account.address,
            &deployment.key_derivation_message()?,
            deployment.curve,
        )?
        .is_none()
    {
        bail!(
            "Privacy keys are not set up. Run: spp onboard --account {}",
            account.alias
        );
    }
    Ok(())
}

pub fn run(config: &CliConfig, args: &OnboardArgs, json: bool) -> Result<()> {
    let interactive = !json;

    // 1. Tooling check (nice install link if missing).
    let version = stellar_cli::ensure_installed()?;
    log::info!("Found Stellar CLI: {version}");

    // 2. Resolve the account (via `stellar keys`). Onboarding is the owner's
    //    own errand end to end — the derivation signature *is* the note secret
    //    — so a `--sign-as` payer is refused here, before consent is recorded
    //    or any key is derived, rather than being quietly ignored.
    let account = config.require_account()?;
    config.ensure_owner_signs(&account)?;
    let mut storage = config.open_storage()?;

    // 3. Consent.
    let state = storage.get_disclaimer_state(&account.address)?;
    if state.accepted {
        say(interactive, "Disclaimer already accepted.");
    } else {
        if interactive {
            println!("{}\n", state.disclaimer_text_md);
        }
        let accepted = args.accept
            || (interactive && prompt_yes_no("Do you accept the disclaimer above?", false)?);
        if !accepted {
            bail!("Disclaimer not accepted; aborting. Pass --accept to accept non-interactively.");
        }
        storage.accept_current_disclaimer(&account.address, &state.disclaimer_hash_hex)?;
        say(interactive, "Disclaimer accepted.");
    }

    // 4. Derive privacy keys.
    let message = config.deployment.key_derivation_message()?;
    if storage
        .get_private_keys(&account.address, &message, config.deployment.curve)?
        .is_some()
    {
        say(interactive, "Privacy keys already present.");
    } else {
        if interactive {
            println!("\n{KEYS_TEXT}");
        }
        derive_and_save_keys(config, &account, &mut storage, &message)?;
        say(interactive, "Privacy keys derived and stored.");
    }

    // 5. Bootnode.
    configure_bootnode(&mut storage, args, interactive)?;

    // 6. Explorer.
    configure_explorer(&mut storage, args, interactive, config)?;

    // 7. Optional registration.
    maybe_register(config, &account, args, interactive)?;

    say(interactive, "\nOnboarding complete.");
    Ok(())
}

/// Delegate the SEP-53 key-derivation signature to the Stellar CLI (the secret
/// never enters this process) and store the derived privacy keys.
///
/// Duplicates `Account::derive_privacy_keys` in the SDK; should be integrated
/// as part of a broader refactor.
fn derive_and_save_keys(
    config: &CliConfig,
    account: &Account,
    storage: &mut SqliteStorage,
    message: &str,
) -> Result<()> {
    eprintln!(
        "warning: {}",
        stellar_private_payments::zk::encryption::MEMORY_PROTECTION_WARNING
    );
    let signature = stellar_cli::sign_message(
        &account.alias,
        message,
        config.stellar_config_dir.as_deref(),
    )
    .context("derive privacy-key signature via stellar CLI")?;
    save_owner_keys(
        storage,
        &account.address,
        &config.deployment.network,
        message,
        config.deployment.curve,
        signature,
    )
}

/// Check that `signature` is the owner's own, then derive the privacy keys from
/// it and store them under the owner. Nothing is stored for any other key's
/// signature.
fn save_owner_keys(
    storage: &mut SqliteStorage,
    owner_address: &str,
    network: &str,
    message: &str,
    curve: Curve,
    signature: KeyDerivationSignature,
) -> Result<()> {
    verify_owner_signature(owner_address, message, &signature)
        .context("check the privacy-key signature against the account")?;

    // The blinding borrows the signature, so derive it first and then hand the
    // signature itself over: no second copy of the secret is made.
    let membership_blinding = derive_membership_blinding(curve, &signature, network)?;
    let (note_keypair, encryption_keypair) = derive_encryption_and_note_keypairs(curve, signature)
        .context("derive privacy keypairs from wallet signature")?;

    storage
        .save_encryption_and_note_keypairs(
            owner_address,
            message,
            curve,
            &note_keypair,
            &encryption_keypair,
            &membership_blinding,
        )
        .context("save private keys to local wallet database")
}

fn configure_bootnode(
    storage: &mut SqliteStorage,
    args: &OnboardArgs,
    interactive: bool,
) -> Result<()> {
    if args.no_bootnode {
        storage.set_bootnode_setting(false, "")?;
        return Ok(());
    }
    if let Some(url) = &args.bootnode_url {
        storage.set_bootnode_setting(true, url)?;
        say(interactive, &format!("Bootnode set to {url}."));
        return Ok(());
    }
    if !interactive {
        return Ok(());
    }
    let current = storage.get_bootnode_setting()?;
    println!("\nBootnode fallback (optional):\n{BOOTNODE_RISKS}\n{BOOTNODE_TEXT}");
    let hint = if current.enabled && !current.url.is_empty() {
        &current.url
    } else {
        DEFAULT_BOOTNODE_URL
    };
    let input = prompt_line(&format!(
        "Bootnode archive URL [{hint}] (enter to accept, \"none\" to disable): "
    ))?;
    if input.eq_ignore_ascii_case("none") {
        storage.set_bootnode_setting(false, "")?;
        return Ok(());
    }
    let url = if input.is_empty() { hint } else { &input };
    storage.set_bootnode_setting(true, url)?;
    Ok(())
}

fn configure_explorer(
    storage: &mut SqliteStorage,
    args: &OnboardArgs,
    interactive: bool,
    config: &CliConfig,
) -> Result<()> {
    if let Some(url) = &args.explorer_url {
        explorer::set_base_url(storage, url)?;
        say(interactive, &format!("Explorer set to {url}."));
        return Ok(());
    }
    if !interactive {
        return Ok(());
    }
    let current = explorer::base_url(storage, &config.deployment)?;
    println!("\nExplorer:\n{EXPLORER_TEXT}");
    let input = prompt_line(&format!("Explorer base URL [{current}]: "))?;
    let url = if input.is_empty() { current } else { input };
    explorer::set_base_url(storage, &url)?;
    Ok(())
}

fn maybe_register(
    config: &CliConfig,
    account: &Account,
    args: &OnboardArgs,
    interactive: bool,
) -> Result<()> {
    let do_register = if args.register {
        true
    } else if args.no_register || !interactive {
        false
    } else {
        println!("\n{REGISTRATION_TEXT}");
        prompt_yes_no("Register your public keys now?", false)?
    };
    if !do_register {
        return Ok(());
    }
    let network = config.resolve_network()?;
    let hash = register::register_account(config, account, &network)?;
    say(interactive, &format!("Registered (tx {hash})."));
    Ok(())
}

fn say(interactive: bool, msg: &str) {
    if interactive {
        println!("{msg}");
    }
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .context("read from stdin")?;
    Ok(line.trim().to_string())
}

fn prompt_yes_no(prompt: &str, default: bool) -> Result<bool> {
    let suffix = if default { "[Y/n]" } else { "[y/N]" };
    let answer = prompt_line(&format!("{prompt} {suffix} "))?;
    Ok(match answer.to_lowercase().as_str() {
        "" => default,
        "y" | "yes" => true,
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use stellar_private_payments::{
        chain::LocalSigner,
        state::SqliteStorage,
        types::{ContractConfig, KeyDerivationSignature},
        zk::encryption::sep53_payload,
    };

    use super::{ensure_account_ready, save_owner_keys};
    use crate::account::Account;

    fn deployment() -> ContractConfig {
        serde_json::from_str(include_str!("../../deployments/testnet/deployments.json"))
            .expect("deployment")
    }

    fn message() -> String {
        deployment().key_derivation_message().expect("message")
    }

    #[test]
    fn existing_keys_do_not_bypass_consent() {
        let owner = LocalSigner::from_seed([1; 32]);
        let account = Account {
            alias: "owner".into(),
            address: owner.public_key().to_string(),
        };
        let mut storage = SqliteStorage::connect_in_memory().expect("in-memory storage");
        save_owner_keys(
            &mut storage,
            &account.address,
            "custom-network",
            &message(),
            deployment().curve,
            derivation_signature(&owner),
        )
        .expect("store keys");
        let error = ensure_account_ready(&mut storage, &account, &deployment())
            .expect_err("consent required");
        assert!(error.to_string().contains("accept the disclaimer"));
        let state = storage
            .get_disclaimer_state(&account.address)
            .expect("disclaimer");
        storage
            .accept_current_disclaimer(&account.address, &state.disclaimer_hash_hex)
            .expect("accept");
        ensure_account_ready(&mut storage, &account, &deployment()).expect("ready after consent");
        let mut other_network = deployment();
        other_network.network_passphrase = Some("Standalone Network ; February 2017".into());
        let error = ensure_account_ready(&mut storage, &account, &other_network)
            .expect_err("keys from another network must not satisfy readiness");
        assert!(error.to_string().contains("Privacy keys are not set up"));
    }

    /// What `stellar message sign` returns for `signer`.
    fn derivation_signature(signer: &LocalSigner) -> KeyDerivationSignature {
        KeyDerivationSignature(signer.sign(&sep53_payload(&message())).as_bytes().to_vec())
    }

    #[test]
    fn the_owners_signature_stores_keys() {
        let owner = LocalSigner::from_seed([1; 32]);
        let mut storage = SqliteStorage::connect_in_memory().expect("in-memory storage");

        save_owner_keys(
            &mut storage,
            owner.public_key(),
            "testnet",
            &message(),
            deployment().curve,
            derivation_signature(&owner),
        )
        .expect("the owner's own signature must store keys");

        assert!(
            storage
                .get_private_keys(owner.public_key(), &message(), deployment().curve)
                .expect("read keys")
                .is_some()
        );
    }

    #[test]
    fn another_accounts_signature_stores_nothing() {
        let owner = LocalSigner::from_seed([1; 32]);
        let other = LocalSigner::from_seed([2; 32]);
        let mut storage = SqliteStorage::connect_in_memory().expect("in-memory storage");

        let error = save_owner_keys(
            &mut storage,
            owner.public_key(),
            "testnet",
            &message(),
            deployment().curve,
            derivation_signature(&other),
        )
        .expect_err("another account's signature must be refused");

        assert!(
            format!("{error:#}").contains("not made by the note owner"),
            "{error:#}"
        );
        assert!(
            storage
                .get_private_keys(owner.public_key(), &message(), deployment().curve)
                .expect("read keys")
                .is_none()
        );
    }
}
