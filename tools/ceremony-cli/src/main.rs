//! CLI tool that wraps `snarkjs` for a Groth16 BN254 trusted setup ceremony.

use anyhow::{Context, Result, anyhow, bail};
use blake2::{Blake2b512, Digest as _};
use bundle::{Beacon, CircuitEntry, Manifest, WorkDir, is_bundle};
use clap::{ArgAction, Parser, Subcommand};
use lock::CircuitLock;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};
use zeroize::{Zeroize, Zeroizing};

/// Parsed command-line arguments.
#[derive(Debug, Parser)]
#[command(
    name = "ceremony-cli",
    about = "Groth16 BN254 ceremony wrapper around snarkjs"
)]
struct Cli {
    /// Subcommand to run.
    #[command(subcommand)]
    command: Commands,
}

/// Trusted setup ceremony operations.
#[derive(Debug, Subcommand)]
enum Commands {
    /// Create an initial zkey and verify it.
    Init(CeremonyArgs),
    /// Contribute with internally-generated entropy and verify output.
    Contribute(ContributeArgs),
    /// Finalize artifacts in one command (beacon + verification key export).
    Finalize(FinalizeArgs),
    /// Convert a final snarkjs zkey into repo deployment key formats.
    ExportDeployment(ExportDeploymentArgs),
}

/// Circuit and Powers of Tau a zkey is built from and verified against.
#[derive(Clone, Debug, clap::Args)]
struct SetupArgs {
    /// Path to the `.r1cs` file. If omitted, auto-discovers the compiled
    /// `policy_tx_2_2_AB.r1cs` from the Cargo build output directory. In batch
    /// mode, a directory holding `<stem>.r1cs` for every circuit in the lock.
    #[arg(short = 'c', long = "circuit")]
    circuits: Option<PathBuf>,
    /// Powers of Tau file.
    #[arg(short = 'p', long = "ptau")]
    ptau: PathBuf,
    /// Circuit lock holding the expected `.r1cs` hashes. If omitted, uses
    /// `deployments/testnet/circuits.json` from the workspace root.
    #[arg(long = "circuits-lock")]
    circuits_lock: Option<PathBuf>,
    /// Accept a ptau that is not one of the Hermez Phase-1 files, e.g. for a
    /// test ceremony.
    #[arg(long = "allow-unpinned-ptau", action = ArgAction::SetTrue)]
    allow_unpinned_ptau: bool,
}

impl SetupArgs {
    /// Checks the ptau file is pinned, resolves the circuit path and checks
    /// the circuit against the lock.
    fn resolve(&self) -> Result<PathBuf> {
        self.check_ptau()?;
        let circuit = resolve_circuits(&self.circuits)?;
        self.lock()?.check(&circuit)?;
        Ok(circuit)
    }

    /// Checks the ptau once and every circuit in the lock, returning each
    /// stem with its `.r1cs` path.
    fn resolve_batch(&self) -> Result<(CircuitLock, Vec<(String, PathBuf)>)> {
        self.check_ptau()?;
        let dir = match &self.circuits {
            Some(dir) => {
                assert_dir_exists(dir)?;
                dir.clone()
            }
            None => workspace_root()?.join(CIRCUITS_ARTIFACTS_DIR),
        };
        let lock = self.lock()?;
        let circuits = lock
            .stems()
            .map(|stem| {
                let r1cs = dir.join(format!("{stem}.r1cs"));
                assert_readable_file(&r1cs, "circuit")?;
                lock.check(&r1cs)?;
                Ok((stem.to_owned(), r1cs))
            })
            .collect::<Result<Vec<_>>>()?;
        if circuits.is_empty() {
            bail!("the circuit lock holds no circuits");
        }
        println!(
            "[info] batch of {} circuits from {}",
            circuits.len(),
            dir.display()
        );
        Ok((lock, circuits))
    }

    /// Checks the ptau file is one of the pinned Hermez files, unless
    /// `--allow-unpinned-ptau` is set.
    fn check_ptau(&self) -> Result<()> {
        assert_readable_file(&self.ptau, "ptau")?;
        if self.allow_unpinned_ptau {
            println!("[warn] ptau hash not checked; use this only for test ceremonies");
            return Ok(());
        }
        assert_ptau_pinned(&self.ptau)
    }

    /// Loads the circuit lock from `--circuits-lock` or the workspace default.
    fn lock(&self) -> Result<CircuitLock> {
        let path = match &self.circuits_lock {
            Some(path) => path.clone(),
            None => workspace_root()
                .context("pass --circuits-lock explicitly")?
                .join(DEFAULT_CIRCUITS_LOCK),
        };
        CircuitLock::load(&path)
    }
}

/// Shared init arguments.
#[derive(Debug, clap::Args)]
struct CeremonyArgs {
    #[command(flatten)]
    setup: SetupArgs,
    /// Output zkey path, or a `.tar` bundle to set up every circuit in the
    /// lock.
    #[arg(short = 'o', long = "output")]
    output: PathBuf,
    /// Overwrite output if it exists.
    #[arg(long = "force", action = ArgAction::SetTrue)]
    force: bool,
}

/// Contribution command arguments.
#[derive(Debug, clap::Args)]
struct ContributeArgs {
    /// Input zkey to contribute to, or a `.tar` bundle to contribute to every
    /// circuit in it.
    #[arg(short = 'z', long = "zkey")]
    zkey: PathBuf,
    #[command(flatten)]
    setup: SetupArgs,
    /// Output zkey path with your contribution, a `.tar` bundle in batch mode.
    #[arg(short = 'o', long = "output")]
    output: PathBuf,
    /// Contributor name recorded in the transcript.
    #[arg(long = "name", default_value = "anonymous")]
    name: String,
    /// Overwrite output if it exists.
    #[arg(long = "force", action = ArgAction::SetTrue)]
    force: bool,
}

/// Finalize command arguments.
#[derive(Debug, clap::Args)]
struct FinalizeArgs {
    /// Input zkey to finalize, or a `.tar` bundle to finalize every circuit
    /// in it.
    #[arg(short = 'z', long = "zkey")]
    zkey: PathBuf,
    #[command(flatten)]
    setup: SetupArgs,
    /// Beacon hash in hex.
    #[arg(long = "beacon-hash")]
    beacon_hash: String,
    /// Beacon power parameter.
    #[arg(long = "beacon-power", default_value_t = 10)]
    beacon_power: u32,
    /// Output directory.
    #[arg(short = 'd', long = "out-dir")]
    out_dir: PathBuf,
    /// Output basename, `circuit` if omitted. Not accepted in batch mode,
    /// where outputs are named after each circuit.
    #[arg(long = "basename")]
    basename: Option<String>,
    /// Overwrite outputs if they exist.
    #[arg(long = "force", action = ArgAction::SetTrue)]
    force: bool,
}

/// Export deployment key artifacts from a final ceremony `.zkey`.
#[derive(Debug, clap::Args)]
struct ExportDeploymentArgs {
    /// Final ceremony zkey, or the output directory of a batch `finalize` to
    /// export every circuit in the lock.
    #[arg(short = 'z', long = "zkey")]
    zkey: PathBuf,
    #[command(flatten)]
    setup: SetupArgs,
    /// Output directory for generated files.
    #[arg(short = 'o', long = "out-dir")]
    out_dir: PathBuf,
    /// Basename used for output files, `policy_tx_2_2_AB` if omitted. Not
    /// accepted in batch mode, where outputs are named after each circuit.
    #[arg(long = "basename")]
    basename: Option<String>,
    /// Overwrite existing outputs.
    #[arg(long = "force", action = ArgAction::SetTrue)]
    force: bool,
}

/// Abstraction for command execution.
trait CommandRunner {
    /// Run a program with provided args and ensure success.
    fn run(&self, program: &str, args: &[OsString]) -> Result<()>;
}

/// Default subprocess runner.
struct ProcessRunner;

impl CommandRunner for ProcessRunner {
    fn run(&self, program: &str, args: &[OsString]) -> Result<()> {
        let pretty = format_command(program, args);
        println!("[snarkjs-wrapper] running: {pretty}");

        let start = Instant::now();

        let status = Command::new(program)
            .args(args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    anyhow!("`{program}` not found in PATH. Install with: npm install -g {program}")
                } else {
                    anyhow!("failed to start `{pretty}`: {e}")
                }
            })?;

        let elapsed = start.elapsed();
        println!(
            "[snarkjs-wrapper] completed in {:.2}s: {pretty}",
            elapsed.as_secs_f64()
        );

        if !status.success() {
            bail!("command failed with status {status}: {pretty}");
        }

        Ok(())
    }
}

/// Program entrypoint.
fn main() -> Result<()> {
    let cli = Cli::parse();
    execute(cli, &ProcessRunner)
}

/// Executes parsed CLI arguments.
fn execute(cli: Cli, runner: &dyn CommandRunner) -> Result<()> {
    match cli.command {
        Commands::Init(args) => init(args, runner),
        Commands::Contribute(args) => contribute(args, runner),
        Commands::Finalize(args) => finalize(args, runner),
        Commands::ExportDeployment(args) => export_deployment(args, runner),
    }
}

/// Runs setup initialization for the selected circuit, or for every circuit
/// in the lock when the output is a bundle.
fn init(args: CeremonyArgs, runner: &dyn CommandRunner) -> Result<()> {
    if is_bundle(&args.output) {
        return init_batch(args, runner);
    }

    let circuit = args.setup.resolve()?;
    assert_output_allowed(&args.output, args.force)?;

    produce_verified(runner, &circuit, &args.setup.ptau, &args.output, |zkey| {
        groth16_setup(runner, &circuit, &args.setup.ptau, zkey)
    })?;

    print_next_steps(
        &args.output,
        &["Share the new .zkey with the first contributor to begin the ceremony."],
    );

    Ok(())
}

/// Sets up every circuit in the lock and writes round 0 as a bundle.
fn init_batch(args: CeremonyArgs, runner: &dyn CommandRunner) -> Result<()> {
    assert_output_allowed(&args.output, args.force)?;
    let (lock, circuits) = args.setup.resolve_batch()?;
    let ptau = &args.setup.ptau;
    let work = WorkDir::open(
        args.output.with_extension("work"),
        &bundle::run_source("init", ptau, &lock)?,
    )?;

    let mut entries = BTreeMap::new();
    for (stem, r1cs) in &circuits {
        let zkey = work.output().join(bundle::zkey_name(stem));
        if zkey.is_file() {
            println!("[info] {stem}: already set up, skipping");
        } else {
            println!("[info] {stem}: setting up");
            produce_verified(runner, r1cs, ptau, &zkey, |out| {
                groth16_setup(runner, r1cs, ptau, out)
            })?;
        }
        entries.insert(
            stem.clone(),
            CircuitEntry {
                r1cs: lock.r1cs_hash(stem)?.to_owned(),
                zkey: bundle::sha256_file(&zkey)?,
            },
        );
    }

    let manifest = Manifest {
        round: 0,
        name: None,
        previous: None,
        circuits: entries,
        beacon: None,
    };
    let manifest_hash = bundle::write_bundle(&args.output, &manifest, &work.output())?;
    work.remove()?;

    println!("[info] manifest sha256: {manifest_hash}");
    print_next_steps(
        &args.output,
        &["Share the bundle with the first contributor to begin the ceremony."],
    );

    Ok(())
}

/// Creates the initial zkey for a circuit with `snarkjs groth16 setup`.
fn groth16_setup(runner: &dyn CommandRunner, r1cs: &Path, ptau: &Path, zkey: &Path) -> Result<()> {
    let cmd = vec![
        OsString::from("groth16"),
        OsString::from("setup"),
        r1cs.as_os_str().to_owned(),
        ptau.as_os_str().to_owned(),
        zkey.as_os_str().to_owned(),
    ];
    runner.run("snarkjs", &cmd)
}

/// Runs contribution and immediate verification, for every circuit in the
/// bundle when given bundles.
fn contribute(args: ContributeArgs, runner: &dyn CommandRunner) -> Result<()> {
    if is_bundle(&args.zkey) || is_bundle(&args.output) {
        return contribute_batch(args, runner);
    }

    assert_readable_file(&args.zkey, "input zkey")?;
    let circuit = args.setup.resolve()?;
    assert_output_allowed(&args.output, args.force)?;

    verify_zkey(runner, &circuit, &args.setup.ptau, &args.zkey)?;

    produce_verified(runner, &circuit, &args.setup.ptau, &args.output, |zkey| {
        snarkjs_contribute(runner, &args.zkey, zkey, &args.name)
    })?;

    print_next_steps(
        &args.output,
        &[
            "Send only the contributed .zkey to the ceremony coordinator.",
            "Entropy is generated automatically with OS CSPRNG and never printed.",
        ],
    );

    Ok(())
}

/// Contributes to every circuit in the input bundle and writes the next
/// round as a bundle.
fn contribute_batch(args: ContributeArgs, runner: &dyn CommandRunner) -> Result<()> {
    if !is_bundle(&args.zkey) || !is_bundle(&args.output) {
        bail!("a batch contribution takes a .tar bundle as both --zkey and --output");
    }
    assert_readable_file(&args.zkey, "input bundle")?;
    assert_output_allowed(&args.output, args.force)?;
    let (lock, circuits) = args.setup.resolve_batch()?;
    let ptau = &args.setup.ptau;

    let input_hash = bundle::sha256_file(&args.zkey)?;
    let source = format!("{input_hash} by {}", args.name);
    let work = WorkDir::open(
        args.output.with_extension("work"),
        &bundle::run_source(&source, ptau, &lock)?,
    )?;
    let input = bundle::read_bundle(&args.zkey, &lock, &work.input())?;
    let round = input
        .manifest
        .round
        .checked_add(1)
        .context("bundle round number overflows")?;

    let mut entries = BTreeMap::new();
    for (stem, r1cs) in &circuits {
        let name = bundle::zkey_name(stem);
        let previous = work.input().join(&name);
        let zkey = work.output().join(&name);
        if zkey.is_file() {
            println!("[info] {stem}: already contributed, skipping");
        } else {
            println!("[info] {stem}: contributing");
            verify_zkey(runner, r1cs, ptau, &previous)?;
            produce_verified(runner, r1cs, ptau, &zkey, |out| {
                snarkjs_contribute(runner, &previous, out, &args.name)
            })?;
        }
        entries.insert(
            stem.clone(),
            CircuitEntry {
                r1cs: lock.r1cs_hash(stem)?.to_owned(),
                zkey: bundle::sha256_file(&zkey)?,
            },
        );
    }

    let manifest = Manifest {
        round,
        name: Some(args.name.clone()),
        previous: Some(input.manifest_hash),
        circuits: entries,
        beacon: None,
    };
    let manifest_hash = bundle::write_bundle(&args.output, &manifest, &work.output())?;
    work.remove()?;

    println!("[info] manifest sha256: {manifest_hash}");
    print_next_steps(
        &args.output,
        &[
            "Send only the contributed bundle to the ceremony coordinator.",
            "Publish the manifest sha256 above as your contribution attestation.",
            "Entropy is generated per circuit with OS CSPRNG and never printed.",
        ],
    );

    Ok(())
}

/// Adds a contribution to `input` with fresh entropy, writing it to `output`.
fn snarkjs_contribute(
    runner: &dyn CommandRunner,
    input: &Path,
    output: &Path,
    name: &str,
) -> Result<()> {
    let entropy = generate_entropy_hex()?;
    let entropy_flag = Zeroizing::new(format!("-e={}", entropy.as_str()));
    let cmd = vec![
        OsString::from("zkey"),
        OsString::from("contribute"),
        input.as_os_str().to_owned(),
        output.as_os_str().to_owned(),
        OsString::from(format!("--name={name}")),
        OsString::from("-v"),
        OsString::from(entropy_flag.as_str()),
    ];
    runner.run("snarkjs", &cmd)
}

/// Finalizes ceremony artifacts in one compact command.
fn finalize(args: FinalizeArgs, runner: &dyn CommandRunner) -> Result<()> {
    if is_bundle(&args.zkey) {
        return finalize_batch(args, runner);
    }

    assert_readable_file(&args.zkey, "input zkey")?;
    assert_dir_exists(&args.out_dir)?;
    let circuit = args.setup.resolve()?;

    let basename = args.basename.as_deref().unwrap_or("circuit");
    let final_zkey = args.out_dir.join(final_zkey_name(basename));
    let vkey_json = args.out_dir.join(vkey_name(basename));
    assert_output_allowed(&final_zkey, args.force)?;
    assert_output_allowed(&vkey_json, args.force)?;

    validate_beacon_hash(&args.beacon_hash)?;

    produce_verified(runner, &circuit, &args.setup.ptau, &final_zkey, |zkey| {
        snarkjs_beacon(
            runner,
            &args.zkey,
            zkey,
            &args.beacon_hash,
            args.beacon_power,
        )
    })?;
    export_vkey(runner, &final_zkey, &vkey_json)?;

    print_next_steps(
        &final_zkey,
        &[
            "Publish the final zkey and verification key for public audit.",
            "Record beacon parameters (hash + power) in your ceremony transcript.",
        ],
    );

    Ok(())
}

/// Applies the beacon to every circuit in the bundle. The final zkeys,
/// verification keys and the final round's manifest are moved into the
/// output directory only once every circuit is done.
fn finalize_batch(args: FinalizeArgs, runner: &dyn CommandRunner) -> Result<()> {
    if args.basename.is_some() {
        bail!(
            "--basename does not apply to a batch finalize; outputs are named after each circuit"
        );
    }
    assert_readable_file(&args.zkey, "input bundle")?;
    assert_dir_exists(&args.out_dir)?;
    validate_beacon_hash(&args.beacon_hash)?;
    let (lock, circuits) = args.setup.resolve_batch()?;
    let ptau = &args.setup.ptau;

    let mut outputs = vec![String::from(bundle::MANIFEST_NAME)];
    for (stem, _) in &circuits {
        outputs.push(final_zkey_name(stem));
        outputs.push(vkey_name(stem));
    }
    for name in &outputs {
        assert_output_allowed(&args.out_dir.join(name), args.force)?;
    }

    let input_hash = bundle::sha256_file(&args.zkey)?;
    let source = format!(
        "{input_hash} beacon {} {}",
        args.beacon_hash, args.beacon_power
    );
    let work = WorkDir::open(
        args.out_dir.join("finalize.work"),
        &bundle::run_source(&source, ptau, &lock)?,
    )?;
    let input = bundle::read_bundle(&args.zkey, &lock, &work.input())?;
    let round = input
        .manifest
        .round
        .checked_add(1)
        .context("bundle round number overflows")?;

    let mut entries = BTreeMap::new();
    for (stem, r1cs) in &circuits {
        let previous = work.input().join(bundle::zkey_name(stem));
        let final_zkey = work.output().join(final_zkey_name(stem));
        if final_zkey.is_file() {
            println!("[info] {stem}: beacon already applied, skipping");
        } else {
            println!("[info] {stem}: applying beacon");
            produce_verified(runner, r1cs, ptau, &final_zkey, |out| {
                snarkjs_beacon(runner, &previous, out, &args.beacon_hash, args.beacon_power)
            })?;
        }
        export_vkey(runner, &final_zkey, &work.output().join(vkey_name(stem)))?;
        entries.insert(
            stem.clone(),
            CircuitEntry {
                r1cs: lock.r1cs_hash(stem)?.to_owned(),
                zkey: bundle::sha256_file(&final_zkey)?,
            },
        );
    }

    let manifest = Manifest {
        round,
        name: None,
        previous: Some(input.manifest_hash),
        circuits: entries,
        beacon: Some(Beacon {
            hash: args.beacon_hash.clone(),
            power: args.beacon_power,
        }),
    };
    let (json, manifest_hash) = bundle::encode_manifest(&manifest)?;
    fs::write(work.output().join(bundle::MANIFEST_NAME), json)
        .context("failed to write the final manifest")?;
    for name in &outputs {
        let to = args.out_dir.join(name);
        fs::rename(work.output().join(name), &to)
            .with_context(|| format!("failed to move {}", to.display()))?;
    }
    work.remove()?;

    println!("[info] manifest sha256: {manifest_hash}");
    print_next_steps(
        &args.out_dir,
        &[
            "Publish the final zkeys, verification keys and ceremony.json for public audit.",
            "ceremony.json records the beacon parameters (hash + power).",
        ],
    );

    Ok(())
}

/// Name of the finalized zkey for `basename`.
fn final_zkey_name(basename: &str) -> String {
    format!("{basename}_final.zkey")
}

/// Name of the exported verification key for `basename`.
fn vkey_name(basename: &str) -> String {
    format!("{basename}_verification_key.json")
}

/// Applies the public beacon to `input`, writing the final zkey to `output`.
fn snarkjs_beacon(
    runner: &dyn CommandRunner,
    input: &Path,
    output: &Path,
    beacon_hash: &str,
    beacon_power: u32,
) -> Result<()> {
    let cmd = vec![
        OsString::from("zkey"),
        OsString::from("beacon"),
        input.as_os_str().to_owned(),
        output.as_os_str().to_owned(),
        OsString::from(beacon_hash),
        OsString::from(beacon_power.to_string()),
        OsString::from("-n=Final Beacon phase2"),
    ];
    runner.run("snarkjs", &cmd)
}

/// Exports the snarkjs verification key of `zkey` to `json`.
fn export_vkey(runner: &dyn CommandRunner, zkey: &Path, json: &Path) -> Result<()> {
    let cmd = vec![
        OsString::from("zkey"),
        OsString::from("export"),
        OsString::from("verificationkey"),
        zkey.as_os_str().to_owned(),
        json.as_os_str().to_owned(),
    ];
    runner.run("snarkjs", &cmd)
}

/// Converts a final snarkjs zkey into the deployment artifacts used by this
/// repo.
fn export_deployment(args: ExportDeploymentArgs, runner: &dyn CommandRunner) -> Result<()> {
    export_deployment::export_deployment(args, runner)
}

/// Verifies a zkey against its circuit and Powers of Tau with
/// `snarkjs zkey verify`.
fn verify_zkey(runner: &dyn CommandRunner, circuit: &Path, ptau: &Path, zkey: &Path) -> Result<()> {
    let cmd = vec![
        OsString::from("zkey"),
        OsString::from("verify"),
        circuit.as_os_str().to_owned(),
        ptau.as_os_str().to_owned(),
        zkey.as_os_str().to_owned(),
    ];
    runner.run("snarkjs", &cmd)
}

/// Runs `produce` to write a zkey next to `output` under a temporary name,
/// verifies it, and only then moves it to `output`. On failure the temporary
/// file is removed, so an unverified zkey never sits at `output`.
fn produce_verified(
    runner: &dyn CommandRunner,
    circuit: &Path,
    ptau: &Path,
    output: &Path,
    produce: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let unverified = output.with_extension("unverified.zkey");
    let result = produce(&unverified)
        .and_then(|()| print_file_size(&unverified))
        .and_then(|()| verify_zkey(runner, circuit, ptau, &unverified))
        .and_then(|()| {
            fs::rename(&unverified, output)
                .with_context(|| format!("failed to move zkey to {}", output.display()))
        });
    if result.is_err() {
        fs::remove_file(&unverified).ok();
    }
    result
}

/// human-readable file size
fn print_file_size(path: &Path) -> Result<()> {
    let metadata = fs::metadata(path)
        .with_context(|| format!("failed to read metadata for {}", path.display()))?;
    let bytes = metadata.len();
    let human = format_bytes_human(bytes);
    println!("[info] {}: {human}", path.display());
    Ok(())
}

/// Format byte count
#[allow(clippy::cast_precision_loss)]
fn format_bytes_human(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a command for terminal-safe logging.
fn format_command(program: &str, args: &[OsString]) -> String {
    format_command_with_redactions(program, args, &["-e", "--entropy"])
}

/// Formats a command while redacting values that follow sensitive flags.
fn format_command_with_redactions(
    program: &str,
    args: &[OsString],
    sensitive_flags: &[&str],
) -> String {
    let mut redacted_next = false;
    let mut rendered = Vec::with_capacity(args.len());

    for arg in args {
        if redacted_next {
            rendered.push(String::from("[REDACTED]"));
            redacted_next = false;
            continue;
        }

        let plain = arg.to_string_lossy();
        let plain_owned = plain.into_owned();

        // Handle flag=value format (e.g. -e=secret)
        if let Some(flag) = sensitive_flags
            .iter()
            .find(|f| plain_owned.starts_with(&format!("{f}=")))
        {
            rendered.push(format!("{flag}=[REDACTED]"));
            continue;
        }

        // Handle flag followed by separate value (e.g. -e secret)
        if sensitive_flags.iter().any(|flag| *flag == plain_owned) {
            rendered.push(plain_owned);
            redacted_next = true;
            continue;
        }

        rendered.push(
            shlex::try_quote(&plain_owned).map_or_else(|_| plain_owned.clone(), |q| q.into_owned()),
        );
    }

    format!("{program} {}", rendered.join(" "))
}

/// Resolves a circuit path into the `.r1cs` path expected by snarkjs.
///
/// If the input points to a `.circom` file, this function maps it to the
/// sibling `.r1cs` file with the same basename.
fn resolve_snarkjs_circuit_path(path: &Path) -> Result<PathBuf> {
    assert_readable_file(path, "circuit")?;

    if path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("circom"))
    {
        let r1cs_path = path.with_extension("r1cs");
        assert_readable_file(&r1cs_path, "compiled circuit (.r1cs)")?;
        return Ok(r1cs_path);
    }

    Ok(path.to_path_buf())
}

/// Default name of the compiled circuit produced by `make circuits`.
const DEFAULT_R1CS_NAME: &str = "policy_tx_2_2_AB.r1cs";

/// Circuit lock used when `--circuits-lock` is omitted, relative to the
/// workspace root.
const DEFAULT_CIRCUITS_LOCK: &str = "deployments/testnet/circuits.json";

/// Resolves the `--circuit` argument. If the user supplied an explicit path it
/// is validated and returned. Otherwise we auto-discover the compiled `.r1cs`
/// from `target/circuits-artifacts/`.
fn resolve_circuits(explicit: &Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return resolve_snarkjs_circuit_path(path);
    }

    let discovered = discover_r1cs(DEFAULT_R1CS_NAME)?;
    println!("[info] auto-discovered circuit: {}", discovered.display());
    Ok(discovered)
}

/// Walks up from the current directory to the workspace root, the first
/// directory holding a `Cargo.lock`.
fn workspace_root() -> Result<PathBuf> {
    let mut root = std::env::current_dir().context("failed to determine current directory")?;
    loop {
        if root.join("Cargo.lock").is_file() {
            return Ok(root);
        }
        if !root.pop() {
            bail!(
                "could not find workspace root \
                 (no Cargo.lock in any parent directory)"
            );
        }
    }
}

/// Where `make circuits` writes compiled circuits, relative to the workspace
/// root.
const CIRCUITS_ARTIFACTS_DIR: &str = "target/circuits-artifacts";

/// Searches `target/circuits-artifacts/` for a compiled `.r1cs` file.
fn discover_r1cs(name: &str) -> Result<PathBuf> {
    let path = workspace_root()?.join(CIRCUITS_ARTIFACTS_DIR).join(name);
    if path.is_file() {
        return Ok(path);
    }

    bail!(
        "no compiled circuit `{name}` found.\n\
         Run `make circuits` first, or pass --circuit <path> explicitly."
    )
}

/// blake2b-512 hashes of the Hermez `powersOfTau28_hez_final_<power>.ptau`
/// files, as published in the snarkjs README.
const HERMEZ_PTAU_BLAKE2B: [(u8, &str); 21] = [
    (
        8,
        "d6a8fb3a04feb600096c3b791f936a578c4e664d262e4aa24beed1b7a9a96aa5eb72864d628db247e9293384b74b36ffb52ca8d148d6e1b8b51e279fdf57b583",
    ),
    (
        9,
        "94f108a80e81b5d932d8e8c9e8fd7f46cf32457e31462deeeef37af1b71c2c1b3c71fb0d9b59c654ec266b042735f50311f9fd1d4cadce47ab234ad163157cb5",
    ),
    (
        10,
        "6cfeb8cda92453099d20120bdd0e8a5c4e7706c2da9a8f09ccc157ed2464d921fd0437fb70db42104769efd7d6f3c1f964bcf448c455eab6f6c7d863e88a5849",
    ),
    (
        11,
        "47c282116b892e5ac92ca238578006e31a47e7c7e70f0baa8b687f0a5203e28ea07bbbec765a98dcd654bad618475d4661bfaec3bd9ad2ed12e7abc251d94d33",
    ),
    (
        12,
        "ded2694169b7b08e898f736d5de95af87c3f1a64594013351b1a796dbee393bd825f88f9468c84505ddd11eb0b1465ac9b43b9064aa8ec97f2b73e04758b8a4a",
    ),
    (
        13,
        "58efc8bf2834d04768a3d7ffcd8e1e23d461561729beaac4e3e7a47829a1c9066d5320241e124a1a8e8aa6c75be0ba66f65bc8239a0542ed38e11276f6fdb4d9",
    ),
    (
        14,
        "eeefbcf7c3803b523c94112023c7ff89558f9b8e0cf5d6cdcba3ade60f168af4a181c9c21774b94fbae6c90411995f7d854d02ebd93fb66043dbb06f17a831c1",
    ),
    (
        15,
        "982372c867d229c236091f767e703253249a9b432c1710b4f326306bfa2428a17b06240359606cfe4d580b10a5a1f63fbed499527069c18ae17060472969ae6e",
    ),
    (
        16,
        "6a6277a2f74e1073601b4f9fed6e1e55226917efb0f0db8a07d98ab01df1ccf43eb0e8c3159432acd4960e2f29fe84a4198501fa54c8dad9e43297453efec125",
    ),
    (
        17,
        "6247a3433948b35fbfae414fa5a9355bfb45f56efa7ab4929e669264a0258976741dfbe3288bfb49828e5df02c2e633df38d2245e30162ae7e3bcca5b8b49345",
    ),
    (
        18,
        "7e6a9c2e5f05179ddfc923f38f917c9e6831d16922a902b0b4758b8e79c2ab8a81bb5f29952e16ee6c5067ed044d7857b5de120a90704c1d3b637fd94b95b13e",
    ),
    (
        19,
        "bca9d8b04242f175189872c42ceaa21e2951e0f0f272a0cc54fc37193ff6648600eaf1c555c70cdedfaf9fb74927de7aa1d33dc1e2a7f1a50619484989da0887",
    ),
    (
        20,
        "89a66eb5590a1c94e3f1ee0e72acf49b1669e050bb5f93c73b066b564dca4e0c7556a52b323178269d64af325d8fdddb33da3a27c34409b821de82aa2bf1a27b",
    ),
    (
        21,
        "9aef0573cef4ded9c4a75f148709056bf989f80dad96876aadeb6f1c6d062391f07a394a9e756d16f7eb233198d5b69407cca44594c763ab4a5b67ae73254678",
    ),
    (
        22,
        "0d64f63dba1a6f11139df765cb690da69d9b2f469a1ddd0de5e4aa628abb28f787f04c6a5fb84a235ec5ea7f41d0548746653ecab0559add658a83502d1cb21b",
    ),
    (
        23,
        "3063a0bd81d68711197c8820a92466d51aeac93e915f5136d74f63c394ee6d88c5e8016231ea6580bec02e25d491f319d92e77f5c7f46a9caa8f3b53c0ea544f",
    ),
    (
        24,
        "fa404d140d5819d39984833ca5ec3632cd4995f81e82db402371a4de7c2eae8687c62bc632a95b0c6aadba3fb02680a94e09174b7233ccd26d78baca2647c733",
    ),
    (
        25,
        "0377d860cdb09a8a31ea1b0b8c04335614c8206357181573bf294c25d5ca7dff72387224fbd868897e6769f7805b3dab02854aec6d69d7492883b5e4e5f35eeb",
    ),
    (
        26,
        "418dee4a74b9592198bd8fd02ad1aea76f9cf3085f206dfd7d594c9e264ae919611b1459a1cc920c2f143417744ba9edd7b8d51e44be9452344a225ff7eead19",
    ),
    (
        27,
        "10ffd99837c512ef99752436a54b9810d1ac8878d368fb4b806267bdd664b4abf276c9cd3c4b9039a1fa4315a0c326c0e8e9e8fe0eb588ffd4f9021bf7eae1a1",
    ),
    (
        28,
        "55c77ce8562366c91e7cda394cf7b7c15a06c12d8c905e8b36ba9cf5e13eb37d1a429c589e8eaba4c591bc4b88a0e2828745a53e170eac300236f5c1a326f41a",
    ),
];

/// Checks that the ptau is one of the Hermez Phase-1 files.
fn assert_ptau_pinned(ptau: &Path) -> Result<()> {
    let mut file =
        fs::File::open(ptau).with_context(|| format!("failed to open ptau {}", ptau.display()))?;
    let mut hasher = Blake2b512::new();
    std::io::copy(&mut file, &mut hasher)
        .with_context(|| format!("failed to read ptau {}", ptau.display()))?;
    let hash = hex::encode(hasher.finalize());

    let (power, _) = HERMEZ_PTAU_BLAKE2B
        .iter()
        .find(|(_, pinned)| *pinned == hash)
        .ok_or_else(|| {
            anyhow!(
                "ptau {} is not a Hermez Phase-1 file (blake2b {hash}); \
                 pass --allow-unpinned-ptau to use it anyway",
                ptau.display()
            )
        })?;
    println!("[info] ptau is Hermez powersOfTau28 power {power}");
    Ok(())
}

/// Generates contribution entropy with OS CSPRNG and returns hex-encoded
/// material wrapped in zeroizing storage.
fn generate_entropy_hex() -> Result<Zeroizing<String>> {
    let mut bytes = [0_u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| anyhow!("failed to obtain CSPRNG entropy from OS: {error}"))?;

    let mut entropy = String::with_capacity(
        bytes
            .len()
            .checked_mul(2)
            .ok_or_else(|| anyhow!("failed to get the capacity of the entropy buffer"))?,
    );
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut entropy, "{byte:02x}").context("failed to encode generated entropy")?;
    }

    bytes.zeroize();
    Ok(Zeroizing::new(entropy))
}

/// Checks that a file exists and is not a directory.
fn assert_readable_file(path: &Path, label: &str) -> Result<()> {
    if !path.exists() {
        return Err(anyhow!("{label} path does not exist: {}", path.display()));
    }
    if !path.is_file() {
        return Err(anyhow!("{label} path is not a file: {}", path.display()));
    }
    Ok(())
}

/// Checks that a directory exists.
fn assert_dir_exists(path: &Path) -> Result<()> {
    if !path.exists() {
        return Err(anyhow!("directory does not exist: {}", path.display()));
    }
    if !path.is_dir() {
        return Err(anyhow!("path is not a directory: {}", path.display()));
    }
    Ok(())
}

/// Prevents accidental overwrite unless explicitly requested.
fn assert_output_allowed(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        return Err(anyhow!(
            "refusing to overwrite existing output `{}`; pass --force to allow",
            path.display()
        ));
    }
    Ok(())
}

/// Basic validation for beacon hash input.
fn validate_beacon_hash(value: &str) -> Result<()> {
    let is_hex = value.chars().all(|c| c.is_ascii_hexdigit());
    if !is_hex || value.len() < 32 {
        return Err(anyhow!(
            "invalid beacon hash. expected hex string of length >= 32, got `{value}`"
        ));
    }
    Ok(())
}

mod bundle;
mod export_deployment;
mod lock;
mod zkey;

/// Prints contributor guidance after a ceremony step.
fn print_next_steps(zkey_path: &Path, actions: &[&str]) {
    println!("\n=== Ceremony step complete ===");
    println!("Produced zkey artifact: {}", zkey_path.display());
    println!("Next actions:");
    for action in actions {
        println!("  - {action}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        sync::{Arc, Mutex},
    };

    #[derive(Clone, Default)]
    struct MockRunner {
        calls: Arc<Mutex<Vec<String>>>,
        fail_verify: bool,
        /// Fails any command whose logged form contains this text.
        fail_on: Option<&'static str>,
    }

    impl MockRunner {
        fn calls(&self) -> Result<Vec<String>> {
            Ok(self
                .calls
                .lock()
                .map_err(|_| anyhow!("failed to lock mock calls"))?
                .clone())
        }
    }

    impl CommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[OsString]) -> Result<()> {
            let entry = format_command(program, args);
            let fail = self.fail_on.is_some_and(|text| entry.contains(text));
            self.calls
                .lock()
                .map_err(|_| anyhow!("failed to lock mock runner"))?
                .push(entry);
            if fail {
                bail!("mock command failure");
            }

            if self.fail_verify && args.get(1).is_some_and(|v| v == "verify") {
                bail!("mock zkey verify failure");
            }

            if args.get(1).is_some_and(|v| v == "setup") {
                touch(&PathBuf::from(args[4].clone()))?;
            }
            // The zkey holds the entropy, so tests can tell contributions
            // apart and check the entropy never reaches the logs.
            if args.get(1).is_some_and(|v| v == "contribute") {
                fs::write(PathBuf::from(args[3].clone()), args[6].as_encoded_bytes())?;
            }
            if args.get(1).is_some_and(|v| v == "beacon") {
                touch(&PathBuf::from(args[3].clone()))?;
            }
            if args.get(2).is_some_and(|v| v == "verificationkey") {
                touch(&PathBuf::from(args[4].clone()))?;
            }

            Ok(())
        }
    }

    /// Creates placeholder circuit and ptau files, a circuit lock pinning the
    /// circuit, and an empty output dir.
    fn setup_files(temp: &Path) -> Result<(SetupArgs, PathBuf)> {
        let circuit = temp.join("circuit.r1cs");
        let ptau = temp.join("powers.ptau");
        let lock = temp.join("circuits.json");
        let out_dir = temp.join("out");
        fs::create_dir_all(&out_dir)?;
        fs::write(&circuit, "circuit")?;
        fs::write(&ptau, "ptau")?;
        let hash = hex::encode(Sha256::digest("circuit"));
        fs::write(&lock, format!(r#"{{"circuit": {{"r1cs": "{hash}"}}}}"#))?;
        let setup = SetupArgs {
            circuits: Some(circuit),
            ptau,
            circuits_lock: Some(lock),
            allow_unpinned_ptau: true,
        };
        Ok((setup, out_dir))
    }

    /// Runs `init` and returns its result and the runner calls.
    fn run_init(setup: SetupArgs, output: PathBuf) -> Result<(Result<()>, Vec<String>)> {
        let runner = MockRunner::default();
        let result = execute(
            Cli {
                command: Commands::Init(CeremonyArgs {
                    setup,
                    output,
                    force: false,
                }),
            },
            &runner,
        );
        Ok((result, runner.calls()?))
    }

    #[test]
    fn rejects_circuit_not_matching_lock() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (setup, _) = setup_files(temp.path())?;
        let circuit = setup
            .circuits
            .clone()
            .ok_or_else(|| anyhow!("no circuit"))?;
        fs::write(&circuit, "modified circuit")?;

        let (result, calls) = run_init(setup, temp.path().join("init.zkey"))?;

        let err = result.err().ok_or_else(|| anyhow!("expected lock error"))?;
        assert!(err.to_string().contains("does not match"));
        assert!(calls.is_empty());
        Ok(())
    }

    #[test]
    fn rejects_unpinned_ptau() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (setup, _) = setup_files(temp.path())?;
        let setup = SetupArgs {
            allow_unpinned_ptau: false,
            ..setup
        };

        let (result, calls) = run_init(setup, temp.path().join("init.zkey"))?;

        let err = result.err().ok_or_else(|| anyhow!("expected ptau error"))?;
        assert!(err.to_string().contains("not a Hermez Phase-1 file"));
        assert!(calls.is_empty());
        Ok(())
    }

    #[test]
    fn rejects_circuit_missing_from_lock() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (setup, _) = setup_files(temp.path())?;
        let other = temp.path().join("other.r1cs");
        fs::write(&other, "circuit")?;
        let setup = SetupArgs {
            circuits: Some(other),
            ..setup
        };

        let (result, calls) = run_init(setup, temp.path().join("init.zkey"))?;

        let err = result.err().ok_or_else(|| anyhow!("expected lock error"))?;
        assert!(err.to_string().contains("no r1cs hash for `other`"));
        assert!(calls.is_empty());
        Ok(())
    }

    #[test]
    fn ceremony_e2e_flow() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let temp = temp.path();
        let (setup, out_dir) = setup_files(temp)?;
        let zkey0 = temp.join("init.zkey");
        let zkey1 = temp.join("contrib.zkey");

        let runner = MockRunner::default();

        execute(
            Cli {
                command: Commands::Init(CeremonyArgs {
                    setup: setup.clone(),
                    output: zkey0.clone(),
                    force: false,
                }),
            },
            &runner,
        )?;

        execute(
            Cli {
                command: Commands::Contribute(ContributeArgs {
                    zkey: zkey0.clone(),
                    setup: setup.clone(),
                    output: zkey1.clone(),
                    name: String::from("alice"),
                    force: false,
                }),
            },
            &runner,
        )?;

        execute(
            Cli {
                command: Commands::Finalize(FinalizeArgs {
                    zkey: zkey1.clone(),
                    setup,
                    beacon_hash: String::from("0123456789abcdef0123456789abcdef"),
                    beacon_power: 10,
                    out_dir: out_dir.clone(),
                    basename: Some(String::from("demo")),
                    force: false,
                }),
            },
            &runner,
        )?;

        let calls = runner.calls()?;

        assert!(calls.iter().any(|line| line.contains("groth16 setup")));
        assert!(calls.iter().any(|line| line.contains("zkey contribute")));
        assert!(calls.iter().any(|line| line.contains("-e=[REDACTED]")));
        assert!(
            calls
                .iter()
                .any(|line| line.contains("zkey verify") && line.contains("init.zkey"))
        );
        assert!(calls.iter().any(
            |line| line.contains("zkey verify") && line.contains("demo_final.unverified.zkey")
        ));

        assert!(zkey0.exists());
        assert!(zkey1.exists());
        assert!(out_dir.join("demo_final.zkey").exists());
        assert!(out_dir.join("demo_verification_key.json").exists());
        Ok(())
    }

    #[test]
    fn failed_verify_leaves_no_zkey() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (setup, _) = setup_files(temp.path())?;
        let output = temp.path().join("init.zkey");
        let runner = MockRunner {
            fail_verify: true,
            ..MockRunner::default()
        };

        let result = execute(
            Cli {
                command: Commands::Init(CeremonyArgs {
                    setup,
                    output: output.clone(),
                    force: false,
                }),
            },
            &runner,
        );

        assert!(result.is_err());
        assert!(!output.exists());
        assert!(!temp.path().join("init.unverified.zkey").exists());
        Ok(())
    }

    /// Runs `export-deployment` on a zkey with the given contents and returns
    /// the result, the runner calls, and the number of files written.
    fn run_export(
        zkey_bytes: &[u8],
        runner: &MockRunner,
    ) -> Result<(Result<()>, Vec<String>, usize)> {
        let temp = tempfile::tempdir()?;
        let (setup, out_dir) = setup_files(temp.path())?;
        let zkey = temp.path().join("final.zkey");
        fs::write(&zkey, zkey_bytes)?;

        let result = execute(
            Cli {
                command: Commands::ExportDeployment(ExportDeploymentArgs {
                    zkey,
                    setup,
                    out_dir: out_dir.clone(),
                    basename: Some(String::from("demo")),
                    force: false,
                }),
            },
            runner,
        );
        let written = fs::read_dir(&out_dir)?.count();
        Ok((result, runner.calls()?, written))
    }

    #[test]
    fn export_deployment_writes_verified_zkey() -> Result<()> {
        let (result, calls, written) =
            run_export(&zkey::tests::valid_zkey(), &MockRunner::default())?;

        result?;
        assert!(calls.iter().any(|line| line.contains("zkey verify")));
        assert_eq!(written, 4);
        Ok(())
    }

    #[test]
    fn export_deployment_requires_verified_zkey() -> Result<()> {
        let runner = MockRunner {
            fail_verify: true,
            ..MockRunner::default()
        };
        let (result, calls, written) = run_export(&zkey::tests::valid_zkey(), &runner)?;

        let err = result
            .err()
            .ok_or_else(|| anyhow!("expected verify error"))?;
        assert!(err.to_string().contains("mock zkey verify failure"));
        assert!(calls.iter().any(|line| line.contains("zkey verify")));
        assert_eq!(written, 0);
        Ok(())
    }

    #[test]
    fn export_deployment_rejects_malformed_zkey() -> Result<()> {
        let (result, calls, written) = run_export(b"mock-zkey-content", &MockRunner::default())?;

        let err = result
            .err()
            .ok_or_else(|| anyhow!("expected parse error"))?;
        assert!(err.to_string().contains("failed to parse snarkjs zkey"));
        assert!(calls.is_empty());
        assert_eq!(written, 0);
        Ok(())
    }

    /// Creates two locked circuits `alpha` and `beta` in an `r1cs/` dir, a
    /// lock that also carries the non-circuit `version` and `meta` entries,
    /// and a placeholder ptau.
    fn batch_setup(temp: &Path) -> Result<SetupArgs> {
        let dir = temp.join("r1cs");
        fs::create_dir_all(&dir)?;
        let mut entries = vec![
            String::from(r#""version": "0.7""#),
            String::from(r#""meta": {"commit": "abc"}"#),
        ];
        for stem in ["alpha", "beta"] {
            fs::write(dir.join(format!("{stem}.r1cs")), stem)?;
            let hash = hex::encode(Sha256::digest(stem));
            entries.push(format!(
                r#""{stem}": {{"setup": "local", "r1cs": "{hash}"}}"#
            ));
        }
        let lock = temp.join("circuits.json");
        fs::write(&lock, format!("{{{}}}", entries.join(", ")))?;
        let ptau = temp.join("powers.ptau");
        fs::write(&ptau, "ptau")?;
        Ok(SetupArgs {
            circuits: Some(dir),
            ptau,
            circuits_lock: Some(lock),
            allow_unpinned_ptau: true,
        })
    }

    fn run_batch_init(setup: SetupArgs, output: &Path, runner: &MockRunner) -> Result<()> {
        execute(
            Cli {
                command: Commands::Init(CeremonyArgs {
                    setup,
                    output: output.to_path_buf(),
                    force: false,
                }),
            },
            runner,
        )
    }

    /// Reads every entry of a bundle into memory, keyed by name.
    fn bundle_contents(path: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut archive = tar::Archive::new(fs::File::open(path)?);
        let mut contents = BTreeMap::new();
        for entry in archive.entries()? {
            let mut entry = entry?;
            let name = entry.path()?.to_string_lossy().into_owned();
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut bytes)?;
            contents.insert(name, bytes);
        }
        Ok(contents)
    }

    #[test]
    fn batch_init_bundles_every_locked_circuit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let output = temp.path().join("round_0000.tar");
        let runner = MockRunner::default();

        run_batch_init(setup, &output, &runner)?;

        let contents = bundle_contents(&output)?;
        let names: Vec<&str> = contents.keys().map(String::as_str).collect();
        assert_eq!(names, ["alpha.zkey", "beta.zkey", "ceremony.json"]);

        let manifest: Manifest = serde_json::from_slice(&contents["ceremony.json"])?;
        assert_eq!(manifest.round, 0);
        assert_eq!(manifest.name, None);
        assert_eq!(manifest.previous, None);
        let zkey = hex::encode(Sha256::digest("mock-zkey-content"));
        for stem in ["alpha", "beta"] {
            let entry = &manifest.circuits[stem];
            assert_eq!(entry.r1cs, hex::encode(Sha256::digest(stem)));
            assert_eq!(entry.zkey, zkey);
        }
        assert_eq!(manifest.circuits.len(), 2);

        let calls = runner.calls()?;
        assert_eq!(
            calls.iter().filter(|c| c.contains("groth16 setup")).count(),
            2
        );
        assert_eq!(
            calls.iter().filter(|c| c.contains("zkey verify")).count(),
            2
        );
        assert!(!temp.path().join("round_0000.work").exists());
        Ok(())
    }

    #[test]
    fn batch_init_resumes_after_failure() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let output = temp.path().join("round_0000.tar");
        let failing = MockRunner {
            fail_on: Some("beta.unverified.zkey"),
            ..MockRunner::default()
        };

        assert!(run_batch_init(setup.clone(), &output, &failing).is_err());
        assert!(!output.exists());
        let work = temp.path().join("round_0000.work/output");
        assert!(work.join("alpha.zkey").exists());
        assert!(!work.join("beta.unverified.zkey").exists());

        let runner = MockRunner::default();
        run_batch_init(setup, &output, &runner)?;

        let calls = runner.calls()?;
        assert!(!calls.iter().any(|c| c.contains("alpha")));
        assert!(
            calls
                .iter()
                .any(|c| c.contains("groth16 setup") && c.contains("beta"))
        );
        assert_eq!(bundle_contents(&output)?.len(), 3);
        Ok(())
    }

    #[test]
    fn batch_init_rejects_work_dir_from_other_run() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let output = temp.path().join("round_0000.tar");
        let work = temp.path().join("round_0000.work");
        fs::create_dir_all(work.join("output"))?;
        fs::write(work.join("source"), "input other\n")?;
        let runner = MockRunner::default();

        let err = run_batch_init(setup, &output, &runner)
            .err()
            .ok_or_else(|| anyhow!("expected work dir error"))?;

        assert!(err.to_string().contains("different inputs"));
        assert!(runner.calls()?.is_empty());
        Ok(())
    }

    #[test]
    fn batch_init_checks_every_circuit_before_running() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        fs::write(temp.path().join("r1cs/beta.r1cs"), "modified")?;
        let output = temp.path().join("round_0000.tar");
        let runner = MockRunner::default();

        let err = run_batch_init(setup, &output, &runner)
            .err()
            .ok_or_else(|| anyhow!("expected lock error"))?;

        assert!(err.to_string().contains("does not match"));
        assert!(runner.calls()?.is_empty());
        assert!(!temp.path().join("round_0000.work").exists());
        Ok(())
    }

    fn run_batch_contribute(
        setup: SetupArgs,
        zkey: &Path,
        output: &Path,
        name: &str,
        runner: &MockRunner,
    ) -> Result<()> {
        execute(
            Cli {
                command: Commands::Contribute(ContributeArgs {
                    zkey: zkey.to_path_buf(),
                    setup,
                    output: output.to_path_buf(),
                    name: name.to_owned(),
                    force: false,
                }),
            },
            runner,
        )
    }

    #[test]
    fn batch_contribute_chains_rounds() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let round = |n: u32| temp.path().join(format!("round_{n:04}.tar"));
        let runner = MockRunner::default();

        run_batch_init(setup.clone(), &round(0), &runner)?;
        run_batch_contribute(setup.clone(), &round(0), &round(1), "alice", &runner)?;
        run_batch_contribute(setup, &round(1), &round(2), "bob", &runner)?;

        let round1 = bundle_contents(&round(1))?;
        let round2 = bundle_contents(&round(2))?;
        let manifest: Manifest = serde_json::from_slice(&round2["ceremony.json"])?;
        assert_eq!(manifest.round, 2);
        assert_eq!(manifest.name.as_deref(), Some("bob"));
        assert_eq!(
            manifest.previous,
            Some(hex::encode(Sha256::digest(&round1["ceremony.json"])))
        );
        assert_ne!(round2["alpha.zkey"], round2["beta.zkey"]);

        let calls = runner.calls()?;
        let contributions: Vec<&String> = calls
            .iter()
            .filter(|c| c.contains("zkey contribute"))
            .collect();
        assert_eq!(contributions.len(), 4);
        assert!(contributions.iter().all(|c| c.contains("-e=[REDACTED]")));
        for zkey in [&round2["alpha.zkey"], &round2["beta.zkey"]] {
            let entropy = String::from_utf8_lossy(zkey);
            assert!(!calls.iter().any(|c| c.contains(entropy.as_ref())));
        }
        // init verifies 2 zkeys, each contribution verifies 2 inputs and 2 outputs.
        assert_eq!(
            calls.iter().filter(|c| c.contains("zkey verify")).count(),
            10
        );
        Ok(())
    }

    #[test]
    fn batch_contribute_rejects_tampered_bundle() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let round0 = temp.path().join("round_0000.tar");
        run_batch_init(setup.clone(), &round0, &MockRunner::default())?;

        let contents = bundle_contents(&round0)?;
        let tampered = temp.path().join("tampered.tar");
        bundle::tests::raw_tar(
            &tampered,
            &[
                (
                    "ceremony.json",
                    tar::EntryType::Regular,
                    &contents["ceremony.json"],
                ),
                (
                    "alpha.zkey",
                    tar::EntryType::Regular,
                    &contents["alpha.zkey"],
                ),
                ("beta.zkey", tar::EntryType::Regular, b"swapped zkey"),
            ],
        )?;
        let output = temp.path().join("round_0001.tar");
        let runner = MockRunner::default();

        let err = run_batch_contribute(setup, &tampered, &output, "mallory", &runner)
            .err()
            .ok_or_else(|| anyhow!("expected tampered bundle error"))?;

        assert!(err.to_string().contains("the manifest records"));
        assert!(runner.calls()?.is_empty());
        assert!(!output.exists());
        Ok(())
    }

    #[test]
    fn batch_contribute_requires_bundle_output() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let round0 = temp.path().join("round_0000.tar");
        run_batch_init(setup.clone(), &round0, &MockRunner::default())?;
        let runner = MockRunner::default();

        let err = run_batch_contribute(
            setup,
            &round0,
            &temp.path().join("round_0001.zkey"),
            "alice",
            &runner,
        )
        .err()
        .ok_or_else(|| anyhow!("expected output error"))?;

        assert!(err.to_string().contains("both --zkey and --output"));
        assert!(runner.calls()?.is_empty());
        Ok(())
    }

    const BEACON: &str = "0123456789abcdef0123456789abcdef";

    fn run_batch_finalize(
        setup: SetupArgs,
        zkey: &Path,
        out_dir: &Path,
        basename: Option<&str>,
        runner: &MockRunner,
    ) -> Result<()> {
        execute(
            Cli {
                command: Commands::Finalize(FinalizeArgs {
                    zkey: zkey.to_path_buf(),
                    setup,
                    beacon_hash: String::from(BEACON),
                    beacon_power: 10,
                    out_dir: out_dir.to_path_buf(),
                    basename: basename.map(str::to_owned),
                    force: false,
                }),
            },
            runner,
        )
    }

    /// Runs init and one contribution, returning the round 1 bundle.
    fn batch_round1(temp: &Path, setup: &SetupArgs) -> Result<PathBuf> {
        let round0 = temp.join("round_0000.tar");
        let round1 = temp.join("round_0001.tar");
        let runner = MockRunner::default();
        run_batch_init(setup.clone(), &round0, &runner)?;
        run_batch_contribute(setup.clone(), &round0, &round1, "alice", &runner)?;
        Ok(round1)
    }

    #[test]
    fn batch_finalize_writes_every_circuit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let round1 = batch_round1(temp.path(), &setup)?;
        let out_dir = temp.path().join("final");
        fs::create_dir(&out_dir)?;
        let runner = MockRunner::default();

        run_batch_finalize(setup, &round1, &out_dir, None, &runner)?;

        let mut written: Vec<String> = fs::read_dir(&out_dir)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_>>()?;
        written.sort();
        assert_eq!(
            written,
            [
                "alpha_final.zkey",
                "alpha_verification_key.json",
                "beta_final.zkey",
                "beta_verification_key.json",
                "ceremony.json",
            ]
        );

        let manifest: Manifest = serde_json::from_slice(&fs::read(out_dir.join("ceremony.json"))?)?;
        let round1_manifest = &bundle_contents(&round1)?["ceremony.json"];
        assert_eq!(manifest.round, 2);
        assert_eq!(manifest.name, None);
        assert_eq!(
            manifest.previous,
            Some(hex::encode(Sha256::digest(round1_manifest)))
        );
        assert_eq!(
            manifest.beacon,
            Some(Beacon {
                hash: String::from(BEACON),
                power: 10,
            })
        );
        for stem in ["alpha", "beta"] {
            let zkey = bundle::sha256_file(&out_dir.join(format!("{stem}_final.zkey")))?;
            assert_eq!(manifest.circuits[stem].zkey, zkey);
        }

        let calls = runner.calls()?;
        assert_eq!(
            calls.iter().filter(|c| c.contains("zkey beacon")).count(),
            2
        );
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.contains("export verificationkey"))
                .count(),
            2
        );
        Ok(())
    }

    #[test]
    fn batch_finalize_refuses_existing_output() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let round1 = batch_round1(temp.path(), &setup)?;
        let out_dir = temp.path().join("final");
        fs::create_dir(&out_dir)?;
        fs::write(
            out_dir.join("beta_verification_key.json"),
            "earlier ceremony",
        )?;
        let runner = MockRunner::default();

        let err = run_batch_finalize(setup, &round1, &out_dir, None, &runner)
            .err()
            .ok_or_else(|| anyhow!("expected overwrite error"))?;

        assert!(err.to_string().contains("refusing to overwrite"));
        assert!(runner.calls()?.is_empty());
        assert!(!out_dir.join("finalize.work").exists());
        Ok(())
    }

    #[test]
    fn batch_finalize_rejects_basename() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let round1 = batch_round1(temp.path(), &setup)?;
        let out_dir = temp.path().join("final");
        fs::create_dir(&out_dir)?;
        let runner = MockRunner::default();

        let err = run_batch_finalize(setup, &round1, &out_dir, Some("demo"), &runner)
            .err()
            .ok_or_else(|| anyhow!("expected basename error"))?;

        assert!(err.to_string().contains("--basename"));
        assert!(runner.calls()?.is_empty());
        Ok(())
    }

    /// Writes a batch `finalize` output for `alpha` and `beta`, with
    /// parseable final zkeys and a manifest that has `beacon`.
    fn final_dir(temp: &Path, beacon: Option<Beacon>) -> Result<PathBuf> {
        let dir = temp.join("final");
        fs::create_dir(&dir)?;
        let zkey = zkey::tests::valid_zkey();
        let mut circuits = BTreeMap::new();
        for stem in ["alpha", "beta"] {
            fs::write(dir.join(final_zkey_name(stem)), &zkey)?;
            circuits.insert(
                stem.to_owned(),
                CircuitEntry {
                    r1cs: hex::encode(Sha256::digest(stem)),
                    zkey: hex::encode(Sha256::digest(&zkey)),
                },
            );
        }
        let manifest = Manifest {
            round: 2,
            name: None,
            previous: Some(String::from("00")),
            circuits,
            beacon,
        };
        fs::write(
            dir.join(bundle::MANIFEST_NAME),
            bundle::encode_manifest(&manifest)?.0,
        )?;
        Ok(dir)
    }

    fn beacon() -> Option<Beacon> {
        Some(Beacon {
            hash: String::from(BEACON),
            power: 10,
        })
    }

    /// Runs a batch export of `final_dir` into a new `keys/` dir and returns
    /// the result, the runner calls and the sorted names of written files.
    fn run_batch_export(
        temp: &Path,
        setup: SetupArgs,
        final_dir: &Path,
    ) -> Result<(Result<()>, Vec<String>, Vec<String>)> {
        let out_dir = temp.join("keys");
        fs::create_dir(&out_dir)?;
        let runner = MockRunner::default();
        let result = execute(
            Cli {
                command: Commands::ExportDeployment(ExportDeploymentArgs {
                    zkey: final_dir.to_path_buf(),
                    setup,
                    out_dir: out_dir.clone(),
                    basename: None,
                    force: false,
                }),
            },
            &runner,
        );
        let mut written: Vec<String> = fs::read_dir(&out_dir)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_>>()?;
        written.sort();
        Ok((result, runner.calls()?, written))
    }

    #[test]
    fn batch_export_writes_every_circuit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let final_dir = final_dir(temp.path(), beacon())?;

        let (result, calls, written) = run_batch_export(temp.path(), setup, &final_dir)?;

        result?;
        assert_eq!(
            written,
            [
                "alpha_proving_key.bin",
                "alpha_vk.json",
                "alpha_vk_const.rs",
                "alpha_vk_soroban.bin",
                "beta_proving_key.bin",
                "beta_vk.json",
                "beta_vk_const.rs",
                "beta_vk_soroban.bin",
            ]
        );
        assert_eq!(
            calls.iter().filter(|c| c.contains("zkey verify")).count(),
            2
        );
        Ok(())
    }

    #[test]
    fn batch_export_rejects_zkey_not_matching_manifest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let final_dir = final_dir(temp.path(), beacon())?;
        fs::write(final_dir.join("beta_final.zkey"), "swapped zkey")?;

        let (result, calls, written) = run_batch_export(temp.path(), setup, &final_dir)?;

        let err = result
            .err()
            .ok_or_else(|| anyhow!("expected manifest error"))?;
        assert!(err.to_string().contains("the manifest records"));
        assert!(calls.is_empty());
        assert!(written.is_empty());
        Ok(())
    }

    #[test]
    fn batch_export_requires_finalized_manifest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let final_dir = final_dir(temp.path(), None)?;

        let (result, calls, written) = run_batch_export(temp.path(), setup, &final_dir)?;

        let err = result
            .err()
            .ok_or_else(|| anyhow!("expected beacon error"))?;
        assert!(err.to_string().contains("no beacon"));
        assert!(calls.is_empty());
        assert!(written.is_empty());
        Ok(())
    }

    fn touch(path: &Path) -> Result<()> {
        fs::write(path, "mock-zkey-content")?;
        Ok(())
    }
}
