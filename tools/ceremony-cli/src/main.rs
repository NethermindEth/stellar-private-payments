//! CLI tool that wraps `snarkjs` for a Groth16 BN254 trusted setup ceremony.

use anyhow::{Context, Result, anyhow, bail};
use blake2::{Blake2b512, Digest as _};
use bundle::{Beacon, CircuitEntry, Manifest, WorkDir, is_bundle};
use clap::{ArgAction, Parser, Subcommand};
use lock::CircuitLock;
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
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
    /// Circuits processed at once in batch mode. Each runs its own `snarkjs`
    /// process, so memory use grows with this.
    #[arg(short = 'j', long = "jobs", default_value = "1")]
    jobs: NonZeroUsize,
}

struct BatchCircuit {
    stem: String,
    r1cs: PathBuf,
    r1cs_hash: String,
}

impl SetupArgs {
    fn resolve(&self) -> Result<PathBuf> {
        self.check_ptau()?;
        let circuit = resolve_circuits(&self.circuits)?;
        self.lock()?.check(&circuit)?;
        Ok(circuit)
    }

    fn resolve_batch(&self) -> Result<(CircuitLock, Vec<BatchCircuit>)> {
        self.check_ptau()?;
        let dir = match &self.circuits {
            Some(dir) => {
                assert_dir_exists(dir)?;
                dir.clone()
            }
            None => artifacts_dir()?,
        };
        let lock = self.lock()?;
        let circuits = lock
            .stems()
            .map(|stem| {
                let r1cs = dir.join(format!("{stem}.r1cs"));
                lock.check(&r1cs)?;
                Ok(BatchCircuit {
                    stem: stem.to_owned(),
                    r1cs,
                    r1cs_hash: lock.r1cs_hash(stem)?.to_owned(),
                })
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

    fn check_ptau(&self) -> Result<()> {
        assert_readable_file(&self.ptau, "ptau")?;
        if self.allow_unpinned_ptau {
            println!("[warn] ptau hash not checked; use this only for test ceremonies");
            return Ok(());
        }
        assert_ptau_pinned(&self.ptau)
    }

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
    /// Output basename, the circuit's file stem if omitted. Not accepted in
    /// batch mode, where outputs are named after each circuit.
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
    /// Basename used for output files, the circuit's file stem if omitted.
    /// Not accepted in batch mode, where outputs are named after each circuit.
    #[arg(long = "basename")]
    basename: Option<String>,
    /// Overwrite existing outputs.
    #[arg(long = "force", action = ArgAction::SetTrue)]
    force: bool,
}

/// Abstraction for command execution. Batch mode runs commands from several
/// threads at once.
trait CommandRunner: Sync {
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
    let start = Instant::now();
    let result = execute(cli, &ProcessRunner);
    println!("[info] wall time: {}", format_elapsed(start.elapsed()));
    result
}

/// Formats a duration as `1h 02m 03.4s`, dropping leading zero units.
fn format_elapsed(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    let (hours, minutes) = (secs / 3600, secs / 60 % 60);
    let seconds = elapsed.as_secs_f64() % 60.0;
    if hours > 0 {
        format!("{hours}h {minutes:02}m {seconds:04.1}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds:04.1}s")
    } else {
        format!("{seconds:.1}s")
    }
}

/// Executes parsed CLI arguments.
fn execute(cli: Cli, runner: &dyn CommandRunner) -> Result<()> {
    match cli.command {
        Commands::Init(args) => init(args, runner),
        Commands::Contribute(args) => contribute(args, runner),
        Commands::Finalize(args) => finalize(args, runner),
        Commands::ExportDeployment(args) => export_deployment::export_deployment(args, runner),
    }
}

/// Runs setup initialization for the selected circuit.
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

fn init_batch(args: CeremonyArgs, runner: &dyn CommandRunner) -> Result<()> {
    assert_output_allowed(&args.output, args.force)?;
    let (lock, circuits) = args.setup.resolve_batch()?;
    let ptau = &args.setup.ptau;
    let work = WorkDir::open(bundle::work_dir(&args.output), "init", ptau, &lock)?;

    let circuits = produce_all(
        runner,
        &circuits,
        ptau,
        &work.output,
        bundle::zkey_name,
        args.setup.jobs,
        |c, out| groth16_setup(runner, &c.r1cs, ptau, out),
    )?;
    let manifest = Manifest {
        round: 0,
        name: None,
        previous: None,
        circuits,
        beacon: None,
    };
    let manifest_hash = bundle::write_bundle(&args.output, &manifest, &work.output)?;
    work.remove()?;

    println!("[info] manifest sha256: {manifest_hash}");
    print_next_steps(
        &args.output,
        &["Share the bundle with the first contributor to begin the ceremony."],
    );

    Ok(())
}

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

/// Runs contribution and immediate verification.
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

fn contribute_batch(args: ContributeArgs, runner: &dyn CommandRunner) -> Result<()> {
    if !is_bundle(&args.zkey) || !is_bundle(&args.output) {
        bail!("a batch contribution takes a .tar bundle as both --zkey and --output");
    }
    assert_readable_file(&args.zkey, "input bundle")?;
    assert_output_allowed(&args.output, args.force)?;
    let (lock, circuits) = args.setup.resolve_batch()?;
    let ptau = &args.setup.ptau;
    let (work, input) = bundle::open_round(
        &args.zkey,
        bundle::work_dir(&args.output),
        &format!("by {}", args.name),
        ptau,
        &lock,
    )?;

    let circuits = produce_all(
        runner,
        &circuits,
        ptau,
        &work.output,
        bundle::zkey_name,
        args.setup.jobs,
        |c, out| {
            let previous = work.input.join(bundle::zkey_name(&c.stem));
            verify_zkey(runner, &c.r1cs, ptau, &previous)?;
            snarkjs_contribute(runner, &previous, out, &args.name)
        },
    )?;
    let manifest = input.next(Some(args.name.clone()), circuits, None)?;
    let manifest_hash = bundle::write_bundle(&args.output, &manifest, &work.output)?;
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

    let basename = match &args.basename {
        Some(basename) => basename.as_str(),
        None => circuit_stem(&circuit)?,
    };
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

/// Outputs are moved into `--out-dir` only once every circuit is done.
fn finalize_batch(args: FinalizeArgs, runner: &dyn CommandRunner) -> Result<()> {
    reject_basename_in_batch(args.basename.as_ref())?;
    assert_readable_file(&args.zkey, "input bundle")?;
    assert_dir_exists(&args.out_dir)?;
    validate_beacon_hash(&args.beacon_hash)?;
    let (lock, circuits) = args.setup.resolve_batch()?;
    let ptau = &args.setup.ptau;

    let mut outputs = vec![String::from(bundle::MANIFEST_NAME)];
    for c in &circuits {
        outputs.push(final_zkey_name(&c.stem));
        outputs.push(vkey_name(&c.stem));
    }
    for name in &outputs {
        assert_output_allowed(&args.out_dir.join(name), args.force)?;
    }

    let (work, input) = bundle::open_round(
        &args.zkey,
        args.out_dir.join("finalize.work"),
        &format!("beacon {} {}", args.beacon_hash, args.beacon_power),
        ptau,
        &lock,
    )?;

    // The vkey is exported before the final zkey is moved into place, so a
    // skipped circuit always has its vkey.
    let circuits = produce_all(
        runner,
        &circuits,
        ptau,
        &work.output,
        final_zkey_name,
        args.setup.jobs,
        |c, out| {
            let previous = work.input.join(bundle::zkey_name(&c.stem));
            snarkjs_beacon(runner, &previous, out, &args.beacon_hash, args.beacon_power)?;
            export_vkey(runner, out, &work.output.join(vkey_name(&c.stem)))
        },
    )?;
    let beacon = Beacon {
        hash: args.beacon_hash.clone(),
        power: args.beacon_power,
    };
    let manifest = input.next(None, circuits, Some(beacon))?;
    let (json, manifest_hash) = bundle::encode_manifest(&manifest)?;
    fs::write(work.output.join(bundle::MANIFEST_NAME), json)
        .context("failed to write the final manifest")?;
    for name in &outputs {
        let to = args.out_dir.join(name);
        fs::rename(work.output.join(name), &to)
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

fn reject_basename_in_batch(basename: Option<&String>) -> Result<()> {
    if basename.is_some() {
        bail!("--basename is not accepted in batch mode; outputs are named after each circuit");
    }
    Ok(())
}

pub(crate) fn circuit_stem(r1cs: &Path) -> Result<&str> {
    r1cs.file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow!("invalid circuit file name: {}", r1cs.display()))
}

fn final_zkey_name(basename: &str) -> String {
    format!("{basename}_final.zkey")
}

fn vkey_name(basename: &str) -> String {
    format!("{basename}_verification_key.json")
}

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
    write_then_rename(&output.with_extension("unverified.zkey"), output, |tmp| {
        produce(tmp)?;
        print_file_size(tmp)?;
        verify_zkey(runner, circuit, ptau, tmp)
    })
}

/// Produces `out_name(stem)` in `dir` for every circuit with
/// [`produce_verified`], `jobs` circuits at a time. Outputs a previous run
/// already verified are kept.
fn produce_all(
    runner: &dyn CommandRunner,
    circuits: &[BatchCircuit],
    ptau: &Path,
    dir: &Path,
    out_name: fn(&str) -> String,
    jobs: NonZeroUsize,
    produce: impl Fn(&BatchCircuit, &Path) -> Result<()> + Sync,
) -> Result<BTreeMap<String, CircuitEntry>> {
    for_each_parallel(circuits, jobs, |c| {
        let out = dir.join(out_name(&c.stem));
        if out.is_file() {
            println!("[info] {}: done in a previous run, skipping", c.stem);
            return Ok(());
        }
        println!("[info] {}", c.stem);
        let start = Instant::now();
        produce_verified(runner, &c.r1cs, ptau, &out, |tmp| produce(c, tmp))
            .with_context(|| format!("circuit `{}` failed", c.stem))?;
        println!(
            "[info] {}: done in {}",
            c.stem,
            format_elapsed(start.elapsed())
        );
        Ok(())
    })?;

    circuits
        .iter()
        .map(|c| {
            let entry = CircuitEntry {
                r1cs: c.r1cs_hash.clone(),
                zkey: sha256_file(&dir.join(out_name(&c.stem)))?,
            };
            Ok((c.stem.clone(), entry))
        })
        .collect()
}

/// Runs `task` on every item, at most `jobs` at a time. Once a task fails no
/// new one starts, the ones already running finish, and the first error is
/// returned.
fn for_each_parallel<T: Sync>(
    items: &[T],
    jobs: NonZeroUsize,
    task: impl Fn(&T) -> Result<()> + Sync,
) -> Result<()> {
    let next = AtomicUsize::new(0);
    let failure: Mutex<Option<anyhow::Error>> = Mutex::new(None);
    thread::scope(|scope| {
        for _ in 0..jobs.get().min(items.len()) {
            scope.spawn(|| {
                while failure.lock().is_ok_and(|f| f.is_none()) {
                    let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) else {
                        break;
                    };
                    if let Err(err) = task(item)
                        && let Ok(mut failure) = failure.lock()
                    {
                        failure.get_or_insert(err);
                    }
                }
            });
        }
    });
    match failure.into_inner() {
        Ok(None) => Ok(()),
        Ok(Some(err)) => Err(err),
        Err(_) => bail!("a batch job panicked"),
    }
}

/// Writes `output` through `tmp`, which is removed if `write` fails.
fn write_then_rename(
    tmp: &Path,
    output: &Path,
    write: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let result = write(tmp).and_then(|()| {
        fs::rename(tmp, output).with_context(|| format!("failed to move to {}", output.display()))
    });
    if result.is_err() {
        fs::remove_file(tmp).ok();
    }
    result
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 1 << 20];
    loop {
        let read = std::io::Read::read(&mut file, &mut buf)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if read == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }
        hasher.update(&buf[..read]);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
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

/// Where `make circuits` writes compiled circuits.
fn artifacts_dir() -> Result<PathBuf> {
    Ok(workspace_root()?.join("target/circuits-artifacts"))
}

/// Searches `target/circuits-artifacts/` for a compiled `.r1cs` file.
fn discover_r1cs(name: &str) -> Result<PathBuf> {
    let path = artifacts_dir()?.join(name);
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
    use crate::{bundle::tests::FILE, lock::tests::write_lock};
    use std::{
        fs,
        sync::{Arc, Mutex},
    };

    #[derive(Clone, Default)]
    struct MockRunner {
        calls: Arc<Mutex<Vec<String>>>,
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

            match args.get(1).and_then(|a| a.to_str()) {
                Some("setup") => touch(&PathBuf::from(&args[4]))?,
                // The zkey holds the entropy, so tests can tell contributions
                // apart and check the entropy never reaches the logs.
                Some("contribute") => fs::write(&args[3], args[6].as_encoded_bytes())?,
                Some("beacon") => touch(&PathBuf::from(&args[3]))?,
                Some("export") => touch(&PathBuf::from(&args[4]))?,
                _ => {}
            }
            Ok(())
        }
    }

    /// Creates placeholder circuit and ptau files, a circuit lock pinning the
    /// circuit, and an empty output dir.
    fn setup_files(temp: &Path) -> Result<(SetupArgs, PathBuf)> {
        let circuit = temp.join("demo.r1cs");
        let ptau = temp.join("powers.ptau");
        let lock = temp.join("circuits.json");
        let out_dir = temp.join("out");
        fs::create_dir_all(&out_dir)?;
        fs::write(&circuit, "circuit")?;
        fs::write(&ptau, "ptau")?;
        let hash = sha256_hex(b"circuit");
        fs::write(&lock, format!(r#"{{"demo": {{"r1cs": "{hash}"}}}}"#))?;
        let setup = SetupArgs {
            circuits: Some(circuit),
            ptau,
            circuits_lock: Some(lock),
            allow_unpinned_ptau: true,
            jobs: NonZeroUsize::MIN,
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
                    basename: None,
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
            fail_on: Some("zkey verify"),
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
    /// the result, the runner calls, and the files written.
    fn run_export(
        zkey_bytes: &[u8],
        runner: &MockRunner,
    ) -> Result<(Result<()>, Vec<String>, Vec<String>)> {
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
                    basename: None,
                    force: false,
                }),
            },
            runner,
        );
        Ok((result, runner.calls()?, file_names(&out_dir)?))
    }

    #[test]
    fn export_deployment_writes_verified_zkey() -> Result<()> {
        let (result, calls, written) =
            run_export(&zkey::tests::valid_zkey(), &MockRunner::default())?;

        result?;
        assert!(calls.iter().any(|line| line.contains("zkey verify")));
        assert_eq!(
            written,
            [
                "demo_proving_key.bin",
                "demo_vk.json",
                "demo_vk_const.rs",
                "demo_vk_soroban.bin"
            ]
        );
        Ok(())
    }

    #[test]
    fn export_deployment_requires_verified_zkey() -> Result<()> {
        let runner = MockRunner {
            fail_on: Some("zkey verify"),
            ..MockRunner::default()
        };
        let (result, calls, written) = run_export(&zkey::tests::valid_zkey(), &runner)?;

        expect_err(result, "mock command failure")?;
        assert!(calls.iter().any(|line| line.contains("zkey verify")));
        assert!(written.is_empty());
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
        assert!(written.is_empty());
        Ok(())
    }

    fn expect_err(result: Result<()>, needle: &str) -> Result<()> {
        let err = result
            .err()
            .ok_or_else(|| anyhow!("expected an error containing `{needle}`"))?;
        assert!(format!("{err:#}").contains(needle), "{err:#}");
        Ok(())
    }

    fn count(calls: &[String], needle: &str) -> usize {
        calls.iter().filter(|c| c.contains(needle)).count()
    }

    fn file_names(dir: &Path) -> Result<Vec<String>> {
        let mut names: Vec<String> = fs::read_dir(dir)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_>>()?;
        names.sort();
        Ok(names)
    }

    /// Circuits `alpha` and `beta` in `r1cs/`, locked, with a placeholder ptau.
    fn batch_setup(temp: &Path) -> Result<SetupArgs> {
        let dir = temp.join("r1cs");
        fs::create_dir_all(&dir)?;
        for stem in ["alpha", "beta"] {
            fs::write(dir.join(format!("{stem}.r1cs")), stem)?;
        }
        let lock = temp.join("circuits.json");
        write_lock(&lock, &["alpha", "beta"])?;
        let ptau = temp.join("powers.ptau");
        fs::write(&ptau, "ptau")?;
        Ok(SetupArgs {
            circuits: Some(dir),
            ptau,
            circuits_lock: Some(lock),
            allow_unpinned_ptau: true,
            jobs: NonZeroUsize::MIN,
        })
    }

    fn run_batch_init(setup: SetupArgs, output: &Path, runner: &MockRunner) -> Result<()> {
        let args = CeremonyArgs {
            setup,
            output: output.to_path_buf(),
            force: false,
        };
        init(args, runner)
    }

    fn run_batch_contribute(
        setup: SetupArgs,
        zkey: &Path,
        output: &Path,
        name: &str,
        runner: &MockRunner,
    ) -> Result<()> {
        let args = ContributeArgs {
            zkey: zkey.to_path_buf(),
            setup,
            output: output.to_path_buf(),
            name: name.to_owned(),
            force: false,
        };
        contribute(args, runner)
    }

    const BEACON: &str = "0123456789abcdef0123456789abcdef";

    fn beacon() -> Option<Beacon> {
        Some(Beacon {
            hash: String::from(BEACON),
            power: 10,
        })
    }

    fn run_batch_finalize(
        setup: SetupArgs,
        zkey: &Path,
        out_dir: &Path,
        basename: Option<&str>,
        runner: &MockRunner,
    ) -> Result<()> {
        let args = FinalizeArgs {
            zkey: zkey.to_path_buf(),
            setup,
            beacon_hash: String::from(BEACON),
            beacon_power: 10,
            out_dir: out_dir.to_path_buf(),
            basename: basename.map(str::to_owned),
            force: false,
        };
        finalize(args, runner)
    }

    fn batch_round1(temp: &Path, setup: &SetupArgs) -> Result<PathBuf> {
        let round0 = temp.join("round_0000.tar");
        let round1 = temp.join("round_0001.tar");
        let runner = MockRunner::default();
        run_batch_init(setup.clone(), &round0, &runner)?;
        run_batch_contribute(setup.clone(), &round0, &round1, "alice", &runner)?;
        Ok(round1)
    }

    fn bundle_contents(path: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut archive = bundle::open_archive(path)?;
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
        let zkey = b"mock-zkey-content";
        assert_eq!(manifest, bundle::tests::manifest(zkey, zkey));

        let calls = runner.calls()?;
        assert_eq!(count(&calls, "groth16 setup"), 2);
        assert_eq!(count(&calls, "zkey verify"), 2);
        assert!(!temp.path().join("round_0000.work").exists());
        Ok(())
    }

    /// Counts how many setups run at once.
    #[derive(Default)]
    struct ConcurrencyRunner {
        running: AtomicUsize,
        peak: AtomicUsize,
    }

    impl CommandRunner for ConcurrencyRunner {
        fn run(&self, program: &str, args: &[OsString]) -> Result<()> {
            if args.get(1).and_then(|a| a.to_str()) == Some("setup") {
                let now = self.running.fetch_add(1, Ordering::SeqCst);
                self.peak.fetch_max(now.saturating_add(1), Ordering::SeqCst);
                thread::sleep(Duration::from_millis(50));
                self.running.fetch_sub(1, Ordering::SeqCst);
            }
            MockRunner::default().run(program, args)
        }
    }

    fn batch_init_peak_jobs(jobs: usize) -> Result<usize> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("r1cs");
        fs::create_dir_all(&dir)?;
        let stems = ["alpha", "beta", "gamma", "delta"];
        for stem in stems {
            fs::write(dir.join(format!("{stem}.r1cs")), stem)?;
        }
        let lock = temp.path().join("circuits.json");
        write_lock(&lock, &stems)?;
        let ptau = temp.path().join("powers.ptau");
        fs::write(&ptau, "ptau")?;
        let setup = SetupArgs {
            circuits: Some(dir),
            ptau,
            circuits_lock: Some(lock),
            allow_unpinned_ptau: true,
            jobs: NonZeroUsize::new(jobs).ok_or_else(|| anyhow!("jobs is 0"))?,
        };
        let output = temp.path().join("round_0000.tar");
        let runner = ConcurrencyRunner::default();

        init(
            CeremonyArgs {
                setup,
                output: output.clone(),
                force: false,
            },
            &runner,
        )?;

        assert_eq!(bundle_contents(&output)?.len(), 5);
        Ok(runner.peak.load(Ordering::SeqCst))
    }

    #[test]
    fn batch_runs_up_to_jobs_circuits_at_once() -> Result<()> {
        assert_eq!(batch_init_peak_jobs(1)?, 1);
        assert_eq!(batch_init_peak_jobs(2)?, 2);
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
        assert_eq!(file_names(&work)?, ["alpha.zkey"]);

        let runner = MockRunner::default();
        run_batch_init(setup, &output, &runner)?;

        let calls = runner.calls()?;
        assert_eq!(count(&calls, "alpha"), 0);
        assert_eq!(count(&calls, "groth16 setup"), 1);
        assert_eq!(bundle_contents(&output)?.len(), 3);
        Ok(())
    }

    #[test]
    fn batch_init_rejects_work_dir_from_other_run() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let work = temp.path().join("round_0000.work");
        fs::create_dir_all(work.join("output"))?;
        fs::write(work.join("source"), "input other\n")?;
        let runner = MockRunner::default();

        let result = run_batch_init(setup, &temp.path().join("round_0000.tar"), &runner);

        expect_err(result, "different inputs")?;
        assert!(runner.calls()?.is_empty());
        Ok(())
    }

    #[test]
    fn batch_init_checks_every_circuit_before_running() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        fs::write(temp.path().join("r1cs/beta.r1cs"), "modified")?;
        let runner = MockRunner::default();

        let result = run_batch_init(setup, &temp.path().join("round_0000.tar"), &runner);

        expect_err(result, "does not match")?;
        assert!(runner.calls()?.is_empty());
        assert!(!temp.path().join("round_0000.work").exists());
        Ok(())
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
        assert_eq!(
            manifest,
            Manifest {
                round: 2,
                name: Some(String::from("bob")),
                previous: Some(sha256_hex(&round1["ceremony.json"])),
                ..bundle::tests::manifest(&round2["alpha.zkey"], &round2["beta.zkey"])
            }
        );
        assert_ne!(round2["alpha.zkey"], round2["beta.zkey"]);

        let calls = runner.calls()?;
        assert_eq!(count(&calls, "zkey contribute"), 4);
        assert_eq!(count(&calls, "-e=[REDACTED]"), 4);
        for zkey in [&round2["alpha.zkey"], &round2["beta.zkey"]] {
            assert_eq!(count(&calls, &String::from_utf8_lossy(zkey)), 0);
        }
        // init verifies 2 zkeys, each contribution verifies 2 inputs and 2
        // outputs.
        assert_eq!(count(&calls, "zkey verify"), 10);
        Ok(())
    }

    #[test]
    fn batch_chains_compressed_rounds() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let round0 = temp.path().join("round_0000.tar.zst");
        let round1 = temp.path().join("round_0001.tar");
        let round2 = temp.path().join("round_0002.tar.zst");
        let runner = MockRunner::default();

        run_batch_init(setup.clone(), &round0, &runner)?;
        run_batch_contribute(setup.clone(), &round0, &round1, "alice", &runner)?;
        run_batch_contribute(setup.clone(), &round1, &round2, "bob", &runner)?;
        let out_dir = temp.path().join("final");
        fs::create_dir(&out_dir)?;
        run_batch_finalize(setup, &round2, &out_dir, None, &runner)?;

        let manifest = bundle::load_manifest(&out_dir.join("ceremony.json"))?.manifest;
        assert_eq!(manifest.round, 3);
        assert_eq!(
            manifest.previous,
            Some(sha256_hex(&bundle_contents(&round2)?["ceremony.json"]))
        );
        assert_eq!(
            file_names(temp.path())?,
            [
                "circuits.json",
                "final",
                "powers.ptau",
                "r1cs",
                "round_0000.tar.zst",
                "round_0001.tar",
                "round_0002.tar.zst",
            ]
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
                ("ceremony.json", FILE, &contents["ceremony.json"]),
                ("alpha.zkey", FILE, &contents["alpha.zkey"]),
                ("beta.zkey", FILE, b"swapped zkey"),
            ],
        )?;
        let output = temp.path().join("round_0001.tar");
        let runner = MockRunner::default();

        let result = run_batch_contribute(setup, &tampered, &output, "mallory", &runner);

        expect_err(result, "the manifest records")?;
        assert!(runner.calls()?.is_empty());
        assert!(!output.exists());
        assert!(!temp.path().join("round_0001.work").exists());
        Ok(())
    }

    #[test]
    fn batch_contribute_rejects_zkey_named_as_bundle() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let input = temp.path().join("alpha.tar");
        fs::write(&input, [0xff; 1024])?;
        let output = temp.path().join("round_0001.tar");
        let runner = MockRunner::default();

        let result = run_batch_contribute(setup, &input, &output, "alice", &runner);

        expect_err(result, "is not a valid ceremony bundle")?;
        assert!(runner.calls()?.is_empty());
        assert!(!temp.path().join("round_0001.work").exists());
        Ok(())
    }

    #[test]
    fn batch_contribute_requires_bundle_output() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let round0 = temp.path().join("round_0000.tar");
        run_batch_init(setup.clone(), &round0, &MockRunner::default())?;
        let runner = MockRunner::default();

        let output = temp.path().join("round_0001.zkey");
        let result = run_batch_contribute(setup, &round0, &output, "alice", &runner);

        expect_err(result, "both --zkey and --output")?;
        assert!(runner.calls()?.is_empty());
        Ok(())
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

        assert_eq!(
            file_names(&out_dir)?,
            [
                "alpha_final.zkey",
                "alpha_verification_key.json",
                "beta_final.zkey",
                "beta_verification_key.json",
                "ceremony.json",
            ]
        );
        let manifest = bundle::load_manifest(&out_dir.join("ceremony.json"))?.manifest;
        let zkey = b"mock-zkey-content";
        assert_eq!(
            manifest,
            Manifest {
                round: 2,
                previous: Some(sha256_hex(&bundle_contents(&round1)?["ceremony.json"])),
                beacon: beacon(),
                ..bundle::tests::manifest(zkey, zkey)
            }
        );

        let calls = runner.calls()?;
        assert_eq!(count(&calls, "zkey beacon"), 2);
        assert_eq!(count(&calls, "export verificationkey"), 2);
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

        let result = run_batch_finalize(setup, &round1, &out_dir, None, &runner);

        expect_err(result, "refusing to overwrite")?;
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

        let result = run_batch_finalize(setup, &round1, &out_dir, Some("demo"), &runner);

        expect_err(result, "--basename")?;
        assert!(runner.calls()?.is_empty());
        Ok(())
    }

    /// A batch `finalize` output for `alpha` and `beta` with parseable zkeys.
    fn final_dir(temp: &Path, beacon: Option<Beacon>) -> Result<PathBuf> {
        let dir = temp.join("final");
        fs::create_dir(&dir)?;
        let zkey = zkey::tests::valid_zkey();
        for stem in ["alpha", "beta"] {
            fs::write(dir.join(final_zkey_name(stem)), &zkey)?;
        }
        let manifest = Manifest {
            beacon,
            ..bundle::tests::manifest(&zkey, &zkey)
        };
        fs::write(
            dir.join(bundle::MANIFEST_NAME),
            bundle::encode_manifest(&manifest)?.0,
        )?;
        Ok(dir)
    }

    /// Returns the result, the runner calls and the files written.
    fn run_batch_export(
        temp: &Path,
        setup: SetupArgs,
        final_dir: &Path,
        runner: &MockRunner,
    ) -> Result<(Result<()>, Vec<String>, Vec<String>)> {
        let out_dir = temp.join("keys");
        fs::create_dir_all(&out_dir)?;
        let args = ExportDeploymentArgs {
            zkey: final_dir.to_path_buf(),
            setup,
            out_dir: out_dir.clone(),
            basename: None,
            force: false,
        };
        let result = export_deployment::export_deployment(args, runner);
        Ok((result, runner.calls()?, file_names(&out_dir)?))
    }

    #[test]
    fn batch_export_writes_every_circuit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let final_dir = final_dir(temp.path(), beacon())?;

        let (result, calls, written) =
            run_batch_export(temp.path(), setup, &final_dir, &MockRunner::default())?;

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
        assert_eq!(count(&calls, "zkey verify"), 2);
        Ok(())
    }

    #[test]
    fn batch_export_moves_keys_once_every_circuit_is_exported() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let final_dir = final_dir(temp.path(), beacon())?;
        let failing = MockRunner {
            fail_on: Some("beta_final.zkey"),
            ..MockRunner::default()
        };

        let (result, _, written) =
            run_batch_export(temp.path(), setup.clone(), &final_dir, &failing)?;

        expect_err(result, "mock command failure")?;
        assert_eq!(written, ["export.work"]);

        let (result, calls, written) =
            run_batch_export(temp.path(), setup, &final_dir, &MockRunner::default())?;

        result?;
        assert_eq!(count(&calls, "zkey verify"), 1);
        assert_eq!(written.len(), 8);
        Ok(())
    }

    #[test]
    fn batch_export_rejects_zkey_not_matching_manifest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let final_dir = final_dir(temp.path(), beacon())?;
        fs::write(final_dir.join("beta_final.zkey"), "swapped zkey")?;

        let (result, calls, written) =
            run_batch_export(temp.path(), setup, &final_dir, &MockRunner::default())?;

        expect_err(result, "the manifest records")?;
        assert!(calls.is_empty());
        assert!(written.is_empty());
        Ok(())
    }

    #[test]
    fn batch_export_requires_finalized_manifest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let setup = batch_setup(temp.path())?;
        let final_dir = final_dir(temp.path(), None)?;

        let (result, calls, written) =
            run_batch_export(temp.path(), setup, &final_dir, &MockRunner::default())?;

        expect_err(result, "no beacon")?;
        assert!(calls.is_empty());
        assert!(written.is_empty());
        Ok(())
    }

    #[test]
    fn formats_elapsed_time() {
        assert_eq!(format_elapsed(Duration::from_millis(4_250)), "4.2s");
        assert_eq!(format_elapsed(Duration::from_millis(125_500)), "2m 05.5s");
        assert_eq!(format_elapsed(Duration::from_secs(3_723)), "1h 02m 03.0s");
    }

    fn touch(path: &Path) -> Result<()> {
        fs::write(path, "mock-zkey-content")?;
        Ok(())
    }
}
