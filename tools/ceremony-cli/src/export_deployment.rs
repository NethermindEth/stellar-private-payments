//! Deployment key export helpers.
//!
//! Converts a final snarkjs `.zkey` into the binary and JSON formats used by
//! this repository (deployments + web prover).

use crate::{
    CommandRunner, ExportDeploymentArgs, assert_dir_exists, assert_output_allowed,
    assert_readable_file, bundle, final_zkey_name, verify_zkey, zkey::read_zkey,
};
use anyhow::{Context, Result, anyhow, bail};
use ark_bn254::Bn254;
use ark_groth16::ProvingKey;
use ark_serialize::CanonicalDeserialize;
use std::{
    fs,
    io::BufReader,
    path::{Path, PathBuf},
};

/// Basename used in single mode when `--basename` is omitted.
const DEFAULT_BASENAME: &str = "policy_tx_2_2_AB";

pub(crate) fn export_deployment(
    args: ExportDeploymentArgs,
    runner: &dyn CommandRunner,
) -> Result<()> {
    if args.zkey.is_dir() {
        return export_batch(args, runner);
    }

    assert_readable_file(&args.zkey, "zkey")?;
    assert_dir_exists(&args.out_dir)?;
    let circuit = args.setup.resolve()?;

    let basename = args.basename.as_deref().unwrap_or(DEFAULT_BASENAME);
    let outputs = Outputs::new(&args.out_dir, basename);
    outputs.check_allowed(args.force)?;
    export_one(runner, &args.zkey, &circuit, &args.setup.ptau, &outputs)?;
    outputs.print();

    Ok(())
}

/// Exports every circuit finalized by a batch `finalize` into `--out-dir`,
/// named after each circuit. The final zkeys must match the `ceremony.json`
/// that `finalize` wrote next to them.
fn export_batch(args: ExportDeploymentArgs, runner: &dyn CommandRunner) -> Result<()> {
    if args.basename.is_some() {
        bail!("--basename does not apply to a batch export; outputs are named after each circuit");
    }
    assert_dir_exists(&args.out_dir)?;
    let (lock, circuits) = args.setup.resolve_batch()?;

    let final_dir = &args.zkey;
    let (manifest, _) = bundle::load_manifest(&final_dir.join(bundle::MANIFEST_NAME))?;
    if manifest.beacon.is_none() {
        bail!(
            "{} is not the output of a finalize: its manifest has no beacon",
            final_dir.display()
        );
    }
    bundle::check_manifest(&manifest, &lock, |stem| {
        final_dir.join(final_zkey_name(stem))
    })?;

    let outputs: Vec<Outputs> = circuits
        .iter()
        .map(|(stem, _)| Outputs::new(&args.out_dir, stem))
        .collect();
    for output in &outputs {
        output.check_allowed(args.force)?;
    }

    for ((stem, r1cs), output) in circuits.iter().zip(&outputs) {
        println!("[info] {stem}: exporting");
        let zkey = final_dir.join(final_zkey_name(stem));
        export_one(runner, &zkey, r1cs, &args.setup.ptau, output)?;
        output.print();
    }

    Ok(())
}

/// Deployment files written for one circuit.
struct Outputs {
    proving_key: PathBuf,
    vk_json: PathBuf,
    vk_soroban: PathBuf,
    vk_const: PathBuf,
}

impl Outputs {
    fn new(out_dir: &Path, basename: &str) -> Self {
        Self {
            proving_key: out_dir.join(format!("{basename}_proving_key.bin")),
            vk_json: out_dir.join(format!("{basename}_vk.json")),
            vk_soroban: out_dir.join(format!("{basename}_vk_soroban.bin")),
            vk_const: out_dir.join(format!("{basename}_vk_const.rs")),
        }
    }

    fn paths(&self) -> [&PathBuf; 4] {
        [
            &self.proving_key,
            &self.vk_json,
            &self.vk_soroban,
            &self.vk_const,
        ]
    }

    fn check_allowed(&self, force: bool) -> Result<()> {
        self.paths()
            .into_iter()
            .try_for_each(|path| assert_output_allowed(path, force))
    }

    fn print(&self) {
        println!("Generated:");
        for path in self.paths() {
            println!("  {}", path.display());
        }
    }
}

/// Parses and verifies one final zkey, then writes its deployment files.
fn export_one(
    runner: &dyn CommandRunner,
    zkey: &Path,
    circuit: &Path,
    ptau: &Path,
    outputs: &Outputs,
) -> Result<()> {
    // Parsing is cheap and writes nothing, so malformed keys fail before the
    // much slower `zkey verify`.
    let pk = proving_key_from_zkey(zkey)?;
    verify_zkey(runner, circuit, ptau, zkey)?;

    circuit_keys::write_proving_key_bin(&pk, &outputs.proving_key)?;
    circuit_keys::write_vk_snarkjs_json(&pk.vk, &outputs.vk_json)?;
    circuit_keys::write_vk_soroban_bin(&pk.vk, &outputs.vk_soroban)?;
    circuit_keys::write_vk_rust_const(&pk.vk, &outputs.vk_const)?;

    // Unchecked deserialization is enough here: the points were already
    // validated when parsing the zkey.
    let pk_path = &outputs.proving_key;
    let written =
        fs::File::open(pk_path).with_context(|| format!("failed to open {}", pk_path.display()))?;
    let written_pk = ProvingKey::<Bn254>::deserialize_compressed_unchecked(BufReader::new(written))
        .map_err(|e| anyhow!("failed to read back {}: {e}", pk_path.display()))?;
    if written_pk != pk {
        bail!("validation failed: written proving key differs from the zkey");
    }

    Ok(())
}

fn proving_key_from_zkey(zkey_path: &Path) -> Result<ProvingKey<Bn254>> {
    let file = fs::File::open(zkey_path)
        .with_context(|| format!("failed to open {}", zkey_path.display()))?;
    let mut reader = BufReader::new(file);
    read_zkey(&mut reader)
        .map_err(|e| anyhow!("failed to parse snarkjs zkey {}: {e}", zkey_path.display()))
}
