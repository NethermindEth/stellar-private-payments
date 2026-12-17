//! Deployment key export helpers.
//!
//! Converts a final snarkjs `.zkey` into the binary and JSON formats used by
//! this repository (deployments + web prover).

use crate::{
    CommandRunner, ExportDeploymentArgs, assert_dir_exists, assert_output_allowed,
    assert_readable_file, bundle,
    bundle::WorkDir,
    circuit_stem, final_zkey_name, for_each_parallel, reject_basename_in_batch, verify_zkey,
    write_then_rename,
    zkey::{read_zkey, zkey_curve},
};
use anyhow::{Context, Result, anyhow, bail};
use ark_groth16::ProvingKey;
use ark_serialize::CanonicalDeserialize;
use std::{
    fs,
    io::BufReader,
    path::{Path, PathBuf},
};
use zk_primitives::{ProvingCurve, with_curve};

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

    let basename = match &args.basename {
        Some(basename) => basename.as_str(),
        None => circuit_stem(&circuit)?,
    };
    let outputs = Outputs::new(&args.out_dir, basename);
    outputs.check_allowed(args.force)?;
    export_one(runner, &args.zkey, &circuit, &args.setup.ptau, &outputs)?;
    outputs.print();

    Ok(())
}

/// Exports a batch `finalize` output, whose zkeys must match its manifest.
/// Keys are moved into `--out-dir` only once every circuit was exported.
fn export_batch(args: ExportDeploymentArgs, runner: &dyn CommandRunner) -> Result<()> {
    reject_basename_in_batch(args.basename.as_ref())?;
    assert_dir_exists(&args.out_dir)?;
    let (lock, circuits) = args.setup.resolve_batch()?;
    let ptau = &args.setup.ptau;

    let final_dir = &args.zkey;
    let input = bundle::load_manifest(&final_dir.join(bundle::MANIFEST_NAME))?;
    if input.manifest.beacon.is_none() {
        bail!(
            "{} is not the output of a finalize: its manifest has no beacon",
            final_dir.display()
        );
    }
    bundle::check_manifest(&input.manifest, &lock, |stem| {
        final_dir.join(final_zkey_name(stem))
    })?;

    let outputs: Vec<Outputs> = circuits
        .iter()
        .map(|c| Outputs::new(&args.out_dir, &c.stem))
        .collect();
    for output in &outputs {
        output.check_allowed(args.force)?;
    }

    let work = WorkDir::open(
        args.out_dir.join("export.work"),
        &format!("export {}", input.manifest_hash),
        ptau,
        &lock,
    )?;
    let staged: Vec<Outputs> = circuits
        .iter()
        .map(|c| Outputs::new(&work.output, &c.stem))
        .collect();
    let jobs: Vec<_> = circuits.iter().zip(&staged).collect();
    for_each_parallel(&jobs, args.setup.jobs, |(c, staged)| {
        if staged.proving_key.exists() {
            println!("[info] {}: done in a previous run, skipping", c.stem);
            return Ok(());
        }
        println!("[info] {}", c.stem);
        let zkey = final_dir.join(final_zkey_name(&c.stem));
        export_one(runner, &zkey, &c.r1cs, ptau, staged)
            .with_context(|| format!("circuit `{}` failed", c.stem))
    })?;
    for (staged, output) in staged.iter().zip(&outputs) {
        for (from, to) in staged.paths().into_iter().zip(output.paths()) {
            fs::rename(from, to).with_context(|| format!("failed to move {}", to.display()))?;
        }
    }
    work.remove()?;

    for output in &outputs {
        output.print();
    }

    Ok(())
}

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

fn export_one(
    runner: &dyn CommandRunner,
    zkey: &Path,
    circuit: &Path,
    ptau: &Path,
    outputs: &Outputs,
) -> Result<()> {
    let curve = zkey_curve(&mut open_zkey(zkey)?)
        .map_err(|e| anyhow!("failed to parse snarkjs zkey {}: {e}", zkey.display()))?;
    with_curve!(curve, C => export_one_over::<C>(runner, zkey, circuit, ptau, outputs))
}

fn export_one_over<C: ProvingCurve>(
    runner: &dyn CommandRunner,
    zkey: &Path,
    circuit: &Path,
    ptau: &Path,
    outputs: &Outputs,
) -> Result<()> {
    // Parsing is cheap and writes nothing, so malformed keys fail before the
    // much slower `zkey verify`.
    let pk = proving_key_from_zkey::<C>(zkey)?;
    verify_zkey(runner, circuit, ptau, zkey)?;

    circuit_keys::write_vk_snarkjs_json::<C>(&pk.vk, &outputs.vk_json)?;
    circuit_keys::write_vk_soroban_bin::<C>(&pk.vk, &outputs.vk_soroban)?;
    circuit_keys::write_vk_rust_const::<C>(&pk.vk, &outputs.vk_const)?;

    // The proving key only appears once read back, so batch export treats it
    // as the marker of a complete circuit.
    let pk_path = &outputs.proving_key;
    write_then_rename(&pk_path.with_extension("partial.bin"), pk_path, |tmp| {
        circuit_keys::write_proving_key_bin::<C>(&pk, tmp)?;
        // Unchecked deserialization is enough here: the points were already
        // validated when parsing the zkey.
        let written =
            fs::File::open(tmp).with_context(|| format!("failed to open {}", tmp.display()))?;
        let written_pk =
            ProvingKey::<C::Engine>::deserialize_compressed_unchecked(BufReader::new(written))
                .map_err(|e| anyhow!("failed to read back {}: {e}", tmp.display()))?;
        if written_pk != pk {
            bail!("validation failed: written proving key differs from the zkey");
        }
        Ok(())
    })
}

fn open_zkey(zkey_path: &Path) -> Result<BufReader<fs::File>> {
    let file = fs::File::open(zkey_path)
        .with_context(|| format!("failed to open {}", zkey_path.display()))?;
    Ok(BufReader::new(file))
}

fn proving_key_from_zkey<C: ProvingCurve>(zkey_path: &Path) -> Result<ProvingKey<C::Engine>> {
    read_zkey::<C, _>(&mut open_zkey(zkey_path)?)
        .map_err(|e| anyhow!("failed to parse snarkjs zkey {}: {e}", zkey_path.display()))
}
