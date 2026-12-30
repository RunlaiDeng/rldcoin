//! Isolated V5 proof runner. No ledger, money or key-store interface.
use rld_protocol::v5_inventory as relation;

use anyhow::{Context, Result, ensure};
use bincode::Options;
use clap::{Parser, Subcommand};
use risc0_zkvm::{
    Digest, ExecutorEnv, ExitCode, InnerReceipt, ExternalProver, Prover, ProverOpts, Receipt,
    compute_image_id, Executor,
};
use rld_methods::{NATIVE_ELF, NATIVE_ID};
use rld_protocol::{MAX_RECEIPT, codec::Id, proof};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Profile,
    Host { plan: PathBuf },
    Measure { plan: PathBuf },
    Job { plan: PathBuf, receipts: PathBuf, name: String },
    Prove { plan: PathBuf, receipts: PathBuf },
    Verify { plan: PathBuf, receipts: PathBuf },
    VerifyRoot { trusted_journal: PathBuf, receipt: PathBuf },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    name: String,
    children: Vec<String>,
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata().with_context(|| path.display().to_string())?;
    ensure!(meta.is_file() && meta.len() <= limit as u64, "invalid file");
    let mut bytes = Vec::new();
    File::open(path)?.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(!bytes.is_empty() && bytes.len() <= limit, "file size");
    Ok(bytes)
}

fn plan(dir: &Path) -> Result<Vec<Job>> {
    let jobs: Vec<Job> = serde_json::from_slice(&read(&dir.join("plan.json"), 4 << 20)?)?;
    ensure!((1..=8192).contains(&jobs.len()), "job count");
    let mut seen = BTreeSet::new();
    let mut roots = BTreeSet::new();
    for job in &jobs {
        let name = job.name.as_str();
        ensure!((1..=128).contains(&name.len()) && name.bytes().all(|b|
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
        ) && seen.insert(name), "invalid or duplicate job name");
        for child in &job.children {
            ensure!(roots.remove(child.as_str()), "unknown, reused or forward child");
        }
        roots.insert(name);
    }
    ensure!(roots.len() == 1, "disconnected plan");
    Ok(jobs)
}

fn verify(receipt: &Receipt, image: [u8; 32], journal: &[u8]) -> Result<()> {
    relation::check_journal(journal, image)?;
    let (_, params) = proof::default_parameters();
    ensure!(matches!(&receipt.inner, InnerReceipt::Succinct(s)
        if Id(s.verifier_parameters.into()) == params), "unexpected proof parameters or type");
    ensure!(receipt.journal.bytes == journal, "receipt journal mismatch");
    receipt.verify(Digest::from(image))?;
    Ok(())
}

fn load(path: &Path, image: [u8; 32], journal: &[u8]) -> Result<(Receipt, usize)> {
    let bytes = read(path, MAX_RECEIPT)?;
    let receipt = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_RECEIPT as u64)
        .reject_trailing_bytes()
        .deserialize(&bytes)?;
    verify(&receipt, image, journal)?;
    Ok((receipt, bytes.len()))
}

// A partial attempt is never a cache entry. Do not replace another worker's file.
fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("partial-{}", std::process::id()));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(&tmp)?;
    let result = (|| -> Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::hard_link(&tmp, path)?;
        Ok(())
    })();
    drop(f);
    fs::remove_file(&tmp)?;
    result?;
    #[cfg(unix)]
    File::open(path.parent().context("receipt directory")?)?.sync_all()?;
    Ok(())
}

fn engine() -> Result<ExternalProver> {
    let path = PathBuf::from(std::env::var_os("RLD_V5_R0VM").context("set RLD_V5_R0VM")?);
    ensure!(path.is_absolute() && path.is_file(), "expected absolute r0vm executable");
    Ok(ExternalProver::new("v5-cpu", path))
}

fn run(dir: &Path, mode: &Command, image: [u8; 32]) -> Result<()> {
    let mut jobs = plan(dir)?;
    let mut journals = BTreeMap::<String, Vec<u8>>::new();
    // A worker needs only the selected input, its expected journal and the
    // direct child journals and receipts. Never trust a worker's success flag.
    if let Command::Job { name, .. } = mode {
        jobs.retain(|job| &job.name == name);
        let selected = jobs.first().context("unknown job")?;
        for child in &selected.children {
            let journal = read(&dir.join(format!("{child}.journal")), 256)?;
            relation::check_journal(&journal, image)?;
            journals.insert(child.clone(), journal);
        }
    }
    for job in jobs {
        let start = Instant::now();
        let input = read(&dir.join(format!("{}.input", job.name)), relation::MAX_INPUT)?;
        ensure!(input.get(1..33) == Some(image.as_slice()), "wrong program");
        let journal = read(&dir.join(format!("{}.journal", job.name)), 256)?;
        relation::check_journal(&journal, image)?;
        let mut children = job.children.iter();
        let expected = relation::run(&input, |id, bytes| {
            let child = children.next().context("missing plan child")?;
            ensure!(id == image && journals.get(child).map(Vec::as_slice) == Some(bytes),
                    "child journal or image mismatch");
            Ok(())
        })?;
        ensure!(children.next().is_none() && expected == journal, "plan journal or child count");
        let mut row = json!({"name":job.name, "image":hex::encode(image),
            "input_sha256":Id::digest(&input), "journal_sha256":Id::digest(&journal),
            "status":"HOST_ONLY", "proof_verified":false});
        let path = |folder: &Path, name: &str| folder.join(format!("{name}.receipt"));
        let mut builder = ExecutorEnv::builder();
        builder.segment_limit_po2(18);
        match mode {
            Command::Host { .. } => {}
            Command::Measure { .. } if job.children.is_empty() => {
                builder.write(&u32::try_from(input.len())?)?;
                builder.write_slice(&input);
                let session = engine()?.execute(builder.build()?, NATIVE_ELF)?;
                ensure!(session.exit_code == ExitCode::Halted(0)
                    && session.journal.bytes == journal && !session.segments.is_empty(),
                    "guest execution mismatch");
                row["status"] = json!("EXECUTED_ONLY");
                row["user_cycles"] = json!(session.cycles());
                row["segments"] = json!(session.segments.len());
                row["padded_cycles"] = json!(session.segments.iter()
                    .map(|s| 1u64 << s.po2).sum::<u64>());
            }
            Command::Measure { .. } => {}
            Command::Job { receipts, .. } | Command::Prove { receipts, .. }
            | Command::Verify { receipts, .. } => {
                let file = path(receipts, &job.name);
                let fresh = !matches!(mode, Command::Verify { .. }) && !file.try_exists()?;
                if fresh {
                    builder.write(&u32::try_from(input.len())?)?;
                    builder.write_slice(&input);
                    for child in &job.children {
                        let (receipt, _) = load(&path(receipts, child), image, &journals[child])?;
                        builder.add_assumption(receipt);
                    }
                    let result = engine()?.prove_with_opts(
                        builder.build()?, NATIVE_ELF, &ProverOpts::succinct(),
                    )?;
                    verify(&result.receipt, image, &journal)?;
                    publish(&file, &proof::encode_receipt(&result.receipt)?.0)?;
                    row["user_cycles"] = json!(result.stats.user_cycles);
                    row["total_cycles"] = json!(result.stats.total_cycles);
                    row["segments"] = json!(result.stats.segments);
                }
                let (_, size) = load(&file, image, &journal)?;
                row["status"] = json!(if fresh { "PROVED" } else { "VERIFIED" });
                row["proof_verified"] = json!(true);
                row["receipt_bytes"] = json!(size);
            }
            _ => unreachable!(),
        }
        row["elapsed_ms"] = json!(start.elapsed().as_millis());
        println!("{row}");
        journals.insert(job.name, journal);
    }
    Ok(())
}

fn main() -> Result<()> {
    ensure!(std::env::var_os("RISC0_DEV_MODE").is_none(), "development mode forbidden");
    let image: [u8; 32] = compute_image_id(NATIVE_ELF)?.into();
    ensure!(Digest::from(image) == Digest::from(NATIVE_ID), "program binding");
    let args = Args::parse();
    match &args.command {
        Command::Profile => {
            let (root, params) = proof::default_parameters();
            println!("{}", json!({"image":hex::encode(image), "program_sha256":Id::digest(NATIVE_ELF),
                "backend":"risc0-zkvm-3.2.0-succinct", "control_root":root,
                "verifier_parameters":params}));
            Ok(())
        }
        Command::VerifyRoot { trusted_journal, receipt } => {
            let journal = read(trusted_journal, 256)?;
            let (_, n) = load(receipt, image, &journal)?;
            let kind = if journal.starts_with(b"RLD-V5-ROSTER-1") {
                "ROSTER_VERIFIED"
            } else {
                "RANGE_VERIFIED"
            };
            println!("{}", json!({"status":kind,"ledger_authority":false,"receipt_bytes":n,
                "image":hex::encode(image),"journal_sha256":Id::digest(&journal)}));
            Ok(())
        }
        Command::Job { receipts, plan, .. } | Command::Prove { receipts, plan } => {
            fs::create_dir_all(receipts)?;
            run(plan, &args.command, image)
        }
        Command::Host { plan } | Command::Measure { plan } | Command::Verify { plan, .. } =>
            run(plan, &args.command, image),
    }
}
