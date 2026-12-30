use anyhow::{Context, Result, ensure};
use bincode::Options;
use clap::{Parser, Subcommand};
use risc0_zkvm::{ExecutorEnv, InnerReceipt, ProverOpts, Receipt, default_prover, sha::Digest};
use rld_protocol::{
    codec::{Id, decode, encode},
    model::ProofProfile,
    proof::{self, ControllerWitness, NativeInput},
};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Profile,
    /// Emit the build inventory, measured guest artifacts and runtime profile.
    Binding,
    /// Execute a complete admission locally and report cycles. Never generates a receipt.
    MeasureAdmission {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, value_parser = clap::value_parser!(u32).range(18..=20))]
        segment_po2: Option<u32>,
    },
    Native(ProofFiles),
    Controller(ProofFiles),
}

#[derive(clap::Args)]
struct ProofFiles {
    #[arg(long)]
    input: PathBuf,
    #[arg(long)]
    output: PathBuf,
    /// Optional log2 guest cycles per segment. Omit to keep the SDK default.
    #[arg(long, value_parser = clap::value_parser!(u32).range(18..=20))]
    segment_po2: Option<u32>,
}

#[test]
fn segment_setting_is_bounded_and_optional() {
    for command in ["native", "controller"] {
        let base = ["rld-prover", command, "--input", "in", "--output", "out"];
        let parse = |extra: &[&str]| {
            let argv = base.into_iter().chain(extra.iter().copied());
            let args = Args::try_parse_from(argv).ok()?;
            match args.command {
                Command::Native(files) | Command::Controller(files) => Some(files.segment_po2),
                _ => None,
            }
        };
        assert_eq!(parse(&[]), Some(None));
        for n in 18u32..=20 {
            assert_eq!(parse(&["--segment-po2", &n.to_string()]), Some(Some(n)));
        }
        for invalid in ["0", "17", "21", "1.0"] {
            assert_eq!(parse(&["--segment-po2", invalid]), None);
        }
    }
}

fn load(path: &Path) -> Result<Vec<u8>> {
    let f = fs::File::open(path)?;
    ensure!(f.metadata()?.len() <= 1024 * 1024 * 1024, "witness limit");
    let mut b = Vec::new();
    f.take(1024 * 1024 * 1024 + 1).read_to_end(&mut b)?;
    ensure!(b.len() <= 1024 * 1024 * 1024, "witness limit");
    Ok(b)
}
fn assumptions(
    value: &serde_json::Value,
    out: &mut Vec<Receipt>,
    seen: &mut BTreeSet<Id>,
) -> Result<()> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                if let Some(encoded) = value.as_str().filter(|s| key == "receipt" && !s.is_empty())
                {
                    let bytes = hex::decode(encoded)?;
                    ensure!(
                        bytes.len() <= rld_protocol::MAX_RECEIPT,
                        "assumption receipt limit"
                    );
                    let id = Id::digest(&bytes);
                    if seen.insert(id) {
                        let r: Receipt = bincode::DefaultOptions::new()
                            .with_fixint_encoding()
                            .with_limit(rld_protocol::MAX_RECEIPT as u64)
                            .reject_trailing_bytes()
                            .deserialize(&bytes)?;
                        ensure!(
                            matches!(r.inner, InnerReceipt::Succinct(_)),
                            "fake/composite/unsupported assumption"
                        );
                        out.push(r);
                    }
                }
                assumptions(value, out, seen)?;
            }
        }
        serde_json::Value::Array(items) => {
            for v in items {
                assumptions(v, out, seen)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[test]
fn embedded_programs_match_their_computed_images_and_published_binding() {
    let binding: serde_json::Value = serde_json::from_str(rld_methods::BINDING).unwrap();
    let pin: serde_json::Value =
        serde_json::from_str(include_str!("../../../spec/EXECUTABLE_PROFILE.json")).unwrap();
    let measured = profile();
    assert_eq!(
        pin["proof_profile"],
        serde_json::to_value(&measured).unwrap()
    );
    for field in ["format", "source_digest", "source_files", "guest_artifacts"] {
        assert_eq!(pin[field], binding[field], "{field}");
    }
    for (role, bytes, expected) in [
        ("native", rld_methods::NATIVE_ELF, measured.native_image),
        (
            "controller",
            rld_methods::CONTROLLER_ELF,
            measured.controller_image,
        ),
    ] {
        let record = &binding["guest_artifacts"][role];
        assert_eq!(record["program_bytes"], bytes.len());
        assert_eq!(record["program_sha256"], Id::digest(bytes).to_string());
        assert_eq!(
            Id(risc0_zkvm::compute_image_id(bytes).unwrap().into()),
            expected
        );
    }
}

#[test]
fn only_nonempty_receipt_strings_are_decoded_at_any_depth() {
    let mut receipts = Vec::new();
    let mut seen = BTreeSet::new();
    let empty = serde_json::json!({"other": "not hex", "items": [{"receipt": ""}]});
    assumptions(&empty, &mut receipts, &mut seen).unwrap();
    assert!(receipts.is_empty() && seen.is_empty());

    let nested = serde_json::json!({"receipt": [{"receipt": "not hex"}]});
    assert!(assumptions(&nested, &mut receipts, &mut seen).is_err());
    assert!(receipts.is_empty() && seen.is_empty());
}

fn profile() -> ProofProfile {
    let (root, params) = proof::default_parameters();
    ProofProfile {
        native_image: Id(Digest::from(rld_methods::NATIVE_ID).into()),
        controller_image: Id(Digest::from(rld_methods::CONTROLLER_ID).into()),
        control_root: root,
        verifier_parameters: params,
        backend: "risc0-zkvm-3.2.0-succinct".into(),
    }
}
fn sync_output_parent(output: &Path) -> Result<()> {
    let parent = output.parent().context("proof parent")?;
    let directory = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

#[test]
fn a_bare_receipt_name_syncs_the_current_directory() -> Result<()> {
    sync_output_parent(Path::new("receipt.cbor"))?;
    sync_output_parent(Path::new("./receipt.cbor"))
}

fn write_native(builder: &mut risc0_zkvm::ExecutorEnvBuilder<'_>, bytes: &[u8]) -> Result<()> {
    builder.write(&u32::try_from(bytes.len())?)?;
    builder.write_slice(bytes);
    Ok(())
}

// Discard execution traces in the SDK's local executor. These statistics
// cannot be passed to the verifier or used for ledger initialization.
fn measure_admission(path: &Path, segment_po2: Option<u32>) -> Result<()> {
    let bytes = load(path)?;
    let NativeInput::Admission(witness) = decode(&bytes, 1024 * 1024 * 1024)? else {
        anyhow::bail!("expected a complete admission witness")
    };
    let expected = profile();
    ensure!(
        witness.currency.proof == expected,
        "admission profile mismatch"
    );
    let journal = proof::execute_admission(&witness)?;
    let validators = witness.inventories.len();
    drop(witness);
    let witness_digest = Id::digest(&bytes);
    let mut builder = ExecutorEnv::builder();
    if let Some(limit) = segment_po2 {
        builder.segment_limit_po2(limit);
    }
    write_native(&mut builder, &bytes)?;
    drop(bytes);
    let timer = std::time::Instant::now();
    let session =
        risc0_zkvm::local_executor().execute(builder.build()?, rld_methods::NATIVE_ELF)?;
    let elapsed = timer.elapsed();
    ensure!(
        session.exit_code == risc0_zkvm::ExitCode::Halted(0)
            && session.journal.bytes == journal
            && !session.segments.is_empty(),
        "admission execution did not reproduce the host journal"
    );
    let mut histogram = std::collections::BTreeMap::new();
    let mut padded = 0u64;
    for segment in &session.segments {
        *histogram.entry(segment.po2).or_insert(0u64) += 1;
        let size = 1u64.checked_shl(segment.po2).context("segment size")?;
        padded = padded.checked_add(size).context("cycle count")?;
    }
    println!(
        "{}",
        serde_json::json!({
            "status": "ADMISSION_EXECUTED_ONLY",
            "proof_generated": false,
            "image": expected.native_image,
            "witness_sha256": witness_digest,
            "journal_sha256": Id::digest(&journal),
            "validators": validators,
            "inventory_keys": validators * 2 * rld_protocol::KEY_COUNT as usize,
            "segment_limit_po2": segment_po2,
            "segment_po2_counts": histogram,
            "segments": session.segments.len(),
            "user_cycles": session.cycles(),
            "padded_cycles": padded,
            "execution_ms": elapsed.as_millis(),
        })
    );
    Ok(())
}

#[test]
fn measurement_has_no_receipt_output_or_unbounded_segment_option() {
    let base = ["rld-prover", "measure-admission", "--input", "in"];
    assert!(Args::try_parse_from(base).is_ok());
    for extra in [["--output", "out"], ["--segment-po2", "21"]] {
        assert!(Args::try_parse_from(base.into_iter().chain(extra)).is_err());
    }
}

fn prove(
    bytes: Vec<u8>,
    elf: &[u8],
    image: Id,
    journal: Vec<u8>,
    witness: serde_json::Value,
    output: &Path,
    segment_po2: Option<u32>,
) -> Result<()> {
    ensure!(!output.exists(), "fresh proof output required");
    let mut receipts = vec![];
    assumptions(&witness, &mut receipts, &mut BTreeSet::new())?;
    let mut builder = ExecutorEnv::builder();
    if let Some(limit) = segment_po2 {
        builder.segment_limit_po2(limit);
    }
    if image == profile().native_image {
        write_native(&mut builder, &bytes)?;
    } else {
        builder.write(&bytes)?;
    }
    drop(bytes);
    drop(witness);
    for receipt in receipts {
        builder.add_assumption(receipt);
    }
    let env = builder.build()?;
    let result = default_prover().prove_with_opts(env, elf, &ProverOpts::succinct())?;
    result.receipt.verify(Digest::from(image.0))?;
    ensure!(
        result.receipt.journal.bytes == journal,
        "proved journal mismatch"
    );
    let encoded = proof::encode_receipt(&result.receipt)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(output)?;
    file.write_all(&encode(&encoded))?;
    file.sync_all()?;
    sync_output_parent(output)?;
    println!(
        "{}",
        serde_json::json!({
            "image":image,"receipt_bytes":encoded.0.len(),"unconditional_verified":true,"output":output,
            "segments":result.stats.segments,"total_cycles":result.stats.total_cycles,
            "user_cycles":result.stats.user_cycles,"paging_cycles":result.stats.paging_cycles,
            "reserved_cycles":result.stats.reserved_cycles
        })
    );
    Ok(())
}
fn main() -> Result<()> {
    let args = Args::parse();
    let expected = profile();
    match args.command {
        Command::MeasureAdmission { input, segment_po2 } => measure_admission(&input, segment_po2)?,
        Command::Profile => println!("{}", serde_json::to_string_pretty(&expected)?),
        Command::Binding => {
            let mut binding: serde_json::Value = serde_json::from_str(rld_methods::BINDING)?;
            binding["proof_profile"] = serde_json::to_value(expected)?;
            println!("{}", serde_json::to_string_pretty(&binding)?);
        }
        Command::Native(files) => {
            let bytes = load(&files.input)?;
            let witness: NativeInput = decode(&bytes, 1024 * 1024 * 1024)?;
            let (p, journal) = match &witness {
                NativeInput::Execution(w) => (
                    &w.currency.proof,
                    proof::native_journal(&proof::execute_native(w)?),
                ),
                NativeInput::IndexedExecution(w) => (
                    &w.currency.proof,
                    proof::native_journal(&proof::execute_indexed_native(w)?),
                ),
                NativeInput::IndexedPermanent(w) => (
                    &w.native.currency.proof,
                    proof::native_journal(&proof::execute_indexed_permanent(w)?),
                ),
                NativeInput::IndexedUtxo(w) => (
                    &w.native.native.currency.proof,
                    proof::native_journal(&proof::execute_indexed_utxo(w)?),
                ),
                NativeInput::IndexedMint(w) => (
                    &w.native.native.native.currency.proof,
                    proof::native_journal(&proof::execute_indexed_mint(w)?),
                ),
                NativeInput::IndexedDefinitions(w) => (
                    &w.native.native.native.currency.proof,
                    proof::native_journal(&proof::execute_indexed_definitions(w)?),
                ),
                NativeInput::IndexedService(w) => (
                    &w.native.native.native.native.currency.proof,
                    proof::native_journal(&proof::execute_indexed_service(w)?),
                ),
                NativeInput::IndexedControllers(w) => (
                    &w.native.native.native.native.native.currency.proof,
                    proof::native_journal(&proof::execute_indexed_controllers(w)?),
                ),
                NativeInput::MintIndex(w) => (
                    &w.currency.proof,
                    rld_protocol::mints::index::journal(&rld_protocol::mints::index::execute(w)?),
                ),
                NativeInput::Admission(w) => (&w.currency.proof, proof::execute_admission(w)?),
            };
            ensure!(
                p == &expected,
                "currency program/verifier binding does not match this build"
            );
            // Admission contains only descriptors and public keys. There are
            // no nested receipts to collect from its half-million entries.
            let json = match &witness {
                NativeInput::Admission(_) => serde_json::Value::Null,
                _ => serde_json::to_value(&witness)?,
            };
            drop(witness);
            prove(
                bytes,
                rld_methods::NATIVE_ELF,
                expected.native_image,
                journal,
                json,
                &files.output,
                files.segment_po2,
            )?;
        }
        Command::Controller(files) => {
            let bytes = load(&files.input)?;
            let witness: ControllerWitness = decode(&bytes, 1024 * 1024 * 1024)?;
            ensure!(
                witness.currency.proof == expected,
                "currency proof profile does not match this build"
            );
            let journal = proof::terminal_journal(&proof::execute_controller(&witness)?);
            let json = serde_json::to_value(&witness)?;
            drop(witness);
            prove(
                bytes,
                rld_methods::CONTROLLER_ELF,
                expected.controller_image,
                journal,
                json,
                &files.output,
                files.segment_po2,
            )?;
        }
    }
    Ok(())
}
