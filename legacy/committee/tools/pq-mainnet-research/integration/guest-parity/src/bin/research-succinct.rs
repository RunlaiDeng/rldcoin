use anyhow::{Context, Result, ensure};
use bincode::Options;
use risc0_zkvm::{
    ExecutorEnv, ExternalProver, InnerReceipt, Prover, ProverOpts, Receipt,
    SuccinctReceiptVerifierParameters, VerifierContext, compute_image_id,
    sha::{Digest, Digestible},
};
use std::{fs, io::Write, path::Path, time::Instant};

const IMAGE: &str = "5b5674e1f3460698c2a8ae42bdaebf0e3076a78097e1fb6fed2f4a0998fd2014";
const CYCLES: u64 = 15_000_000;
const MAX_RECEIPT: u64 = 1024 * 1024;

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    ensure!(fs::metadata(path)?.len() <= max, "file too large for isolated receipt fixture");
    Ok(fs::read(path)?)
}
fn expected_image() -> Result<Digest> {
    let mut bytes = [0u8; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&IMAGE[2*i..2*i+2], 16)?;
    }
    Ok(Digest::from(bytes))
}
fn serialization() -> impl Options {
    bincode::DefaultOptions::new().with_fixint_encoding().with_limit(MAX_RECEIPT).reject_trailing_bytes()
}
fn check(receipt: &Receipt, image: Digest, expected: &[u8]) -> Result<()> {
    let params = SuccinctReceiptVerifierParameters::default();
    ensure!(
        matches!(&receipt.inner, InnerReceipt::Succinct(s) if s.verifier_parameters == params.digest()),
        "only real succinct receipts for the pinned parameters accepted"
    );
    ensure!(receipt.journal.bytes == expected, "journal differs from host reference");
    receipt.verify_with_context(&VerifierContext::default().with_dev_mode(false), image)
        .context("SDK verifies succinct seal, image, exit and journal")
}
fn main() -> Result<()> {
    let args:Vec<_> = std::env::args_os().skip(1).collect();
    let image = expected_image()?;
    ensure!(!std::env::var_os("RISC0_DEV_MODE").is_some(), "dev mode must be absent");
    match args.first().and_then(|s|s.to_str()) {
        Some("prove") if matches!(args.len(), 6 | 7) => {
            let r0vm=Path::new(&args[1]).canonicalize()?;
            let programme=read_bounded(Path::new(&args[2]), 32*1024*1024)?;
            ensure!(compute_image_id(&programme)? == image,"wrong isolated research program");
            let input=read_bounded(Path::new(&args[3]),192*1024)?;
            let expected=read_bounded(Path::new(&args[4]),4*1024)?;
            let mut builder=ExecutorEnv::builder();
            builder.session_limit(Some(CYCLES));
            let segment_po2 = if let Some(segment)=args.get(6) {
                let requested=segment.to_str().context("segment size must be text")?.parse::<u32>()?;
                ensure!(matches!(requested, 18 | 19 | 20), "unsupported research segment size");
                builder.segment_limit_po2(requested);
                Some(requested)
            } else { None };
            let env=builder.write(&u32::try_from(input.len())?)?.write_slice(&input).build()?;
            let opts=ProverOpts::succinct().with_dev_mode(false);
            let ctx=VerifierContext::default().with_dev_mode(false);
            println!("SUCCINCT_PROVE_START image={IMAGE} session_cycle_limit={CYCLES} dev_mode=false segment_limit_po2={segment_po2:?}");
            let start=Instant::now();
            let proven=ExternalProver::new("pinned-local-risc0-3.0.6",r0vm)
                .prove_with_ctx(env,&ctx,&programme,&opts).context("real local succinct proof request")?;
            check(&proven.receipt,image,&expected)?;
            let bytes=serialization().serialize(&proven.receipt)?;
            ensure!((bytes.len() as u64)<=MAX_RECEIPT,"receipt exceeds fixed 1 MiB");
            fs::OpenOptions::new().write(true).create_new(true).open(&args[5])?.write_all(&bytes)?;
            println!("SUCCINCT_PROVE_WRITTEN bytes={} user_cycles={} total_cycles={} segments={} elapsed_ms={}",
                bytes.len(),proven.stats.user_cycles,proven.stats.total_cycles,proven.stats.segments,start.elapsed().as_millis());
        }
        Some("verify") if args.len() == 3 => {
            let signed=read_bounded(Path::new(&args[1]),MAX_RECEIPT)?;
            let expected=read_bounded(Path::new(&args[2]),4*1024)?;
            let receipt:Receipt=serialization().deserialize(&signed)?;
            check(&receipt,image,&expected)?;
            let mut other=expected.clone();
            ensure!(!other.is_empty(),"positive journal cannot be empty");
            other[0]^=1;
            ensure!(check(&receipt,image,&other).is_err(),"wrong expected journal accepted");
            ensure!(receipt.verify_with_context(&VerifierContext::default().with_dev_mode(false),Digest::from([0u8;32])).is_err(),"wrong image accepted");
            let mut changed=receipt.clone();
            changed.journal.bytes[0]^=1;
            ensure!(changed.verify_with_context(&VerifierContext::default().with_dev_mode(false),image).is_err(),"tampered journal accepted");
            let mut trailing=signed.clone();
            trailing.push(0);
            ensure!(serialization().deserialize::<Receipt>(&trailing).is_err(),"trailing bytes accepted");
            let p=SuccinctReceiptVerifierParameters::default();
            println!("SUCCINCT_INDEPENDENT_PROCESS_OK image={IMAGE} bytes={} journal_bytes={} verifier_parameters={} control_root={} negatives=4",
                signed.len(),expected.len(),p.digest(),p.control_root);
        }
        _ => anyhow::bail!("usage: research-succinct prove R0VM PROGRAM INPUT EXPECTED_JOURNAL OUT [SEGMENT_PO2] | verify RECEIPT EXPECTED_JOURNAL"),
    }
    Ok(())
}

