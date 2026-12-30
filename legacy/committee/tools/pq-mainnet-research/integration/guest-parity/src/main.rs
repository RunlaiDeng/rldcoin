use anyhow::{Context, Result, ensure};
use risc0_binfmt::ProgramBinary;
use risc0_zkvm::{Executor, ExecutorEnv, ExitCode, ExternalProver};
use std::{fs, path::Path};

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    ensure!(fs::metadata(path)?.len() <= max, "local fixture file too large");
    Ok(fs::read(path)?)
}
fn main() -> Result<()> {
    let paths: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(matches!(paths.len(), 4 | 5), "usage: guest-parity PINNED_R0VM GUEST_ELF REQUEST_CBOR EXPECTED_JOURNAL [ACTUAL_JOURNAL]");
    let guest_file = Path::new(&paths[1]);
    let elf = read_bounded(guest_file, 32 * 1024 * 1024)?;
    let request = read_bounded(Path::new(&paths[2]), 192 * 1024)?;
    let expected = read_bounded(Path::new(&paths[3]), 4 * 1024)?;
    let len = u32::try_from(request.len())?;
    let env = ExecutorEnv::builder().session_limit(Some(15_000_000))
        .write(&len)?.write_slice(&request).build()?;
    let program = ProgramBinary::new(&elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
    // Execute-only. The upstream parent and child use ephemeral 127.0.0.1 IPC;
    // no public endpoint, RLD live network, receipt generation or real funds.
    let session = ExternalProver::new("isolated-guest-execute", Path::new(&paths[0]))
        .execute(env, &program).context("isolated r0vm execution")?;
    ensure!(matches!(session.exit_code, ExitCode::Halted(0)), "guest exit: {:?}", session.exit_code);
    ensure!(session.journal.bytes == expected, "guest and host journals differ");
    if let Some(path) = paths.get(4) {
        use std::io::Write;
        std::fs::OpenOptions::new().write(true).create_new(true).open(path)?
            .write_all(&session.journal.bytes)?;
    }
    println!("EXACT_GUEST_HOST_JOURNAL_MATCH cycles={} segments={} bytes={}",
        session.cycles(), session.segments.len(), session.journal.bytes.len());
    Ok(())
}

