use anyhow::{Result, ensure};
use risc0_binfmt::ProgramBinary;
use risc0_zkvm::compute_image_id;
use std::{fs, io::Write, path::Path};
fn create_new(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::OpenOptions::new().write(true).create_new(true).open(path)?.write_all(bytes)?;
    Ok(())
}
fn main() -> Result<()> {
    let files:Vec<_>=std::env::args_os().skip(1).collect();
    ensure!(files.len()==3,"usage: research-image-id USER_ELF KERNEL_OUTPUT PROGRAM_OUTPUT");
    let path=Path::new(&files[0]);
    ensure!(fs::metadata(path)?.len()<=32*1024*1024,"research user ELF too large");
    let user=fs::read(path)?;
    let kernel=risc0_zkos_v1compat::V1COMPAT_ELF;
    let programme=ProgramBinary::new(&user,kernel).encode();
    let image=compute_image_id(&programme)?;
    create_new(Path::new(&files[1]),kernel)?;
    create_new(Path::new(&files[2]),&programme)?;
    println!("{image}");
    Ok(())
}
