#![forbid(unsafe_code)]
use anyhow::{Result, ensure};
use std::{
    env,
    fs::File,
    io::{Read, Write},
};

fn read(file: &str, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(file)?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(!bytes.is_empty() && bytes.len() <= max, "object length");
    Ok(bytes)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("batch") {
        ensure!(
            (7..=37).contains(&args.len()),
            "usage: rld-aggregate batch SPAN FINAL_KEYS OUT PART0 PART1 ..."
        );
        let mut shards = Vec::new();
        for path in &args[5..] {
            shards.push(read(path, 1 << 20)?);
        }
        let tail = read(&args[3], 128)?;
        let seal = rld_inventory::batch(args[2].parse()?, shards, &tail)?;
        File::create_new(&args[4])?.write_all(&seal)?;
        return Ok(());
    }
    ensure!(
        matches!(args.len(), 5 | 6),
        "usage: rld-aggregate CHILD_COUNT LEFT RIGHT OUT [FINAL_KEYS]"
    );
    let extra = args
        .get(5)
        .map(|p| read(p, 128))
        .transpose()?
        .unwrap_or_default();
    let seal = rld_inventory::aggregate(
        args[1].parse()?,
        read(&args[2], 1 << 20)?,
        read(&args[3], 1 << 20)?,
        &extra,
    )?;
    File::create_new(&args[4])?.write_all(&seal)?;
    Ok(())
}
