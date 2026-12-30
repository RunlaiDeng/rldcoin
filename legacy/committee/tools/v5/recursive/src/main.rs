#![forbid(unsafe_code)]
use anyhow::{Result, bail, ensure};
use rld_inventory::{BLOCK, LIMIT, Stream, key, prove, prove_leaf};
use std::{
    env,
    fs::File,
    io::{Read, Write},
};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    if let [_, mode, start, input, output] = args.as_slice() {
        if mode == "subtree" {
            let mut buf = Vec::new();
            File::open(input)?
                .take((32 * (LIMIT + 1) + 1) as u64)
                .read_to_end(&mut buf)?;
            let seal = rld_inventory::prove_at(&Stream::read(&buf)?, start.parse()?)?;
            File::create_new(output)?.write_all(&seal)?;
            return Ok(());
        }
        ensure!(mode == "leaf", "usage: rld-inventory leaf START SHARD OUT");
        let mut buf = Vec::new();
        File::open(input)?
            .take((32 * (1 + BLOCK) + 1) as u64)
            .read_to_end(&mut buf)?;
        let seal = prove_leaf(start.parse()?, &buf)?;
        File::create_new(output)?.write_all(&seal)?;
        return Ok(());
    }
    ensure!(
        args.len() == 4,
        "usage: rld-inventory key COUNT OUT | claim STREAM OUT | prove STREAM OUT"
    );
    let out = match args[1].as_str() {
        "key" => key(args[2].parse()?)?,
        mode @ ("claim" | "prove") => {
            let mut buf = Vec::new();
            File::open(&args[2])?
                .take((32 * (LIMIT + 1) + 1) as u64)
                .read_to_end(&mut buf)?;
            let stream = Stream::read(&buf)?;
            if mode == "claim" {
                stream.statement()
            } else {
                prove(&stream)?
            }
        }
        _ => bail!("unsupported action"),
    };
    File::create_new(&args[3])?.write_all(&out)?;
    Ok(())
}
