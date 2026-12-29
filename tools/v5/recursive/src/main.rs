#![forbid(unsafe_code)]
use anyhow::{Result, bail, ensure};
use rld_inventory::{LIMIT, Stream, key, prove};
use std::{
    env,
    fs::File,
    io::{Read, Write},
};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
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
