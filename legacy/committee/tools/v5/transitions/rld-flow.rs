#![forbid(unsafe_code)]
use anyhow::{Result, bail, ensure};
use rld_inventory::flow::{LIMIT, ROW, TAG, Trace, key};
use std::{env, fs::File, io::{Read, Write}};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    ensure!(args.len() == 4, "usage: rld-flow key COUNT OUT | claim TRACE OUT | prove TRACE OUT");
    let result = match args[1].as_str() {
        "key" => key(args[2].parse()?)?,
        action @ ("claim" | "prove") => {
            let mut raw = Vec::new();
            File::open(&args[2])?.take((LIMIT*ROW + TAG.len() + 1) as u64).read_to_end(&mut raw)?;
            let trace = Trace::parse(&raw)?;
            if action == "claim" { trace.claim() } else { trace.prove()? }
        }
        _ => bail!("invalid operation"),
    };
    File::create_new(&args[3])?.write_all(&result)?;
    Ok(())
}
