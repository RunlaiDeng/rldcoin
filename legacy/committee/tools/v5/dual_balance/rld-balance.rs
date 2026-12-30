#![forbid(unsafe_code)]
use anyhow::{Result,bail,ensure};
use rld_inventory::balance::{root_key, prove_side, aggregate};
use std::{env, fs::File, io::{Read,Write}};

fn read(path: &str) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    File::open(path)?.take((1<<20)+1).read_to_end(&mut bytes)?;
    ensure!(!bytes.is_empty() && bytes.len() <= 1<<20, "input size");
    Ok(bytes)
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let (bytes, output) = match args.as_slice() {
        [mode,out] if mode=="key" => (root_key()?, out),
        [mode,claim,out] if mode=="source" || mode=="destination" =>
            (prove_side(mode=="source", &read(claim)?)?, out),
        [mode,s,d,out] if mode=="aggregate" => (aggregate(&read(s)?, &read(d)?)?, out),
        _ => bail!("rld-balance key OUT | source|destination CLAIM OUT | aggregate S D OUT"),
    };
    File::create_new(output)?.write_all(&bytes)?;
    Ok(())
}
