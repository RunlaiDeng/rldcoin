#![forbid(unsafe_code)]
use anyhow::{Result, bail, ensure};
use rld_inventory::{LIMIT, Stream, shards};
use std::{env, fs::File, io::{Read, Write}};

fn bytes(path: &str, max: usize) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    File::open(path)?.take(max as u64 + 1).read_to_end(&mut raw)?;
    ensure!(!raw.is_empty() && raw.len() <= max, "input length");
    Ok(raw)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let (out, data) = match args.as_slice() {
        [cmd, width, count, out] if cmd == "key" =>
            (out, shards::key(width.parse()?, count.parse()?)?),
        [cmd, width, offset, input, out] if cmd == "prove" => {
            let stream = Stream::read(&bytes(input, 32*(LIMIT+1))?)?;
            (out, shards::prove(width.parse()?,offset.parse()?,&stream)?)
        },
        [cmd, width, span, tail, out, parts @ ..] if cmd == "batch" => {
            ensure!((2..=32).contains(&parts.len()), "shard count");
            let files = parts.iter().map(|p| bytes(p, 1<<20)).collect::<Result<Vec<_>>>()?;
            (out, shards::batch(width.parse()?,span.parse()?,files,&bytes(tail,128)?)?)
        },
        _ => bail!("key WIDTH COUNT OUT | prove WIDTH OFFSET STREAM OUT | batch WIDTH SPAN TAIL OUT SHARDS...")
    };
    File::create_new(out)?.write_all(&data)?;
    Ok(())
}
