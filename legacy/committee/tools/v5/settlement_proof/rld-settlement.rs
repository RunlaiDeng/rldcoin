#![forbid(unsafe_code)]
use anyhow::{Result,bail,ensure};
use rld_inventory::joint::assemble;
use std::{env,fs::File,io::{Read,Write}};

fn read(name:&str) -> Result<Vec<u8>> {
    let mut buf = vec![];
    File::open(name)?.take((1<<20)+1).read_to_end(&mut buf)?;
    ensure!(!buf.is_empty() && buf.len()<=1<<20, "child proof size");
    Ok(buf)
}

fn main() -> Result<()> {
    let args:Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [mode, out] if mode=="key" => {
            let (key,_) = assemble(None)?;
            File::create_new(out)?.write_all(&key)?;
        }
        [mode, balance, votes @ .., out] if mode=="prove" && votes.len()==8 => {
            let children = votes.iter().map(|path| read(path)).collect::<Result<Vec<_>>>()?;
            let (_,seal) = assemble(Some((&read(balance)?, &children)))?;
            File::create_new(out)?.write_all(&seal.ok_or_else(|| anyhow::anyhow!("no proof"))?)?;
        }
        _ => bail!("rld-settlement key OUT | prove BALANCE S1 S2 S3 S4 S5 CONTROLLER D1 D2 OUT"),
    }
    Ok(())
}
