#![forbid(unsafe_code)]
use anyhow::{Result,bail,ensure};
use rld_inventory::membership;
use std::{env,fs::File,io::{Read,Write}};

fn main()->Result<()>{
    let args:Vec<_>=env::args().skip(1).collect();
    let (bytes,path)=match args.as_slice(){
        [cmd,out] if cmd=="key" => (membership::key()?,out),
        [cmd,witness,out] if cmd=="prove" => {
            let mut buf=Vec::new();
            File::open(witness)?.take(713).read_to_end(&mut buf)?;
            ensure!(buf.len()==712,"witness length");
            (membership::prove(&buf)?,out)
        }
        _ => bail!("key OUT | prove WITNESS OUT"),
    };
    File::create_new(path)?.write_all(&bytes)?;
    Ok(())
}
