#![forbid(unsafe_code)]
use anyhow::{Result,ensure,bail};
use std::{env,fs::File,io::{Read,Write}};
use rld_inventory::economic::{LEN,TAG,assemble,root_key};

fn bounded(path:&str,max:usize)->Result<Vec<u8>> {
    let mut buf=vec![];
    File::open(path)?.take((max+1) as u64).read_to_end(&mut buf)?;
    ensure!(!buf.is_empty() && buf.len()<=max,"input size");
    Ok(buf)
}
fn main()->Result<()> {
    let args:Vec<_>=env::args().skip(1).collect();
    let (bytes,out)=match args.as_slice() {
        [cmd,file] if cmd=="key" => (root_key()?,file),
        [cmd,claim,proof,file] if cmd=="prove" =>
            (assemble(&bounded(claim,LEN+TAG.len())?,&bounded(proof,1<<20)?)?,file),
        _ => bail!("rld-economic key OUT | prove LOCAL_TRACE VOTES_BALANCE_PROOF OUT"),
    };
    File::create_new(out)?.write_all(&bytes)?;
    Ok(())
}
