#![forbid(unsafe_code)]
use anyhow::{Result, ensure};
use rld_inventory::bridge::Bridge;
use std::{env, fs::{create_dir, File}, io::{Read, Write}, path::Path};

fn read(path: &str, max: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(max as u64 + 1).read_to_end(&mut data)?;
    ensure!(!data.is_empty() && data.len() <= max, "input bounds");
    Ok(data)
}

fn main() -> Result<()> {
    let a: Vec<_> = env::args().collect();
    ensure!((a.len() == 5 && a[1] == "key") || (a.len() == 8 && a[1] == "prove"),
            "rld-bridge key N M DIR | prove N M ORDER_SEAL FLOW_SEAL TRACE DIR");
    let target = Path::new(a.last().unwrap());
    ensure!(!target.exists(), "new output directory required");
    let bridge = Bridge::build(a[2].parse()?, a[3].parse()?)?;
    let keys = bridge.keys()?;
    let proof = if a[1] == "prove" {
        Some(bridge.prove(read(&a[4], 1<<20)?, read(&a[5], 1<<20)?, &read(&a[6], 10_000)?)?)
    } else { None };
    create_dir(target)?;
    for (name, data) in ["order.vk", "flow.vk", "vk"].into_iter().zip(keys) {
        File::create_new(target.join(name))?.write_all(&data)?;
    }
    if let Some(raw) = proof {
        File::create_new(target.join("proof"))?.write_all(&raw)?;
    }
    Ok(())
}
