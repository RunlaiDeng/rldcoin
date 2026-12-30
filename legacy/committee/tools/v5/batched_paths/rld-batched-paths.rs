#![forbid(unsafe_code)]
use anyhow::{Result, ensure};
use rld_inventory::membership::batched::{INPUT_BYTES, prove_batch};
use std::{env, fs::{self, File}, io::{Read, Write}, path::Path};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    ensure!(args.len() == 4 && args[1] == "prove",
            "usage: rld-batched-paths prove PATHS.bin NEW_DIRECTORY");
    let out = Path::new(&args[3]);
    ensure!(!out.try_exists()?, "fresh output directory required");
    let mut raw = Vec::new();
    File::open(&args[2])?.take(INPUT_BYTES as u64 + 1).read_to_end(&mut raw)?;
    let batch = prove_batch(&raw)?;
    fs::create_dir(out)?;
    for (i, proof) in batch.proofs.iter().enumerate() {
        File::create_new(out.join(format!("proof{i}")))?.write_all(proof)?;
    }
    println!(concat!(
        "{{\"paths\":8,\"logical_nodes\":128,\"unique_nodes\":{},",
        "\"logical_joins\":[64,32,16,8],\"unique_joins\":{:?},",
        "\"leaves\":8,\"finishes\":8,\"circuit_builds\":7,",
        "\"local_verifications\":264,\"ledger_authority\":false}}"
    ), batch.nodes, batch.joins);
    Ok(())
}
