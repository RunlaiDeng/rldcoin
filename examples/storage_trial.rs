//! Synthetic spacing and development costs. No public peers, no monetary coins.
use anyhow::{Context, Result, ensure};
use rld::{ATOMS, chain::Chain, pow::Network, wallet::Wallet};
use std::{fs, time::Instant};

fn main() -> Result<()> {
    let n: u64 = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "10000".to_string())
        .parse()?;
    ensure!((1000..=1_000_000).contains(&n), "expected 1000..=1000000");
    let dir = std::env::temp_dir().join(format!("rld-storage-{:032x}", rand::random::<u128>()));
    fs::create_dir(&dir)?;
    let net = Network::dev("storage", 1)?;
    let now = n * 10 + 1;
    let owner = Wallet::generate();
    let addr = owner.address();
    let start = Instant::now();
    let mut c = Chain::open_fast(&dir, net.clone(), now)?;
    for i in 1..=n {
        let mut txs = Vec::new();
        if i % 10 == 0 {
            let to = format!("{:064x}", i / 10);
            txs.push(owner.pay(&net.id(), &to, ATOMS / 100, 17, i / 10)?);
        }
        let block = net
            .mine(c.tip(), c.accounts(), &addr, txs, 1 + i * 10, 1000)?
            .context("dev block")?;
        ensure!(c.insert(block, now)?, "non-canonical");
    }
    let tip = c.tip().clone();
    ensure!(
        tip.issued == u128::from(n) * ATOMS && c.accounts()[&addr].nonce == n / 10,
        "issuance or nonce mismatch"
    );
    println!(
        "build_ms={} height={n} accounts={} signed_payments={}",
        start.elapsed().as_millis(),
        c.accounts().len(),
        n / 10
    );
    drop(c);
    let start = Instant::now();
    let c = Chain::open_fast(&dir, net.clone(), now)?;
    let fast = start.elapsed().as_micros();
    ensure!(c.tip() == &tip, "startup mismatch");
    drop(c);
    let start = Instant::now();
    let mut archive = Chain::open(&dir, net.clone(), now)?;
    ensure!(archive.tip() == &tip, "audit mismatch");
    println!(
        "startup_us={fast} full_audit_ms={} disk_before_bytes={}",
        start.elapsed().as_millis(),
        archive.storage_bytes()
    );
    let removed = archive.prune(256)?;
    ensure!(removed == n - 256, "pruning mismatch");
    drop(archive);
    let pruned = Chain::open_fast(&dir, net, now)?;
    ensure!(
        pruned.tip() == &tip && pruned.accounts()[&addr].nonce == n / 10,
        "pruned state mismatch"
    );
    println!(
        "disk_after_bytes={} removed={} same_tip_and_root=true",
        pruned.storage_bytes(),
        removed
    );
    drop(pruned);
    fs::remove_dir_all(dir)?;
    Ok(())
}
