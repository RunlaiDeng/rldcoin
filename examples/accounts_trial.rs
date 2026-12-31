//! In-memory synthetic state. No peer connections, database or monetary network.
use anyhow::{Context, Result, ensure};
use rld::{
    ATOMS,
    payment::{Account, Accounts},
    pow::Network,
};
use sha2::{Digest, Sha256};
use std::{fs, time::Instant};

fn address(i: u64) -> String {
    hex::encode(Sha256::digest(i.to_be_bytes()))
}

fn rss_kib() -> String {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|line| line.strip_prefix("VmRSS:"))?
                .split_whitespace()
                .next()
                .map(String::from)
        })
        .unwrap_or_else(|| "n/a".into())
}

fn main() -> Result<()> {
    let n = std::env::args()
        .nth(1)
        .map_or(Ok(1_000_000u64), |s| s.parse())?;
    ensure!((1_000..=1_000_000).contains(&n), "expected 1000..=1000000");
    let start = Instant::now();
    let mut accounts: Accounts = (0..n)
        .map(|i| {
            (
                address(i),
                Account {
                    balance: ATOMS,
                    nonce: i + 1,
                },
            )
        })
        .collect();
    ensure!(accounts.len() == n as usize, "wrong account count");
    let build = start.elapsed().as_millis();
    let resident = rss_kib();
    let net = Network::dev("account-cost", 1)?;
    // Supply a synthetic parent directly to the normal block template and verifier.
    // This measures the state transition only, not syncing a million blocks.
    let mut parent = net.genesis();
    parent.issued = u128::from(n) * ATOMS;
    parent.height = n;
    parent.timestamp = 1 + 10 * n;
    let miner = address(0);
    let now = parent.timestamp + 10;
    let block = net
        .mine(&parent, &accounts, &miner, vec![], now, 4096)?
        .context("development work")?;
    // Golden V1 state commitments from the pre-optimization reference.
    if n == 1_000_000 {
        ensure!(
            block.state_root == "dd0b329253136956d57f09955182f8774524ac567f2bfb93f48ff38e33388438",
            "V1 state root changed"
        );
    }
    let mut elapsed = [0; 5];
    for sample in &mut elapsed {
        let mut candidate = accounts.clone();
        let start = Instant::now();
        let tip = net.verify(&parent, &mut candidate, &block, now)?;
        *sample = start.elapsed().as_micros();
        ensure!(
            tip.issued == parent.issued + ATOMS
                && candidate[&miner].balance == 2 * ATOMS
                && accounts[&miner].balance == ATOMS,
            "snapshot or issuance mismatch"
        );
    }
    elapsed.sort_unstable();
    // Model the account-copy portion of 256 transitions. These are synthetic
    // counter edits, not signed transfers or complete block validations.
    let start = Instant::now();
    for batch in 0..256 {
        let mut candidate = accounts.clone();
        for i in 0..64 {
            let key = address((batch * 64 + i) % n);
            candidate.get_mut(&key).context("absent account")?.nonce += 1;
            ensure!(
                candidate[&key].nonce == accounts[&key].nonce + 1,
                "snapshot changed"
            );
        }
        accounts = candidate;
    }
    let copy = start.elapsed().as_millis();
    let after_copy = rss_kib();
    println!(
        "accounts={n} build_ms={build} initial_rss_kib={resident} verify_median_us={} snapshot_ms={copy} final_rss_kib={} state_root={}",
        elapsed[2], after_copy, block.state_root
    );
    roots(&accounts, n)?;
    #[cfg(feature = "wallet")]
    full_block(&mut accounts, n)?;
    Ok(())
}

#[cfg(feature = "wallet")]
fn full_block(accounts: &mut Accounts, n: u64) -> Result<()> {
    use rld::wallet::Wallet;
    // A second, independent synthetic parent with a real signer and full testnet costs.
    let net = Network::testnet();
    let owner = Wallet::generate();
    let source = owner.address();
    let miner = address(n - 1);
    accounts
        .remove(&address(0))
        .context("missing synthetic account")?;
    accounts.insert(
        source.clone(),
        Account {
            balance: ATOMS,
            nonce: 0,
        },
    );
    let mut tip = net.genesis();
    tip.height = n;
    tip.issued = u128::from(n) * ATOMS;
    let now = net.start() + 10 * n;
    tip.timestamp = now - 10;
    let count = net.max_transactions() as u64;
    let txs = (1..=count)
        .map(|i| owner.pay(&net.id(), &address(i), 100, 1, i))
        .collect::<Result<Vec<_>>>()?;
    let block = net
        .mine(&tip, accounts, &miner, txs, now, 4096)?
        .context("work budget")?;
    let start = Instant::now();
    let after = net.verify(&tip, accounts, &block, now)?;
    let duration = start.elapsed().as_micros();
    ensure!(
        after.issued == tip.issued + ATOMS
            && accounts.len() == n as usize
            && accounts[&miner].balance == 2 * ATOMS + u128::from(count)
            && accounts[&source].balance == ATOMS - 101 * u128::from(count)
            && accounts[&source].nonce == count,
        "full testnet state mismatch"
    );
    for i in 1..=count {
        ensure!(
            accounts[&address(i)].balance == ATOMS + 100,
            "recipient mismatch"
        );
    }
    println!(
        "testnet_synthetic_accounts={n} signed={count} full_block_verify_us={duration} fees_atoms={count}"
    );
    Ok(())
}

// Measure just the commitment, with the same one million balances, excluding
// key generation, I/O, proof search and signature validation from both paths.
fn roots(state: &Accounts, n: u64) -> Result<()> {
    let issued = u128::from(n) * ATOMS;
    let net = Network::candidate(1)?;
    let init = Instant::now();
    let original = net.state_root(state, issued)?;
    let cold = init.elapsed().as_micros();
    let mut elapsed = [0; 17];
    let mut candidate = state.clone();
    for (batch, sample) in elapsed.iter_mut().enumerate() {
        let mut fork = candidate.clone();
        for i in 0..64 {
            fork.get_mut(&address((batch as u64 * 64 + i) % n))
                .context("absent account")?
                .nonce += 1;
        }
        let start = Instant::now();
        let digest = net.state_root(&fork, issued)?;
        *sample = start.elapsed().as_micros();
        ensure!(digest != original, "stale root");
        candidate = fork;
    }
    elapsed.sort_unstable();
    let fresh: Accounts = candidate.iter().map(|(k, a)| (k.clone(), *a)).collect();
    let start = Instant::now();
    let rebuilt = net.state_root(&fresh, issued)?;
    let rebuild = start.elapsed().as_micros();
    ensure!(
        rebuilt == net.state_root(&candidate, issued)?
            && original == net.state_root(state, issued)?,
        "incremental mismatch"
    );
    println!(
        "v2_accounts={n} cold_root_us={cold} edited_per_snapshot=64 incremental_median_us={} rebuilt_root_us={rebuild} state_root={rebuilt}",
        elapsed[8]
    );
    Ok(())
}
