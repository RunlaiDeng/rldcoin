//! Offline devnet acceptance vectors. Timestamps are simulated and work costs
//! reduced. Neither run measures public-network speed or elapsed network uptime.
use anyhow::{Context, Result};
use rld::{
    ATOMS, CAP,
    chain::Chain,
    payment::{Account, Accounts},
    pow::{INTERVAL, MAX_BLOCK_BYTES, MAX_TX, Network, WINDOW},
    wallet::Wallet,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::PathBuf};

const START: u64 = 12_345;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        let path =
            std::env::temp_dir().join(format!("rld-stability-{:032x}", rand::random::<u128>()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn eight_retarget_windows_and_delayed_replay() -> Result<()> {
    let network = Network::dev("retarget-windows", START)?;
    let mut tip = network.genesis();
    let mut accounts = Accounts::new();
    let mut blocks = Vec::new();
    let mut time = START;
    let mut work = 0u128;
    // A slow start, difficulty floor, faster arrivals and eventual recovery.
    // Each window specifies its actual spacing, difficulty and next difficulty.
    for (spacing, required, next) in [
        (30, 4u64, 2),
        (30, 2, 1),
        (30, 1, 1),
        (1, 1, 2),
        (1, 2, 4),
        (1, 4, 8),
        (30, 8, 4),
        (INTERVAL, 4, 4),
    ] {
        for _ in 0..WINDOW {
            time += spacing;
            let miner = hex::encode(Sha256::digest(time.to_be_bytes()));
            let block = network
                .mine(&tip, &accounts, &miner, vec![], time, 10_000)?
                .context("devnet work limit")?;
            assert_eq!(block.difficulty, required);
            work += u128::from(required);
            tip = network.verify(&tip, &mut accounts, &block, time)?;
            assert_eq!(tip.total_work, work);
            assert_eq!(tip.issued, u128::from(tip.height) * ATOMS);
            assert_eq!(accounts[&miner].balance, ATOMS);
            blocks.push(block);
        }
        assert_eq!(tip.next_difficulty, next);
    }
    let mut late = network.genesis();
    let mut balances = Accounts::new();
    for block in blocks {
        late = network.verify(&late, &mut balances, &block, time + 30 * 86_400)?;
    }
    assert_eq!(late, tip);
    assert_eq!(balances, accounts);
    assert_eq!(late.height, 8 * WINDOW);
    Ok(())
}

// Independent linear encoding of the original sorted account commitment.
fn reference_root(network: &str, balances: &BTreeMap<String, Account>, issued: u128) -> String {
    let mut bytes = b"RLD-OPEN-STATE-1".to_vec();
    bytes.extend_from_slice(&(network.len() as u64).to_be_bytes());
    bytes.extend_from_slice(network.as_bytes());
    bytes.extend_from_slice(&issued.to_be_bytes());
    bytes.extend_from_slice(&(balances.len() as u64).to_be_bytes());
    for (key, value) in balances {
        bytes.extend_from_slice(&(key.len() as u64).to_be_bytes());
        bytes.extend_from_slice(key.as_bytes());
        bytes.extend_from_slice(&value.balance.to_be_bytes());
        bytes.extend_from_slice(&value.nonce.to_be_bytes());
    }
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn full_signed_blocks_match_reference_after_restart() -> Result<()> {
    let network = Network::dev("signed-load", START)?;
    let id = network.id();
    let temp = Scratch::new()?;
    let mut chain = Chain::open(&temp.0, network.clone(), START)?;
    let payer = Wallet::generate();
    let source = payer.address();
    let miner = Wallet::generate().address();
    let mut expected = BTreeMap::<String, Account>::new();
    let mut now = START;
    for height in 1..=5u64 {
        now += INTERVAL;
        let beneficiary = if height == 1 { &source } else { &miner };
        let mut fees = 0;
        if height > 1 {
            for _ in 0..MAX_TX {
                let sender = expected.get_mut(&source).context("funded sender")?;
                sender.nonce += 1;
                let recipient = hex::encode(Sha256::digest(sender.nonce.to_be_bytes()));
                let amount = u128::from(sender.nonce);
                let fee = amount + 1;
                let tx = payer.pay(&id, &recipient, amount, fee, sender.nonce)?;
                assert!(chain.submit(tx)?);
                sender.balance -= amount + fee;
                expected.entry(recipient).or_default().balance += amount;
                fees += fee;
            }
            assert_eq!(chain.pool_ids().len(), MAX_TX);
        }
        let block = network
            .mine(
                chain.tip(),
                chain.accounts(),
                beneficiary,
                chain.pool(),
                now,
                10_000,
            )?
            .context("devnet work limit")?;
        assert!(serde_json::to_vec(&block)?.len() <= MAX_BLOCK_BYTES);
        assert!(chain.insert(block, now)?);
        expected.entry(beneficiary.clone()).or_default().balance += ATOMS + fees;
        let issued = u128::from(height) * ATOMS;
        assert_eq!(chain.tip().issued, issued);
        assert_eq!(
            chain.tip().state_root,
            reference_root(&id, &expected, issued)
        );
        assert!(chain.accounts().iter().eq(expected.iter()));
        assert!(chain.pool_ids().is_empty());
    }
    let tip = chain.tip().clone();
    drop(chain);
    let replay = Chain::open(&temp.0, network, now)?;
    assert_eq!(replay.tip(), &tip);
    assert!(replay.accounts().iter().eq(expected.iter()));
    assert_eq!(replay.accounts()[&source].nonce, (4 * MAX_TX) as u64);
    assert_eq!(CAP, 4_096_000_000 * ATOMS);
    Ok(())
}

// Run on its own for comparable measurements:
// cargo test --release --test stability retained_account_views -- --nocapture
// Timings and process RSS (when available) are diagnostic. Only equivalence
// is a pass/fail condition. The workload excludes hashing and disk I/O.
#[test]
fn retained_account_views() {
    use std::time::Instant;

    fn rss_kib() -> Option<u64> {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find(|s| s.starts_with("VmRSS:"))?;
        line.split_whitespace().nth(1)?.parse().ok()
    }

    fn population() -> impl Iterator<Item = (String, Account)> {
        (0..50_000u64).map(|nonce| {
            (
                hex::encode(Sha256::digest(nonce.to_be_bytes())),
                Account {
                    nonce,
                    balance: nonce.into(),
                },
            )
        })
    }

    let keys: Vec<_> = population().take(16).map(|(key, _)| key).collect();
    let paged: Accounts = population().collect();
    let flat: BTreeMap<_, _> = population().collect();
    let mut snapshots = Vec::new();
    let mut reference = Vec::new();

    let base = rss_kib();
    let start = Instant::now();
    for key in &keys {
        let mut fork = paged.clone();
        fork.get_mut(key).unwrap().balance += 1;
        snapshots.push(fork);
    }
    let shared_time = start.elapsed();
    let shared = rss_kib();
    let start = Instant::now();
    for key in &keys {
        let mut fork = flat.clone();
        fork.get_mut(key).unwrap().balance += 1;
        reference.push(fork);
    }
    let flat_time = start.elapsed();
    let retained = rss_kib();
    for (fork, expected) in snapshots.iter().zip(&reference) {
        assert!(fork.iter().eq(expected.iter()));
    }
    assert!(paged.iter().eq(flat.iter()));
    eprintln!(
        "50000 accounts, 16 retained forks, one write each. Shared {shared_time:?}, flat {flat_time:?}. RSS KiB (base, +shared, +flat) {base:?} {shared:?} {retained:?}."
    );
}
