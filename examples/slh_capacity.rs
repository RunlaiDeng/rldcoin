//! V2 local rehearsal with full-work blocks and real signatures from both families.
//! The block byte budget binds before the transaction count in this example.
use anyhow::{Context, Result, ensure};
use rld::{ATOMS, Suite, chain::Chain, now, peer, pow::Network, wallet::Wallet};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wait_for(node: &Mutex<Chain>, height: u64, pending: usize) -> Result<()> {
    let start = Instant::now();
    loop {
        {
            let chain = node.lock().unwrap();
            if chain.tip().height == height && chain.pending_count() == pending {
                return Ok(());
            }
        }
        ensure!(start.elapsed() < Duration::from_secs(20), "relay timeout");
        thread::sleep(Duration::from_millis(50));
    }
}

fn confirm(chain: &mut Chain, miner: &str, expected: usize) -> Result<()> {
    let net = chain.net();
    let time = net.start() + (chain.tip().height + 1) * 10;
    let batch = chain.block_payments();
    ensure!(batch.len() == expected, "wrong inclusion count");
    let block = net
        .mine(chain.tip(), chain.accounts(), miner, batch, time, 512)?
        .context("work budget")?;
    let size = serde_json::to_vec(&block)?.len();
    ensure!(size <= net.max_block_bytes(), "oversize block");
    let start = Instant::now();
    ensure!(chain.insert(block, now())?, "block not selected");
    println!(
        "height={} signed={expected} bytes={size} verify_and_commit_ms={} pending={}",
        chain.tip().height,
        start.elapsed().as_millis(),
        chain.pending_count()
    );
    Ok(())
}

fn main() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("rld-slh-{:032x}", rand::random::<u128>()));
    fs::create_dir(&dir)?;
    let dir = Scratch(dir);
    let net = Network::candidate(now() - 60)?;
    let open = |name: &str| Chain::open(&dir.0.join(name), net.clone(), now());
    let mut source = open("source")?;
    let old = Wallet::generate();
    let new = Wallet::generate_with_suite(Suite::SlhDsaSha2_192s)?;
    let miner = Wallet::generate().address();
    let dest = Wallet::generate().address();
    confirm(&mut source, &old.address(), 0)?;
    ensure!(source.submit(old.pay(&net.id(), &new.address(), ATOMS / 2, 1, 1)?)?);
    confirm(&mut source, &miner, 1)?;
    ensure!(source.submit(old.pay(&net.id(), &dest, 11, 1, 2)?)?);
    let started = Instant::now();
    for nonce in 1..=25 {
        ensure!(source.submit(new.pay(&net.id(), &dest, 100, 1, nonce)?)?);
    }
    println!(
        "slh_signed=25 sign_verify_and_queue_ms={}",
        started.elapsed().as_millis()
    );
    ensure!(
        net.job(
            source.tip(),
            source.accounts(),
            &miner,
            source.pool(),
            now()
        )
        .is_err(),
        "oversize mixed block accepted"
    );
    let a = Arc::new(Mutex::new(source));
    let b = Arc::new(Mutex::new(open("replica")?));
    let local = "127.0.0.1:0".parse()?;
    let origin = peer::start(a.clone(), local, vec![], None)?;
    let replica = peer::start(b.clone(), local, vec![origin.local_addr()], None)?;
    wait_for(&b, 2, 26)?;
    {
        let mut node = b.lock().unwrap();
        ensure!(
            node.pool_ids() == a.lock().unwrap().pool_ids(),
            "relay order"
        );
        confirm(&mut node, &miner, 25)?;
        ensure!(node.accounts()[&new.address()].nonce == 24);
        ensure!(matches!(node.pool().as_slice(), [last] if last.nonce == 25));
    }
    wait_for(&a, 3, 1)?;
    confirm(&mut a.lock().unwrap(), &miner, 1)?;
    wait_for(&b, 4, 0)?;
    drop((origin, replica, a, b));
    let source = open("source")?;
    let copy = open("replica")?;
    ensure!(source.tip() == copy.tip() && source.accounts() == copy.accounts());
    let balances = copy.accounts();
    ensure!(copy.pending_count() == 0 && copy.tip().issued == 4 * ATOMS);
    ensure!(balances[&dest].balance == 2_511 && balances[&miner].balance == 3 * ATOMS + 27);
    ensure!(
        balances[&old.address()].nonce == 2 && balances[&old.address()].balance == ATOMS / 2 - 13
    );
    ensure!(
        balances[&new.address()].nonce == 25
            && balances[&new.address()].balance == ATOMS / 2 - 2_525
    );
    println!("mixed_block=true overflow_relay=true signed=27 replay=true");
    Ok(())
}
