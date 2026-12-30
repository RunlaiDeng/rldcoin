//! Full testnet work and real ML-DSA authorizations in temporary local storage.
//! A capacity check, not a public TPS measurement.
use anyhow::{Context, Result, ensure};
use rld::{ATOMS, archive, chain::Chain, now, pow::Network, wallet::Wallet};
use std::fs;

fn main() -> Result<()> {
    let net = Network::testnet();
    let dir = std::env::temp_dir().join(format!("rld-load-{:032x}", rand::random::<u128>()));
    fs::create_dir(&dir)?;
    let mut chain = Chain::open_fast(&dir.join("source"), net.clone(), now())?;
    let payer = Wallet::generate();
    let miner = Wallet::generate().address();
    let address = payer.address();
    let recipient = Wallet::generate().address();
    let mut receipts = 0;
    for height in 1..=3 {
        if height == 2 {
            for nonce in 1..=65 {
                ensure!(
                    chain.submit(payer.pay(&net.id(), &recipient, 100, 1, nonce)?)?,
                    "payment refused"
                );
            }
            ensure!(
                net.job(chain.tip(), chain.accounts(), &miner, chain.pool(), now())
                    .is_err(),
                "oversize template"
            );
        }
        let block = net
            .mine(
                chain.tip(),
                chain.accounts(),
                if height == 1 { &address } else { &miner },
                chain.block_payments(),
                now(),
                2048,
            )?
            .context("work budget")?;
        let count = block.transactions.len();
        ensure!(count == [0, 64, 1][height - 1], "wrong inclusion count");
        let bytes = serde_json::to_vec(&block)?.len();
        ensure!(bytes <= net.max_block_bytes(), "oversize block");
        ensure!(chain.insert(block, now())?, "insertion");
        receipts += count;
        println!("height={height} signed={count} block_bytes={bytes}");
    }
    ensure!(receipts == 65 && chain.pool().is_empty(), "payment count");
    ensure!(
        chain.accounts()[&address].nonce == 65
            && chain.accounts()[&recipient].balance == 6500
            && chain.accounts()[&miner].balance == 2 * ATOMS + 65
            && chain.tip().issued == 3 * ATOMS,
        "ledger mismatch"
    );
    let path = dir.join("history.jsonl");
    archive::export(&chain, &path)?;
    let mut other = Chain::open_fast(&dir.join("receiver"), net, now())?;
    archive::import(&mut other, &path, &chain.tip().id, now())?;
    ensure!(
        other.tip() == chain.tip() && other.accounts() == chain.accounts(),
        "offline replay mismatch"
    );
    println!(
        "network={} receipts={receipts} offline_replay=true",
        chain.net().id()
    );
    drop(chain);
    drop(other);
    fs::remove_dir_all(dir)?;
    Ok(())
}
