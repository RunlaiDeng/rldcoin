//! Generate one fully signed, mined candidate branch for the relay and storage trials.
//! Usage: relay_history OUTPUT.jsonl PAID_BLOCKS PAYMENTS_PER_BLOCK SLH_PER_BLOCK
//! This writes public blocks only. All signing keys are ephemeral.

#[cfg(not(feature = "wallet"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("relay_history requires the wallet feature")
}

#[cfg(feature = "wallet")]
fn main() -> anyhow::Result<()> {
    use anyhow::{Context, Result, ensure};
    use rld::{ATOMS, Suite, branch, now, payment::Accounts, pow::Network, wallet::Wallet};
    use std::{
        fs::File,
        io::{BufWriter, Write},
    };

    let args: Vec<_> = std::env::args().collect();
    ensure!(
        args.len() == 5,
        "usage: relay_history OUTPUT.jsonl PAID_BLOCKS PAYMENTS_PER_BLOCK SLH_PER_BLOCK"
    );
    let rounds: u64 = args[2].parse()?;
    let count: usize = args[3].parse()?;
    let slh: usize = args[4].parse()?;
    ensure!(
        (1..=1024).contains(&rounds) && (1..=64).contains(&count) && slh <= count,
        "require 1..1024 rounds, 1..64 payments, SLH <= payments"
    );
    let net = Network::candidate(now() - (rounds + 3) * 10)?;
    let miner = Wallet::generate();
    let mut owners = Vec::new();
    for i in 0..count {
        owners.push(if i < slh {
            Wallet::generate_with_suite(Suite::SlhDsaSha2_192s)?
        } else {
            Wallet::generate()
        });
    }
    let mut tip = net.genesis();
    let mut accounts = Accounts::new();
    let mut history = Vec::new();
    for height in 1..=rounds + 2 {
        let batch = match height {
            1 => Vec::new(),
            2 => owners
                .iter()
                .enumerate()
                .map(|(i, owner)| {
                    miner.pay(&net.id(), &owner.address(), ATOMS / 100, 17, i as u64 + 1)
                })
                .collect::<Result<_>>()?,
            _ => owners
                .iter()
                .enumerate()
                .map(|(i, owner)| {
                    owner.pay(&net.id(), &format!("{:064x}", i + 1), 1000, 17, height - 2)
                })
                .collect::<Result<_>>()?,
        };
        let block = net
            .mine(
                &tip,
                &accounts,
                &miner.address(),
                batch,
                net.start() + height * 10,
                512,
            )?
            .context("work budget exhausted")?;
        tip = net.verify(&tip, &mut accounts, &block, now())?;
        history.push(block);
    }
    let header = serde_json::json!({
        "format": branch::FORMAT,
        "network": net.id(),
        "height": tip.height,
        "tip": tip.id,
    });
    let mut out = BufWriter::new(File::create_new(&args[1])?);
    writeln!(out, "{header}")?;
    for block in history {
        serde_json::to_writer(&mut out, &block)?;
        writeln!(out)?;
    }
    out.flush()?;
    println!("{header}");
    Ok(())
}
