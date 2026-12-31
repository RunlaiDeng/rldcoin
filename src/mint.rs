//! V1 issuance and accounting. A block supplies transfers and a payout address.
//! The node derives the subsidy, fees and post-state from its own parent state.
use crate::payment::{Accounts, Payment, credit};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

/// Atomic units in one RLD.
pub const ATOMS: u128 = 1_000_000_000_000_000_000_000_000;
/// Lifetime issuance limit in atomic units.
pub const CAP: u128 = 4_096_000_000 * ATOMS;

pub(crate) fn valid_start(start: u64) -> bool {
    start > 0 && start.checked_add((CAP / ATOMS - 1) as u64).is_some()
}

/// One slot opens per second including the start second. Each block may
/// consume at most one. An unused slot remains available to a later block.
pub(crate) fn subsidy(start: u64, issued: u128, timestamp: u64) -> u128 {
    if timestamp < start || issued >= CAP {
        return 0;
    }
    let released = (u128::from(timestamp - start) + 1).min(CAP / ATOMS) * ATOMS;
    if issued < released { ATOMS } else { 0 }
}

pub(crate) struct Transition {
    pub accounts: Accounts,
    pub issued: u128,
    pub state_root: String,
}

/// Build an isolated candidate shared by the miner and the verifier. Only
/// touched account pages are copied. A rejected candidate is never published.
pub(crate) fn transition(
    net: &crate::pow::Network,
    timestamp: u64,
    parent_issued: u128,
    parent: &Accounts,
    network: &str,
    miner: &str,
    transfers: &[Payment],
) -> Result<Transition> {
    let mut accounts = parent.clone();
    let mut fees = 0u128;
    for tx in transfers {
        tx.apply(network, &mut accounts)?;
        fees = fees.checked_add(tx.fee).context("fee overflow")?;
    }
    // Fees transfer existing units. Only the subsidy increases supply.
    let reward = net.subsidy(parent_issued, timestamp);
    let issued = parent_issued
        .checked_add(reward)
        .context("supply overflow")?;
    let payout = reward.checked_add(fees).context("payout overflow")?;
    credit(&mut accounts, miner, payout)?;
    let state_root = net.state_root(&accounts, issued)?;
    Ok(Transition {
        accounts,
        issued,
        state_root,
    })
}

pub(crate) fn add_text(hash: &mut Sha256, text: &str) {
    hash.update((text.len() as u64).to_be_bytes());
    hash.update(text.as_bytes());
}

/// Recompute the V1 state commitment and check supply in one ordered pass.
pub(crate) fn state_root(network: &str, accounts: &Accounts, issued: u128) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(b"RLD-OPEN-STATE-1");
    add_text(&mut hash, network);
    hash.update(issued.to_be_bytes());
    hash.update((accounts.len() as u64).to_be_bytes());
    let mut sum = 0u128;
    for (address, account) in accounts.iter() {
        add_text(&mut hash, address);
        hash.update(account.balance.to_be_bytes());
        hash.update(account.nonce.to_be_bytes());
        sum = sum
            .checked_add(account.balance)
            .context("balance total overflow")?;
    }
    ensure!(sum == issued && sum <= CAP, "supply conservation");
    Ok(hex::encode(hash.finalize()))
}

#[cfg(all(test, feature = "wallet"))]
#[test]
fn full_fee_load_across_last_subsidy_and_empty_block() -> Result<()> {
    use crate::{payment::Account, pow::Network, wallet::Wallet};

    // Synthetic prefix, never loaded as genesis. Check actual account transitions
    // at full testnet payment count, including fees on the last subsidised block.
    let net = Network::testnet();
    let network = net.id();
    let time = net.start() + (CAP / ATOMS) as u64 - 1;
    let sender = Wallet::generate();
    let miner = "ab".repeat(32);
    let recipient = "cd".repeat(32);
    let fee = ATOMS / 1_000;
    let n = net.max_transactions() as u64;
    let mut issued = CAP - ATOMS;
    let mut state = Accounts::from([(
        sender.address(),
        Account {
            balance: issued,
            nonce: 0,
        },
    )]);
    let mut paid = 0;
    for (offset, count, subsidy) in [(0, n, ATOMS), (1, n, 0), (2, 0, 0)] {
        let transfers = (1..=count)
            .map(|i| sender.pay(&network, &recipient, 1, fee, offset * n + i))
            .collect::<Result<Vec<_>>>()?;
        let next = transition(
            &net,
            time + offset,
            issued,
            &state,
            &network,
            &miner,
            &transfers,
        )?;
        issued = next.issued;
        state = next.accounts;
        paid += subsidy + u128::from(count) * fee;
        assert_eq!(issued, CAP);
        assert_eq!(state[&miner].balance, paid);
        assert_eq!(state.values().map(|a| a.balance).sum::<u128>(), CAP);
    }
    assert_eq!(state[&recipient].balance, 2 * u128::from(n));
    Ok(())
}
