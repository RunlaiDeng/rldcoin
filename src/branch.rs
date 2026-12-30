//! Read-only verification of a selected proof-of-work branch in transit.
//! This module requires no database, signing wallet or network service.
use crate::{
    payment::Accounts,
    pow::{Block, Network, Tip},
    valid_id,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{BufRead, Read};

/// JSON Lines envelope for same-network history, independent of the disk codec.
pub const FORMAT: &str = "rld-open-pow-branch-v1";
const MAX_HEADER_BYTES: usize = 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Header {
    pub format: String,
    pub network: String,
    pub height: u64,
    pub tip: String,
}

pub(crate) fn read_line<T: DeserializeOwned>(
    input: &mut impl BufRead,
    limit: usize,
    line: &mut Vec<u8>,
) -> Result<T> {
    line.clear();
    input.take(limit as u64 + 1).read_until(b'\n', line)?;
    ensure!(
        line.pop() == Some(b'\n'),
        "missing, oversized or truncated archive record"
    );
    Ok(serde_json::from_slice(line)?)
}

/// Replay a complete branch from genesis and return its tip and account state
/// only after verifying the final record and EOF. Supply an independently
/// obtained `expected_tip` and a local Unix time in seconds. Memory scales with
/// the account state and a bounded record buffer, not the number of blocks.
///
/// This validates one branch. It cannot establish freshness, select the best
/// chain among alternatives, or authorize movement of assets between networks.
pub fn verify(
    input: impl BufRead,
    net: &Network,
    expected_tip: &str,
    now: u64,
) -> Result<(Tip, Accounts)> {
    replay(input, net, expected_tip, now, |_, _| Ok(()))
}

// The storage adapter can stage individual blocks in temporary storage.
// Never publish a prefix: the suffix or expected tip may still fail validation.
pub(crate) fn replay(
    mut input: impl BufRead,
    net: &Network,
    expected_tip: &str,
    now: u64,
    mut stage: impl FnMut(&str, &Block) -> Result<()>,
) -> Result<(Tip, Accounts)> {
    ensure!(valid_id(expected_tip), "invalid expected tip");
    let mut line = Vec::new();
    let header: Header = read_line(&mut input, MAX_HEADER_BYTES, &mut line)?;
    ensure!(header.format == FORMAT, "unsupported archive format");
    let mut tip = net.genesis();
    ensure!(header.network == tip.id, "archive network mismatch");
    ensure!(
        header.tip == expected_tip,
        "archive tip does not match expected tip"
    );

    let max_bytes = net.max_block_bytes();
    let mut accounts = Accounts::new();
    for height in 1..=header.height {
        let block: Block = read_line(&mut input, max_bytes, &mut line)
            .with_context(|| format!("reading archive height {height}"))?;
        tip = net
            .verify(&tip, &mut accounts, &block, now)
            .with_context(|| format!("verifying archive height {height}"))?;
        stage(&tip.id, &block)?;
    }
    ensure!(input.fill_buf()?.is_empty(), "trailing archive data");
    ensure!(
        tip.id == expected_tip && tip.height == header.height,
        "incomplete archive branch"
    );
    Ok((tip, accounts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ATOMS;
    use std::io::BufReader;

    #[test]
    fn replay_without_storage_wallet_or_peers() -> Result<()> {
        let net = Network::dev("branch", 1)?;
        let miner = "ab".repeat(32);
        let block = net
            .mine(&net.genesis(), &Accounts::new(), &miner, vec![], 100, 1024)?
            .context("test mining")?;
        let id = block.id();
        let header = Header {
            format: FORMAT.into(),
            network: net.id(),
            height: 1,
            tip: id.clone(),
        };
        let data = format!(
            "{}\n{}\n",
            serde_json::to_string(&header)?,
            serde_json::to_string(&block)?
        );
        let input = BufReader::with_capacity(3, data.as_bytes());
        let (tip, accounts) = verify(input, &net, &id, 100)?;
        assert_eq!(tip.id, id);
        assert_eq!(tip.state_root, block.state_root);
        assert_eq!(tip.issued, ATOMS);
        assert_eq!(accounts[&miner].balance, ATOMS);
        let other = Network::dev("other", 1)?;
        assert!(verify(data.as_bytes(), &other, &id, 100).is_err());
        assert!(verify(data.as_bytes(), &net, &net.id(), 100).is_err());
        assert!(verify(data.as_bytes(), &net, &id, 1).is_err());
        let wrong = "cd".repeat(32);
        for invalid in [
            data.replace(&block.state_root, &wrong),
            data.replace(FORMAT, "unknown"),
            data.trim_end().to_string(),
            format!("{data}\n"),
        ] {
            assert!(verify(invalid.as_bytes(), &net, &id, 100).is_err());
        }
        // Matching the supplied header alone cannot validate a different tip.
        let fake = data.replace(&id, &wrong);
        assert!(verify(fake.as_bytes(), &net, &wrong, 100).is_err());
        Ok(())
    }

    #[test]
    fn record_limits_apply_before_deserialization() {
        let mut input = &b"12345\n"[..];
        let mut line = Vec::new();
        assert!(read_line::<u64>(&mut input, 4, &mut line).is_err());
        assert_eq!(input, b"\n");
        assert_eq!(
            read_line::<u64>(&mut &b"12345\n"[..], 5, &mut line).unwrap(),
            12345
        );
    }
}
