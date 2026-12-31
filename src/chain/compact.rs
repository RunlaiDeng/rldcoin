//! Canonical local block encoding. The version fixes the widths and key scheme.
//! No shared dictionary between rows, so forks and pruning are independent.
//! Consensus verification (including every signature) remains in Network::verify.
use crate::{Suite, payment::Payment, pow::Block};
use anyhow::{Context, Result, ensure};
use std::collections::{HashMap, HashSet};

const MAGIC: &[u8; 8] = b"RLDCP001";
const TAGGED: &[u8; 8] = b"RLDCP002";
const KEY: usize = Suite::MlDsa65.key_size();
const SIG: usize = Suite::MlDsa65.signature_size();
const COUNT: usize = 64;
const HEADER: usize = 8 + 4 * 32 + 4 * 8 + 1;
const PAYMENT: usize = 1 + 32 + 16 + 16 + 8 + SIG;
// The full canonical JSON block is at most 800 KiB. Raw compact bytes
// (including the larger SLH signatures) must also fit the ECC payload limit.
pub(crate) const LIMIT: usize = 2 * crate::pow::MAX_BLOCK_BYTES;

fn field<const N: usize>(text: &str) -> Result<[u8; N]> {
    ensure!(
        text.len() == N * 2 && !text.bytes().any(|c| c.is_ascii_uppercase()),
        "noncanonical compact field"
    );
    let mut bytes = [0; N];
    hex::decode_to_slice(text, &mut bytes)?;
    Ok(bytes)
}

pub(crate) fn encode(block: &Block) -> Result<Vec<u8>> {
    let count = block.transactions.len();
    ensure!(count <= COUNT, "too many compact payments");
    let mut out = Vec::with_capacity(HEADER + count * PAYMENT + KEY * usize::from(count != 0));
    let tagged = block
        .transactions
        .iter()
        .any(|t| t.public_key.len() != KEY * 2);
    out.extend_from_slice(if tagged { TAGGED } else { MAGIC });
    out.extend_from_slice(&field::<32>(&block.network)?);
    out.extend_from_slice(&field::<32>(&block.parent)?);
    out.extend_from_slice(&block.height.to_be_bytes());
    out.extend_from_slice(&block.timestamp.to_be_bytes());
    out.extend_from_slice(&block.difficulty.to_be_bytes());
    out.extend_from_slice(&field::<32>(&block.miner)?);
    out.extend_from_slice(&field::<32>(&block.state_root)?);
    out.extend_from_slice(&block.nonce.to_be_bytes());
    out.push(count as u8);

    // Index equal to the current dictionary length introduces a new key inline.
    let mut keys = HashMap::<&str, (u8, &str)>::new();
    for tx in &block.transactions {
        tx.check_fields(&block.network)?;
        let (suite, raw) = Suite::parse(&tx.public_key)?;
        if let Some(&(index, sender)) = keys.get(tx.public_key.as_str()) {
            ensure!(sender == tx.sender, "compact sender mismatch");
            out.push(index);
        } else {
            let index = keys.len() as u8;
            keys.insert(&tx.public_key, (index, &tx.sender));
            out.push(index);
            if tagged {
                out.push(match suite {
                    Suite::MlDsa65 => 1,
                    Suite::MlDsa87 => 2,
                    Suite::SlhDsaSha2_192s => 3,
                });
            }
            let key = append_hex(&mut out, raw, suite.key_size())?;
            ensure!(suite.address(key) == tx.sender, "compact sender mismatch");
        }
        out.extend_from_slice(&field::<32>(&tx.recipient)?);
        out.extend_from_slice(&tx.amount.to_be_bytes());
        out.extend_from_slice(&tx.fee.to_be_bytes());
        out.extend_from_slice(&tx.nonce.to_be_bytes());
        append_hex(&mut out, &tx.signature, suite.signature_size())?;
    }
    ensure!(out.len() <= LIMIT, "oversized compact block");
    Ok(out)
}

fn append_hex<'a>(out: &'a mut Vec<u8>, text: &str, size: usize) -> Result<&'a [u8]> {
    ensure!(
        text.len() == 2 * size && !text.bytes().any(|c| c.is_ascii_uppercase()),
        "noncanonical compact field"
    );
    let start = out.len();
    out.resize(start + size, 0);
    hex::decode_to_slice(text, &mut out[start..])?;
    Ok(&out[start..])
}

fn read_bytes<'a>(input: &mut &'a [u8], size: usize) -> Result<&'a [u8]> {
    let (value, rest) = input
        .split_at_checked(size)
        .context("short compact field")?;
    *input = rest;
    Ok(value)
}

fn take<'a, const N: usize>(input: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    let (value, rest) = input.split_first_chunk().context("short compact block")?;
    *input = rest;
    Ok(value)
}

pub(crate) fn decode(mut bytes: &[u8]) -> Result<Block> {
    ensure!(
        (HEADER..=LIMIT).contains(&bytes.len()),
        "compact block length"
    );
    let format = take::<8>(&mut bytes)?;
    let tagged = format == TAGGED;
    ensure!(tagged || format == MAGIC, "unknown compact format");
    let mut saw_new = false;
    let mut block = Block {
        network: hex::encode(take::<32>(&mut bytes)?),
        parent: hex::encode(take::<32>(&mut bytes)?),
        height: u64::from_be_bytes(*take(&mut bytes)?),
        timestamp: u64::from_be_bytes(*take(&mut bytes)?),
        difficulty: u64::from_be_bytes(*take(&mut bytes)?),
        miner: hex::encode(take::<32>(&mut bytes)?),
        state_root: hex::encode(take::<32>(&mut bytes)?),
        nonce: u64::from_be_bytes(*take(&mut bytes)?),
        transactions: Vec::new(),
    };
    let count = usize::from(take::<1>(&mut bytes)?[0]);
    ensure!(count <= COUNT, "too many compact payments");
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..count {
        let index = usize::from(take::<1>(&mut bytes)?[0]);
        if index == keys.len() {
            let suite = if tagged {
                match take::<1>(&mut bytes)?[0] {
                    1 => Suite::MlDsa65,
                    2 => {
                        saw_new = true;
                        Suite::MlDsa87
                    }
                    3 => {
                        saw_new = true;
                        Suite::SlhDsaSha2_192s
                    }
                    _ => anyhow::bail!("unknown compact suite"),
                }
            } else {
                Suite::MlDsa65
            };
            let raw = read_bytes(&mut bytes, suite.key_size())?;
            ensure!(seen.insert(raw), "duplicate compact dictionary key");
            keys.push((suite.encode(raw), suite.address(raw), suite));
        }
        let (public_key, sender, suite) = keys.get(index).context("unknown compact key")?;
        let tx = Payment {
            network: block.network.clone(),
            sender: sender.clone(),
            recipient: hex::encode(take::<32>(&mut bytes)?),
            amount: u128::from_be_bytes(*take(&mut bytes)?),
            fee: u128::from_be_bytes(*take(&mut bytes)?),
            nonce: u64::from_be_bytes(*take(&mut bytes)?),
            public_key: public_key.clone(),
            signature: hex::encode(read_bytes(&mut bytes, suite.signature_size())?),
        };
        tx.check_fields(&block.network)?;
        block.transactions.push(tx);
    }
    ensure!(tagged == saw_new, "noncanonical compact version");
    ensure!(bytes.is_empty(), "trailing compact block bytes");
    Ok(block)
}

#[cfg(all(test, feature = "wallet"))]
mod tests {
    use super::*;
    use crate::{CAP, wallet::Wallet};
    use sha2::{Digest, Sha256};

    fn sample() -> Block {
        Block {
            network: "ab".repeat(32),
            parent: "00".repeat(32),
            height: u64::MAX,
            timestamp: 7,
            difficulty: 64,
            miner: "ef".repeat(32),
            state_root: "01".repeat(32),
            nonce: u64::MAX,
            transactions: vec![],
        }
    }

    #[test]
    fn round_trip_original_signatures_and_reused_keys() -> Result<()> {
        let mut block = sample();
        let empty = encode(&block)?;
        assert_eq!(empty.len(), 169);
        // Independent big-endian vector to catch field order or width drift.
        assert_eq!(
            hex::encode(Sha256::digest(&empty)),
            "b0f5e9d726432ccd452515a67b7e822f0c55dd93a402f7fa254a4189ad2e8639"
        );
        assert_eq!(decode(&empty)?, block);
        let a = Wallet::generate();
        let b = Wallet::generate();
        block.transactions = vec![
            a.pay(&block.network, &b.address(), 5, 1, 1)?,
            b.pay(&block.network, &a.address(), CAP - 1, 1, u64::MAX)?,
            a.pay(&block.network, &b.address(), 8, 2, 2)?,
        ];
        let packed = encode(&block)?;
        assert_eq!(packed.len(), HEADER + 2 * KEY + 3 * PAYMENT);
        let recovered = decode(&packed)?;
        assert_eq!(recovered, block);
        assert_eq!(recovered.id(), block.id());
        assert_eq!(encode(&recovered)?, packed);
        for tx in &recovered.transactions {
            tx.verify(&block.network)?;
        }
        block.transactions[2].sender = block.miner.clone();
        assert!(encode(&block).is_err());
        Ok(())
    }

    #[test]
    fn mixed_archive_handles_reuse_and_rejects_unknown_or_redundant_tags() -> Result<()> {
        let net = crate::pow::Network::rotation();
        let mut block = sample();
        block.network = net.id();
        let old = Wallet::generate();
        let new = Wallet::generate_with_suite(Suite::MlDsa87)?;
        let tx = new.pay(&net.id(), &old.address(), 5, 1, 1)?;
        assert!(net.verify_payment_at(&tx, 2).is_err());
        net.verify_payment_at(&tx, 3)?;
        let legacy = old.pay(&net.id(), &new.address(), 4, 1, 1)?;
        block.transactions = vec![
            tx,
            legacy.clone(),
            new.pay(&net.id(), &old.address(), 5, 1, 2)?,
        ];
        let packed = encode(&block)?;
        assert_eq!(&packed[..8], TAGGED);
        assert_eq!(decode(&packed)?, block);
        for i in [0, 1, 3, 255] {
            let mut bad = packed.clone();
            bad[HEADER + 1] = i;
            assert!(decode(&bad).is_err());
        }
        block.transactions = vec![legacy];
        let mut redundant = encode(&block)?;
        redundant[..8].copy_from_slice(TAGGED);
        redundant.insert(HEADER + 1, 1);
        assert!(decode(&redundant).is_err());
        Ok(())
    }

    #[test]
    fn reject_noncanonical_dictionary_and_malformed_records() -> Result<()> {
        let mut block = sample();
        let tx = Wallet::generate().pay(&block.network, &block.miner, 1, 1, 1)?;
        block.transactions = vec![tx; COUNT];
        let packed = encode(&block)?;
        assert_eq!(decode(&packed)?, block);
        for end in [0, HEADER - 1, HEADER, HEADER + KEY, packed.len() - 1] {
            assert!(decode(&packed[..end]).is_err());
        }
        let mut bad = packed.clone();
        bad[HEADER] = 1;
        assert!(decode(&bad).is_err());
        let second = HEADER + PAYMENT + KEY;
        let mut bad = packed.clone();
        bad[second] = 1;
        bad.splice(
            second + 1..second + 1,
            packed[HEADER + 1..][..KEY].iter().copied(),
        );
        assert!(decode(&bad).is_err());
        let mut bad = packed;
        bad.push(0);
        assert!(decode(&bad).is_err());
        bad[HEADER - 1] = 65;
        assert!(decode(&bad).is_err());
        assert!(decode(&vec![0; LIMIT + 1]).is_err());
        let mut unknown = encode(&sample())?;
        unknown[7] = b'2';
        assert!(decode(&unknown).is_err());
        block.transactions.push(block.transactions[0].clone());
        assert!(encode(&block).is_err());
        Ok(())
    }
}
