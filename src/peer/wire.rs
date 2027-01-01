//! Lossless relay encoding. Reconstructed payments and blocks still go through
//! normal chain admission, including signature, work and state verification.
use crate::{
    Suite,
    chain::compact,
    payment::Payment,
    pow::{Block, MAX_TX},
    valid_id,
};
use anyhow::{Context, Result, ensure};
use std::collections::HashSet;

const BLOCK_PAYMENTS: usize = 2 * MAX_TX;
const REFERENCE: usize = 1 + 32;

// Use the existing compact key dictionary and suite tags for a batch. Only
// the network and transactions may vary. This container is never a block.
fn envelope(network: &str, transactions: Vec<Payment>) -> Block {
    Block {
        network: network.to_owned(),
        parent: "00".repeat(32),
        height: 0,
        timestamp: 0,
        difficulty: 0,
        miner: "00".repeat(32),
        transactions,
        state_root: "00".repeat(32),
        nonce: 0,
    }
}

pub(super) fn encode_payments(network: &str, txs: &[Payment]) -> Result<Vec<u8>> {
    ensure!(
        valid_id(network) && txs.len() <= MAX_TX,
        "invalid relay batch"
    );
    if txs.is_empty() {
        return Ok(vec![0]);
    }
    compact::encode(&envelope(network, txs.to_vec()))
}

pub(super) fn decode_payments(network: &str, bytes: &[u8]) -> Result<Vec<Payment>> {
    ensure!(valid_id(network), "invalid relay network");
    if bytes == [0] {
        return Ok(vec![]);
    }
    let mut batch = compact::decode(bytes)?;
    let txs = std::mem::take(&mut batch.transactions);
    ensure!(
        (1..=MAX_TX).contains(&txs.len()) && batch == envelope(network, vec![]),
        "invalid relay batch"
    );
    Ok(txs)
}

// One dictionary per direction per page. Only a key introduced inline in a
// prior block of this page can be referenced, never a mempool-only key.
#[derive(Default)]
pub(super) struct PageKeys(Vec<Vec<u8>>);

const HAS_KEYS: u8 = 0x80;
const KEY_REF: usize = 4 + 2;

#[derive(Default)]
struct Plan {
    reused: Vec<(usize, usize)>,
    fresh: Vec<Vec<u8>>,
}

impl PageKeys {
    // Mirror only the field widths of RLDCP001/2. On receive, verify the
    // entire reference list against the slots of the decoded compact block.
    fn plan(&self, block: &Block, body: &[u8]) -> Result<Plan> {
        let mut offset = 8 + 4 * 32 + 4 * 8 + 1;
        let tagged = body.starts_with(b"RLDCP002");
        let mut seen = HashSet::new();
        let mut plan = Plan::default();
        for tx in &block.transactions {
            let (suite, _) = Suite::parse(&tx.public_key)?;
            offset += 1; // block-local dictionary index
            if seen.insert(tx.public_key.as_str()) {
                offset += usize::from(tagged);
                let end = offset + suite.key_size();
                if suite != Suite::SlhDsaSha2_192s {
                    let raw = body.get(offset..end).context("invalid compact key slot")?;
                    match self.0.iter().position(|key| key == raw) {
                        Some(index) => plan.reused.push((offset, index)),
                        None => plan.fresh.push(raw.to_vec()),
                    }
                }
                offset = end;
            }
            offset += 32 + 16 + 16 + 8 + suite.signature_size();
        }
        ensure!(offset == body.len(), "unknown compact layout");
        ensure!(
            self.0.len() + plan.fresh.len() <= super::CATCHUP_BLOCKS * BLOCK_PAYMENTS,
            "full page dictionary"
        );
        Ok(plan)
    }

    // Low seven bits: number of ordered (position, full payment ID) pairs.
    // High bit: a nonempty list of (compact offset, prior page-key index)
    // follows the payment references. All other compact bytes stay in order.
    pub(super) fn encode_block(&mut self, block: &Block, known: &HashSet<&str>) -> Result<Vec<u8>> {
        ensure!(
            block.transactions.len() <= BLOCK_PAYMENTS,
            "too many block payments"
        );
        let mut out = vec![0];
        let mut partial;
        let inline = if known.is_empty() || block.transactions.is_empty() {
            block
        } else {
            partial = block.clone();
            for (index, tx) in std::mem::take(&mut partial.transactions)
                .into_iter()
                .enumerate()
            {
                let id = tx.id();
                if known.contains(id.as_str()) {
                    tx.check_fields(&block.network)?;
                    out[0] += 1;
                    out.push(index as u8);
                    out.extend_from_slice(&hex::decode(id)?);
                } else {
                    partial.transactions.push(tx);
                }
            }
            &partial
        };
        let body = compact::encode(inline)?;
        let plan = self.plan(inline, &body)?;
        if !plan.reused.is_empty() {
            out[0] |= HAS_KEYS;
            out.push(plan.reused.len() as u8);
            for &(offset, index) in &plan.reused {
                out.extend_from_slice(&u32::try_from(offset)?.to_be_bytes());
                out.extend_from_slice(&u16::try_from(index)?.to_be_bytes());
            }
        }
        let mut cursor = 0;
        for (offset, index) in plan.reused {
            out.extend_from_slice(&body[cursor..offset]);
            cursor = offset + self.0[index].len();
        }
        out.extend_from_slice(&body[cursor..]);
        ensure!(out.len() <= compact::LIMIT, "oversized relay block");
        self.0.extend(plan.fresh);
        Ok(out)
    }

    fn decode_body(&self, bytes: &[u8], has_keys: bool) -> Result<(Block, Vec<Vec<u8>>)> {
        let mut full = Vec::new();
        let mut found = Vec::new();
        let body = if has_keys {
            let (&n, rest) = bytes.split_first().context("missing key count")?;
            let n = usize::from(n);
            ensure!((1..=BLOCK_PAYMENTS).contains(&n), "bad key count");
            let (keys, mut tail) = rest
                .split_at_checked(n * KEY_REF)
                .context("short key list")?;
            for entry in keys.as_chunks::<KEY_REF>().0 {
                let offset = u32::from_be_bytes(entry[..4].try_into()?) as usize;
                let index = usize::from(u16::from_be_bytes(entry[4..].try_into()?));
                let raw = self.0.get(index).context("unknown page key")?;
                let gap = offset.checked_sub(full.len()).context("overlapping keys")?;
                let (prefix, rest) = tail.split_at_checked(gap).context("invalid key offset")?;
                ensure!(
                    full.len() + raw.len() + tail.len() <= compact::LIMIT,
                    "oversized key expansion"
                );
                full.extend_from_slice(prefix);
                full.extend_from_slice(raw);
                tail = rest;
                found.push((offset, index));
            }
            full.extend_from_slice(tail);
            full.as_slice()
        } else {
            bytes
        };
        let block = compact::decode(body)?;
        let plan = self.plan(&block, body)?;
        ensure!(found == plan.reused, "noncanonical page keys");
        Ok((block, plan.fresh))
    }

    pub(super) fn decode_block(
        &mut self,
        bytes: &[u8],
        mut lookup: impl FnMut(&str) -> Option<Payment>,
    ) -> Result<Block> {
        ensure!(bytes.len() <= compact::LIMIT, "oversized relay block");
        let (&flags, rest) = bytes.split_first().context("missing relay block")?;
        let count = usize::from(flags & !HAS_KEYS);
        ensure!(count <= BLOCK_PAYMENTS, "too many references");
        let (refs, body) = rest
            .split_at_checked(count * REFERENCE)
            .context("truncated block references")?;
        let (mut block, fresh) = self.decode_body(body, flags & HAS_KEYS != 0)?;
        ensure!(
            block.transactions.len() + count <= BLOCK_PAYMENTS,
            "too many block payments"
        );
        let mut previous = None;
        let mut seen = HashSet::with_capacity(count);
        for entry in refs.as_chunks::<REFERENCE>().0 {
            let index = usize::from(entry[0]);
            ensure!(
                index <= block.transactions.len()
                    && previous.is_none_or(|last| index > last)
                    && seen.insert(&entry[1..]),
                "invalid block reference"
            );
            let id = hex::encode(&entry[1..]);
            let tx = lookup(&id).context("missing referenced payment")?;
            tx.check_fields(&block.network)?;
            ensure!(tx.id() == id, "wrong referenced payment");
            block.transactions.insert(index, tx);
            previous = Some(index);
        }
        self.0.extend(fresh);
        Ok(block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Structural codec fixtures only. No wallet is required to run the tests.
    fn sample(n: usize) -> Block {
        let mut block = envelope(&"ab".repeat(32), vec![]);
        block.height = 7;
        block.nonce = u64::MAX;
        block.difficulty = 16;
        block.miner = "de".repeat(32);
        for i in 1..=n {
            let suite = Suite::MlDsa65;
            let key = vec![1; suite.key_size()];
            block.transactions.push(Payment {
                network: block.network.clone(),
                sender: suite.address(&key),
                recipient: block.miner.clone(),
                amount: 123,
                fee: 1,
                nonce: i as u64,
                public_key: suite.encode(&key),
                signature: "00".repeat(suite.signature_size()),
            });
        }
        block
    }

    #[test]
    fn bounded_pending_batch_and_canonical_header() -> Result<()> {
        let block = sample(MAX_TX + 1);
        let network = &block.network;
        let txs = &block.transactions[..MAX_TX];
        assert_eq!(encode_payments(network, &[])?, [0]);
        assert!(decode_payments(network, &[0])?.is_empty());
        let bytes = encode_payments(network, txs)?;
        assert_eq!(decode_payments(network, &bytes)?, txs);
        assert!(bytes.len() < serde_json::to_vec(txs)?.len() / 2);
        assert!(decode_payments(&"cd".repeat(32), &bytes).is_err());
        assert!(decode_payments(network, &bytes[..bytes.len() - 1]).is_err());
        assert!(encode_payments(network, &block.transactions).is_err());
        for bad in [
            envelope(network, vec![]),
            envelope(network, block.transactions.clone()),
            sample(1),
        ] {
            assert!(decode_payments(network, &compact::encode(&bad)?).is_err());
        }
        Ok(())
    }

    #[test]
    fn ordered_reconstruction_at_empty_partial_and_full_overlap() -> Result<()> {
        for size in [0, 1, BLOCK_PAYMENTS] {
            let block = sample(size);
            let ids: Vec<_> = block.transactions.iter().map(Payment::id).collect();
            for step in [0, 1, 2, 3] {
                let known = ids
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| step != 0 && i.is_multiple_of(step))
                    .map(|(_, id)| id.as_str())
                    .collect();
                let bytes = PageKeys::default().encode_block(&block, &known)?;
                assert_eq!(usize::from(bytes[0]), known.len());
                if step == 1 {
                    assert_eq!(bytes.len(), 170 + size * REFERENCE);
                }
                let recovered = PageKeys::default().decode_block(&bytes, |id| {
                    assert!(known.contains(id));
                    ids.iter()
                        .position(|key| key == id)
                        .map(|i| block.transactions[i].clone())
                })?;
                assert_eq!(recovered, block);
                assert_eq!(recovered.id(), block.id());
            }
        }
        Ok(())
    }

    #[test]
    fn keys_are_canonical_prior_page_entries_only() -> Result<()> {
        let mut sender = PageKeys::default();
        let mut receiver = PageKeys::default();
        let mut block = sample(3);
        let tx = &mut block.transactions[1];
        let suite = Suite::MlDsa87;
        let raw = vec![2; suite.key_size()];
        tx.public_key = suite.encode(&raw);
        tx.sender = suite.address(&raw);
        tx.signature = "00".repeat(suite.signature_size());
        let first = sender.encode_block(&block, &HashSet::new())?;
        assert_eq!(first[0], 0);
        assert_eq!(receiver.decode_block(&first, |_| None)?, block);
        assert!(receiver.decode_block(&first, |_| None).is_err());
        block.height += 1;
        let next = sender.encode_block(&block, &HashSet::new())?;
        assert_eq!(&next[..2], &[HAS_KEYS, 2]);
        assert_eq!(
            first.len() + 1 + 2 * KEY_REF - next.len(),
            Suite::MlDsa65.key_size() + suite.key_size()
        );
        assert!(PageKeys::default().decode_block(&next, |_| None).is_err());
        for (at, value) in [(1, 0), (1, 65), (2, 255), (7, 2), (11, 0)] {
            let mut bad = next.clone();
            bad[at] = value;
            assert!(receiver.decode_block(&bad, |_| None).is_err());
        }
        let mut large = next.clone();
        large.resize(compact::LIMIT, 0);
        assert!(receiver.decode_block(&large, |_| None).is_err());
        assert_eq!(receiver.decode_block(&next, |_| None)?, block);
        let hit = &block.transactions[1];
        let id = hit.id();
        let mixed = sender.encode_block(&block, &HashSet::from([id.as_str()]))?;
        assert_eq!(mixed[0], HAS_KEYS | 1);
        assert_eq!(receiver.decode_block(&mixed, |_| Some(hit.clone()))?, block);
        Ok(())
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn mixed_signatures_still_verify_after_reconstruction() -> Result<()> {
        use crate::{pow::Network, wallet::Wallet};
        let net = Network::candidate(1_900_000_000)?;
        let mut block = envelope(&net.id(), vec![]);
        let a = Wallet::generate();
        let b = Wallet::generate_with_suite(Suite::SlhDsaSha2_192s)?;
        block.transactions = vec![
            a.pay(&block.network, &b.address(), 99, 1, 1)?,
            b.pay(&block.network, &a.address(), 25, 1, 1)?,
        ];
        let batch = encode_payments(&block.network, &block.transactions)?;
        let cached = decode_payments(&block.network, &batch)?;
        assert_eq!(cached, block.transactions);
        for tx in cached {
            let id = tx.id();
            let bytes = PageKeys::default().encode_block(&block, &HashSet::from([id.as_str()]))?;
            let recovered =
                PageKeys::default().decode_block(&bytes, |key| (key == id).then(|| tx.clone()))?;
            assert_eq!(recovered, block);
            for payment in &recovered.transactions {
                net.verify_payment_at(payment, Network::ROTATION_HEIGHT)?;
            }
        }
        Ok(())
    }

    #[test]
    fn bad_references_fail_closed() -> Result<()> {
        let block = sample(3);
        let txs = &block.transactions;
        let (a, b) = (txs[0].id(), txs[1].id());
        let bytes =
            PageKeys::default().encode_block(&block, &HashSet::from([a.as_str(), b.as_str()]))?;
        let lookup = |id: &str| txs.iter().find(|tx| tx.id() == id).cloned();
        for len in [0, 1, REFERENCE, bytes.len() - 1] {
            assert!(
                PageKeys::default()
                    .decode_block(&bytes[..len], lookup)
                    .is_err()
            );
        }
        assert!(PageKeys::default().decode_block(&bytes, |_| None).is_err());
        assert!(
            PageKeys::default()
                .decode_block(&bytes, |_| Some(txs[2].clone()))
                .is_err()
        );
        let mut wrong = txs[0].clone();
        wrong.signature.replace_range(..2, "ff");
        assert!(
            PageKeys::default()
                .decode_block(&bytes, |_| Some(wrong.clone()))
                .is_err()
        );
        for (at, value) in [(0, 65), (1, 3), (1 + REFERENCE, 0)] {
            let mut bad = bytes.clone();
            bad[at] = value;
            assert!(PageKeys::default().decode_block(&bad, lookup).is_err());
        }
        let mut duplicate = bytes;
        duplicate.copy_within(2..2 + 32, 2 + REFERENCE);
        assert!(
            PageKeys::default()
                .decode_block(&duplicate, lookup)
                .is_err()
        );
        Ok(())
    }
}
