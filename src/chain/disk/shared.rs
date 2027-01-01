//! Local storage only. Remove eligible public keys from an encoded compact
//! block, never from portable backups. Bodies and keys share one redb snapshot.
//! References identify the key itself, never another block or a best-chain row.
use super::*;
use crate::Suite;

pub(super) const KEYS: TableDefinition<(u64, &[u8]), &[u8]> =
    TableDefinition::new("segment-keys-v1");
pub(super) const MAGIC: &[u8; 8] = b"RLDREF01";
const NETWORK: &str = "network-ref-1";
const HEIGHTS: u64 = 1024;
const REF_BYTES: usize = 4 + 32;

pub(super) fn check_network(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
    expected: &str,
) -> Result<()> {
    let network = match (meta.get("network")?, meta.get(NETWORK)?) {
        (Some(value), None) | (None, Some(value)) => value,
        _ => anyhow::bail!("missing or ambiguous archive network"),
    };
    ensure!(
        network.value() == expected.as_bytes(),
        "wrong ledger network"
    );
    Ok(())
}

fn segment(height: u64) -> Result<u64> {
    Ok(height.checked_sub(1).context("genesis has no body")? / HEIGHTS)
}

pub(super) fn prune(tx: &redb::WriteTransaction, previous: u64, end: u64) -> Result<()> {
    // Retain partial segments, including keys introduced by a pruned fork.
    if end / HEIGHTS > previous / HEIGHTS {
        tx.open_table(KEYS)?
            .retain_in(..(end / HEIGHTS, &[] as &[u8]), |_, _| false)?;
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
struct Slot {
    offset: usize,
    address: [u8; 32],
    len: usize,
}

// Mirror just the field widths of RLDCP001/2. The original codec remains the
// only block decoder. Check the exact positions again after reconstruction.
fn slots(block: &Block) -> Result<Vec<Slot>> {
    let mut offset = 8 + 4 * 32 + 4 * 8 + 1; // compact header
    let tagged = block
        .transactions
        .iter()
        .any(|t| t.public_key.len() != Suite::MlDsa65.key_size() * 2);
    let mut seen = BTreeSet::new();
    let mut refs = Vec::new();
    for tx in &block.transactions {
        let (suite, _) = Suite::parse(&tx.public_key)?;
        offset += 1; // block-local key index
        if seen.insert(tx.public_key.as_str()) {
            offset += usize::from(tagged);
            // Keep the first spend inline to avoid a second database row for
            // one-time senders. Small hash-based keys are always inline.
            if tx.nonce > 1 && suite != Suite::SlhDsaSha2_192s {
                let mut address = [0; 32];
                hex::decode_to_slice(&tx.sender, &mut address)?;
                refs.push(Slot {
                    offset,
                    address,
                    len: suite.key_size(),
                });
            }
            offset += suite.key_size();
        }
        offset += 32 + 16 + 16 + 8 + suite.signature_size();
    }
    Ok(refs)
}

pub(super) fn eligible(block: &Block) -> Result<bool> {
    Ok(!slots(block)?.is_empty())
}

pub(super) fn store(tx: &redb::WriteTransaction, block: &Block, check: bool) -> Result<Vec<u8>> {
    let original = compact::encode(block)?;
    let refs = slots(block)?;
    if refs.is_empty() {
        if check {
            ensure!(
                compact::decode(&original)? == *block,
                "lossy archive conversion"
            );
        }
        return ecc::protect(&original);
    }
    let mut keys = tx.open_table(KEYS)?;
    if keys.is_empty()? {
        // Old binaries check only the tip on fast restart. Move the mandatory
        // metadata key in the first referencing commit, even on a losing fork.
        let mut meta = tx.open_table(META)?;
        let original = meta.remove("network")?.map(|id| id.value().to_vec());
        if let Some(network) = original {
            ensure!(
                meta.insert(NETWORK, network.as_slice())?.is_none(),
                "duplicate archive network"
            );
        }
    }
    let segment = segment(block.height)?;
    let mut payload = Vec::with_capacity(original.len());
    payload.extend_from_slice(MAGIC);
    payload.push(u8::try_from(refs.len())?);
    for slot in &refs {
        payload.extend_from_slice(&u32::try_from(slot.offset)?.to_be_bytes());
        payload.extend_from_slice(&slot.address);
    }
    let mut cursor = 0;
    for slot in refs {
        let end = slot.offset + slot.len;
        let raw = original
            .get(slot.offset..end)
            .context("invalid compact key offset")?;
        let key = (segment, slot.address.as_slice());
        let write = match keys.get(key)? {
            None => true,
            Some(row) => {
                let (stored, repaired) = read_key(row.value())?;
                ensure!(stored == raw, "conflicting archive public key");
                repaired
            }
        };
        if write {
            ensure!(
                key_suite(raw)?.address(raw) == hex::encode(slot.address),
                "wrong compact key offset"
            );
            keys.insert(key, ecc::protect(raw)?.as_slice())?;
        }
        payload.extend_from_slice(&original[cursor..slot.offset]);
        cursor = end;
    }
    payload.extend_from_slice(&original[cursor..]);
    if check {
        ensure!(
            expand(&payload, block.height, &keys)?.0 == *block,
            "lossy archive conversion"
        );
    }
    ecc::protect(&payload)
}

fn key_suite(raw: &[u8]) -> Result<Suite> {
    [Suite::MlDsa65, Suite::MlDsa87]
        .into_iter()
        .find(|suite| suite.key_size() == raw.len())
        .context("bad archive public key length")
}

fn read_key(frame: &[u8]) -> Result<(Vec<u8>, bool)> {
    ensure!(frame.len() <= 4096, "oversized archive key frame");
    let (key, repaired) = ecc::recover(frame)?;
    key_suite(&key)?;
    Ok((key, repaired))
}

pub(super) fn expand(
    payload: &[u8],
    height: u64,
    keys: &impl ReadableTable<(u64, &'static [u8]), &'static [u8]>,
) -> Result<(Block, bool)> {
    let segment = segment(height)?;
    let count = usize::from(*payload.get(8).context("missing key count")?);
    ensure!((1..=64).contains(&count), "invalid archive key count");
    let (refs, mut rest) = payload[9..]
        .split_at_checked(count * REF_BYTES)
        .context("short archive key list")?;
    let mut full = Vec::with_capacity(payload.len());
    let mut found = Vec::with_capacity(count);
    let mut corrected = false;
    for entry in refs.as_chunks::<REF_BYTES>().0 {
        let offset = u32::from_be_bytes(entry[..4].try_into()?) as usize;
        let address: [u8; 32] = entry[4..].try_into()?;
        let gap = offset
            .checked_sub(full.len())
            .context("overlapping archive keys")?;
        let (prefix, tail) = rest.split_at_checked(gap).context("bad archive offset")?;
        full.extend_from_slice(prefix);
        rest = tail;
        let row = keys
            .get((segment, address.as_slice()))?
            .context("missing archive public key")?;
        let (key, repaired) = read_key(row.value())?;
        ensure!(
            full.len() + key.len() + rest.len() <= compact::LIMIT,
            "oversized expanded body"
        );
        full.extend_from_slice(&key);
        found.push(Slot {
            offset,
            address,
            len: key.len(),
        });
        corrected |= repaired;
    }
    full.extend_from_slice(rest);
    let block = compact::decode(&full)?;
    // compact::decode derives each sender from the restored public key.
    ensure!(slots(&block)? == found, "archive key reference mismatch");
    Ok((block, corrected))
}

#[cfg(all(test, feature = "wallet"))]
#[test]
fn tagged_key_boundaries_and_invalid_references() -> Result<()> {
    use crate::wallet::Wallet;
    use redb::backends::InMemoryBackend;
    let db = builder().create_with_backend(InMemoryBackend::new())?;
    let write = db.begin_write()?;
    let first = Wallet::generate();
    let second = Wallet::generate_with_suite(Suite::MlDsa87)?;
    let net = Network::rotation().id();
    write.open_table(META)?.insert("network", net.as_bytes())?;
    let mut block = Block {
        network: net.clone(),
        height: HEIGHTS,
        timestamp: 5,
        difficulty: 1,
        nonce: 0,
        parent: "00".repeat(32),
        miner: first.address(),
        state_root: "01".repeat(32),
        transactions: vec![
            first.pay(&net, &second.address(), 2, 1, 2)?,
            first.pay(&net, &second.address(), 3, 1, 3)?,
            second.pay(&net, &first.address(), 4, 1, 2)?,
        ],
    };
    let (left, _) = ecc::recover(&store(&write, &block, true)?)?;
    block.height += 1;
    let (right, _) = ecc::recover(&store(&write, &block, false)?)?;
    prune(&write, 0, HEIGHTS - 1)?;
    assert_eq!(write.open_table(KEYS)?.len()?, 4);
    prune(&write, HEIGHTS - 1, HEIGHTS)?;
    let mut keys = write.open_table(KEYS)?;
    assert_eq!(keys.len()?, 2);
    assert!(expand(&left, HEIGHTS, &keys).is_err());
    assert_eq!(expand(&right, block.height, &keys)?.0, block);
    for cut in [8, 9, 9 + REF_BYTES, right.len() - 1] {
        assert!(expand(&right[..cut], block.height, &keys).is_err());
    }
    for (i, value) in [(8, 0), (8, 65), (9, 255), (9 + REF_BYTES + 2, 0)] {
        let mut invalid = right.clone();
        invalid[i] = value;
        assert!(expand(&invalid, block.height, &keys).is_err());
    }
    // A separately protected but substituted key must fail address binding.
    let address = hex::decode(first.address())?;
    let wrong = ecc::protect(&vec![0; Suite::MlDsa65.key_size()])?;
    keys.insert((1, address.as_slice()), wrong.as_slice())?;
    assert!(expand(&right, block.height, &keys).is_err());
    Ok(())
}
