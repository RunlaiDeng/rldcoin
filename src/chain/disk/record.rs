//! Reversible per-block account changes. Keep the original JSON reader for
//! existing ledgers, and the genesis row in its original empty-parent format.
//! This derived index can be rebuilt from the protected bodies alone.
use super::*;
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 8] = b"RLDFK001";
const MAX_CHANGES: usize = 1 + 2 * 64;

fn checksum(id: &str, bytes: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(id.as_bytes())
        .chain_update(bytes)
        .finalize()
        .into()
}

pub(super) fn pack(entry: &Entry) -> Result<Vec<u8>> {
    let t = &entry.tip;
    ensure!(
        entry.changes.len() <= MAX_CHANGES,
        "too many account changes"
    );
    let mut out = Vec::with_capacity(169 + 81 * entry.changes.len());
    out.extend(MAGIC);
    out.extend(hex::decode(&entry.parent)?);
    out.extend(hex::decode(&t.state_root)?);
    out.extend(t.height.to_be_bytes());
    out.extend(t.timestamp.to_be_bytes());
    out.extend(t.total_work.to_be_bytes());
    out.extend(t.issued.to_be_bytes());
    out.extend(t.next_difficulty.to_be_bytes());
    out.extend(t.window_start.to_be_bytes());
    out.push(entry.changes.len() as u8);
    for change in &entry.changes {
        out.extend(hex::decode(&change.key)?);
        out.push(u8::from(change.before.is_some()) | (u8::from(change.after.is_some()) << 1));
        for a in [change.before, change.after].into_iter().flatten() {
            out.extend(a.balance.to_be_bytes());
            out.extend(a.nonce.to_be_bytes());
        }
    }
    out.extend(checksum(&t.id, &out));
    Ok(out)
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
    let (field, rest) = bytes.split_first_chunk().context("short fork record")?;
    *bytes = rest;
    Ok(*field)
}

fn account(bytes: &mut &[u8]) -> Result<Account> {
    Ok(Account {
        balance: u128::from_be_bytes(take(bytes)?),
        nonce: u64::from_be_bytes(take(bytes)?),
    })
}

pub(super) fn unpack(id: &str, value: &[u8]) -> Result<Entry> {
    if value.first() == Some(&b'{') {
        let entry: Entry = serde_json::from_slice(value)?;
        ensure!(entry.tip.id == id, "entry mismatch");
        return Ok(entry);
    }
    let (mut bytes, digest) = value
        .split_last_chunk::<32>()
        .context("missing fork checksum")?;
    ensure!(*digest == checksum(id, bytes), "invalid fork checksum");
    ensure!(&take::<8>(&mut bytes)? == MAGIC, "unknown fork record");
    let parent = hex::encode(take::<32>(&mut bytes)?);
    let state_root = hex::encode(take::<32>(&mut bytes)?);
    let tip = Tip {
        id: id.to_owned(),
        height: u64::from_be_bytes(take(&mut bytes)?),
        genesis_message: None,
        timestamp: u64::from_be_bytes(take(&mut bytes)?),
        total_work: u128::from_be_bytes(take(&mut bytes)?),
        issued: u128::from_be_bytes(take(&mut bytes)?),
        next_difficulty: u64::from_be_bytes(take(&mut bytes)?),
        window_start: u64::from_be_bytes(take(&mut bytes)?),
        state_root,
    };
    let count = usize::from(take::<1>(&mut bytes)?[0]);
    ensure!(count <= MAX_CHANGES, "invalid change count");
    let mut changes = Vec::with_capacity(count);
    for _ in 0..count {
        let key = hex::encode(take::<32>(&mut bytes)?);
        let flags = take::<1>(&mut bytes)?[0];
        ensure!(flags <= 3, "invalid change flags");
        changes.push(Change {
            key,
            before: (flags & 1 != 0).then(|| account(&mut bytes)).transpose()?,
            after: (flags & 2 != 0).then(|| account(&mut bytes)).transpose()?,
        });
    }
    ensure!(bytes.is_empty(), "trailing fork data");
    Ok(Entry {
        tip,
        parent,
        changes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repack_legacy_fork_rows_and_verify_checksums() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("rld-forks-{:032x}", rand::random::<u128>()));
        let net = Network::dev("old-fork", 10)?;
        let mut chain = Chain::open_fast(&dir, net.clone(), 1000)?;
        let miner = "1".repeat(64);
        for height in 1..=4 {
            let block = net
                .mine(
                    chain.tip(),
                    chain.accounts(),
                    &miner,
                    vec![],
                    10 + height,
                    10000,
                )?
                .context("dev block")?;
            chain.insert(block, 1000)?;
        }
        let id = chain.tip.id.clone();
        let entry = chain.disk.entry(&id)?;
        let original = encode(&entry)?;
        let mut packed = pack(&entry)?;
        assert!(packed.len() < original.len() / 2);
        assert!(unpack(&id, &packed)? == entry);
        assert!(unpack(&net.id(), &packed).is_err());
        println!("legacy_row={} packed_row={}", original.len(), packed.len());
        packed[45] ^= 1;
        assert!(unpack(&id, &packed).is_err());
        let tx = chain.disk.db.begin_write()?;
        tx.open_table(ENTRIES)?
            .insert(id.as_str(), original.as_slice())?;
        tx.commit()?;
        drop(chain);
        let mut chain = Chain::open(&dir, net.clone(), 1000)?;
        assert_eq!(chain.repack(1000)?.packed_forks, 1);
        assert_eq!(chain.repack(1000)?.packed_forks, 0);
        drop(chain);
        assert_eq!(Chain::open(&dir, net, 1000)?.tip().id, id);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
