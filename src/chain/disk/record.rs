//! Reversible per-block account changes. Keep the original JSON reader for
//! existing ledgers, and the genesis row in its original empty-parent format.
//! This derived index can be rebuilt from the protected bodies alone.
use super::*;
use sha2::{Digest, Sha256};

const OLD_MAGIC: &[u8; 8] = b"RLDFK001";
const MAGIC: &[u8; 8] = b"RLDFK002";
const MAX_CHANGES: usize = 1 + 2 * 64;

fn checksum(id: &str, bytes: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(id.as_bytes())
        .chain_update(bytes)
        .finalize()
        .into()
}

// Keep the number of significant bytes, then the minimal big-endian value.
// This is a disk-only codec. All arithmetic and consensus encodings are unchanged.
fn put(out: &mut Vec<u8>, field: &[u8]) {
    let skip = field.iter().take_while(|&&b| b == 0).count();
    out.push((field.len() - skip) as u8);
    out.extend_from_slice(&field[skip..]);
}

fn number<const N: usize>(bytes: &mut &[u8], compact: bool) -> Result<[u8; N]> {
    if !compact {
        return take(bytes);
    }
    let size = usize::from(take::<1>(bytes)?[0]);
    ensure!(size <= N && size <= bytes.len(), "invalid integer width");
    ensure!(size == 0 || bytes[0] != 0, "nonminimal integer");
    let mut field = [0; N];
    field[N - size..].copy_from_slice(&bytes[..size]);
    *bytes = &bytes[size..];
    Ok(field)
}

fn write_account(out: &mut Vec<u8>, a: &Account) {
    put(out, &a.balance.to_be_bytes());
    put(out, &a.nonce.to_be_bytes());
}

pub(super) fn snapshot(a: &Account) -> Vec<u8> {
    let mut out = Vec::with_capacity(27);
    out.push(2);
    write_account(&mut out, a);
    out
}

pub(super) fn read_snapshot(mut bytes: &[u8]) -> Result<Account> {
    if bytes.first() == Some(&b'{') {
        return Ok(serde_json::from_slice(bytes)?);
    }
    ensure!(take::<1>(&mut bytes)? == [2], "unknown account format");
    let a = account(&mut bytes, true)?;
    ensure!(bytes.is_empty(), "trailing account data");
    Ok(a)
}

pub(super) fn outdated(bytes: &[u8]) -> bool {
    bytes.starts_with(OLD_MAGIC) || bytes.first() == Some(&b'{')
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
    put(&mut out, &t.height.to_be_bytes());
    put(&mut out, &t.timestamp.to_be_bytes());
    put(&mut out, &t.total_work.to_be_bytes());
    put(&mut out, &t.issued.to_be_bytes());
    put(&mut out, &t.next_difficulty.to_be_bytes());
    put(&mut out, &t.window_start.to_be_bytes());
    out.push(entry.changes.len() as u8);
    for change in &entry.changes {
        out.extend(hex::decode(&change.key)?);
        out.push(u8::from(change.before.is_some()) | (u8::from(change.after.is_some()) << 1));
        for a in [change.before, change.after].into_iter().flatten() {
            write_account(&mut out, &a);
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

fn account(bytes: &mut &[u8], compact: bool) -> Result<Account> {
    Ok(Account {
        balance: u128::from_be_bytes(number(bytes, compact)?),
        nonce: u64::from_be_bytes(number(bytes, compact)?),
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
    let magic = &take::<8>(&mut bytes)?;
    let compact = magic == MAGIC;
    ensure!(compact || magic == OLD_MAGIC, "unknown fork record");
    let parent = hex::encode(take::<32>(&mut bytes)?);
    let state_root = hex::encode(take::<32>(&mut bytes)?);
    let tip = Tip {
        id: id.to_owned(),
        height: u64::from_be_bytes(number(&mut bytes, compact)?),
        genesis_message: None,
        timestamp: u64::from_be_bytes(number(&mut bytes, compact)?),
        total_work: u128::from_be_bytes(number(&mut bytes, compact)?),
        issued: u128::from_be_bytes(number(&mut bytes, compact)?),
        next_difficulty: u64::from_be_bytes(number(&mut bytes, compact)?),
        window_start: u64::from_be_bytes(number(&mut bytes, compact)?),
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
            before: (flags & 1 != 0)
                .then(|| account(&mut bytes, compact))
                .transpose()?,
            after: (flags & 2 != 0)
                .then(|| account(&mut bytes, compact))
                .transpose()?,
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
    fn compact_numbers_are_bounded_and_lossless() -> Result<()> {
        for balance in [0, 1, 255, 256, crate::ATOMS, crate::CAP, u128::MAX] {
            for nonce in [0, 1, 255, 256, u64::MAX] {
                let a = Account { balance, nonce };
                let encoded = snapshot(&a);
                assert_eq!(read_snapshot(&encoded)?, a);
                assert_eq!(read_snapshot(&encode(&a)?)?, a);
                assert!(encoded.len() < encode(&a)?.len());
                for n in 0..encoded.len() {
                    assert!(read_snapshot(&encoded[..n]).is_err());
                }
            }
        }
        assert!(read_snapshot(&[3, 0, 0]).is_err());
        assert!(read_snapshot(&[2, 17]).is_err());
        assert!(read_snapshot(&[2, 1, 0, 0]).is_err());
        assert!(read_snapshot(&[2, 0, 9]).is_err());
        assert!(read_snapshot(&[2, 0, 0, 0]).is_err());
        Ok(())
    }

    // Independent fixture for the immediately preceding fixed-width layout.
    fn old_row(entry: &Entry) -> Result<Vec<u8>> {
        let t = &entry.tip;
        let mut v = b"RLDFK001".to_vec();
        v.extend(hex::decode(&entry.parent)?);
        v.extend(hex::decode(&t.state_root)?);
        v.extend(t.height.to_be_bytes());
        v.extend(t.timestamp.to_be_bytes());
        v.extend(t.total_work.to_be_bytes());
        v.extend(t.issued.to_be_bytes());
        v.extend(t.next_difficulty.to_be_bytes());
        v.extend(t.window_start.to_be_bytes());
        assert_eq!(entry.changes.len(), 1);
        let change = &entry.changes[0];
        v.push(1);
        v.extend(hex::decode(&change.key)?);
        v.push(3);
        for a in [change.before.unwrap(), change.after.unwrap()] {
            v.extend(a.balance.to_be_bytes());
            v.extend(a.nonce.to_be_bytes());
        }
        v.extend(checksum(&t.id, &v));
        Ok(v)
    }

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
        assert_eq!(packed.len(), 186); // fixed-width RLDFK001 used 250 bytes
        assert!(packed.len() < original.len() / 2);
        assert!(unpack(&id, &packed)? == entry);
        assert!(unpack(&net.id(), &packed).is_err());
        println!("legacy_row={} packed_row={}", original.len(), packed.len());
        packed[45] ^= 1;
        assert!(unpack(&id, &packed).is_err());
        let parent = chain.disk.parent(&entry)?;
        let fixed = old_row(&parent)?;
        assert_eq!(fixed.len(), 250);
        assert!(unpack(&parent.tip.id, &fixed)? == parent);
        let tx = chain.disk.db.begin_write()?;
        tx.open_table(ENTRIES)?
            .insert(parent.tip.id.as_str(), fixed.as_slice())?;
        let old_account = encode(&chain.accounts()[&miner])?;
        assert_eq!(old_account.len(), 49);
        assert_eq!(snapshot(&chain.accounts()[&miner]).len(), 14);
        tx.open_table(ACCOUNTS)?
            .insert(miner.as_str(), old_account.as_slice())?;
        tx.open_table(ENTRIES)?
            .insert(id.as_str(), original.as_slice())?;
        tx.commit()?;
        drop(chain);
        let mut chain = Chain::open(&dir, net.clone(), 1000)?;
        for (forks, accounts) in [(2, 1), (0, 0)] {
            let stats = chain.repack(1000)?;
            assert_eq!(stats.packed_forks, forks);
            assert_eq!(stats.packed_accounts, accounts);
        }
        drop(chain);
        assert_eq!(Chain::open(&dir, net, 1000)?.tip().id, id);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
