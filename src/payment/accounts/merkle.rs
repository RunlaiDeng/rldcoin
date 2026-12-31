//! Canonical V2 commitment. The cache lives on immutable snapshot pages,
//! never on disk or in the wire format. Reading a cold state rebuilds it.
use super::{Accounts, Group, Page};
use crate::{CAP, mint::add_text, valid_id};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

#[derive(Clone, Debug)]
struct Summary {
    bytes: Vec<u8>,
    sum: u128,
}

#[derive(Debug, Default, Clone)]
pub(super) struct Cached<T> {
    pub(super) data: T,
    summary: OnceLock<Summary>,
}

impl<T> Cached<T> {
    // The sole mutable path. Arc::make_mut detaches the node first, so
    // writes never invalidate a parent's or sibling branch's commitment.
    pub(super) fn edit(&mut self) -> &mut T {
        self.summary.take();
        &mut self.data
    }

    fn read(&self, compute: impl FnOnce(&T) -> Result<Summary>) -> Result<&Summary> {
        if let Some(entry) = self.summary.get() {
            return Ok(entry);
        }
        let entry = compute(&self.data)?;
        // Concurrent readers compute the identical result from immutable data.
        let _ = self.summary.set(entry);
        self.summary.get().context("missing commitment")
    }
}

// Rebuild only the dirty pages. Emit the same ordered, sparse list of
// (low prefix, digest) pairs regardless of physical page/leaf boundaries.
fn bucket_list(page: &Page) -> Result<Summary> {
    let mut rows = page.iter().flat_map(|leaf| leaf.iter()).peekable();
    let mut bytes = Vec::new();
    let mut sum = 0u128;
    while let Some((key, _)) = rows.peek() {
        let suffix = key.as_bytes().get(2..4).context("short account")?;
        let mut hash = Sha256::new();
        hash.update(b"RLD-V2-BUCKET");
        while let Some((address, account)) =
            rows.next_if(|(k, _)| k.as_bytes().get(2..4) == Some(suffix))
        {
            ensure!(valid_id(address), "invalid V2 account");
            hash.update(address.as_bytes());
            hash.update(account.balance.to_be_bytes());
            hash.update(account.nonce.to_be_bytes());
            sum = sum
                .checked_add(account.balance)
                .context("bucket balance overflow")?;
        }
        bytes.extend(suffix);
        bytes.extend(hash.finalize());
    }
    Ok(Summary { bytes, sum })
}

fn branch<'a>(
    depth: u8,
    children: impl Iterator<Item = Result<(Option<[u8; 2]>, &'a Summary)>>,
) -> Result<Summary> {
    let mut hash = Sha256::new();
    hash.update(b"RLD-V2-BRANCH");
    hash.update([depth]);
    let mut sum = 0u128;
    for child in children {
        let (key, entry) = child?;
        if let Some(key) = key {
            hash.update(key);
        }
        hash.update(&entry.bytes);
        sum = sum
            .checked_add(entry.sum)
            .context("branch balance overflow")?;
    }
    Ok(Summary {
        bytes: hash.finalize().to_vec(),
        sum,
    })
}

fn group(pages: &Group) -> Result<Summary> {
    branch(1, pages.values().map(|p| Ok((None, p.read(bucket_list)?))))
}

impl Accounts {
    pub(crate) fn merkle_root(&self, network: &str, issued: u128) -> Result<String> {
        let tree = if self.is_empty() {
            Summary {
                bytes: vec![0; 32],
                sum: 0,
            }
        } else {
            branch(
                0,
                self.pages
                    .iter()
                    .map(|(key, p)| Ok((Some(*key), p.read(group)?))),
            )?
        };
        ensure!(tree.sum == issued && issued <= CAP, "supply conservation");
        let mut hash = Sha256::new();
        hash.update(b"RLD-OPEN-STATE-2");
        add_text(&mut hash, network);
        hash.update(issued.to_be_bytes());
        hash.update((self.len() as u64).to_be_bytes());
        hash.update(tree.bytes);
        Ok(hex::encode(hash.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payment::Account;
    use std::sync::Arc;

    #[test]
    fn cold_and_incremental_roots_match_on_forks_and_deletions() -> Result<()> {
        let id = "12".repeat(32);
        let mut original: Accounts = (1..=1024)
            .map(|n| {
                (
                    format!("{n:064x}"),
                    Account {
                        balance: 1,
                        nonce: n,
                    },
                )
            })
            .collect();
        original.insert("0011".repeat(16), Account::default());
        original.insert("aa".repeat(32), Account::default());
        let root = original.merkle_root(&id, 1024)?;
        let mut left = original.clone();
        let mut right = original.clone();
        let key = format!("{:064x}", 17);
        let a = left.remove(&key).unwrap();
        left.get_mut(&"aa".repeat(32)).unwrap().balance += 1;
        right.get_mut(&key).unwrap().nonce += 1;
        // The sibling bucket stays shared across both snapshots.
        let untouched = &original.pages[b"00"].data[&b'1'];
        assert!(Arc::ptr_eq(untouched, &left.pages[b"00"].data[&b'1']));
        assert!(untouched.summary.get().is_some());
        assert!(left.pages[b"00"].summary.get().is_none());
        assert!(right.pages[b"00"].data[&b'0'].summary.get().is_none());
        for view in [&left, &right] {
            let cold: Accounts = view.iter().rev().map(|(k, a)| (k.clone(), *a)).collect();
            let changed = view.merkle_root(&id, 1024)?;
            assert_ne!(changed, root);
            assert_eq!(changed, cold.merkle_root(&id, 1024)?);
            assert!(view.merkle_root(&id, 1023).is_err());
        }
        left.insert(key, a);
        left.insert("aa".repeat(32), Account::default());
        assert_eq!(left.merkle_root(&id, 1024)?, root);
        assert_eq!(original.merkle_root(&id, 1024)?, root);
        assert_ne!(original.merkle_root(&"cd".repeat(32), 1024)?, root);
        Ok(())
    }

    #[test]
    fn a_cached_balance_is_never_reused_after_mutation() -> Result<()> {
        let id = "12".repeat(32);
        let key = "bb".repeat(32);
        let mut map = Accounts::new();
        let empty = map.merkle_root(&id, 0)?;
        map.insert(
            key.clone(),
            Account {
                balance: CAP,
                nonce: 0,
            },
        );
        let before = map.merkle_root(&id, CAP)?;
        map.get_mut(&key).unwrap().balance += 1;
        assert!(map.merkle_root(&id, CAP).is_err());
        assert!(map.merkle_root(&id, CAP + 1).is_err());
        map.get_mut(&key).unwrap().balance -= 1;
        assert_eq!(before, map.merkle_root(&id, CAP)?);
        map.insert(
            "cc".repeat(32),
            Account {
                balance: u128::MAX,
                nonce: 1,
            },
        );
        assert!(map.merkle_root(&id, CAP).is_err());
        map.remove(&"cc".repeat(32));
        map.remove(&key);
        assert_eq!(map.merkle_root(&id, 0)?, empty);
        Ok(())
    }
}
