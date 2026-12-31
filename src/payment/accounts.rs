//! Copy-on-write ordered account snapshots. Range boundaries are local to
//! each page, so even addresses with the same prefix share bounded leaves.
//! Only the flattened address order participates in the V1 state commitment.
use super::Account;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error, MapAccess, Visitor},
};
use std::{collections::BTreeMap, fmt, ops::Index, sync::Arc};

mod merkle;
use merkle::Cached;

const LEAF_LIMIT: usize = 64;
type Leaf = Vec<(String, Account)>;
type Page = Vec<Arc<Leaf>>;
// Store sixteen adjacent 16-bit buckets together on a 12-bit prefix.
// Local page and 64-row leaf boundaries have no consensus meaning.
type Group = BTreeMap<u8, Arc<Cached<Page>>>;
type Directory = BTreeMap<[u8; 2], Arc<Cached<Group>>>;

#[derive(Clone, Debug, Default)]
pub struct Accounts {
    pages: Arc<Directory>,
    len: usize,
}

// Page boundaries may differ for identical states built in different orders.
impl Eq for Accounts {}

impl PartialEq for Accounts {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.pages, &other.pages)
            || (self.len == other.len && self.iter().eq(other.iter()))
    }
}

fn prefix(key: &str) -> ([u8; 2], u8) {
    let mut bytes = [0; 3];
    let n = key.len().min(bytes.len());
    bytes[..n].copy_from_slice(&key.as_bytes()[..n]);
    let [a, b, c] = bytes;
    ([a, b], c)
}

// Every stored leaf is nonempty. Keys smaller than the entire range
// belong at the start of the first leaf.
fn bucket(page: &[Arc<Leaf>], key: &str) -> usize {
    page.partition_point(|l| l[0].0.as_str() <= key)
        .saturating_sub(1)
}

fn locate(leaf: &[(String, Account)], key: &str) -> Result<usize, usize> {
    leaf.binary_search_by(|(address, _)| address.as_str().cmp(key))
}

impl Accounts {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, key: &str) -> Option<&Account> {
        let (p, q) = prefix(key);
        let page = self.pages.get(&p)?.data.get(&q)?;
        let page = &page.data;
        let leaf = &page[bucket(page, key)];
        Some(&leaf[locate(leaf, key).ok()?].1)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Account> {
        let (p, q) = prefix(key);
        let group = Arc::make_mut(Arc::make_mut(&mut self.pages).get_mut(&p)?).edit();
        let page = Arc::make_mut(group.get_mut(&q)?).edit();
        let i = bucket(page, key);
        let leaf = &mut page[i];
        let at = locate(leaf, key).ok()?;
        Some(&mut Arc::make_mut(leaf)[at].1)
    }

    pub fn insert(&mut self, key: String, value: Account) -> Option<Account> {
        let (p, q) = prefix(&key);
        let group = Arc::make_mut(Arc::make_mut(&mut self.pages).entry(p).or_default()).edit();
        let page = Arc::make_mut(group.entry(q).or_default()).edit();
        // The disk table streams keys in order. Append directly to the last
        // leaf, starting a fresh one when it fills.
        let append = page
            .last()
            .and_then(|l| l.last())
            .is_none_or(|(k, _)| k < &key);
        if append && page.last().is_none_or(|l| l.len() == LEAF_LIMIT) {
            page.push(Arc::new(vec![(key, value)]));
        } else {
            let i = if append {
                page.len() - 1
            } else {
                bucket(page, &key)
            };
            let leaf = Arc::make_mut(&mut page[i]);
            let at = if append {
                leaf.len()
            } else {
                match locate(leaf, &key) {
                    Ok(at) => return Some(std::mem::replace(&mut leaf[at].1, value)),
                    Err(at) => at,
                }
            };
            // A first write to a shared vector usually leaves no spare capacity.
            // Limit slack rather than doubling every such leaf on insertion.
            if leaf.len() == leaf.capacity() {
                leaf.reserve_exact(4);
            }
            leaf.insert(at, (key, value));
            if leaf.len() > LEAF_LIMIT {
                let upper = leaf.split_off(LEAF_LIMIT / 2);
                leaf.shrink_to_fit();
                page.insert(i + 1, Arc::new(upper));
            }
        }
        self.len += 1;
        None
    }

    pub fn remove(&mut self, key: &str) -> Option<Account> {
        let (p, q) = prefix(key);
        let pages = Arc::make_mut(&mut self.pages);
        let group = Arc::make_mut(pages.get_mut(&p)?).edit();
        let page = Arc::make_mut(group.get_mut(&q)?).edit();
        let i = bucket(page, key);
        let bucket = &mut page[i];
        let at = locate(bucket, key).ok()?;
        let leaf = Arc::make_mut(bucket);
        let removed = leaf.remove(at).1;
        self.len -= 1;
        if leaf.is_empty() {
            page.remove(i);
            if page.is_empty() {
                group.remove(&q);
                if group.is_empty() {
                    pages.remove(&p);
                }
            }
        }
        Some(removed)
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&String, &Account)> {
        self.pages
            .values()
            .flat_map(|group| group.data.values())
            .flat_map(|p| p.data.iter())
            .flat_map(|l| l.iter())
            .map(|(key, value)| (key, value))
    }

    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &String> {
        self.iter().map(|(key, _)| key)
    }

    pub fn values(&self) -> impl DoubleEndedIterator<Item = &Account> {
        self.iter().map(|(_, value)| value)
    }
}

impl<'a> IntoIterator for &'a Accounts {
    type Item = (&'a String, &'a Account);
    type IntoIter = Box<dyn DoubleEndedIterator<Item = Self::Item> + 'a>;

    fn into_iter(self) -> Self::IntoIter {
        Box::new(self.iter())
    }
}

impl<K: AsRef<str> + ?Sized> Index<&K> for Accounts {
    type Output = Account;
    fn index(&self, key: &K) -> &Account {
        self.get(key.as_ref()).expect("no entry found for account")
    }
}

impl FromIterator<(String, Account)> for Accounts {
    fn from_iter<I: IntoIterator<Item = (String, Account)>>(iter: I) -> Self {
        let mut out = Self::new();
        for (key, value) in iter {
            out.insert(key, value);
        }
        out
    }
}

impl<const N: usize> From<[(String, Account); N]> for Accounts {
    fn from(entries: [(String, Account); N]) -> Self {
        entries.into_iter().collect()
    }
}

impl Serialize for Accounts {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.len))?;
        for (key, value) in self.iter() {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Accounts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AccountsVisitor;
        impl<'de> Visitor<'de> for AccountsVisitor {
            type Value = Accounts;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of unique accounts")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut result = Accounts::new();
                while let Some((key, value)) = map.next_entry()? {
                    if result.insert(key, value).is_some() {
                        return Err(M::Error::custom("duplicate account"));
                    }
                }
                Ok(result)
            }
        }
        deserializer.deserialize_map(AccountsVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn snapshots_share_untouched_pages_and_release_empty_leaves() {
        let a = "ab1".repeat(21) + "0";
        let b = "ac2".repeat(21) + "0";
        let c = "ff0".repeat(21) + "0";
        let historical: Accounts = [&a, &b, &c]
            .into_iter()
            .map(|key| (key.clone(), Account::default()))
            .collect();
        let mut current = historical.clone();
        assert!(Arc::ptr_eq(&historical.pages, &current.pages));
        current.get_mut(&a).unwrap().nonce = 1;
        assert_eq!(historical[&a].nonce, 0);
        assert_eq!(current[&a].nonce, 1);
        assert!(Arc::ptr_eq(&historical.pages[b"ff"], &current.pages[b"ff"]));
        assert!(Arc::ptr_eq(&historical.pages[b"ac"], &current.pages[b"ac"]));
        for key in [&a, &b, &c] {
            assert!(current.remove(key).is_some());
            assert!(current.remove(key).is_none());
        }
        assert_eq!(current, Accounts::new());
        assert_eq!(historical.len(), 3);
    }

    #[test]
    fn dense_prefix_splits_preserve_order_and_sharing() -> anyhow::Result<()> {
        let flat: BTreeMap<_, _> = (1..=4096)
            .map(|nonce| (format!("{nonce:064x}"), Account { balance: 1, nonce }))
            .collect();
        let ordered: Accounts = flat.clone().into_iter().collect();
        let mut reverse: Accounts = flat.clone().into_iter().rev().collect();
        assert_eq!(ordered, reverse);
        assert_eq!(serde_json::to_vec(&ordered)?, serde_json::to_vec(&flat)?);
        let page = &ordered.pages[b"00"].data[&b'0'].data;
        assert_eq!(page.len(), 4096 / LEAF_LIMIT);
        assert!(page.iter().all(|l| (1..=LEAF_LIMIT).contains(&l.len())));
        let mut next = ordered.clone();
        next.get_mut(ordered.keys().next().unwrap()).unwrap().nonce = 0;
        let untouched = page.len() - 1;
        assert!(Arc::ptr_eq(
            &page[untouched],
            &next.pages[b"00"].data[&b'0'].data[untouched]
        ));
        assert_eq!(ordered.values().next().unwrap().nonce, 1);

        // Remove whole leaves, including the first one. Reintroduce the
        // deleted keys and compare against a different insertion order.
        for (key, value) in flat.iter().take(1024) {
            assert_eq!(reverse.remove(key), Some(*value));
        }
        assert!(reverse.iter().eq(flat.iter().skip(1024)));
        for (key, value) in flat.iter().take(1024).rev() {
            assert!(reverse.insert(key.clone(), *value).is_none());
        }
        assert_eq!(reverse, ordered);
        for (key, value) in &flat {
            assert_eq!(reverse.remove(key), Some(*value));
        }
        assert!(reverse.pages.is_empty());
        Ok(())
    }

    #[test]
    fn ordered_snapshots_match_flat_map_after_mixed_operations() -> anyhow::Result<()> {
        let mut flat = BTreeMap::new();
        let mut paged = Accounts::new();
        let mut snapshots = vec![];
        for i in 0..12_000u64 {
            let key = hex::encode(Sha256::digest((i % 5_003).to_be_bytes()));
            if i % 5 == 0 {
                assert_eq!(flat.remove(&key), paged.remove(&key));
            } else {
                let account = Account {
                    balance: i as u128,
                    nonce: i,
                };
                assert_eq!(
                    flat.insert(key.clone(), account),
                    paged.insert(key, account)
                );
            }
            if i % 1_000 == 0 {
                snapshots.push((flat.clone(), paged.clone()));
            }
        }
        snapshots.push((flat, paged));
        for (flat, paged) in snapshots {
            assert_eq!(paged.len(), flat.len());
            assert!(paged.iter().eq(flat.iter()));
            assert!(paged.keys().rev().eq(flat.keys().rev()));
            assert_eq!(paged.get(""), None);
            let bytes = serde_json::to_vec(&paged)?;
            assert_eq!(bytes, serde_json::to_vec(&flat)?);
            assert_eq!(serde_json::from_slice::<Accounts>(&bytes)?, paged);
        }
        let dup = r#"{"a":{"balance":"1","nonce":0},"a":{"balance":"2","nonce":0}}"#;
        assert!(serde_json::from_str::<Accounts>(dup).is_err());
        Ok(())
    }
}
