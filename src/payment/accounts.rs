//! A snapshot shares its directory and all untouched leaves. Three hex digits
//! select one of 4,096 sparse leaves. The first write to a shared leaf copies
//! that leaf and the two short directories on its path. Traversal still yields
//! exactly the address order of a single BTreeMap for the existing state root.
use super::Account;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error, MapAccess, Visitor},
};
use std::{collections::BTreeMap, fmt, ops::Index, sync::Arc};

type Leaf = BTreeMap<String, Account>;
type Page = BTreeMap<u8, Arc<Leaf>>;
type Directory = BTreeMap<[u8; 2], Arc<Page>>;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Accounts {
    pages: Arc<Directory>,
    len: usize,
}

// Prefixes only select storage. Even queries with a short or non-hex address
// use a full key comparison and never index past the supplied string.
fn prefix(key: &str) -> ([u8; 2], u8) {
    let mut bytes = [0; 3];
    let n = key.len().min(bytes.len());
    bytes[..n].copy_from_slice(&key.as_bytes()[..n]);
    ([bytes[0], bytes[1]], bytes[2])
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
        let (p, l) = prefix(key);
        self.pages.get(&p)?.get(&l)?.get(key)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Account> {
        let (p, l) = prefix(key);
        let page = Arc::make_mut(Arc::make_mut(&mut self.pages).get_mut(&p)?);
        Arc::make_mut(page.get_mut(&l)?).get_mut(key)
    }

    pub fn insert(&mut self, key: String, value: Account) -> Option<Account> {
        let (p, l) = prefix(&key);
        let page = Arc::make_mut(Arc::make_mut(&mut self.pages).entry(p).or_default());
        let old = Arc::make_mut(page.entry(l).or_default()).insert(key, value);
        if old.is_none() {
            self.len += 1;
        }
        old
    }

    pub fn remove(&mut self, key: &str) -> Option<Account> {
        let (p, l) = prefix(key);
        let pages = Arc::make_mut(&mut self.pages);
        let page = Arc::make_mut(pages.get_mut(&p)?);
        let leaf = Arc::make_mut(page.get_mut(&l)?);
        let removed = leaf.remove(key)?;
        self.len -= 1;
        if leaf.is_empty() {
            page.remove(&l);
            if page.is_empty() {
                pages.remove(&p);
            }
        }
        Some(removed)
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&String, &Account)> {
        self.pages
            .values()
            .flat_map(|p| p.values())
            .flat_map(|l| l.iter())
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
        let b = "ab2".repeat(21) + "0";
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
        assert!(Arc::ptr_eq(
            &historical.pages[b"ab"][&b'2'],
            &current.pages[b"ab"][&b'2']
        ));
        for key in [&a, &b, &c] {
            assert!(current.remove(key).is_some());
            assert!(current.remove(key).is_none());
        }
        assert_eq!(current, Accounts::new());
        assert_eq!(historical.len(), 3);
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
