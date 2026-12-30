//! An address is a hint, never a trust anchor. Only successful outbound
//! exchanges may introduce an address to a third node.
use anyhow::{Result, ensure};
use rand::seq::IteratorRandom;
use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

pub(super) const HINTS: usize = 16;
const CAPACITY: usize = 64;

#[derive(Default, Clone)]
pub(super) struct Cursor {
    pub block: Option<String>,
    pub offset: usize,
    pub caught_up: bool,
}

struct Entry {
    seed: bool,
    verified: bool,
    busy: bool,
    due: Instant,
    failures: u8,
}

pub(super) struct Book {
    listen: SocketAddr,
    advertise: SocketAddr,
    entries: BTreeMap<SocketAddr, Entry>,
    // Keep pagination independent of dialability. A node behind a firewall
    // can continue pushing a long competing fork over successive connections.
    progress: VecDeque<(SocketAddr, Cursor)>,
}

fn routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            a != 0
                && a < 224
                && !v.is_loopback()
                && !v.is_private()
                && !v.is_link_local()
                && !v.is_documentation()
                && !(a == 100 && (64..128).contains(&b))
                && !(a == 198 && (b == 18 || b == 19))
                && !matches!((a, b, c), (192, 0, 0) | (192, 88, 99))
        }
        IpAddr::V6(v) => {
            // Unicast only. Exclude local, mapped, translation and tunnel prefixes.
            let [a, b, ..] = v.segments();
            (0x2000..0x4000).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

impl Book {
    pub fn new(listen: SocketAddr, advertise: SocketAddr, seeds: Vec<SocketAddr>) -> Result<Self> {
        ensure!(
            seeds.len() <= CAPACITY / 2 && advertise.port() != 0,
            "peer settings"
        );
        let mut book = Self {
            listen,
            advertise,
            entries: BTreeMap::new(),
            progress: VecDeque::new(),
        };
        book.set_seeds(seeds)?;
        Ok(book)
    }

    // Refresh only operator-provided contacts. Previously successful peers
    // can remain ordinary neighbors after the seed list changes.
    pub fn set_seeds(&mut self, seeds: Vec<SocketAddr>) -> Result<()> {
        ensure!(
            seeds.len() <= CAPACITY / 2
                && seeds
                    .iter()
                    .all(|s| !s.ip().is_unspecified() && !s.ip().is_multicast() && s.port() > 0),
            "bad bootstrap endpoints"
        );
        self.entries.retain(|addr, entry| {
            let old = entry.seed;
            entry.seed = seeds.contains(addr);
            !old || entry.seed || entry.busy || entry.verified
        });
        for seed in seeds {
            if self.entries.contains_key(&seed) || seed == self.listen || seed == self.advertise {
                continue;
            }
            if self.entries.len() == CAPACITY {
                let victim = self
                    .entries
                    .iter()
                    .filter(|(_, e)| !e.seed && !e.busy)
                    .min_by_key(|(_, e)| e.verified)
                    .map(|(&addr, _)| addr);
                if let Some(addr) = victim {
                    self.entries.remove(&addr);
                }
            }
            self.add(seed, true);
        }
        Ok(())
    }

    pub fn caught_up(&self) -> bool {
        self.entries.iter().any(|(&addr, entry)| {
            entry.verified && entry.failures == 0 && self.cursor(addr).caught_up
        })
    }

    pub fn eligible(listen: SocketAddr, addr: SocketAddr) -> bool {
        if listen.ip().is_loopback() {
            return addr.ip().is_loopback() && addr.port() > 0;
        }
        addr.port() >= 1024 && routable(addr.ip())
    }

    fn add(&mut self, addr: SocketAddr, seed: bool) {
        if self.entries.len() >= CAPACITY || addr == self.listen || addr == self.advertise {
            return;
        }
        self.entries.entry(addr).or_insert_with(|| Entry {
            seed,
            verified: false,
            busy: false,
            failures: 0,
            due: Instant::now(),
        });
    }

    pub fn peers(&self) -> Vec<SocketAddr> {
        self.entries
            .iter()
            .filter(|(_, v)| v.verified)
            .map(|(addr, _)| *addr)
            .collect()
    }

    pub fn hints(&self, to: SocketAddr) -> Vec<SocketAddr> {
        self.peers()
            .into_iter()
            .filter(|&a| {
                a != to
                    && Self::eligible(self.listen, a)
                    && a.ip().is_loopback() == to.ip().is_loopback()
            })
            .choose_multiple(&mut rand::thread_rng(), HINTS)
    }

    pub fn cursor(&self, addr: SocketAddr) -> Cursor {
        self.progress
            .iter()
            .find(|(key, _)| *key == addr)
            .map(|(_, cursor)| cursor.clone())
            .unwrap_or_default()
    }

    pub fn learn(&mut self, addr: SocketAddr, hints: Vec<SocketAddr>, cursor: Cursor) {
        if Self::eligible(self.listen, addr) {
            self.add(addr, false);
        }
        self.progress.retain(|(key, _)| *key != addr);
        self.progress.push_front((addr, cursor));
        self.progress.truncate(CAPACITY * 2);
        for hint in hints {
            if Self::eligible(self.listen, hint)
                && hint.ip().is_loopback() == addr.ip().is_loopback()
            {
                self.add(hint, false);
            }
        }
    }

    pub fn next(&mut self) -> Option<SocketAddr> {
        let now = Instant::now();
        let (addr, entry) = self
            .entries
            .iter_mut()
            .filter(|(_, e)| !e.busy && e.due <= now)
            .min_by_key(|(_, e)| e.due)?;
        entry.busy = true;
        Some(*addr)
    }

    pub fn finish(&mut self, addr: SocketAddr, result: Result<bool>) {
        let Some(entry) = self.entries.get_mut(&addr) else {
            return;
        };
        entry.busy = false;
        let delay_ms = match result {
            Ok(more) => {
                entry.verified = true;
                entry.failures = 0;
                if more { 25 } else { 900 }
            }
            Err(_) => {
                entry.failures = entry.failures.saturating_add(1);
                if entry.failures >= 4 && !entry.seed {
                    self.entries.remove(&addr);
                    return;
                }
                entry.verified &= entry.failures < 2;
                250u64 << entry.failures.min(6)
            }
        };
        entry.due = Instant::now() + Duration::from_millis(delay_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_listener_rejects_internal_hints_and_only_shares_checked_peers() {
        let mut book = Book::new(
            "0.0.0.0:8771".parse().unwrap(),
            "0.0.0.0:8771".parse().unwrap(),
            vec![],
        )
        .unwrap();
        let source = "8.8.8.8:8771".parse().unwrap();
        let hints = [
            "127.0.0.1:8771",
            "10.1.1.1:8771",
            "169.254.169.254:8771",
            "192.168.2.3:8771",
            "[::ffff:127.0.0.1]:8771",
            "[fd00::2]:8771",
            "[::1]:8771",
            "[2002:7f00:1::1]:8771",
            "100.64.2.3:8771",
            "1.1.1.1:443",
        ];
        book.learn(
            source,
            hints.iter().map(|s| s.parse().unwrap()).collect(),
            Cursor::default(),
        );
        assert_eq!(book.entries.len(), 1);
        let third = "1.1.1.1:8771".parse().unwrap();
        assert!(book.hints(third).is_empty());
        book.finish(source, Ok(false));
        assert_eq!(book.hints(third), vec![source]);
    }
}
