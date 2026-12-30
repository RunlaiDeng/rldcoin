use super::*;
use crate::{ATOMS, wallet::Wallet};
use std::{fs, io::Write, path::PathBuf};

const START: u64 = 10_000;
const NOW: u64 = START + 100_000;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("rld-forks-{:032x}", rand::random::<u128>()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn open(&self, net: &Network) -> Chain {
        Chain::open(&self.0, net.clone(), NOW).unwrap()
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn network() -> Network {
    Network::dev("branch-tests", START).unwrap()
}

fn mine(c: &Chain, miner: &str, tx: Vec<Payment>, timestamp: u64) -> Block {
    c.net()
        .mine(c.tip(), c.accounts(), miner, tx, timestamp, 50_000)
        .unwrap()
        .expect("dev difficulty")
}

#[test]
fn equal_work_converges_even_when_delivered_in_opposite_orders() {
    let (a, b) = (Directory::new(), Directory::new());
    let n = network();
    let (mut x, mut y) = (a.open(&n), b.open(&n));
    let one = mine(&x, &"1".repeat(64), vec![], START);
    let two = mine(&x, &"2".repeat(64), vec![], START);
    assert!(x.insert(one.clone(), NOW).unwrap());
    assert!(y.insert(two.clone(), NOW).unwrap());
    assert_eq!(x.insert(two.clone(), NOW).unwrap(), two.id() < one.id());
    assert_eq!(y.insert(one.clone(), NOW).unwrap(), one.id() < two.id());
    assert_eq!(x.tip(), y.tip());
    assert_eq!(x.accounts(), y.accounts());
    assert!(x.contains(&n.id()));
    assert!(x.contains(&one.id()) && x.contains(&two.id()));
    assert!(!x.insert(one, NOW).unwrap());
    assert!(x.after(&y.locator(), 10).is_empty());
    assert!(x.after(&["unknown".to_owned()], 10).is_empty());
    assert!(x.locator_from("unknown").is_empty());
}

#[test]
fn paged_sync_reorganizes_to_shorter_heavier_fork_and_retains_loser() {
    let (a, b) = (Directory::new(), Directory::new());
    let n = network();
    let (mut slow, mut fast) = (a.open(&n), b.open(&n));
    let (alice, bob) = ("1".repeat(64), "2".repeat(64));
    for i in 1..=35 {
        slow.insert(mine(&slow, &alice, vec![], START + 10 * i), NOW)
            .unwrap();
    }
    for i in 1..=34 {
        fast.insert(mine(&fast, &bob, vec![], START + i), NOW)
            .unwrap();
    }
    let old = slow.tip().clone();
    assert!(old.height > fast.tip().height);
    assert!(old.total_work < fast.tip().total_work);
    let mut cursor = old.id.clone();
    let mut pulled = 0;
    for _ in 0..10 {
        let locator = slow.locator_from(&cursor);
        assert_eq!(locator.last(), Some(&n.id()));
        assert!(locator.len() <= MAX_LOCATOR);
        let page = fast.after(&locator, 5);
        if page.is_empty() {
            break;
        }
        for b in page {
            cursor = b.id();
            assert!(!slow.contains(&cursor));
            slow.insert(b, NOW).unwrap();
            pulled += 1;
        }
    }
    assert_eq!(pulled, 34);
    assert_eq!(slow.tip(), fast.tip());
    assert_eq!(slow.accounts(), fast.accounts());
    assert!(!slow.accounts().contains_key(&alice));
    drop(slow);
    let restored = a.open(&n);
    assert_eq!(restored.tip(), fast.tip());
    assert_eq!(restored.accounts(), fast.accounts());
    assert_eq!(restored.block(&old.id).unwrap().height, 35);
}

#[test]
fn detached_payments_restore_in_order_and_invalid_descendants_leave_the_pool() {
    let (a, b) = (Directory::new(), Directory::new());
    let n = network();
    let (mut x, mut y) = (a.open(&n), b.open(&n));
    let alice = Wallet::generate();
    let bob = Wallet::generate();
    let miner = "3".repeat(64);
    let first = mine(&x, &alice.address(), vec![], START);
    x.insert(first.clone(), NOW).unwrap();
    y.insert(first, NOW).unwrap();
    let p = alice.pay(&n.id(), &bob.address(), 100, 2, 1).unwrap();
    let q = bob.pay(&n.id(), &miner, 50, 1, 1).unwrap();
    let r = bob.pay(&n.id(), &miner, 20, 1, 2).unwrap();
    assert!(x.submit(q.clone()).is_err());
    assert!(x.submit(p.clone()).unwrap());
    assert!(!x.submit(p.clone()).unwrap());
    assert!(x.submit(q.clone()).unwrap());
    x.insert(mine(&x, &miner, vec![p.clone()], START), NOW)
        .unwrap();
    x.insert(mine(&x, &miner, x.pool(), START), NOW).unwrap();
    // No new issuance in the same second, yet the miner earned both fees.
    assert_eq!(x.tip().issued, ATOMS);
    assert_eq!(x.accounts()[&miner].balance, 53);
    assert!(!x.submit(p.clone()).unwrap());
    x.submit(r.clone()).unwrap();
    for i in 1..=3 {
        let block = mine(&y, &miner, vec![], START + i);
        y.insert(block.clone(), NOW).unwrap();
        x.insert(block, NOW).unwrap();
    }
    assert_eq!(x.tip(), y.tip());
    assert_eq!(x.accounts(), y.accounts());
    assert_eq!(x.pool(), vec![p.clone(), q.clone(), r.clone()]);
    assert_eq!(x.payment(&r.id()), Some(r.clone()));
    drop(x);
    let mut restored = a.open(&n);
    assert_eq!(restored.pool_ids(), vec![p.id(), q.id(), r.id()]);
    let competitor = alice.pay(&n.id(), &miner, 100, 1, 1).unwrap();
    let block = mine(&restored, &miner, vec![competitor], START + 4);
    restored.insert(block, NOW).unwrap();
    assert!(restored.pool().is_empty());
    assert!(!restored.accounts().contains_key(&bob.address()));
}

#[test]
fn interrupted_append_discards_only_unpublished_tail_and_detects_committed_damage() {
    let d = Directory::new();
    let net = network();
    let mut c = d.open(&net);
    assert!(Chain::open(&d.0, net.clone(), NOW).is_err());
    let miner = "1".repeat(64);
    let mut wrong = mine(&c, &miner, vec![], START);
    wrong.parent = "2".repeat(64);
    assert!(c.insert(wrong, NOW).is_err());
    assert_eq!(c.tip(), &net.genesis());
    c.insert(mine(&c, &miner, vec![], START), NOW).unwrap();
    let expected = c.tip().clone();
    drop(c);
    let log = d.0.join("events");
    let size = fs::metadata(&log).unwrap().len();
    fs::write(d.0.join("HEAD.next"), b"stage").unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(b"partial")
        .unwrap();
    let mut recovered = d.open(&net);
    assert_eq!(recovered.tip(), &expected);
    assert_eq!(fs::metadata(&log).unwrap().len(), size);
    assert!(!d.0.join("HEAD.next").exists());
    let next = mine(&recovered, &miner, vec![], START + 1);
    let next_id = next.id();
    assert!(recovered.insert(next, NOW).unwrap());
    drop(recovered);
    // A crash after staging but before the first log byte needs no truncate.
    fs::write(d.0.join("HEAD.next"), b"stage").unwrap();
    let reopened = d.open(&net);
    assert_eq!(reopened.tip().id, next_id);
    drop(reopened);
    assert!(!d.0.join("HEAD.next").exists());
    assert!(Chain::open(&d.0, Network::dev("other", START).unwrap(), NOW).is_err());
    let size = fs::metadata(&log).unwrap().len();
    fs::OpenOptions::new()
        .write(true)
        .open(&log)
        .unwrap()
        .set_len(size - 1)
        .unwrap();
    assert!(Chain::open(&d.0, net, NOW).is_err());
}

#[test]
fn intact_journal_with_invalid_block_cannot_replace_native_verification() {
    let d = Directory::new();
    let n = network();
    let chain = d.open(&n);
    let mut bad = mine(&chain, &"a".repeat(64), vec![], START);
    bad.difficulty += 1;
    drop(chain);
    let mut journal = Journal::open(&d.0, &n.id(), |_| Ok(())).unwrap();
    journal
        .append(&serde_json::to_vec(&Event::Block(bad)).unwrap())
        .unwrap();
    drop(journal);
    assert!(Chain::open(&d.0, n, NOW).is_err());
}

#[test]
fn pool_capacity_and_duplicate_identity_survive_replay() {
    let d = Directory::new();
    let n = network();
    let mut c = d.open(&n);
    let owner = Wallet::generate();
    let payee = "3".repeat(64);
    c.insert(mine(&c, &owner.address(), vec![], START), NOW)
        .unwrap();
    let payment = |nonce: usize| owner.pay(&n.id(), &payee, 1, 1, nonce as u64).unwrap();
    for nonce in 1..=MAX_POOL {
        assert!(c.submit(payment(nonce)).unwrap());
    }
    let first = c.pool()[0].clone();
    let next = payment(MAX_POOL + 1);
    assert!(!c.submit(first.clone()).unwrap());
    assert!(c.submit(next.clone()).is_err());
    drop(c);
    let mut c = d.open(&n);
    assert_eq!(c.pool_ids().len(), MAX_POOL);
    assert!(!c.submit(first.clone()).unwrap());
    assert!(c.submit(next.clone()).is_err());
    c.insert(mine(&c, &payee, vec![first], START + 1), NOW)
        .unwrap();
    assert!(c.submit(next).unwrap());
}
