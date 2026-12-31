use super::*;
#[cfg(feature = "wallet")]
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

#[cfg(feature = "wallet")]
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
fn legacy_journal_recovers_interrupted_tail_and_migrates_once() {
    let d = Directory::new();
    let net = network();
    let source = Directory::new();
    let mut c = source.open(&net);
    assert!(Chain::open(&source.0, net.clone(), NOW).is_err());
    let miner = "1".repeat(64);
    let one = mine(&c, &miner, vec![], START);
    c.insert(one.clone(), NOW).unwrap();
    let mut log = Journal::open(&d.0, &net.id(), |_| Ok(())).unwrap();
    log.append(&serde_json::to_vec(&Event::Block(one)).unwrap())
        .unwrap();
    drop(log);
    let legacy = d.0.join("events");
    let bytes = fs::read(&legacy).unwrap();
    fs::write(d.0.join("HEAD.next"), b"stage").unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&legacy)
        .unwrap()
        .write_all(b"partial")
        .unwrap();
    let mut migrated = d.open(&net);
    assert_eq!(migrated.tip(), c.tip());
    assert_eq!(migrated.accounts(), c.accounts());
    assert_eq!(fs::read(&legacy).unwrap(), bytes);
    assert!(!d.0.join("HEAD.next").exists());
    let next = mine(&migrated, &miner, vec![], START + 1);
    migrated.insert(next.clone(), NOW).unwrap();
    drop(migrated);
    assert_eq!(d.open(&net).tip().id, next.id());
    assert!(Chain::open_fast(&d.0, Network::default(), NOW).is_err());
    let mut log = Journal::open(&d.0, &net.id(), |_| Ok(())).unwrap();
    log.append(&serde_json::to_vec(&Event::Block(next)).unwrap())
        .unwrap();
    drop(log);
    assert!(Chain::open_fast(&d.0, net, NOW).is_err());
}

#[test]
fn legacy_damaged_or_invalid_history_never_publishes_a_snapshot() {
    let net = network();
    let source = Directory::new();
    let c = source.open(&net);
    for truncated in [true, false] {
        let d = Directory::new();
        let mut block = mine(&c, &"a".repeat(64), vec![], START);
        if !truncated {
            block.difficulty += 1;
        }
        let mut log = Journal::open(&d.0, &net.id(), |_| Ok(())).unwrap();
        log.append(&serde_json::to_vec(&Event::Block(block)).unwrap())
            .unwrap();
        drop(log);
        if truncated {
            let events = d.0.join("events");
            let size = events.metadata().unwrap().len();
            fs::OpenOptions::new()
                .write(true)
                .open(events)
                .unwrap()
                .set_len(size - 1)
                .unwrap();
        }
        assert!(Chain::open_fast(&d.0, net.clone(), NOW).is_err());
        assert!(!d.0.join("ledger.redb").exists());
    }
}

#[test]
fn pruned_fork_below_retained_history_is_not_final() -> Result<()> {
    let (dir, other) = (Directory::new(), Directory::new());
    let net = network();
    let (mut x, mut y) = (dir.open(&net), other.open(&net));
    for i in 1..=80 {
        x.insert(mine(&x, &"1".repeat(64), vec![], START + 10 * i), NOW)?;
    }
    let tip = x.tip().clone();
    assert!(x.prune(31).is_err());
    assert_eq!(x.prune(32)?, 48);
    assert_eq!(x.prune(32)?, 0);
    assert!(x.after(&[net.id()], 100).is_empty());
    assert_eq!(x.after(&[x.disk.at(48)?], 100).len(), 32);
    assert!(crate::archive::export(&x, &dir.0.join("partial")).is_err());
    assert!(!dir.0.join("partial").exists());
    drop(x);
    assert!(Chain::open(&dir.0, net.clone(), NOW).is_err());
    let mut x = Chain::open_fast(&dir.0, net.clone(), NOW)?;
    assert_eq!(x.tip(), &tip);
    for i in 1..=64 {
        let block = mine(&y, &"2".repeat(64), vec![], START + i);
        y.insert(block.clone(), NOW)?;
        x.insert(block, NOW)?;
    }
    assert_eq!(x.tip(), y.tip());
    assert_eq!(x.accounts(), y.accounts());
    drop(x);
    assert_eq!(Chain::open_fast(&dir.0, net, NOW)?.tip(), y.tip());
    Ok(())
}

#[cfg(feature = "wallet")]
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

#[cfg(feature = "wallet")]
#[test]
fn empty_extension_does_not_rewrite_or_lose_the_pool() -> Result<()> {
    let dir = Directory::new();
    let n = network();
    let owner = Wallet::generate();
    let addr = owner.address();
    let mut c = dir.open(&n);
    c.insert(mine(&c, &addr, vec![], START), NOW)?;
    let tx = owner.pay(&n.id(), &"2".repeat(64), ATOMS - 1, 1, 1)?;
    c.submit(tx.clone())?;
    c.insert(mine(&c, &addr, vec![], START + 1), NOW)?;
    let next = owner.pay(&n.id(), &"3".repeat(64), ATOMS - 1, 1, 2)?;
    assert!(c.submit(next.clone())?);
    drop(c);
    let restored = dir.open(&n);
    assert_eq!(restored.pool(), [tx, next]);
    assert_eq!(restored.pool.projected[&addr].balance, 0);
    Ok(())
}

#[test]
fn new_best_tip_before_pruning_watermark_restarts_and_advances() -> Result<()> {
    let (a, b) = (Directory::new(), Directory::new());
    let n = network();
    let (mut x, mut y) = (a.open(&n), b.open(&n));
    for i in 1..=140 {
        x.insert(mine(&x, &"1".repeat(64), vec![], START + 30 * i), NOW)?;
    }
    x.prune_incremental(32)?;
    for i in 1..=80 {
        let block = mine(&y, &"2".repeat(64), vec![], START + i);
        y.insert(block.clone(), NOW)?;
        x.insert(block, NOW)?;
    }
    assert_eq!(x.tip(), y.tip());
    assert!(x.tip().height < x.pruned_through());
    drop(x);
    let mut x = Chain::open_fast(&a.0, n, NOW)?;
    assert_eq!(x.tip(), y.tip());
    assert!(x.insert(mine(&x, &"3".repeat(64), vec![], START + 81), NOW)?);
    Ok(())
}

#[cfg(feature = "node")]
#[test]
fn direct_catchup_batch_checks_every_block_before_committing() -> Result<()> {
    let (a, b) = (Directory::new(), Directory::new());
    let n = network();
    let (mut source, mut restored) = (a.open(&n), b.open(&n));
    for i in 1..=8 {
        let block = mine(&source, &format!("{i:064x}"), vec![], START + i * 10);
        source.insert(block, NOW)?;
    }
    let page = source.after(&restored.locator(), 8);
    let mut bad = page.clone();
    bad[7].state_root = "1".repeat(64);
    assert!(restored.accept_batch(&bad, NOW).is_err());
    assert_eq!(*restored.tip(), n.genesis());
    assert!(!restored.contains(&page[0].id()));
    drop(restored);
    let mut restored = b.open(&n);
    restored.accept_batch(&page, NOW)?;
    assert_eq!(source.tip(), restored.tip());
    drop(restored);
    let restored = b.open(&n);
    assert_eq!(restored.accounts(), source.accounts());
    assert_eq!(restored.after(&[n.id()], 8), page);
    Ok(())
}

#[test]
fn large_signature_template_keeps_fifo_and_respects_block_bytes() -> Result<()> {
    // Shape-only fixture. Signature verification is covered separately with
    // real keys. No mock transaction is admitted to the chain.
    let d = Directory::new();
    let n = Network::candidate(START)?;
    let mut c = d.open(&n);
    let suite = crate::Suite::SlhDsaSha2_192s;
    let key = vec![7; suite.key_size()];
    let mut block = Block {
        network: n.id(),
        parent: n.id(),
        height: u64::MAX,
        timestamp: u64::MAX,
        difficulty: u64::MAX,
        miner: "22".repeat(32),
        state_root: "33".repeat(32),
        nonce: u64::MAX,
        transactions: Vec::new(),
    };
    c.pool.pending = (1..=32)
        .map(|nonce| Payment {
            network: n.id(),
            sender: suite.address(&key),
            recipient: block.miner.clone(),
            amount: 1,
            fee: 1,
            nonce,
            public_key: suite.encode(&key),
            signature: "ab".repeat(suite.signature_size()),
        })
        .collect();
    block.transactions = c.block_payments();
    assert_eq!(block.transactions, c.pool.pending[..24]);
    assert!(serde_json::to_vec(&block)?.len() < n.max_block_bytes());
    assert_eq!(compact::decode(&compact::encode(&block)?)?, block);
    block.transactions.push(c.pool.pending[24].clone());
    assert!(serde_json::to_vec(&block)?.len() > n.max_block_bytes());
    assert_eq!(c.pool.pending.len(), 32);
    Ok(())
}
