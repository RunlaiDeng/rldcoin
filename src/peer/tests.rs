use super::*;
use crate::pow::Network;
#[cfg(feature = "wallet")]
use crate::wallet::Wallet;
use std::{fs, path::PathBuf, time::Instant};

struct Lab(PathBuf);
impl Lab {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("rld-peer-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir)?;
        Ok(Self(dir))
    }
    fn open(&self, name: &str, net: &Network) -> Result<Arc<Mutex<Chain>>> {
        Ok(Arc::new(Mutex::new(Chain::open(
            &self.0.join(name),
            net.clone(),
            now(),
        )?)))
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wait(check: impl Fn() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(
            start.elapsed() < Duration::from_secs(12),
            "peer convergence timeout"
        );
        thread::sleep(Duration::from_millis(40));
    }
}

fn mine(ledger: &Mutex<Chain>, miner: &str, time: u64) -> Result<String> {
    let mut chain = ledger.lock().unwrap();
    let block = chain
        .net()
        .mine(
            chain.tip(),
            chain.accounts(),
            miner,
            chain.pool(),
            time,
            5000,
        )?
        .context("dev mining budget")?;
    ensure!(chain.insert(block, now())?, "local block was not selected");
    Ok(chain.tip().id.clone())
}

#[cfg(feature = "wallet")]
#[test]
fn discovers_third_node_then_transfers_and_recovers_without_bootstrap() -> Result<()> {
    let lab = Lab::new()?;
    let net = Network::dev("public-gossip", 10_000)?;
    let (a, b, c) = (
        lab.open("a", &net)?,
        lab.open("b", &net)?,
        lab.open("c", &net)?,
    );
    let (alice, bob) = (Wallet::generate(), Wallet::generate());
    let first = mine(&a, &alice.address(), 10_001)?;
    let local = "127.0.0.1:0".parse()?;
    let p = start(a.clone(), local, vec![], None)?;
    let q = start(b.clone(), local, vec![p.local_addr()], None)?;
    let r = start(c.clone(), local, vec![q.local_addr()], None)?;
    wait(|| {
        p.peers().contains(&r.local_addr())
            && r.peers().contains(&p.local_addr())
            && c.lock().unwrap().tip().id == first
    });
    // Remove the only bootstrap endpoint. A and C must exchange payment data directly.
    let old_addr = q.local_addr();
    drop(q);
    drop(b);
    let tx = alice.pay(&net.id(), &bob.address(), 123, 1, 1)?;
    push(p.local_addr(), &net.id(), tx.clone())?;
    wait(|| c.lock().unwrap().payment(&tx.id()).is_some());
    let second = mine(&c, &bob.address(), 10_002)?;
    wait(|| a.lock().unwrap().tip().id == second);
    let report = status(p.local_addr(), &net.id(), Some(&alice.address()))?;
    assert_eq!(report["nonce"], 1);
    assert_eq!(report["balance"], (crate::ATOMS - 124).to_string());
    assert_eq!(report["pending"], 0);
    assert_eq!(report["tip"], second);
    assert!(status(p.local_addr(), &"f".repeat(64), None).is_err());
    // A fresh process identity can serve the same database.
    let reopened = lab.open("b", &net)?;
    let _q = start(reopened.clone(), old_addr, vec![], None)?;
    wait(|| reopened.lock().unwrap().tip().id == second);
    Ok(())
}

#[test]
fn bidirectional_sync_downloads_multiple_pages_before_reorg() -> Result<()> {
    let lab = Lab::new()?;
    let net = Network::dev("multiframe-fork", 10_000)?;
    let (a, b) = (lab.open("a", &net)?, lab.open("b", &net)?);
    for i in 1..=67 {
        mine(&a, &"a".repeat(64), 10_000 + i * 10)?;
    }
    for i in 1..=66 {
        mine(&b, &"b".repeat(64), 10_000 + i)?;
    }
    let old = a.lock().unwrap().tip().clone();
    let best = b.lock().unwrap().tip().clone();
    assert!(old.height > best.height && old.total_work < best.total_work);
    let local = "127.0.0.1:0".parse()?;
    let p = start(a.clone(), local, vec![], None)?;
    let _q = start(b.clone(), local, vec![p.local_addr()], None)?;
    wait(|| *a.lock().unwrap().tip() == best);
    assert_eq!(*b.lock().unwrap().tip(), best);
    assert!(a.lock().unwrap().contains(&old.id));
    Ok(())
}

#[test]
fn bounded_frames_and_cached_discovery_scope() {
    for size in [0, (CONTROL + 1) as u32, u32::MAX] {
        let mut header = &size.to_be_bytes()[..];
        assert!(read::<Request>(&mut header, CONTROL).is_err());
    }
    let mut buf = vec![];
    assert!(send(&mut buf, &"x".repeat(CONTROL), CONTROL).is_err());
    assert!(buf.is_empty());
    let local = "127.0.0.1:18807".parse().unwrap();
    let global = "1.1.1.1:18807".parse().unwrap();
    let private = "192.168.0.2:18807".parse().unwrap();
    let public_listener = "0.0.0.0:18807".parse().unwrap();
    assert_eq!(
        cached_seeds(public_listener, vec![local, private, global, global]),
        [global]
    );
    let mut candidates = vec![global, private, local];
    candidates.extend((1..50).map(|port| SocketAddr::new(local.ip(), 21000 + port)));
    let result = cached_seeds(local, candidates);
    assert_eq!(result.len(), 16);
    assert!(result.iter().all(|a| a.ip().is_loopback() && *a != local));
}

#[test]
fn rejects_removed_sync_and_requires_valid_page_header() -> Result<()> {
    let lab = Lab::new()?;
    let net = Network::dev("strict-relay", 1000)?;
    let local = "127.0.0.1:0".parse()?;
    let peer = start(lab.open("a", &net)?, local, vec![], None)?;
    let query = peer.shared.query(local)?;
    let obsolete = json!({
        "network": net.id(),
        "command": {"Sync": {"port": 8888, "query": {
            "locator": [net.id()], "known": [], "offset": 0
        }}}
    });
    assert!(serde_json::from_value::<Request>(obsolete).is_err());
    for (tip, blocks) in [
        (Value::Null, 0),
        (json!("abcd"), 0),
        (json!(net.id()), CATCHUP_BLOCKS + 1),
    ] {
        let header = json!({"tip": tip, "hints": [], "offset": 0, "blocks": blocks, "keep": false});
        let mut frame = Vec::new();
        send(&mut frame, &header, CONTROL)?;
        frame.extend_from_slice(&[0, 0, 0, 1, 0]);
        let mut input = frame.as_slice();
        assert!(peer.shared.read_relay_page(&mut input, &query).is_err());
        // A bad header is rejected before reading any following data.
        assert_eq!(input.len(), 5);
    }
    Ok(())
}

#[test]
fn one_way_contacts_can_push_competing_forks_across_pages() -> Result<()> {
    let lab = Lab::new()?;
    let net = Network::dev("outbound-only", 10_000)?;
    let (a, b) = (lab.open("a", &net)?, lab.open("b", &net)?);
    for i in 1..=66 {
        mine(&a, &"a".repeat(64), 10_000 + i)?;
    }
    for i in 1..=68 {
        mine(&b, &"b".repeat(64), 10_000 + i)?;
    }
    let best = b.lock().unwrap().tip().clone();
    let p = start(a.clone(), "127.0.0.1:0".parse()?, vec![], None)?;
    // A manual, outbound-only exchange bypasses the automatic dial scheduler.
    let remote = Shared {
        identity: Identity::new()?,
        network: net.id(),
        chain: b,
        book: Mutex::new(Book::new(
            "127.0.0.1:1".parse()?,
            "127.0.0.1:1".parse()?,
            vec![p.local_addr()],
        )?),
        port: p.local_addr().port(),
        stop: AtomicBool::new(false),
        sessions: relay::Slots::default(),
    };
    // Advertise the receiver's own address so no reverse dial is eligible.
    assert!(remote.sync(p.local_addr())?);
    wait(|| p.shared.book().cursor(p.local_addr()).block.is_some());
    assert!(p.peers().is_empty());
    remote.sync(p.local_addr())?;
    wait(|| *a.lock().unwrap().tip() == best);
    Ok(())
}

#[test]
fn live_seed_refresh_requires_verified_tip_before_mining() -> Result<()> {
    let lab = Lab::new()?;
    let network = Network::testnet();
    let local = "127.0.0.1:0".parse()?;
    let seed = start(lab.open("a", &network)?, local, vec![], None)?;
    let node = start(lab.open("b", &network)?, local, vec![], None)?;
    assert!(!node.caught_up());
    node.refresh_seeds(vec![seed.local_addr()])?;
    wait(|| node.caught_up());
    let view = status(node.local_addr(), &network.id(), None)?;
    assert_eq!(view["locator"], json!([network.id()]));
    for key in ["address", "balance", "nonce"] {
        assert!(view.get(key).is_none());
    }
    assert_eq!(view["pruned_through"], 0);
    assert!(
        view["storage_bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 0)
    );
    node.refresh_seeds(vec![])?;
    assert!(node.peers().contains(&seed.local_addr()));
    Ok(())
}

#[test]
fn catchup_stays_bounded_and_does_not_trust_tip_claims() -> Result<()> {
    let lab = Lab::new()?;
    // Use a dev chain only here to exercise multi-page wire logic cheaply.
    let net = Network::dev("wire-pages", 1000)?;
    let a = lab.open("a", &net)?;
    let b = lab.open("b", &net)?;
    let miner = "ab".repeat(32);
    for i in 1..=70 {
        mine(&a, &miner, 1000 + i * 10)?;
    }
    let shared =
        |chain: Arc<Mutex<Chain>>, addr: SocketAddr, other: SocketAddr| -> Result<Shared> {
            Ok(Shared {
                identity: Identity::new()?,
                network: net.id(),
                chain,
                book: Mutex::new(Book::new(addr, addr, vec![other])?),
                port: addr.port(),
                stop: AtomicBool::new(false),
                sessions: relay::Slots::default(),
            })
        };
    let one = "127.0.0.1:9911".parse()?;
    let two = "127.0.0.1:9912".parse()?;
    let first = shared(a.clone(), one, two)?;
    let second = shared(b.clone(), two, one)?;
    let page = first.page(two, &second.query(one)?)?;
    assert_eq!(page.blocks.len(), CATCHUP_BLOCKS);
    let query = second.query(one)?;
    assert!(second.receive(one, query, page)?);
    second.book().finish(one, Ok(true));
    assert!(!second.book().caught_up());
    let mut page = first.page(two, &second.query(one)?)?;
    assert_eq!(page.blocks.len(), 6);
    page.tip = "11".repeat(32);
    second.receive(one, second.query(one)?, page)?;
    assert_eq!(*second.chain()?.tip(), *first.chain()?.tip());
    assert!(!second.book().caught_up());
    let page = first.page(two, &second.query(one)?)?;
    second.receive(one, second.query(one)?, page)?;
    assert!(second.book().caught_up());
    Ok(())
}

#[cfg(feature = "wallet")]
#[test]
fn compact_history_amortizes_pages_without_skipping_validation() -> Result<()> {
    let lab = Lab::new()?;
    let net = Network::dev("packed-page", 10_000)?;
    let owner = Wallet::generate();
    let a = lab.open("a", &net)?;
    let b = lab.open("b", &net)?;
    for i in 1..=65 {
        if i > 1 {
            let tx = owner.pay(&net.id(), &"22".repeat(32), 10, 1, i - 1)?;
            assert!(a.lock().unwrap().submit(tx)?);
        }
        mine(&a, &owner.address(), 10_000 + 10 * i)?;
    }
    let shared =
        |chain: Arc<Mutex<Chain>>, addr: SocketAddr, other: SocketAddr| -> Result<Shared> {
            Ok(Shared {
                identity: Identity::new()?,
                network: net.id(),
                chain,
                book: Mutex::new(Book::new(addr, addr, vec![other])?),
                port: addr.port(),
                stop: AtomicBool::new(false),
                sessions: relay::Slots::default(),
            })
        };
    let one = "127.0.0.1:9921".parse()?;
    let two = "127.0.0.1:9922".parse()?;
    let first = shared(a, one, two)?;
    let second = shared(b, two, one)?;
    let query = second.query(one)?;
    let page = first.page(two, &query)?;
    assert_eq!(page.blocks.len(), CATCHUP_BLOCKS);
    let expanded = serde_json::to_vec(&page.blocks)?.len();
    let mut packed = Vec::new();
    relay::write_page(&mut packed, &net.id(), &query, page, true)?;
    assert!(packed.len() < expanded / 2);
    assert!(
        second
            .read_relay_page(&mut &packed[..packed.len() - 1], &query)
            .is_err()
    );
    let (page, keep) = second.read_relay_page(&mut &packed[..], &query)?;
    assert!(keep);
    assert!(second.receive(one, query, page)?);
    let query = second.query(one)?;
    let page = first.page(two, &query)?;
    assert_eq!(page.blocks.len(), 1);
    let mut next = Vec::new();
    relay::write_page(&mut next, &net.id(), &query, page, false)?;
    let (page, keep) = second.read_relay_page(&mut &next[..], &query)?;
    assert!(!keep);
    second.receive(one, query, page)?;
    assert_eq!(first.chain()?.tip(), second.chain()?.tip());
    assert_eq!(first.chain()?.accounts(), second.chain()?.accounts());
    Ok(())
}

#[cfg(feature = "wallet")]
#[test]
fn batch_submission_preserves_order_and_individual_admission() -> Result<()> {
    let lab = Lab::new()?;
    let net = Network::dev("batch-relay", 10_000)?;
    let funds = Wallet::generate();
    let chain = lab.open("pool", &net)?;
    mine(&chain, &funds.address(), 10_001)?;
    let peer = start(chain.clone(), "127.0.0.1:0".parse()?, vec![], None)?;
    let addr = peer.local_addr();
    let txs = (1..=65)
        .map(|nonce| funds.pay(&net.id(), &"ef".repeat(32), 1, 1, nonce))
        .collect::<Result<Vec<_>>>()?;
    // Binary submissions are mandatory even for a single payment.
    let obsolete = json!({"network": net.id(), "command": {"Push": txs[0]}});
    assert!(serde_json::from_value::<Request>(obsolete).is_err());
    assert!(push_many(addr, &net.id(), &[]).is_err());
    assert!(push_many(addr, &net.id(), &txs).is_err());
    let err = push_many(addr, &net.id(), &[txs[0].clone(), txs[2].clone()]).unwrap_err();
    assert!(err.to_string().contains("after 1 acknowledgments"));
    assert_eq!(chain.lock().unwrap().pool_ids(), [txs[0].id()]);
    // Idempotent resubmission plus a batch spanning two binary frames.
    push_many(addr, &net.id(), &txs[..64])?;
    let ids: Vec<_> = txs[..64].iter().map(Payment::id).collect();
    assert_eq!(chain.lock().unwrap().pool_ids(), ids);
    Ok(())
}

#[cfg(feature = "wallet")]
#[test]
fn evicted_reference_retries_inline_and_unknown_tip_defers_pending() -> Result<()> {
    let lab = Lab::new()?;
    let net = Network::dev("relay-race", 10_000)?;
    let funds = Wallet::generate();
    let a = lab.open("a", &net)?;
    let b = lab.open("b", &net)?;
    let funded = mine(&a, &funds.address(), 10_001)?;
    let block = a.lock().unwrap().block(&funded).unwrap();
    b.lock().unwrap().insert(block, now())?;
    let local = "127.0.0.1:0".parse()?;
    let first = start(a.clone(), local, vec![], None)?;
    let second = start(b.clone(), local, vec![], None)?;
    let tx = funds.pay(&net.id(), &"ab".repeat(32), 1, 1, 1)?;
    a.lock().unwrap().submit(tx.clone())?;
    first.shared.book().learn(
        second.local_addr(),
        vec![],
        Cursor {
            block: Some(funded.clone()),
            ..Cursor::default()
        },
    );
    let height_two = mine(&a, &funds.address(), 10_002)?;
    assert_eq!(
        first.shared.query(second.local_addr())?.locator[0],
        height_two
    );
    let q = second.shared.query(first.local_addr())?;
    let mut stale = second.shared.query(first.local_addr())?;
    stale.known.push(tx.id());
    let mut refs = vec![];
    relay::write_page(
        &mut refs,
        &net.id(),
        &stale,
        first.shared.page(second.local_addr(), &stale)?,
        false,
    )?;
    assert!(
        second
            .shared
            .read_relay_page(&mut &refs[..], &stale)
            .is_err()
    );
    assert_eq!(b.lock().unwrap().tip().id, funded);
    let mut full = vec![];
    relay::write_page(
        &mut full,
        &net.id(),
        &q,
        first.shared.page(second.local_addr(), &q)?,
        false,
    )?;
    assert!(full.len() > refs.len());
    let (page, _) = second.shared.read_relay_page(&mut &full[..], &q)?;
    b.lock().unwrap().submit(tx)?;
    let remote = first.shared.query(second.local_addr())?;
    assert!(
        second
            .shared
            .page(first.local_addr(), &remote)?
            .payments
            .is_empty()
    );
    second.shared.receive(first.local_addr(), q, page)?;
    assert_eq!(b.lock().unwrap().tip().id, height_two);
    assert_eq!(b.lock().unwrap().pending_count(), 0);
    Ok(())
}
