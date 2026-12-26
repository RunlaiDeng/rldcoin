use super::*;
use crate::runtime::Application;
use ed25519_dalek::{Signer, SigningKey};
use rld_protocol::model::{Command, Operation};

struct Sandbox(PathBuf);

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> Result<(Sandbox, Spool, Peer)> {
    let path = std::env::temp_dir().join(format!(
        "rld-receipts-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir(&path)?;
    let root = Sandbox(path);
    let spool = Spool::open(&root.0, Id([1; 32]), rld_protocol::MAX_CAPSULE as u64, 16)?;
    let peer = Peer {
        identity: Id(SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes()),
        domain: Id([3; 32]),
        endpoint: String::new(),
        certificate_pem: String::new(),
        certificate_sha256: Id::ZERO,
    };
    Ok((root, spool, peer))
}

fn packet(spool: &Spool, peer: &Peer, n: u8) -> Result<Id> {
    // Custody only. The dummy payload is never submitted to an executor.
    spool.retain(&Dispatch {
        destination: peer.domain,
        message: Application::Operation(Operation {
            currency: spool.currency,
            home: peer.domain,
            nonce: Id([n; 32]),
            command: Command::LocalTransfer {
                inputs: vec![],
                outputs: vec![],
                fees: vec![],
                lifts: vec![],
            },
            covers: vec![],
            authorizations: vec![],
        }),
    })
}

fn exchange(currency: Id, items: Vec<Fragment>, n: u8) -> Exchange {
    Exchange {
        currency,
        sender: Id::ZERO,
        challenge: Id([n; 32]),
        nonce: Id([n; 32]),
        sequence: n.into(),
        items,
        advertisement: Advertisement {
            currency,
            identity: Id::ZERO,
            sequence: n.into(),
            domains: vec![],
            hints: vec![],
            signature: empty(),
        },
        signature: empty(),
    }
}

fn reply(peer: &Peer, e: &Exchange, mut retained: Vec<Id>) -> Acknowledgment {
    retained.sort();
    let mut ack = Acknowledgment {
        currency: e.currency,
        identity: peer.identity,
        challenge: e.challenge,
        nonce: e.nonce,
        request_digest: Id::digest(&exchange_bytes(e)),
        retained,
        signature: empty(),
    };
    let key = SigningKey::from_bytes(&[2; 32]);
    ack.signature = Signature {
        key: peer.identity,
        bytes: Blob(key.sign(&ack_bytes(&ack)).to_bytes().to_vec()),
    };
    ack
}

fn records(spool: &Spool) -> Result<usize> {
    Ok(fs::read_dir(spool.root.join("receipts/objects"))?.count())
}

#[test]
fn polls_without_custody_verify_the_reply_but_write_no_receipt() -> Result<()> {
    let (_root, spool, peer) = fixture()?;
    let idle = exchange(spool.currency, vec![], 1);
    let mut ack = reply(&peer, &idle, vec![]);
    spool.retain_ack(&peer, &idle, &ack)?;
    ack.signature.bytes.0[0] ^= 1;
    assert!(spool.retain_ack(&peer, &idle, &ack).is_err());

    let id = packet(&spool, &peer, 1)?;
    let items = spool.pending(peer.identity, 0)?;
    assert_eq!(items.len(), 1);
    let e = exchange(spool.currency, items, 2);
    spool.retain_ack(&peer, &e, &reply(&peer, &e, vec![]))?;
    assert_eq!(records(&spool)?, 0);
    assert!(!spool.has_receipt(peer.identity, id));
    assert_eq!(spool.pending(peer.identity, 0)?, e.items);
    Ok(())
}

#[test]
fn capacity_covers_all_indexes_and_confirmations_survive_restart() -> Result<()> {
    let (root, mut spool, peer) = fixture()?;
    let ids = vec![packet(&spool, &peer, 1)?, packet(&spool, &peer, 2)?];
    let e = exchange(spool.currency, spool.pending(peer.identity, 0)?, 1);
    let ack = reply(&peer, &e, ids.clone());
    let payload: usize = e.items.iter().map(|f| f.bytes.0.len()).sum();
    let size = encode(&(&e, &ack)).len() + ids.len() * encode(&Id::ZERO).len();
    // Model a nearly-full spool where only the final index cannot fit.
    spool.max_bytes = (1024 + payload + size - 1) as u64;
    let error = spool.retain_ack(&peer, &e, &ack).unwrap_err();
    assert!(error.to_string().contains("capacity exhausted"));
    assert_eq!(records(&spool)?, 0);
    assert_eq!(spool.pending(peer.identity, 0)?.len(), 2);

    spool.max_bytes += 1;
    spool.retain_ack(&peer, &e, &ack)?;
    drop(spool);
    let spool = Spool::open(&root.0, e.currency, rld_protocol::MAX_CAPSULE as u64, 16)?;
    assert!(spool.pending(peer.identity, 0)?.is_empty());
    let retry = exchange(spool.currency, e.items, 2);
    spool.retain_ack(&peer, &retry, &reply(&peer, &retry, ids))?;
    assert_eq!(records(&spool)?, 1);
    Ok(())
}

#[test]
fn empty_fragment_staging_can_resume_but_unexplained_bytes_are_preserved() -> Result<()> {
    let (_sender_root, sender, peer) = fixture()?;
    let id = packet(&sender, &peer, 1)?;
    let fragment = sender.pending(peer.identity, 0)?.remove(0);
    let (root, receiver, _) = fixture()?;
    let stage = root.0.join("incoming").join(id.to_string());
    fs::create_dir(&stage)?;
    drop(receiver);

    let receiver = Spool::open(
        &root.0,
        sender.currency,
        rld_protocol::MAX_CAPSULE as u64,
        16,
    )?;
    assert_eq!(receiver.retain_fragment(&fragment)?, Some(id));
    assert!(!stage.exists());

    // An empty leftover after redundant chunk removal cannot stall other IDs.
    fs::create_dir(&stage)?;
    packet(&receiver, &peer, 2)?;
    let residue = stage.join("00000000.chunk");
    fs::write(&residue, b"unknown")?;
    assert!(packet(&receiver, &peer, 3).is_err());
    assert_eq!(fs::read(residue)?, b"unknown");
    Ok(())
}
