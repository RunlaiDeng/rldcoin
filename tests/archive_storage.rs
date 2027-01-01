//! Only stopped, disposable development databases are altered by these tests.
use anyhow::{Context, Result};
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use rld::{
    chain::Chain,
    payment::Payment,
    pow::{Block, Network},
    wallet::Wallet,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const BODIES: TableDefinition<(u64, &str), &[u8]> = TableDefinition::new("bodies");
const ACCOUNTS: TableDefinition<&str, &[u8]> = TableDefinition::new("accounts");
const BEST: TableDefinition<u64, &str> = TableDefinition::new("best");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta-1");
const KEYS: TableDefinition<(u64, &[u8]), &[u8]> = TableDefinition::new("segment-keys-v1");
const NOW: u64 = 1_000;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        let path =
            std::env::temp_dir().join(format!("rld-recover-{:032x}", rand::random::<u128>()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mine(c: &Chain, miner: &str, txs: Vec<Payment>) -> Result<Block> {
    c.net()
        .mine(
            c.tip(),
            c.accounts(),
            miner,
            txs,
            c.tip().timestamp + 10,
            10_000,
        )?
        .context("devnet work limit")
}

fn cli(domain: &str, action: &str, data: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rld"));
    cmd.args(["--devnet", domain, "--start", "100", action, "--data"])
        .arg(data);
    cmd
}

fn recover(domain: &str, source: &Path, data: &Path, tip: &str, success: bool) -> Result<()> {
    let result = cli(domain, "recover", data)
        .arg("--source")
        .arg(source)
        .arg("--expected-tip")
        .arg(tip)
        .output()?;
    assert_eq!(
        result.status.success(),
        success,
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    if !success {
        assert!(!data.join("ledger.redb").exists());
    }
    Ok(())
}

#[test]
fn recover_signed_history_and_losing_fork_without_derived_state() -> Result<()> {
    let tmp = Scratch::new()?;
    let src = tmp.0.join("survivor");
    let dst = tmp.0.join("replay");
    let net = Network::dev("quiet", 100)?;
    let mut c = Chain::open(&src, net.clone(), NOW)?;
    let payer = Wallet::generate();
    let miner = payer.address();
    let recipient = "b".repeat(64);
    let first = mine(&c, &miner, vec![])?;
    c.insert(first.clone(), NOW)?;
    let tx = payer.pay(&net.id(), &recipient, 123, 7, 1)?;
    let signed = mine(&c, &miner, vec![tx])?;
    c.insert(signed.clone(), NOW)?;
    let second = payer.pay(&net.id(), &recipient, 321, 7, 2)?;
    let fork = mine(&c, &recipient, vec![second.clone()])?;
    let shared = mine(&c, &miner, vec![second])?;
    c.insert(shared.clone(), NOW)?;
    c.insert(mine(&c, &miner, vec![])?, NOW)?;
    assert!(!c.insert(fork.clone(), NOW)?);
    let tip = c.tip().clone();
    let balances = c.accounts().clone();
    drop(c);

    let db = Database::open(src.join("ledger.redb"))?;
    let write = db.begin_write()?;
    {
        let mut table = write.open_table(BODIES)?;
        let id = signed.id();
        let key = (signed.height, id.as_str());
        let mut frame = table.get(key)?.context("signed body")?.value().to_vec();
        assert!(frame.starts_with(b"RLD"));
        assert!(frame.len() < serde_json::to_vec(&signed)?.len());
        let offset = frame.len() / 2;
        frame[offset] ^= 1;
        table.insert(key, frame.as_slice())?;
    }
    {
        // Both branches must be recovered from the same damaged key row.
        let mut keys = write.open_table(KEYS)?;
        assert_eq!(keys.len()?, 1);
        let sender = hex::decode(&miner)?;
        let key = (0, sender.as_slice());
        let mut frame = keys.get(key)?.context("public key")?.value().to_vec();
        frame[12 + 5] ^= 1;
        keys.insert(key, frame.as_slice())?;
    }
    write.open_table(ACCOUNTS)?.remove(recipient.as_str())?;
    write.open_table(BEST)?.remove(first.height)?;
    write.commit()?;
    drop(db);
    assert!(Chain::open_fast(&src, net.clone(), NOW).is_err());

    recover("other", &src, &tmp.0.join("other"), &tip.id, false)?;
    recover("quiet", &src, &tmp.0.join("wrong-tip"), &first.id(), false)?;
    let occupied = tmp.0.join("occupied");
    fs::create_dir(&occupied)?;
    fs::write(occupied.join("keep"), b"preserve")?;
    recover("quiet", &src, &occupied, &tip.id, false)?;
    assert_eq!(fs::read(occupied.join("keep"))?, b"preserve");
    recover("quiet", &src, &dst, &tip.id, true)?;
    let restored = Chain::open(&dst, net.clone(), NOW)?;
    assert_eq!(restored.tip(), &tip);
    assert_eq!(restored.accounts(), &balances);
    for block in [first, signed, shared, fork] {
        assert_eq!(restored.block(&block.id()), Some(block));
    }
    assert!(Chain::open_fast(&src, net, NOW).is_err());
    let db = Database::open(src.join("ledger.redb"))?;
    let write = db.begin_write()?;
    write.delete_table(KEYS)?;
    write.commit()?;
    drop(db);
    recover("quiet", &src, &tmp.0.join("missing-key"), &tip.id, false)
}

#[test]
fn reject_untagged_or_incomplete_stores_without_modifying_them() -> Result<()> {
    let tmp = Scratch::new()?;
    let net = Network::dev("quiet", 100)?;
    for marker in ["network-ref-1", "archive_body_count_v1"] {
        let src = tmp.0.join(marker);
        let mut c = Chain::open(&src, net.clone(), NOW)?;
        let first = mine(&c, &"a".repeat(64), vec![])?;
        c.insert(first.clone(), NOW)?;
        drop(c);

        let file = src.join("ledger.redb");
        let db = Database::open(&file)?;
        let tx = db.begin_write()?;
        {
            let mut meta = tx.open_table(META)?;
            assert!(meta.remove(marker)?.is_some());
            if marker == "network-ref-1" {
                meta.insert("network", net.id().as_bytes())?;
            }
        }
        tx.commit()?;
        drop(db);
        let before = fs::read(&file)?;
        assert!(Chain::open_fast(&src, net.clone(), NOW).is_err());
        recover("quiet", &src, &tmp.0.join("invalid"), &first.id(), false)?;
        assert_eq!(fs::read(file)?, before);
    }
    Ok(())
}

#[test]
fn reject_unprotected_body_and_pruned_source() -> Result<()> {
    let tmp = Scratch::new()?;
    let src = tmp.0.join("ledger");
    let net = Network::dev("quiet", 100)?;
    let mut c = Chain::open(&src, net.clone(), NOW)?;
    let miner = "a".repeat(64);
    let first = mine(&c, &miner, vec![])?;
    c.insert(first.clone(), NOW)?;
    for _ in 2..=33 {
        c.insert(mine(&c, &miner, vec![])?, NOW)?;
    }
    let tip = c.tip().clone();
    let backup = tmp.0.join("history.rlda");
    c.backup(&backup, NOW)?;
    drop(c);
    let id = first.id();
    let key = (first.height, id.as_str());
    let db = Database::open(src.join("ledger.redb"))?;
    let write = db.begin_write()?;
    write
        .open_table(BODIES)?
        .insert(key, serde_json::to_vec(&first)?.as_slice())?;
    write.commit()?;
    drop(db);
    assert!(Chain::open(&src, net.clone(), NOW).is_err());
    assert!(!cli("quiet", "repack", &src).output()?.status.success());
    recover("quiet", &src, &tmp.0.join("invalid"), &tip.id, false)?;

    let restored = tmp.0.join("restored");
    let (mut current, _) = Chain::recover(&backup, &restored, net, Some(&tip.id), NOW)?;
    assert_eq!(current.tip(), &tip);
    assert_eq!(current.prune(32)?, 1);
    drop(current);
    recover("quiet", &restored, &tmp.0.join("partial"), &tip.id, false)
}

#[test]
fn portable_backup_survives_database_loss_and_one_bad_page() -> Result<()> {
    let tmp = Scratch::new()?;
    let file = tmp.0.join("history.rlda");
    let net = Network::dev("quiet", 100)?;
    let source = Scratch::new()?;
    let mut c = Chain::open(&source.0, net.clone(), NOW)?;
    let owner = Wallet::generate();
    let miner = owner.address();
    let other = "c".repeat(64);
    let first = mine(&c, &miner, vec![])?;
    let fork = mine(&c, &other, vec![])?;
    c.insert(first.clone(), NOW)?;
    let payment = owner.pay(&net.id(), &other, 250, 1, 1)?;
    c.insert(mine(&c, &miner, vec![payment])?, NOW)?;
    let tx = owner.pay(&net.id(), &other, 250, 1, 2)?;
    let signed = mine(&c, &miner, vec![tx])?;
    c.insert(signed.clone(), NOW)?;
    assert!(!c.insert(fork.clone(), NOW)?);
    let tip = c.tip().clone();
    let balances = c.accounts().clone();
    drop(c);

    let backup = || {
        cli("quiet", "backup", &source.0)
            .arg("--out")
            .arg(&file)
            .output()
    };
    let result = backup()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let original = fs::read(&file)?;
    assert!(original.starts_with(b"RLDBAK01"));
    assert!(!backup()?.status.success());
    assert_eq!(fs::read(&file)?, original);
    let db_path = source.0.join("ledger.redb");
    drop(source);
    assert!(!db_path.exists());

    recover("other", &file, &tmp.0.join("wrong-domain"), &tip.id, false)?;
    let frame = original
        .windows(8)
        .position(|w| w == b"RLDXOR01")
        .context("protected record")?;
    // The first block is empty. Its first two 16-byte pages share a stripe.
    let mut damaged = original.clone();
    damaged[frame + 12 + 5] ^= 1;
    fs::write(&file, &damaged)?;
    let dst = tmp.0.join("restored");
    recover("quiet", &file, &dst, &tip.id, true)?;
    assert_eq!(fs::read(&file)?, damaged);
    let replay = Chain::open(&dst, net, NOW)?;
    assert_eq!(replay.tip(), &tip);
    assert_eq!(replay.accounts(), &balances);
    for block in [first, fork, signed] {
        assert_eq!(replay.block(&block.id()), Some(block));
    }

    damaged[frame + 12 + 16 + 5] ^= 1;
    let mut bad_tail = original.clone();
    bad_tail[original.len() - 1] ^= 1;
    let mut extra = original.clone();
    extra.push(1);
    for (name, bytes) in [
        ("two-pages", damaged.as_slice()),
        ("bad-tail", bad_tail.as_slice()),
        ("extra", extra.as_slice()),
        ("short", &original[..original.len() - 1]),
    ] {
        fs::write(&file, bytes)?;
        recover("quiet", &file, &tmp.0.join(name), &tip.id, false)?;
    }
    Ok(())
}

#[test]
fn heal_in_place_and_do_not_publish_partial_recoveries() -> Result<()> {
    let tmp = Scratch::new()?;
    let src = tmp.0.join("local");
    let net = Network::dev("quiet", 100)?;
    let mut c = Chain::open(&src, net.clone(), NOW)?;
    let miner = "3".repeat(64);
    let mut blocks = vec![];
    for _ in 0..4 {
        let b = mine(&c, &miner, vec![])?;
        c.insert(b.clone(), NOW)?;
        blocks.push(b);
    }
    let tip = c.tip().clone();
    drop(c);
    let file = src.join("ledger.redb");
    let edit = |block: &Block, offsets: &[usize]| -> Result<Vec<u8>> {
        let db = Database::open(&file)?;
        let tx = db.begin_write()?;
        let id = block.id();
        let key = (block.height, id.as_str());
        let mut table = tx.open_table(BODIES)?;
        let bytes = table.get(key)?.context("body")?.value().to_vec();
        let mut damaged = bytes.clone();
        for i in offsets {
            damaged[*i] ^= 0x40;
        }
        table.insert(key, damaged.as_slice())?;
        drop(table);
        tx.commit()?;
        Ok(bytes)
    };
    let original = edit(&blocks[0], &[12])?;
    let mut c = Chain::open_fast(&src, net.clone(), NOW)?;
    assert_eq!(c.block(&blocks[0].id()), Some(blocks[0].clone()));
    assert_eq!(c.repack(NOW)?.corrected, 1);
    assert_eq!(c.repack(NOW)?.corrected, 0);
    drop(c);
    assert_eq!(edit(&blocks[0], &[])?, original);

    let sole = tmp.0.join("sole");
    let result = cli("quiet", "recover", &sole)
        .arg("--source")
        .arg(&src)
        .arg("--use-stored-tip")
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(json["independent_tip_supplied"], false);
    assert_eq!(Chain::open(&sole, net.clone(), NOW)?.tip(), &tip);
    let no_tip = tmp.0.join("no-tip");
    assert!(
        !cli("quiet", "recover", &no_tip)
            .arg("--source")
            .arg(&src)
            .output()?
            .status
            .success()
    );
    assert!(!no_tip.exists());

    edit(&blocks[0], &[12])?;
    edit(&blocks[2], &[12, 28])?;
    assert!(!cli("quiet", "repack", &src).output()?.status.success());
    // Full verification precedes the first repair commit.
    assert_ne!(edit(&blocks[0], &[])?, original);
    let failed = tmp.0.join("failed");
    recover("quiet", &src, &failed, &tip.id, false)?;
    assert!(!failed.exists());
    Ok(())
}

#[test]
fn key_repair_preserves_portable_bytes() -> Result<()> {
    let tmp = Scratch::new()?;
    let net = Network::dev("quiet", 100)?;
    let payer = Wallet::generate();
    let miner = payer.address();
    let src = tmp.0.join("shared");
    let file = src.join("ledger.redb");
    let portable = tmp.0.join("history.rlda");
    let mut c = Chain::open(&src, net.clone(), NOW)?;
    let mut ids = vec![];
    for nonce in 0..=8 {
        let payments = if nonce == 0 {
            vec![]
        } else {
            vec![payer.pay(&net.id(), &"b".repeat(64), 1, 1, nonce)?]
        };
        let block = mine(&c, &miner, payments)?;
        ids.push((block.height, block.id()));
        c.insert(block, NOW)?;
    }
    c.backup(&portable, NOW)?;
    drop(c);

    // The portable copy contains full keys. The database retains a
    // separately protected copy shared across later spends by this sender.
    let backup = fs::read(&portable)?;
    let mut input = &backup[80..];
    let db = Database::open(&file)?;
    let write = db.begin_write()?;
    {
        let bodies = write.open_table(BODIES)?;
        let mut standalone_size = 0;
        for (height, id) in &ids {
            let len = u32::from_be_bytes(input[..4].try_into()?) as usize;
            let frame = &input[4..4 + len];
            assert_eq!(&frame[12..20], b"RLDCP001");
            let stored = bodies.get((*height, id.as_str()))?.context("stored body")?;
            if *height <= 2 {
                assert_eq!(stored.value(), frame);
            } else {
                assert_eq!(&stored.value()[12..20], b"RLDREF01");
            }
            standalone_size += len;
            input = &input[4 + len..];
        }
        assert_eq!(input.len(), 32);
        let mut keys = write.open_table(KEYS)?;
        assert_eq!(keys.len()?, 1);
        let address = hex::decode(&miner)?;
        let key = (0, address.as_slice());
        let mut frame = keys.get(key)?.context("shared key")?.value().to_vec();
        let mut new_size = 8 + 32 + frame.len();
        for row in bodies.iter()? {
            new_size += row?.1.value().len();
        }
        assert!(new_size < standalone_size);
        frame[12 + 4] ^= 1;
        keys.insert(key, frame.as_slice())?;
    }
    write.commit()?;
    drop(db);
    let mut c = Chain::open(&src, net, NOW)?;
    assert!(c.repack(NOW)?.corrected > 0);
    assert_eq!(c.repack(NOW)?.corrected, 0);
    let after = tmp.0.join("repacked.rlda");
    c.backup(&after, NOW)?;
    assert_eq!(fs::read(after)?, backup);
    Ok(())
}
