//! Transport one selected branch between disconnected nodes of the same network.
//! The recipient supplies a tip ID through a separate channel. Neither a file
//! nor that ID determines the winning branch: ordinary work selection still runs.
use crate::{
    branch::{self, FORMAT, Header, read_line},
    chain::Chain,
};
use anyhow::{Context, Result, ensure};
use rand::{RngCore, rngs::OsRng};
use serde::Serialize;
use std::{
    fs::{File, OpenOptions},
    io::{BufReader, BufWriter, Seek, Write},
    path::Path,
};

fn write_line(out: &mut impl Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Write the header, then exactly one block at each height 1..=height.
/// The destination must be new. Interrupted exports are rejected on import.
pub fn export(chain: &Chain, path: &Path) -> Result<()> {
    ensure!(
        chain.pruned_through() == 0,
        "full export requires unpruned history"
    );
    let tip = chain.tip();
    let header = Header {
        format: FORMAT.into(),
        network: chain.net().id(),
        height: tip.height,
        tip: tip.id.clone(),
    };
    let mut out = BufWriter::new(File::create_new(path)?);
    write_line(&mut out, &header)?;
    let mut cursor = header.network;
    for height in 1..=tip.height {
        let (id, block) = chain.selected_block(height)?;
        ensure!(block.parent == cursor, "discontinuous selected branch");
        cursor = id;
        write_line(&mut out, &block)?;
    }
    ensure!(cursor == tip.id, "selected tip mismatch");
    out.flush()?;
    out.get_ref().sync_all()?;
    Ok(())
}

// Keep just one open, private handle. In particular, never reopen a path from
// removable media after validating it. The scratch copy is deleted on close.
fn scratch(dir: &Path) -> Result<File> {
    let mut name = [0; 16];
    OsRng.try_fill_bytes(&mut name)?;
    let path = dir.join(format!(".rld-branch-{}", hex::encode(name)));
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
        options
            .share_mode(0)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE);
    }
    let file = options.open(&path)?;
    #[cfg(not(windows))]
    std::fs::remove_file(path)?;
    Ok(file)
}

/// Replay every block from genesis in a fresh account map. Invalid input leaves
/// both the chain and its journal untouched. A storage interruption during the
/// later insertion of verified blocks may be resumed by importing the file again.
pub fn import(chain: &mut Chain, path: &Path, expected_tip: &str, now: u64) -> Result<()> {
    let source = BufReader::new(File::open(path)?);
    ensure!(
        source.get_ref().metadata()?.is_file(),
        "expected an archive file"
    );
    let mut staged = None;
    let mut missing = 0u64;
    branch::replay(source, chain.net(), expected_tip, now, |id, block| {
        if !chain.contains(id) {
            let writer = match &mut staged {
                Some(writer) => writer,
                None => {
                    let dir = path.parent().context("missing archive directory")?;
                    // Read-only media may require the host's local scratch directory.
                    let file = scratch(dir).or_else(|_| scratch(&std::env::temp_dir()))?;
                    staged.insert(BufWriter::new(file))
                }
            };
            write_line(writer, block)?;
            missing += 1;
        }
        Ok(())
    })?;
    if let Some(mut writer) = staged {
        writer.flush()?;
        let mut file = writer.into_inner().map_err(|e| e.into_error())?;
        file.rewind()?;
        let mut input = BufReader::new(file);
        let max_bytes = chain.net().max_block_bytes();
        let mut line = Vec::new();
        for _ in 0..missing {
            chain.insert(read_line(&mut input, max_bytes, &mut line)?, now)?;
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "wallet"))]
mod tests {
    use super::*;
    use crate::{ATOMS, pow::Network, wallet::Wallet};
    use std::{fs, path::PathBuf};

    const NOW: u64 = 10_000;

    struct Sandbox(PathBuf);

    impl Sandbox {
        fn new() -> Result<Self> {
            let path =
                std::env::temp_dir().join(format!("rld-archive-{:032x}", rand::random::<u128>()));
            fs::create_dir(&path)?;
            Ok(Self(path))
        }
        fn open(&self, name: &str) -> Result<Chain> {
            Chain::open(&self.0.join(name), Network::dev("transport", 1)?, NOW)
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn extend(chain: &mut Chain, miner: &Wallet) -> Result<()> {
        let block = chain
            .net()
            .mine(
                chain.tip(),
                chain.accounts(),
                &miner.address(),
                chain.pool(),
                chain.tip().timestamp + 10,
                1024,
            )?
            .context("test mining")?;
        ensure!(chain.insert(block, NOW)?, "expected extension");
        Ok(())
    }

    #[test]
    fn offline_payment_import_is_idempotent_and_durable() -> Result<()> {
        let dir = Sandbox::new()?;
        let mut sender = dir.open("sender")?;
        let mut receiver = dir.open("receiver")?;
        let file = dir.0.join("payments.jsonl");
        let miner = Wallet::generate();
        let payee = Wallet::generate();
        extend(&mut sender, &miner)?;
        let first = sender.block(&sender.tip().id).unwrap();
        receiver.insert(first, NOW)?;
        let payment = miner.pay(&sender.net().id(), &payee.address(), ATOMS / 4, 5, 1)?;
        sender.submit(payment.clone())?;
        receiver.submit(payment)?;
        extend(&mut sender, &miner)?;
        export(&sender, &file)?;
        assert!(export(&sender, &file).is_err());
        assert_eq!(fs::read_to_string(&file)?.lines().count(), 3);
        let (tip, balances) = branch::verify(
            BufReader::new(File::open(&file)?),
            sender.net(),
            &sender.tip().id,
            NOW,
        )?;
        assert_eq!(&tip, sender.tip());
        assert_eq!(&balances, sender.accounts());
        import(&mut receiver, &file, &sender.tip().id, NOW)?;
        assert_eq!(receiver.tip(), sender.tip());
        assert_eq!(receiver.accounts(), sender.accounts());
        assert_eq!(receiver.accounts()[&payee.address()].balance, ATOMS / 4);
        assert!(receiver.pool().is_empty());
        let before = receiver.committed_rows()?;
        import(&mut receiver, &file, &sender.tip().id, NOW)?;
        assert_eq!(receiver.committed_rows()?, before);
        drop(receiver);
        let reopened = dir.open("receiver")?;
        assert_eq!(reopened.tip(), sender.tip());
        assert_eq!(reopened.committed_rows()?, before);
        Ok(())
    }

    #[test]
    fn invalid_suffix_or_wrong_anchor_does_not_install_even_a_valid_prefix() -> Result<()> {
        let dir = Sandbox::new()?;
        let mut source = dir.open("source")?;
        let miner = Wallet::generate();
        extend(&mut source, &miner)?;
        let first = source.tip().id.clone();
        extend(&mut source, &miner)?;
        let id = source.tip().id.clone();
        let file = dir.0.join("branch.jsonl");
        export(&source, &file)?;
        let mut receiver = dir.open("receiver")?;
        let genesis = receiver.tip().clone();
        let before = receiver.committed_rows()?;
        let mut other = Chain::open(&dir.0.join("other"), Network::dev("foreign", 1)?, NOW)?;
        assert!(import(&mut other, &file, &id, NOW).is_err());
        assert!(!other.contains(&first));
        assert!(import(&mut receiver, &file, &first, NOW).is_err());
        assert_eq!(receiver.committed_rows()?, before);

        let good = fs::read_to_string(&file)?;
        let records = good.lines().collect::<Vec<_>>();
        let mut tail = source.block(&id).unwrap();
        tail.state_root = "ff".repeat(32);
        let bad = format!(
            "{}\n{}\n{}\n",
            records[0],
            records[1],
            serde_json::to_string(&tail)?
        );
        for invalid in [
            bad,
            good[..good.len() - 1].to_owned(),
            format!("{good}\n"),
            good.replace(FORMAT, "unrecognized"),
            good.replacen(&id, &first, 1),
            good.replacen(&format!("{}\n", records[1]), "", 1),
        ] {
            fs::write(&file, &invalid)?;
            assert!(import(&mut receiver, &file, &id, NOW).is_err());
            assert!(!receiver.contains(&first));
            assert_eq!(receiver.tip(), &genesis);
            assert!(receiver.accounts().is_empty());
            assert_eq!(receiver.committed_rows()?, before);
        }
        drop(receiver);
        assert_eq!(dir.open("receiver")?.committed_rows()?, before);
        Ok(())
    }

    #[test]
    fn importing_a_shorter_branch_cannot_override_local_work() -> Result<()> {
        let dir = Sandbox::new()?;
        let mut local = dir.open("local")?;
        let mut sender = dir.open("sender")?;
        let empty = dir.0.join("empty.jsonl");
        export(&sender, &empty)?;
        import(&mut local, &empty, &sender.tip().id, NOW)?;
        let miner = Wallet::generate();
        extend(&mut local, &miner)?;
        extend(&mut local, &miner)?;
        let selected = local.tip().clone();
        extend(&mut sender, &Wallet::generate())?;
        let file = dir.0.join("other.jsonl");
        export(&sender, &file)?;
        import(&mut local, &file, &sender.tip().id, NOW)?;
        assert!(local.contains(&sender.tip().id));
        assert_eq!(local.tip(), &selected);
        let selected_file = dir.0.join("selected.jsonl");
        export(&local, &selected_file)?;
        let mut fresh = dir.open("fresh")?;
        import(&mut fresh, &selected_file, &selected.id, NOW)?;
        assert_eq!(fresh.tip(), &selected);
        assert!(!fresh.contains(&sender.tip().id));
        Ok(())
    }
}
