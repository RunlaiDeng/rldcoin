//! Fresh no-value identities only. Never sign, update a key, or start a node.
use anyhow::Result;
use rld_node::custody::Vault;
use rld_protocol::codec::{Id, encode};
use std::{fs, path::PathBuf};

struct Folder(PathBuf);
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn folder() -> Result<Folder> {
    let name = format!("rld 测试钱包 {:032x}", rand::random::<u128>());
    let path = std::env::temp_dir().join(name);
    fs::create_dir(&path)?;
    Ok(Folder(path))
}

#[test]
fn fresh_wallet_reopens_only_with_original_head_and_password() -> Result<()> {
    let root = folder()?;
    let key = root.0.join("miner.wallet");
    let head = root.0.join("latest.head");
    let pass = b"temporary local wallet only";
    let identity = Vault::create_wallet(&key, &head, pass)?;
    let stored = fs::read(&key)?;
    let retained = fs::read(&head)?;
    assert_eq!(retained, encode(&Id::digest(&stored)));
    assert!(!key.with_extension("next").exists());
    assert!(!head.with_extension("next").exists());
    assert!(Vault::create_wallet(&key, &head, pass).is_err());
    assert!(Vault::open(&key, &head, b"wrong password").is_err());
    let other = root.0.join("other.head");
    fs::write(&other, encode(&Id::ZERO))?;
    assert!(Vault::open(&key, &other, pass).is_err());
    let wallet = Vault::open(&key, &head, pass)?;
    assert_eq!(wallet.binding().identity, identity);
    assert_eq!(wallet.binding().purpose, "wallet-identity");
    assert!(Vault::open(&key, &head, pass).is_err());
    drop(wallet);
    assert_eq!(fs::read(&key)?, stored);
    assert_eq!(fs::read(&head)?, retained);
    Ok(())
}

#[cfg(windows)]
#[test]
fn case_aliases_cannot_publish_part_of_a_wallet() -> Result<()> {
    let root = folder()?;
    let key = root.0.join("miner.wallet");
    for name in ["MINER.wallet", "Miner.LOCK", "miner.NEXT", "miner.PENDING"] {
        let head = root.0.join(name);
        assert!(Vault::create_wallet(&key, &head, b"temporary only").is_err());
        assert!(!key.exists());
        assert!(!head.exists());
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn public_export_cannot_overwrite_an_existing_file() -> Result<()> {
    use rld_node::store::windows::publish_new;

    let root = folder()?;
    let file = root.0.join("public test.json");
    let neighbor = file.with_extension("next");
    fs::write(&neighbor, b"keep unrelated file")?;
    publish_new(&file, b"public fixture")?;
    assert_eq!(fs::read(&file)?, b"public fixture");
    assert!(publish_new(&file, b"replacement").is_err());
    assert_eq!(fs::read(&file)?, b"public fixture");
    assert_eq!(fs::read(&neighbor)?, b"keep unrelated file");
    assert_eq!(fs::read_dir(&root.0)?.count(), 2);
    Ok(())
}
