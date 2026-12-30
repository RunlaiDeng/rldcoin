//! Only temporary, empty wallets are used. No node or operation is created.
use anyhow::Result;
use rld_node::custody::Vault;
use rld_protocol::codec::{Id, encode};
use std::{fs, path::PathBuf};

const PASSWORD: &[u8] = b"temporary no-value custody test";

struct Sandbox(PathBuf);
impl Sandbox {
    fn new() -> Result<Self> {
        let root = std::env::temp_dir().join(format!(
            "rld-custody-publication-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&root)?;
        Ok(Self(root))
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn invalid_publication_names_cannot_leave_an_unopenable_wallet() -> Result<()> {
    let dir = Sandbox::new()?;
    let path = dir.0.join("alice.wallet");
    fs::create_dir(dir.0.join("subdir"))?;
    for name in [
        "alice.wallet",
        "subdir/../alice.wallet",
        "alice.next",
        "alice.pending",
        "alice.lock",
        "head.next",
        "missing/file",
        "alice.head/",
        "alice.head/.",
    ] {
        assert!(
            Vault::create_wallet(&path, &dir.0.join(name), PASSWORD).is_err(),
            "{name}"
        );
        assert!(!path.exists());
    }
    fs::create_dir(dir.0.join("alice.lock"))?;
    assert!(Vault::create_wallet(&path, &dir.0.join("alice.head"), PASSWORD).is_err());
    fs::remove_dir(dir.0.join("alice.lock"))?;
    fs::write(dir.0.join("alice.next"), b"keep")?;
    assert!(Vault::create_wallet(&path, &dir.0.join("alice.head"), PASSWORD).is_err());
    assert_eq!(fs::read(dir.0.join("alice.next"))?, b"keep");
    assert!(!path.exists() && !dir.0.join("alice.head").exists());
    Ok(())
}

#[test]
fn interrupted_head_publication_can_recover_with_shared_staging_name() -> Result<()> {
    let dir = Sandbox::new()?;
    let path = dir.0.join("alice.wallet");
    fs::create_dir(dir.0.join("subdir"))?;
    let head = dir.0.join("subdir/../alice.head");
    let identity = Vault::create_wallet(&path, &head, PASSWORD)?;
    let old = Id::digest(&fs::read(&path)?);
    let mut wallet = Vault::open(&path, &head, PASSWORD)?;
    assert_eq!(wallet.next_transport_sequence()?, 1);
    drop(wallet);
    let new = Id::digest(&fs::read(&path)?);
    assert_ne!(old, new);
    // Reconstruct the precise point between syncing the new head and rename.
    let staged = head.with_extension("next");
    let pending = path.with_extension("pending");
    fs::write(&head, encode(&old))?;
    fs::write(&pending, encode(&(old, new, 1u64)))?;
    fs::write(&staged, encode(&old))?;
    assert!(Vault::recover_publication(&path, &head, PASSWORD).is_err());
    assert_eq!(fs::read(&head)?, encode(&old));
    assert!(pending.exists());
    fs::write(&staged, encode(&new))?;
    Vault::recover_publication(&path, &head, PASSWORD)?;
    assert_eq!(fs::read(&head)?, encode(&new));
    assert!(!pending.exists() && !staged.exists());
    let mut reopened = Vault::open(&path, &head, PASSWORD)?;
    assert_eq!(reopened.binding().identity, identity);
    assert_eq!(reopened.next_transport_sequence()?, 2);
    Ok(())
}
