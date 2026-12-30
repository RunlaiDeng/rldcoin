//! Generation-zero publication for the Windows desktop research wallet only.
//! The journal, validator keys and mutable custody retain their own sync rules.
use super::{check_creation_paths, custody_path};
use crate::store::windows::{local_file, publish};
use anyhow::{Result, ensure};
use fs2::FileExt;
use std::{fs::OpenOptions, path::Path};

pub(super) fn create(path: &Path, head: &Path, envelope: &[u8], digest: &[u8]) -> Result<()> {
    let path = custody_path(path)?;
    let head = custody_path(head)?;
    local_file(&path)?;
    local_file(&head)?;
    let folded = |p: &Path| p.to_string_lossy().to_lowercase();
    let key_name = folded(&path);
    let head_name = folded(&head);
    ensure!(key_name != head_name, "wallet and head name collision");
    for reserved in [
        path.with_extension("lock"),
        path.with_extension("pending"),
        path.with_extension("next"),
        head.with_extension("next"),
    ] {
        let name = folded(&reserved);
        ensure!(name != key_name && name != head_name, "reserved filename");
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_extension("lock"))?;
    lock.try_lock_exclusive()?;
    check_creation_paths(&path, &head)?;
    publish(&path, &path.with_extension("next"), envelope)?;
    publish(&head, &head.with_extension("next"), digest)?;
    Ok(())
}
