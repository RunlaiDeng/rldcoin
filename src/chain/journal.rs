//! The committed head covers the exact event prefix, not an account snapshot.
//! Stage the next head, sync the log, then atomically publish the head. A crash
//! before publication leaves a recognizable, uncommitted suffix only.
use anyhow::{Context, Result, ensure};
use fs2::FileExt;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

const MAX_EVENT: usize = 8 << 20;

pub(super) struct Journal {
    #[cfg(test)]
    dir: std::path::PathBuf,
    #[cfg(test)]
    file: File,
    #[cfg(test)]
    size: u64,
    #[cfg(test)]
    hash: [u8; 32],
    #[cfg(test)]
    ready: bool,
    // Drop the log handle before releasing the writer lock.
    _lock: File,
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn extend(previous: [u8; 32], data: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(previous)
        .chain_update((data.len() as u64).to_be_bytes())
        .chain_update(data)
        .finalize()
        .into()
}

fn stage(dir: &Path, size: u64, hash: [u8; 32]) -> Result<()> {
    let mut f = File::create_new(dir.join("HEAD.next"))?;
    f.write_all(&size.to_be_bytes())?;
    f.write_all(&hash)?;
    f.sync_all()?;
    sync_directory(dir)
}

fn publish(dir: &Path) -> Result<()> {
    fs::rename(dir.join("HEAD.next"), dir.join("HEAD"))?;
    sync_directory(dir)
}

impl Journal {
    pub(super) fn open(
        path: &Path,
        network: &str,
        mut apply: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Self> {
        fs::create_dir_all(path)?;
        let dir = path.canonicalize()?;
        if let Some(parent) = dir.parent() {
            sync_directory(parent)?;
        }
        for name in ["LOCK", "events", "HEAD", "HEAD.next"] {
            let p = dir.join(name);
            ensure!(
                !p.is_symlink() && (!p.try_exists()? || p.is_file()),
                "invalid journal file {name}"
            );
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("LOCK"))?;
        lock.try_lock_exclusive()
            .context("chain directory in use")?;
        let head = dir.join("HEAD");
        let next = dir.join("HEAD.next");
        let log = dir.join("events");
        let mut hash = extend(
            Sha256::digest(b"RLD-POW-JOURNAL-1").into(),
            network.as_bytes(),
        );
        if !head.try_exists()? {
            ensure!(
                !log.try_exists()? || (next.try_exists()? && log.metadata()?.len() == 0),
                "missing journal head"
            );
            if next.try_exists()? {
                fs::remove_file(&next)?;
            }
            stage(&dir, 0, hash)?;
            if !log.try_exists()? {
                File::create_new(&log)?.sync_all()?;
                sync_directory(&dir)?;
            }
            publish(&dir)?;
        }
        let mut anchor = File::open(&head)?;
        ensure!(anchor.metadata()?.len() == 40, "invalid journal head");
        let mut length = [0u8; 8];
        let mut expected = [0u8; 32];
        anchor.read_exact(&mut length)?;
        anchor.read_exact(&mut expected)?;
        let size = u64::from_be_bytes(length);
        drop(anchor);
        let mut file = File::open(&log).context("open event log for replay")?;
        let disk_size = file.metadata()?.len();
        let interrupted = next.try_exists()?;
        ensure!(
            disk_size == size || (disk_size > size && interrupted),
            "journal length mismatch"
        );
        let mut offset = 0;
        while offset < size {
            ensure!(size - offset >= 8, "truncated event header");
            file.read_exact(&mut length)?;
            let n = u64::from_be_bytes(length);
            ensure!(
                n > 0 && n <= MAX_EVENT as u64 && n <= size - offset - 8,
                "invalid event length"
            );
            let mut data = vec![0; n as usize];
            file.read_exact(&mut data)?;
            hash = extend(hash, &data);
            apply(&data).with_context(|| format!("replaying event at byte {offset}"))?;
            offset += n + 8;
        }
        drop(file);
        ensure!(hash == expected, "journal digest or network mismatch");
        // Never repair a damaged committed prefix. A staged operation can be
        // discarded only after verifying every previously committed event.
        if interrupted {
            if disk_size > size {
                // Windows append-only handles lack the write access needed
                // for set_len. Close this temporary handle before resuming.
                let repair = OpenOptions::new()
                    .write(true)
                    .open(&log)
                    .context("open event log for interrupted recovery")?;
                repair
                    .set_len(size)
                    .context("discard uncommitted event tail")?;
                repair.sync_all().context("sync recovered event log")?;
            }
            fs::remove_file(next).context("remove unpublished journal head")?;
            sync_directory(&dir)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&log)
            .context("open event log for append")?;
        ensure!(
            file.metadata()?.len() == size,
            "event log changed during replay"
        );
        Ok(Self {
            _lock: lock,
            #[cfg(test)]
            dir,
            #[cfg(test)]
            file,
            #[cfg(test)]
            size,
            #[cfg(test)]
            hash,
            #[cfg(test)]
            ready: true,
        })
    }

    #[cfg(test)]
    pub(super) fn append(&mut self, data: &[u8]) -> Result<()> {
        ensure!(self.ready, "reopen the journal after a write failure");
        ensure!(!data.is_empty() && data.len() <= MAX_EVENT, "event size");
        let n = data.len() as u64;
        let size = self
            .size
            .checked_add(n + 8)
            .context("journal length overflow")?;
        let hash = extend(self.hash, data);
        self.ready = false;
        ensure!(
            self.file.metadata()?.len() == self.size,
            "journal changed while open"
        );
        stage(&self.dir, size, hash)?;
        self.file.write_all(&n.to_be_bytes())?;
        self.file.write_all(data)?;
        self.file.sync_all()?;
        publish(&self.dir)?;
        self.hash = hash;
        self.size = size;
        self.ready = true;
        Ok(())
    }
}
