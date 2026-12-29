//! Append-only content-authenticated event journal with a separately retained
//! head. A head is a storage anchor, never a monetary certificate.
use anyhow::{Context, Result, ensure};
use fs2::FileExt;
use rld_protocol::{
    codec::{Blob, Id, decode, encode},
    record,
};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[cfg(windows)]
pub mod windows;

pub const MAX_RECORD: usize = 1024 * 1024 * 1024;
record!(Tip {generation:u64  =>  0,head:Id  =>  1});
record!(Frame {generation:u64  =>  0,previous:Id  =>  1,payload:Blob  =>  2});
record!(Pending {old:Tip  =>  0,new:Tip  =>  1});
pub struct Store {
    root: PathBuf,
    anchor: PathBuf,
    _lock: File,
    pub tip: Tip,
    recovering: Option<Pending>,
    replayed: bool,
    archive: crate::archive::Archive,
    frame_heads: std::collections::BTreeMap<u64, Id>,
}

pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut f = File::open(path).with_context(|| format!("read {}", path.display()))?;
    ensure!(f.metadata()?.len() <= limit as u64, "file size limit");
    let mut b = Vec::new();
    (&mut f).take(limit as u64 + 1).read_to_end(&mut b)?;
    ensure!(b.len() <= limit, "file grew beyond limit");
    Ok(b)
}
pub fn private_create(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut f = options.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn directory_path(path: &Path) -> &Path {
    // The empty lexical parent of a bare filename means the current
    // directory, including for canonicalization and durable publication.
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}
pub fn sync_dir(path: &Path) -> Result<()> {
    File::open(directory_path(path))?.sync_all()?;
    Ok(())
}
pub fn atomic_replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let next = path.with_extension("next");
    ensure!(
        !next.exists(),
        "unfinished publication at {}",
        next.display()
    );
    private_create(&next, bytes)?;
    fs::rename(&next, path)?;
    sync_dir(path.parent().context("publication parent")?)
}
fn head_paths(root: PathBuf, anchor: &Path) -> Result<(PathBuf, PathBuf)> {
    let parent = fs::canonicalize(directory_path(anchor.parent().context("head parent")?))?;
    ensure!(
        !parent.starts_with(&root),
        "latest head must be outside the store"
    );
    let a = parent.join(anchor.file_name().context("head name")?);
    ensure!(!a.is_symlink(), "head symlink");
    let next = a.with_extension("next");
    ensure!(
        a != root && next != root && next != a,
        "journal, head and staging paths must be distinct"
    );
    Ok((root, a))
}
impl Store {
    pub fn create(root: &Path, anchor: &Path, initial: &[u8]) -> Result<Self> {
        // Check the publication paths before creating a journal. A head named
        // *.next would otherwise collide with its own staging file on append.
        let parent = fs::canonicalize(directory_path(root.parent().context("store parent")?))?;
        let (root, anchor) =
            head_paths(parent.join(root.file_name().context("store name")?), anchor)?;
        let next = anchor.with_extension("next");
        ensure!(
            !root.try_exists()?
                && !anchor.try_exists()?
                && !next.try_exists()?
                && !next.is_symlink(),
            "fresh store and separately retained head required"
        );
        ensure!(initial.len() < MAX_RECORD - 128, "initial record size");
        fs::create_dir(&root)?;
        #[cfg(unix)]
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        fs::create_dir(root.join("events"))?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(root.join("LOCK"))?;
        lock.try_lock_exclusive()?;
        let tip = Tip {
            generation: 0,
            head: Id::ZERO,
        };
        private_create(&root.join("MANIFEST"), &encode(&tip))?;
        private_create(&anchor, &encode(&tip))?;
        sync_dir(&root)?;
        sync_dir(&parent)?;
        sync_dir(anchor.parent().context("anchor parent")?)?;
        let archive = crate::archive::Archive::open(&root, &tip, false)?;
        let mut store = Self {
            root,
            anchor,
            _lock: lock,
            tip,
            recovering: None,
            replayed: true,
            archive,
            frame_heads: Default::default(),
        };
        store.append(initial)?;
        Ok(store)
    }
    pub fn open(root: &Path, anchor: &Path, recover: bool) -> Result<Self> {
        let (root, anchor) = head_paths(fs::canonicalize(root)?, anchor)?;
        ensure!(!root.join("RESTORING").exists(), "interrupted restore");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("LOCK"))?;
        lock.try_lock_exclusive()?;
        let disk: Tip = decode(&read_bounded(&root.join("MANIFEST"), 128)?, 128)?;
        let head: Tip = decode(&read_bounded(&anchor, 128)?, 128)?;
        let mut tip = disk.clone();
        let mut recovering = if root.join("PENDING").exists() {
            ensure!(
                recover,
                "unfinished transaction: explicit recover-store required"
            );
            let pending: Pending = decode(&read_bounded(&root.join("PENDING"), 512)?, 512)?;
            ensure!(
                (disk == pending.old || disk == pending.new)
                    && (head == pending.old || head == pending.new)
                    && pending.new.generation
                        == pending
                            .old
                            .generation
                            .checked_add(1)
                            .context("generation overflow")?,
                "publication/head mismatch"
            );
            tip = pending.new.clone();
            Some(pending)
        } else {
            ensure!(
                disk == head
                    && !root.join("MANIFEST.next").exists()
                    && !anchor.with_extension("next").exists(),
                "stale/unfinished latest head"
            );
            None
        };
        if recovering.is_none() {
            let n = disk
                .generation
                .checked_add(1)
                .context("generation exhaustion")?;
            let orphan = root.join("events").join(format!("{n:020}.cbor"));
            if orphan.exists() {
                ensure!(
                    recover,
                    "retained unpublished event: explicit recover-store required"
                );
                let bytes = read_bounded(&orphan, MAX_RECORD)?;
                let frame: Frame = decode(&bytes, MAX_RECORD)?;
                ensure!(
                    frame.generation == n && frame.previous == disk.head,
                    "unpublished event binding; preserve damaged residue"
                );
                let new = Tip {
                    generation: n,
                    head: Id::digest(&bytes),
                };
                tip = new.clone();
                recovering = Some(Pending {
                    old: disk.clone(),
                    new,
                });
            }
        }
        let archive = crate::archive::Archive::open(&root, &tip, recover)?;
        let expected_count = tip.generation;
        for entry in fs::read_dir(root.join("events"))? {
            let entry = entry?;
            ensure!(entry.file_type()?.is_file(), "unexpected journal entry");
            let name = entry.file_name();
            let name = name.to_str().context("event filename")?;
            let n = name
                .strip_suffix(".cbor")
                .context("event extension")?
                .parse::<u64>()?;
            ensure!(
                n > 0 && n <= expected_count && name == format!("{n:020}.cbor"),
                "unaccounted journal residue; preserve before recovery"
            );
        }
        Ok(Self {
            root,
            anchor,
            _lock: lock,
            tip,
            recovering,
            replayed: false,
            archive,
            frame_heads: Default::default(),
        })
    }
    fn event_path(&self, n: u64) -> PathBuf {
        self.root.join("events").join(format!("{n:020}.cbor"))
    }
    pub fn walk(&mut self, mut apply: impl FnMut(u64, &[u8]) -> Result<()>) -> Result<()> {
        self.replayed = false;
        let mut previous = Id::ZERO;
        let mut verified_heads = std::collections::BTreeMap::new();
        let archived = self.archive.archived_last();
        let mut count = 0u64;
        let mut replay = |n: u64, bytes: &[u8]| -> Result<()> {
            let frame: Frame = decode(bytes, MAX_RECORD)?;
            ensure!(
                frame.generation == n
                    && frame.previous == previous
                    && n == count
                        .checked_add(1)
                        .context("journal position exhaustion")?,
                "event chain mismatch"
            );
            if let Some(p) = self.recovering.as_ref().filter(|p| n == p.new.generation) {
                ensure!(
                    p.old.head == previous,
                    "pending journal predecessor mismatch"
                );
            }
            apply(n, &frame.payload.0)?;
            previous = Id::digest(bytes);
            self.archive.check_source_observation(n, previous)?;
            if n > archived {
                verified_heads.insert(n, previous);
            }
            count = n;
            Ok(())
        };
        self.archive.walk(&mut replay)?;
        for n in self
            .archive
            .archived_last()
            .checked_add(1)
            .context("archive position exhaustion")?..=self.tip.generation
        {
            let bytes = read_bounded(&self.event_path(n), MAX_RECORD)?;
            replay(n, &bytes)?;
        }
        ensure!(previous == self.tip.head, "journal/latest head mismatch");
        self.frame_heads = verified_heads;
        self.replayed = true;
        Ok(())
    }
    pub fn finish_recovery(&mut self) -> Result<()> {
        ensure!(self.replayed, "journal recovery requires successful replay");
        if let Some(p) = &self.recovering {
            // Check both staging files before removing either one. A mismatch
            // leaves the original evidence in place for the operator.
            let mut staged = Vec::new();
            for path in [
                self.root.join("MANIFEST.next"),
                self.anchor.with_extension("next"),
            ] {
                ensure!(!path.is_symlink(), "publication staging symlink");
                if path.try_exists()? {
                    let bytes = read_bounded(&path, 128)?;
                    let next: Tip = decode(&bytes, 128)?;
                    ensure!(next == p.new, "unrelated publication residue");
                    staged.push(path);
                }
            }
            let pending = self.root.join("PENDING");
            if pending.try_exists()? {
                ensure!(
                    read_bounded(&pending, 512)? == encode(p),
                    "pending journal publication changed during replay"
                );
                File::open(&pending)?.sync_all()?;
            } else {
                // The crash could have preceded either sync in append().
                File::open(self.event_path(p.new.generation))?.sync_all()?;
                sync_dir(&self.root.join("events"))?;
                private_create(&pending, &encode(p))?;
            }
            sync_dir(&self.root)?;
            for path in staged {
                fs::remove_file(path)?;
            }
            atomic_replace(&self.root.join("MANIFEST"), &encode(&p.new))?;
            atomic_replace(&self.anchor, &encode(&p.new))?;
            fs::remove_file(pending)?;
            sync_dir(&self.root)?;
            self.recovering = None;
        }
        self.archive.finish_recovery()?;
        Ok(())
    }
    pub fn archive_completed(&mut self) -> Result<bool> {
        ensure!(
            self.replayed && self.recovering.is_none(),
            "unreconciled journal"
        );
        let head: Tip = decode(&read_bounded(&self.anchor, 128)?, 128)?;
        ensure!(head == self.tip, "archive latest head mismatch");
        let rotated = self.archive.rotate(&self.tip, &self.frame_heads)?;
        let archived = self.archive.archived_last();
        self.frame_heads.retain(|n, _| *n > archived);
        Ok(rotated)
    }
    pub fn append(&mut self, payload: &[u8]) -> Result<Id> {
        ensure!(
            self.replayed
                && self.recovering.is_none()
                && !self.root.join("PENDING").exists()
                && payload.len() < MAX_RECORD - 128,
            "unreconciled transaction/record size"
        );
        let current: Tip = decode(&read_bounded(&self.anchor, 128)?, 128)?;
        ensure!(current == self.tip, "external latest head changed");
        let generation = self
            .tip
            .generation
            .checked_add(1)
            .context("journal generation exhaustion")?;
        let frame = Frame {
            generation,
            previous: self.tip.head,
            payload: Blob(payload.to_vec()),
        };
        let bytes = encode(&frame);
        let digest = Id::digest(&bytes);
        let path = self.event_path(generation);
        if path.exists() {
            ensure!(
                read_bounded(&path, MAX_RECORD)? == bytes,
                "retained conflicting publication; recover before append"
            );
            File::open(&path)?.sync_all()?;
        } else {
            private_create(&path, &bytes)?;
        }
        sync_dir(&self.root.join("events"))?;
        let new = Tip {
            generation,
            head: digest,
        };
        let pending = Pending {
            old: self.tip.clone(),
            new: new.clone(),
        };
        private_create(&self.root.join("PENDING"), &encode(&pending))?;
        sync_dir(&self.root)?;
        atomic_replace(&self.root.join("MANIFEST"), &encode(&new))?;
        atomic_replace(&self.anchor, &encode(&new))?;
        fs::remove_file(self.root.join("PENDING"))?;
        sync_dir(&self.root)?;
        self.tip = new;
        self.frame_heads.insert(generation, digest);
        if generation % 64 == 0 {
            self.archive_completed()?;
        }
        Ok(digest)
    }
    pub fn root_path(&self) -> &Path {
        &self.root
    }
}

#[cfg(test)]
mod recovery_tests;
