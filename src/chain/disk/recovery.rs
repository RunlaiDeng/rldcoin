//! Disaster recovery uses only verified block bodies, never a saved balance
//! or an assertion of chain weight. A second, portable format also works
//! without the redb catalog, its page layout, or any peer.
use super::*;
use crate::chain::ArchiveStats;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufReader, BufWriter, Read, Write},
    ops::Bound::{Excluded, Unbounded},
};

const MAGIC: &[u8; 8] = b"RLDBAK01";

impl ArchiveStats {
    fn record(&mut self, format: Format) {
        self.blocks += 1;
        self.legacy += u64::from(format == Format::Json);
        self.corrected += u64::from(format == Format::Corrected);
    }
}

fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

// Only ever remove our private staging file. A completed recovery never
// replaces an existing ledger, even if a second process races publication.
struct Staged(PathBuf);

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl Staged {
    fn new(target: &Path) -> Result<Self> {
        ensure!(!target.try_exists()?, "output already exists");
        Ok(Self(target.with_file_name(format!(
            ".rld-{:032x}.partial",
            rand::random::<u128>()
        ))))
    }

    fn publish(&self, target: &Path) -> Result<()> {
        fs::hard_link(&self.0, target).context("publish on a filesystem supporting hard links")?;
        sync_parent(target)
    }
}

impl Chain {
    /// Audit before rewriting. Bound both dirty bytes and the lifetime of
    /// each read snapshot so that redb can reuse pages throughout migration.
    pub fn repack(&mut self, now: u64) -> Result<ArchiveStats> {
        self.audit(now)?;
        let mut stats = ArchiveStats::default();
        let mut cursor: Option<(u64, String)> = None;
        loop {
            let mut changes = Vec::new();
            let mut forks = Vec::new();
            let mut scanned = 0usize;
            let mut count = 0usize;
            {
                let tx = self.disk.db.begin_read()?;
                let rows = tx.open_table(BODIES)?;
                let entries = tx.open_table(ENTRIES)?;
                let start = cursor
                    .as_ref()
                    .map_or(Unbounded, |(h, id)| Excluded((*h, id.as_str())));
                for row in rows.range((start, Unbounded))? {
                    let (key, value) = row?;
                    let (height, id) = key.value();
                    let (block, format) = read_body(value.value(), height, id)?;
                    stats.record(format);
                    if format != Format::Protected {
                        let fresh = protected_body(&block)?;
                        ensure!(
                            read_body(&fresh, height, id)?.0 == block,
                            "lossy archive conversion"
                        );
                        changes.push((height, id.to_owned(), fresh));
                    }
                    let old = entries.get(id)?.context("missing fork record")?;
                    if record::outdated(old.value()) {
                        let entry = record::unpack(id, old.value())?;
                        let packed = record::pack(&entry)?;
                        ensure!(
                            record::unpack(id, &packed)? == entry,
                            "lossy fork conversion"
                        );
                        forks.push((id.to_owned(), packed));
                        stats.packed_forks += 1;
                    }
                    scanned += value.value().len() + old.value().len();
                    count += 1;
                    cursor = Some((height, id.to_owned()));
                    if count >= 256 || scanned >= 4 * 1024 * 1024 {
                        break;
                    }
                }
            }
            if count == 0 {
                break;
            }
            if changes.is_empty() && forks.is_empty() {
                continue;
            }
            let tx = self.disk.db.begin_write()?;
            {
                let mut entries = tx.open_table(ENTRIES)?;
                for (id, bytes) in forks {
                    ensure!(
                        entries.insert(id.as_str(), bytes.as_slice())?.is_some(),
                        "fork record disappeared"
                    );
                }
                let mut rows = tx.open_table(BODIES)?;
                // Overwriting small rows leaves the old, nearly empty B-tree
                // pages allocated. Rebuild this batch inside ONE transaction
                // so neighboring pages can coalesce without a visible gap.
                for (height, id, _) in &changes {
                    ensure!(
                        rows.remove(&(*height, id.as_str()))?.is_some(),
                        "body disappeared"
                    );
                }
                for (height, id, bytes) in changes {
                    ensure!(
                        rows.insert((height, id.as_str()), bytes.as_slice())?
                            .is_none(),
                        "duplicate replacement"
                    );
                }
                tx.open_table(META)?
                    .insert(COUNT, rows.len()?.to_be_bytes().as_slice())?;
            }
            tx.commit()?;
        }
        // The account view was checked against a full replay above. Preserve
        // crash consistency even when old and new snapshot rows coexist.
        let mut accounts = self.balances.iter().peekable();
        while accounts.peek().is_some() {
            let mut batch = Vec::new();
            {
                let tx = self.disk.db.begin_read()?;
                let rows = tx.open_table(ACCOUNTS)?;
                for (key, account) in accounts.by_ref().take(1024) {
                    let old = rows.get(key.as_str())?.context("missing account")?;
                    if old.value().first() == Some(&b'{') {
                        let packed = record::snapshot(account);
                        ensure!(
                            record::read_snapshot(&packed)? == *account,
                            "lossy account conversion"
                        );
                        batch.push((key.as_str(), packed));
                    }
                }
            }
            if !batch.is_empty() {
                let tx = self.disk.db.begin_write()?;
                {
                    let mut rows = tx.open_table(ACCOUNTS)?;
                    for (key, packed) in batch {
                        rows.insert(key, packed.as_slice())?;
                        stats.packed_accounts += 1;
                    }
                }
                tx.commit()?;
            }
        }
        if stats.legacy != 0
            || stats.corrected != 0
            || stats.packed_forks != 0
            || stats.packed_accounts != 0
        {
            self.disk.compact()?;
            self.audit(now)?;
        }
        Ok(stats)
    }

    /// Snapshot all known branches in parent-before-child order. Hash the
    /// canonical IDs rather than the damaged representation of a repairable page.
    pub fn backup(&self, target: &Path, now: u64) -> Result<ArchiveStats> {
        self.audit(now)?;
        let tx = self.disk.db.begin_read()?;
        let bodies = tx.open_table(BODIES)?;
        let staged = Staged::new(target)?;
        let mut out = BufWriter::new(File::create_new(&staged.0)?);
        let mut header = MAGIC.to_vec();
        header.extend(hex::decode(self.net().id())?);
        header.extend(hex::decode(&self.tip.id)?);
        header.extend(bodies.len()?.to_be_bytes());
        out.write_all(&header)?;
        let mut digest = Sha256::new().chain_update(&header);
        let mut stats = ArchiveStats::default();
        for row in bodies.iter()? {
            let (key, value) = row?;
            let (h, id) = key.value();
            let (block, format) = read_body(value.value(), h, id)?;
            stats.record(format);
            let bytes = protected_body(&block)?;
            out.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
            out.write_all(&bytes)?;
            digest.update(hex::decode(id)?);
        }
        ensure!(stats.blocks == bodies.len()?, "backup count mismatch");
        out.write_all(&digest.finalize())?;
        out.flush()?;
        out.get_ref().sync_all()?;
        drop(out);
        staged.publish(target)?;
        Ok(stats)
    }

    /// Rebuild every branch from a stopped archive or an independent backup.
    /// Only the result of a complete replay becomes a usable ledger.
    pub fn recover(
        source: &Path,
        dir: &Path,
        network: Network,
        expected_tip: Option<&str>,
        now: u64,
    ) -> Result<(Self, ArchiveStats)> {
        ensure!(expected_tip.is_none_or(valid_id), "invalid expected tip");
        ensure!(
            !source.is_symlink() && (source.is_file() || source.is_dir()),
            "expected a stopped node directory or backup file"
        );
        fs::create_dir(dir).context("recovery requires a new directory")?;
        let target = dir.join(FILE);
        let build = || -> Result<ArchiveStats> {
            let staged = Staged::new(&target)?;
            let mut fresh = Disk::initialize(&staged.0, network.clone())?;
            let stats = if source.is_dir() {
                fresh.replay_database(source, expected_tip, now)?
            } else {
                fresh.replay_backup(source, expected_tip, now)?
            };
            // Replaying competing forks may enqueue detached payments. Never
            // re-broadcast them as if they were pending on the lost node.
            if !fresh.pool.pending.is_empty() {
                let tx = fresh.disk.db.begin_write()?;
                tx.open_table(PENDING)?.retain(|_, _| false)?;
                tx.commit()?;
            }
            fresh.audit(now)?;
            drop(fresh);
            staged.publish(&target)?;
            sync_parent(dir)?;
            Ok(stats)
        };
        let stats = build().inspect_err(|_| {
            let _ = fs::remove_dir(dir);
        })?;
        Ok((Self::open_fast(dir, network, now)?, stats))
    }

    fn replay_database(
        &mut self,
        source: &Path,
        expected_tip: Option<&str>,
        now: u64,
    ) -> Result<ArchiveStats> {
        let path = source.join(FILE);
        ensure!(
            path.is_file() && !path.is_symlink(),
            "expected a ledger file"
        );
        let db = builder().open_read_only(path)?;
        let tx = db.begin_read()?;
        let meta = tx.open_table(META)?;
        ensure!(
            meta.get("network")?.context("missing network")?.value() == self.net().id().as_bytes(),
            "source network mismatch"
        );
        ensure!(
            meta.get("pruned")?.context("missing watermark")?.value() == 0_u64.to_be_bytes(),
            "source was pruned"
        );
        let tip: Tip =
            serde_json::from_slice(meta.get("tip")?.context("missing source tip")?.value())?;
        ensure!(
            expected_tip.is_none_or(|id| tip.id == id),
            "source tip mismatch"
        );
        let bodies = tx.open_table(BODIES)?;
        let count = match meta.get(COUNT)? {
            Some(n) => u64::from_be_bytes(n.value().try_into()?),
            None => tx
                .open_table(ENTRIES)?
                .len()?
                .checked_sub(1)
                .context("missing genesis")?,
        };
        ensure!(bodies.len()? == count, "incomplete body table");
        let mut stats = ArchiveStats::default();
        for row in bodies.iter()? {
            let (key, value) = row?;
            let (height, id) = key.value();
            let (block, format) = read_body(value.value(), height, id)
                .with_context(|| format!("recover height {height}"))?;
            stats.record(format);
            self.insert(block, now)?;
        }
        ensure!(
            stats.blocks == count && self.tip == tip,
            "incomplete database replay"
        );
        Ok(stats)
    }

    fn replay_backup(
        &mut self,
        source: &Path,
        expected_tip: Option<&str>,
        now: u64,
    ) -> Result<ArchiveStats> {
        let mut input = BufReader::new(File::open(source)?);
        let mut header = [0u8; 80];
        input.read_exact(&mut header)?;
        ensure!(
            &header[..8] == MAGIC && hex::encode(&header[8..40]) == self.net().id(),
            "backup format or network mismatch"
        );
        let stored_tip = hex::encode(&header[40..72]);
        ensure!(
            expected_tip.is_none_or(|id| stored_tip == id),
            "backup tip mismatch"
        );
        let count = u64::from_be_bytes(header[72..].try_into()?);
        let mut digest = Sha256::new().chain_update(header);
        let mut stats = ArchiveStats::default();
        let mut last = None;
        for _ in 0..count {
            let mut size = [0u8; 4];
            input.read_exact(&mut size)?;
            let n = u32::from_be_bytes(size) as usize;
            ensure!(
                (1..=1024 * 1024).contains(&n),
                "invalid archived block length"
            );
            let mut frame = vec![0; n];
            input.read_exact(&mut frame)?;
            let (payload, corrected) = ecc::recover(&frame)?;
            let block = compact::decode(&payload)?;
            let key = (block.height, block.id());
            ensure!(
                last.as_ref().is_none_or(|old| old < &key),
                "duplicate or unordered archived block"
            );
            digest.update(hex::decode(&key.1)?);
            last = Some(key);
            self.insert(block, now)?;
            stats.blocks += 1;
            stats.corrected += u64::from(corrected);
        }
        ensure!(self.tip.id == stored_tip, "replayed tip mismatch");
        let mut checksum = [0u8; 32];
        input.read_exact(&mut checksum)?;
        ensure!(
            checksum == <[u8; 32]>::from(digest.finalize()) && input.read(&mut [0])? == 0,
            "archive checksum or trailing data"
        );
        Ok(stats)
    }
}
