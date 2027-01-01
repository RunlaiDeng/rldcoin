//! A single redb commit publishes the block, undo/redo record, active index,
//! affected account rows, pool and tip. No authoritative files outside the DB.
mod record;
mod recovery;
mod shared;
use super::*;
use crate::valid_id;
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::{fs, path::PathBuf};

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta-1");
const ENTRIES: TableDefinition<&str, &[u8]> = TableDefinition::new("forks");
const BODIES: TableDefinition<(u64, &str), &[u8]> = TableDefinition::new("bodies");
const ACTIVE: TableDefinition<u64, &str> = TableDefinition::new("best");
const ACCOUNTS: TableDefinition<&str, &[u8]> = TableDefinition::new("accounts");
const PENDING: TableDefinition<u64, &[u8]> = TableDefinition::new("pool");
const FILE: &str = "ledger.redb";
const COUNT: &str = "archive_body_count_v1";

fn protected_body(block: &Block) -> Result<Vec<u8>> {
    ecc::protect(&compact::encode(block)?)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Json,
    Protected,
    Shared,
    Corrected,
}

// Mixed stores are valid during an upgrade. A new record must never fall
// back to JSON after a checksum/version error.
fn read_body(
    tx: &redb::ReadTransaction,
    bytes: &[u8],
    height: u64,
    id: &str,
) -> Result<(Block, Format)> {
    let (block, format) = if bytes.first() == Some(&b'{') {
        ensure!(bytes.len() <= 819200, "legacy body exceeds block limit");
        (serde_json::from_slice(bytes)?, Format::Json)
    } else {
        let (body, repaired) = ecc::recover(bytes)?;
        let (block, format, key_repaired) = if body.starts_with(shared::MAGIC) {
            let (block, corrected) = shared::expand(&body, height, &tx.open_table(shared::KEYS)?)?;
            (block, Format::Shared, corrected)
        } else {
            (compact::decode(&body)?, Format::Protected, false)
        };
        (
            block,
            if repaired || key_repaired {
                Format::Corrected
            } else {
                format
            },
        )
    };
    ensure!(
        block.height == height && block.id() == id,
        "body mismatch at {height}"
    );
    Ok((block, format))
}

pub(super) struct Disk {
    db: Database,
    path: PathBuf,
    pub(super) pruned: u64,
}

pub(super) struct Transition<'a> {
    pub common: u64,
    pub path: &'a [String],
    pub accounts: &'a Accounts,
    pub touched: BTreeSet<String>,
    pub pool: Option<&'a Pool>,
}

fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(v)?)
}

fn builder() -> redb::Builder {
    let mut builder = Database::builder();
    builder.set_cache_size(16 * 1024 * 1024);
    builder
}

impl Disk {
    pub(super) fn open_chain(dir: &Path, net: Network, now: u64) -> Result<Chain> {
        fs::create_dir_all(dir)?;
        let path = dir.join(FILE);
        ensure!(!path.is_symlink(), "unexpected ledger symlink");
        let head = dir.join("HEAD");
        let legacy = head.try_exists()?;
        if !path.try_exists()? {
            if legacy || dir.join("events").try_exists()? {
                Self::migrate(dir, &net, now)?;
            } else {
                return Self::initialize(&path, net);
            }
        }
        let db = builder().open(&path).context("open local ledger")?;
        let r = db.begin_read()?;
        let meta = r.open_table(META)?;
        shared::check_network(&meta, &net.id())?;
        if legacy {
            let previous = meta.get("legacy")?.context("unexpected legacy HEAD")?;
            ensure!(
                !head.is_symlink()
                    && head.metadata()?.len() == 40
                    && fs::read(&head)? == previous.value(),
                "legacy ledger changed after migration, keep the two versions separate"
            );
        }
        let tip: Tip = serde_json::from_slice(meta.get("tip")?.context("missing tip")?.value())?;
        let pruned = u64::from_be_bytes(
            meta.get("pruned")?
                .context("missing pruning marker")?
                .value()
                .try_into()?,
        );
        let disk = Self { db, path, pruned };
        let genesis = net.genesis();
        ensure!(
            disk.at(0)? == genesis.id && disk.entry(&genesis.id)?.tip == genesis,
            "genesis mismatch"
        );
        ensure!(
            disk.active(&tip)?
                && disk.entry(&tip.id)?.tip == tip
                && tip.timestamp
                    <= now
                        .saturating_add(crate::pow::FUTURE_SECONDS)
                        .max(genesis.timestamp),
            "invalid snapshot tip or clock"
        );
        ensure!(
            r.open_table(ACTIVE)?.len()? == tip.height.checked_add(1).context("height overflow")?,
            "inconsistent active height"
        );
        let mut balances = Accounts::new();
        for row in r.open_table(ACCOUNTS)?.iter()? {
            let (addr, bytes) = row?;
            ensure!(valid_id(addr.value()), "invalid account in local state");
            balances.insert(
                addr.value().to_owned(),
                record::read_snapshot(bytes.value())?,
            );
        }
        ensure!(
            net.state_root(&balances, tip.issued)? == tip.state_root,
            "snapshot account root mismatch"
        );
        let mut pool = Pool {
            projected: balances.clone(),
            ..Pool::default()
        };
        for row in r.open_table(PENDING)?.iter()? {
            let (idx, bytes) = row?;
            let tx: Payment = serde_json::from_slice(bytes.value())?;
            ensure!(
                idx.value() == pool.pending.len() as u64 && pool.pending.len() < MAX_POOL,
                "invalid pending index"
            );
            net.admit(&tx, tip.height.saturating_add(1))?;
            tx.apply(&net.id(), &mut pool.projected)?;
            pool.ids.insert(tx.id(), pool.pending.len());
            pool.pending.push(tx);
        }
        let chain = Chain {
            network: net,
            disk,
            tip,
            balances,
            pool,
            side: None,
        };
        // Independently check the boundary block, including its PoW and
        // state transition, on a normal restart. Audit checks the full history.
        let last = chain.disk.entry(&chain.tip.id)?;
        if last.tip.height > 0 {
            let mut before = chain.balances.clone();
            last.apply_delta(&mut before, false)?;
            let parent = chain.disk.parent(&last)?;
            ensure!(
                chain.network.state_root(&before, parent.tip.issued)? == parent.tip.state_root,
                "snapshot undo state mismatch"
            );
            let block = if last.tip.height <= pruned {
                serde_json::from_slice(
                    meta.get("boundary")?
                        .context("missing reorg boundary")?
                        .value(),
                )?
            } else {
                chain.disk.body(&last.tip)?
            };
            ensure!(
                chain.verify_entry(&parent.tip, &mut before, &block, now)? == last,
                "invalid snapshot boundary"
            );
        }
        Ok(chain)
    }

    fn initialize(path: &Path, net: Network) -> Result<Chain> {
        let tip = net.genesis();
        let genesis = Entry {
            tip: tip.clone(),
            parent: String::new(),
            changes: vec![],
        };
        let file = fs::File::create_new(path)?;
        let db = builder().create_file(file)?;
        let write = db.begin_write()?;
        {
            let mut meta = write.open_table(META)?;
            meta.insert("network", net.id().as_bytes())?;
            meta.insert("tip", encode(&tip)?.as_slice())?;
            meta.insert("pruned", 0_u64.to_be_bytes().as_slice())?;
            write
                .open_table(ENTRIES)?
                .insert(tip.id.as_str(), encode(&genesis)?.as_slice())?;
            write.open_table(ACTIVE)?.insert(0, tip.id.as_str())?;
            write.open_table(ACCOUNTS)?;
            write.open_table(BODIES)?;
            write.open_table(PENDING)?;
        }
        write.commit()?;
        #[cfg(unix)]
        fs::File::open(path.parent().context("parent")?)?.sync_all()?;
        Ok(Chain {
            network: net,
            tip,
            disk: Self {
                db,
                path: path.to_owned(),
                pruned: 0,
            },
            balances: Accounts::new(),
            pool: Pool::default(),
            side: None,
        })
    }

    // Parse and verify every old journal event into a private file first.
    // Publish only after the original log digest and network binding match.
    fn migrate(dir: &Path, net: &Network, now: u64) -> Result<()> {
        let tmp = dir.join(format!("migrating-{:032x}.redb", rand::random::<u128>()));
        let mut dest = Self::initialize(&tmp, net.clone())?;
        let migrate = || -> Result<()> {
            let _guard = Journal::open(dir, &net.id(), |bytes| {
                match serde_json::from_slice(bytes)? {
                    Event::Block(b) => {
                        ensure!(!dest.disk.has(&b.id())?, "duplicate journal block");
                        dest.insert(b, now)?;
                    }
                    Event::Payment(tx) => ensure!(dest.submit(tx)?, "duplicate journal payment"),
                }
                Ok(())
            })?;
            let write = dest.disk.db.begin_write()?;
            write
                .open_table(META)?
                .insert("legacy", fs::read(dir.join("HEAD"))?.as_slice())?;
            write.commit()?;
            drop(dest);
            // hard_link provides atomic no-replace publication even if another
            // process finished importing this journal before we got the lock.
            fs::hard_link(&tmp, dir.join(FILE))?;
            #[cfg(unix)]
            fs::File::open(dir)?.sync_all()?;
            Ok(())
        };
        let result = migrate();
        let _ = fs::remove_file(tmp);
        result.context("migrate research journal")
    }

    pub(super) fn size(&self) -> u64 {
        self.path.metadata().map(|m| m.len()).unwrap_or(0)
    }
    pub(super) fn has(&self, id: &str) -> Result<bool> {
        Ok(self
            .db
            .begin_read()?
            .open_table(ENTRIES)?
            .get(id)?
            .is_some())
    }
    pub(super) fn entry(&self, id: &str) -> Result<Entry> {
        let data = self
            .db
            .begin_read()?
            .open_table(ENTRIES)?
            .get(id)?
            .context("unknown block")?;
        record::unpack(id, data.value())
    }
    pub(super) fn parent(&self, entry: &Entry) -> Result<Entry> {
        let p = self.entry(&entry.parent)?;
        ensure!(
            p.tip.height.checked_add(1) == Some(entry.tip.height),
            "inconsistent parent height"
        );
        Ok(p)
    }
    pub(super) fn body(&self, tip: &Tip) -> Result<Block> {
        let tx = self.db.begin_read()?;
        let bytes = tx
            .open_table(BODIES)?
            .get((tip.height, tip.id.as_str()))?
            .context("block body unavailable")?;
        Ok(read_body(&tx, bytes.value(), tip.height, &tip.id)
            .with_context(|| format!("read block at height {}", tip.height))?
            .0)
    }
    pub(super) fn at(&self, height: u64) -> Result<String> {
        Ok(self
            .db
            .begin_read()?
            .open_table(ACTIVE)?
            .get(height)?
            .context("missing active height")?
            .value()
            .to_owned())
    }
    pub(super) fn active(&self, tip: &Tip) -> Result<bool> {
        Ok(self
            .db
            .begin_read()?
            .open_table(ACTIVE)?
            .get(tip.height)?
            .is_some_and(|v| v.value() == tip.id))
    }

    pub(super) fn pending(&self, pos: usize, tx: &Payment) -> Result<()> {
        let write = self.db.begin_write()?;
        ensure!(
            write
                .open_table(PENDING)?
                .insert(pos as u64, encode(tx)?.as_slice())?
                .is_none(),
            "pending slot occupied"
        );
        write.commit()?;
        Ok(())
    }

    pub(super) fn persist(
        &self,
        entry: &Entry,
        block: &Block,
        win: Option<Transition<'_>>,
    ) -> Result<()> {
        self.persist_many(
            std::slice::from_ref(entry),
            std::slice::from_ref(block),
            win,
        )
    }

    pub(super) fn persist_many(
        &self,
        entries: &[Entry],
        blocks: &[Block],
        win: Option<Transition<'_>>,
    ) -> Result<()> {
        ensure!(entries.len() == blocks.len(), "misaligned block batch");
        let tip = &entries.last().context("missing batch tip")?.tip;
        let write = self.db.begin_write()?;
        {
            let mut forks = write.open_table(ENTRIES)?;
            let mut bodies = write.open_table(BODIES)?;
            for (entry, block) in entries.iter().zip(blocks) {
                let t = &entry.tip;
                ensure!(
                    forks
                        .insert(t.id.as_str(), record::pack(entry)?.as_slice())?
                        .is_none(),
                    "duplicate fork record"
                );
                if t.height > self.pruned {
                    ensure!(
                        bodies
                            .insert(
                                (t.height, t.id.as_str()),
                                shared::store(&write, block, false)?.as_slice()
                            )?
                            .is_none(),
                        "duplicate body"
                    );
                }
            }
            if self.pruned == 0 {
                let count = bodies.len()?;
                let mut meta = write.open_table(META)?;
                if let Some(previous) = meta.get(COUNT)? {
                    ensure!(
                        u64::from_be_bytes(previous.value().try_into()?)
                            .checked_add(entries.len() as u64)
                            == Some(count),
                        "archive body count mismatch"
                    );
                } else {
                    ensure!(
                        count.checked_add(1) == Some(forks.len()?),
                        "incomplete legacy archive"
                    );
                }
                meta.insert(COUNT, count.to_be_bytes().as_slice())?;
            }
        }
        if let Some(w) = win {
            let mut active = write.open_table(ACTIVE)?;
            active.retain_in(w.common + 1.., |_, _| false)?;
            for (i, id) in w.path.iter().enumerate() {
                active.insert(w.common + 1 + i as u64, id.as_str())?;
            }
            let mut rows = write.open_table(ACCOUNTS)?;
            for key in w.touched {
                if let Some(value) = w.accounts.get(&key) {
                    rows.insert(key.as_str(), record::snapshot(value).as_slice())?;
                } else {
                    rows.remove(key.as_str())?;
                }
            }
            if let Some(pool) = w.pool {
                let mut pending = write.open_table(PENDING)?;
                pending.retain(|_, _| false)?;
                for (i, tx) in pool.pending.iter().enumerate() {
                    pending.insert(i as u64, encode(tx)?.as_slice())?;
                }
            }
            let mut meta = write.open_table(META)?;
            meta.insert("tip", encode(tip)?.as_slice())?;
            // A shorter, higher-work fork can end below the watermark. Retain
            // exactly its boundary body so every restart still verifies PoW.
            if tip.height <= self.pruned {
                meta.insert(
                    "boundary",
                    encode(blocks.last().context("missing boundary")?)?.as_slice(),
                )?;
            } else {
                meta.remove("boundary")?;
            }
        }
        write.commit()?;
        Ok(())
    }

    pub(super) fn prune_to(&mut self, cutoff: u64) -> Result<u64> {
        let mut removed = 0;
        // Bounded commits. After interruption the pruning marker always
        // describes precisely the same prefix as the remaining body table.
        while self.pruned < cutoff {
            let end = self.pruned.saturating_add(256).min(cutoff);
            let write = self.db.begin_write()?;
            {
                let mut bodies = write.open_table(BODIES)?;
                let before = bodies.len()?;
                bodies.retain_in(..(end + 1, ""), |_, _| false)?;
                removed += before - bodies.len()?;
            }
            shared::prune(&write, self.pruned, end)?;
            write
                .open_table(META)?
                .insert("pruned", end.to_be_bytes().as_slice())?;
            write.commit()?;
            self.pruned = end;
        }
        Ok(removed)
    }
    pub(super) fn compact(&mut self) -> Result<()> {
        self.db.compact()?;
        Ok(())
    }
}

impl Chain {
    // Compare all committed rows in one read transaction. A raw file read
    // conflicts with redb's file lock on Windows and includes allocator pages.
    #[cfg(all(test, feature = "wallet"))]
    pub(crate) fn committed_rows(&self) -> Result<Vec<Vec<u8>>> {
        use redb::TableHandle;
        let read = self.disk.db.begin_read()?;
        let mut rows = Vec::new();
        macro_rules! collect {
            ($table:expr) => {
                for row in read.open_table($table)?.iter()? {
                    let (key, value) = row?;
                    rows.push(encode(&($table.name(), key.value(), value.value()))?);
                }
            };
        }
        collect!(META);
        collect!(ENTRIES);
        collect!(BODIES);
        if read.open_table(shared::KEYS).is_ok() {
            collect!(shared::KEYS);
        }
        collect!(ACTIVE);
        collect!(ACCOUNTS);
        collect!(PENDING);
        Ok(rows)
    }

    pub(super) fn audit(&self, now: u64) -> Result<()> {
        ensure!(
            self.disk.pruned == 0,
            "full audit needs an unpruned ledger, resync into an empty directory"
        );
        let read = self.disk.db.begin_read()?;
        let bodies = read.open_table(BODIES)?;
        let entries = read.open_table(ENTRIES)?;
        ensure!(
            bodies.len()?.checked_add(1) == Some(entries.len()?),
            "body count mismatch"
        );
        if let Some(count) = read.open_table(META)?.get(COUNT)? {
            ensure!(
                u64::from_be_bytes(count.value().try_into()?) == bodies.len()?,
                "archive count mismatch"
            );
        }
        let mut tip = self.network.genesis();
        let mut accounts = Accounts::new();
        for h in 1..=self.tip.height {
            let entry = self.disk.entry(&self.disk.at(h)?)?;
            let block = self.disk.body(&entry.tip)?;
            let computed = self.verify_entry(&tip, &mut accounts, &block, now)?;
            ensure!(entry == computed, "active audit mismatch at height {h}");
            tip = computed.tip;
        }
        ensure!(
            tip == self.tip && accounts == self.balances,
            "replayed state differs from local snapshot"
        );
        // Side branches are verified in height order, so every parent has
        // already been checked when its delta is used for another fork.
        let mut prior: Option<(String, Accounts)> = None;
        for row in bodies.iter()? {
            let (k, _) = row?;
            let (h, id) = k.value();
            let entry = self.disk.entry(id)?;
            ensure!(
                entry.tip.height == h && !better(&entry.tip, &tip),
                "invalid best tip or fork height"
            );
            if self.disk.active(&entry.tip)? {
                continue;
            }
            let parent = self.disk.parent(&entry)?;
            let mut state = match prior.take() {
                Some((prior_id, state)) if prior_id == parent.tip.id => state,
                _ => self.parent_view(&parent)?,
            };
            let block = self.disk.body(&entry.tip)?;
            ensure!(
                entry == self.verify_entry(&parent.tip, &mut state, &block, now)?,
                "fork audit mismatch at height {h}"
            );
            prior = Some((entry.tip.id, state));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_genesis_inscription_survives_recovery_and_is_checked_on_open() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("rld-genesis-{:032x}", rand::random::<u128>()));
        let net = Network::candidate(10)?;
        let id = net.id();
        let mut chain = Chain::open(&dir, net.clone(), 1000)?;
        let first = net
            .mine(
                chain.tip(),
                chain.accounts(),
                &"1".repeat(64),
                vec![],
                130,
                1,
            )?
            .context("difficulty one")?;
        chain.insert(first, 1000)?;
        drop(chain);
        let chain = Chain::open(&dir, net.clone(), 1000)?;
        let backup = dir.join("backup");
        chain.backup(&backup, 1000)?;
        let (restored, _) = Chain::recover(
            &backup,
            &dir.join("restored"),
            net.clone(),
            Some(&chain.tip.id),
            1000,
        )?;
        for c in [&chain, &restored] {
            let genesis = c.disk.entry(&c.disk.at(0)?)?;
            assert_eq!(genesis.tip, net.genesis());
            assert_eq!(
                genesis.tip.genesis_message.as_deref(),
                Some("铸造于地球\n愿有一天，地球二字不再多余")
            );
            assert!(c.tip().genesis_message.is_none());
        }
        drop(restored);
        // Leave the recorded network ID and the block at height one intact.
        let mut altered = chain.disk.entry(&id)?;
        altered.tip.genesis_message = None;
        let tx = chain.disk.db.begin_write()?;
        tx.open_table(ENTRIES)?
            .insert(id.as_str(), encode(&altered)?.as_slice())?;
        tx.commit()?;
        drop(chain);
        assert!(
            matches!(Chain::open_fast(&dir, net, 1000), Err(e) if e.to_string() == "genesis mismatch")
        );
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn atomic_snapshot_and_independent_full_replay() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("rld-replay-{:032x}", rand::random::<u128>()));
        let net = Network::dev("snapshot", 10)?;
        let mut c = Chain::open_fast(&dir, net.clone(), 1000)?;
        let miner = "1".repeat(64);
        for i in 1..=4 {
            let block = net
                .mine(c.tip(), c.accounts(), &miner, vec![], 10 + i, 10000)?
                .unwrap();
            c.insert(block, 1000)?;
        }
        let tip = c.tip.clone();
        let discard = c.disk.db.begin_write()?;
        discard.open_table(ACCOUNTS)?.remove(miner.as_str())?;
        discard.abort()?;
        drop(c);
        let c = Chain::open(&dir, net.clone(), 1000)?;
        assert_eq!(c.tip, tip);
        let damage = c.disk.db.begin_write()?;
        damage
            .open_table(BODIES)?
            .remove((1, c.disk.at(1)?.as_str()))?;
        damage.commit()?;
        drop(c);
        let c = Chain::open_fast(&dir, net.clone(), 1000)?;
        assert_eq!(c.tip, tip);
        assert!(c.audit(1000).is_err());
        let corrupt = c.disk.db.begin_write()?;
        corrupt.open_table(ACCOUNTS)?.remove(miner.as_str())?;
        corrupt.commit()?;
        drop(c);
        assert!(Chain::open_fast(&dir, net, 1000).is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
