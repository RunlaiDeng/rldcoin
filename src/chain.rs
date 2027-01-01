//! Fully verified fork tree. History, height indexes and undo data live on disk.
//! Only the working account view and bounded pending pool stay resident.
pub(crate) mod compact;
mod disk;
mod ecc;
mod journal;
use crate::{
    payment::{Account, Accounts, Payment},
    pow::{Block, MAX_TX, Network, Tip},
};
use anyhow::{Context, Result, ensure};
use disk::Disk;
use journal::Journal;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
};

pub const MAX_POOL: usize = 32 * MAX_TX;
pub const MAX_LOCATOR: usize = 74;

// Reader for the original research network journal.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Block(Block),
    Payment(Payment),
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Change {
    key: String,
    before: Option<Account>,
    after: Option<Account>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Entry {
    tip: Tip,
    parent: String,
    changes: Vec<Change>,
}

#[derive(Default)]
struct Pool {
    pending: Vec<Payment>,
    ids: HashMap<String, usize>,
    projected: Accounts,
}

/// Counts all stored blocks including side branches, excluding genesis.
#[derive(Default, Debug, Serialize)]
pub struct ArchiveStats {
    pub blocks: u64,
    pub legacy: u64,
    pub corrected: u64,
    pub packed_forks: u64,
    pub packed_accounts: u64,
}

pub struct Chain {
    network: Network,
    disk: Disk,
    tip: Tip,
    balances: Accounts,
    pool: Pool,
    // One verified branch view accelerates consecutive pages of a long fork.
    // It shares unchanged account leaves and never retains block bodies.
    side: Option<(String, Accounts)>,
}

impl Chain {
    /// Explicit audit: re-execute all transactions and work, including forks.
    pub fn open(dir: &Path, net: Network, now: u64) -> Result<Self> {
        let chain = Self::open_fast(dir, net, now)?;
        chain.audit(now)?;
        Ok(chain)
    }

    /// Load only locally committed accounts. Never install a peer snapshot.
    pub fn open_fast(dir: &Path, net: Network, now: u64) -> Result<Self> {
        Disk::open_chain(dir, net, now)
    }

    pub fn storage_bytes(&self) -> u64 {
        self.disk.size()
    }

    pub fn pruned_through(&self) -> u64 {
        self.disk.pruned
    }

    pub fn prune_incremental(&mut self, keep: u64) -> Result<u64> {
        ensure!(
            keep >= crate::pow::WINDOW,
            "retain at least one difficulty window"
        );
        self.disk.prune_to(self.tip.height.saturating_sub(keep))
    }

    pub fn prune(&mut self, keep: u64) -> Result<u64> {
        let removed = self.prune_incremental(keep)?;
        self.disk.compact()?;
        Ok(removed)
    }

    pub fn net(&self) -> &Network {
        &self.network
    }
    pub fn tip(&self) -> &Tip {
        &self.tip
    }
    pub fn accounts(&self) -> &Accounts {
        &self.balances
    }
    pub fn pool(&self) -> Vec<Payment> {
        self.pool.pending.clone()
    }
    pub fn block_payments(&self) -> Vec<Payment> {
        let pending = self
            .pool
            .pending
            .iter()
            .take(self.network.max_transactions());
        if !self.network.is_v2() {
            return pending.cloned().collect();
        }
        // Reserve more than the fixed header's maximum JSON length (all
        // integer fields at u64::MAX). Stop at the first non-fitting payment
        // to preserve nonce order. A later template will pick up the suffix.
        let mut remaining = self.network.max_block_bytes() - 1024;
        pending
            .take_while(|tx| {
                let Ok(bytes) = serde_json::to_vec(tx) else {
                    return false;
                };
                let Some(left) = remaining.checked_sub(bytes.len() + 1) else {
                    return false;
                };
                remaining = left;
                true
            })
            .cloned()
            .collect()
    }
    pub fn pending_count(&self) -> usize {
        self.pool.pending.len()
    }
    pub fn pool_ids(&self) -> Vec<String> {
        let mut ids = vec![String::new(); self.pool.ids.len()];
        for (id, &pos) in &self.pool.ids {
            ids[pos].clone_from(id);
        }
        ids
    }
    pub fn payment(&self, id: &str) -> Option<Payment> {
        self.pool
            .ids
            .get(id)
            .map(|&pos| self.pool.pending[pos].clone())
    }

    pub fn block(&self, id: &str) -> Option<Block> {
        let entry = self.disk.entry(id).ok()?;
        self.disk.body(&entry.tip).ok()
    }

    pub fn contains(&self, id: &str) -> bool {
        self.disk.has(id).unwrap_or(false)
    }

    pub fn locator(&self) -> Vec<String> {
        self.locator_from(&self.tip.id)
    }

    pub fn locator_from(&self, id: &str) -> Vec<String> {
        self.try_locator(id).unwrap_or_default()
    }

    fn try_locator(&self, id: &str) -> Result<Vec<String>> {
        let mut entry = self.disk.entry(id)?;
        let mut result = Vec::new();
        let mut step = 1u64;
        loop {
            result.push(entry.tip.id.clone());
            if entry.tip.height == 0 {
                return Ok(result);
            }
            if result.len() >= 10 {
                step = step.saturating_mul(2);
            }
            let target = entry.tip.height.saturating_sub(step);
            while entry.tip.height > target {
                if self.disk.active(&entry.tip)? {
                    entry = self.disk.entry(&self.disk.at(target)?)?;
                    ensure!(entry.tip.height == target, "locator index mismatch");
                    break;
                }
                entry = self.disk.parent(&entry)?;
            }
        }
    }

    // For a known height, use the active index directly. Disk::body also
    // checks the decoded height and block ID against the indexed tip.
    pub(crate) fn selected_block(&self, height: u64) -> Result<(String, Block)> {
        let id = self.disk.at(height)?;
        let tip = self.disk.entry(&id)?.tip;
        ensure!(tip.height == height, "selected height mismatch");
        Ok((id, self.disk.body(&tip)?))
    }

    /// Never send a page with gaps. A pruned node cannot serve genesis sync.
    pub fn after(&self, locator: &[String], limit: usize) -> Vec<Block> {
        self.after_budget(locator, limit, usize::MAX)
    }

    pub(crate) fn after_budget(
        &self,
        locator: &[String],
        limit: usize,
        mut remaining: usize,
    ) -> Vec<Block> {
        let common = locator
            .iter()
            .filter_map(|id| self.disk.entry(id).ok())
            .filter(|e| self.disk.active(&e.tip).unwrap_or(false))
            .map(|e| e.tip.height)
            .max();
        let Some(h) = common else { return vec![] };
        if h < self.disk.pruned || h >= self.tip.height {
            return vec![];
        }
        let mut blocks = Vec::new();
        for height in (h + 1..=self.tip.height).take(limit) {
            let Ok((_, block)) = self.selected_block(height) else {
                break;
            };
            if remaining != usize::MAX {
                let Ok(data) = serde_json::to_vec(&block) else {
                    break;
                };
                let Some(left) = remaining.checked_sub(data.len()) else {
                    break;
                };
                remaining = left;
            }
            blocks.push(block);
        }
        blocks
    }

    fn fork_path(&self, parent: &Entry) -> Result<(u64, Vec<String>)> {
        if parent.tip.id == self.tip.id {
            return Ok((self.tip.height, vec![]));
        }
        let mut path = Vec::new();
        let mut cursor = self.disk.entry(&parent.tip.id)?;
        while !self.disk.active(&cursor.tip)? {
            path.push(cursor.tip.id.clone());
            cursor = self.disk.parent(&cursor)?;
        }
        path.reverse();
        Ok((cursor.tip.height, path))
    }

    /// Undo to the common ancestor and apply the other branch. These reversible
    /// deltas survive body pruning, so pruning does not confer finality.
    fn parent_view(&self, parent: &Entry) -> Result<Accounts> {
        if parent.tip.id == self.tip.id {
            return Ok(self.balances.clone());
        }
        if let Some((id, view)) = &self.side
            && *id == parent.tip.id
        {
            return Ok(view.clone());
        }
        let (common, path) = self.fork_path(parent)?;
        let mut accounts = self.balances.clone();
        for height in (common..self.tip.height).rev() {
            let entry = self.disk.entry(&self.disk.at(height + 1)?)?;
            entry.apply_delta(&mut accounts, false)?;
        }
        for id in &path {
            self.disk.entry(id)?.apply_delta(&mut accounts, true)?;
        }
        ensure!(
            self.network.state_root(&accounts, parent.tip.issued)? == parent.tip.state_root,
            "branch account state mismatch"
        );
        Ok(accounts)
    }

    fn verify_entry(
        &self,
        parent: &Tip,
        balances: &mut Accounts,
        block: &Block,
        now: u64,
    ) -> Result<Entry> {
        ensure!(
            block.transactions.len() <= self.network.max_transactions(),
            "block transaction limit"
        );
        let mut keys = BTreeSet::from([block.miner.clone()]);
        for tx in &block.transactions {
            keys.insert(tx.sender.clone());
            keys.insert(tx.recipient.clone());
        }
        let mut changes: Vec<_> = keys
            .into_iter()
            .map(|key| Change {
                before: balances.get(&key).copied(),
                key,
                after: None,
            })
            .collect();
        let tip = self.network.verify(parent, balances, block, now)?;
        for change in &mut changes {
            change.after = balances.get(&change.key).copied();
        }
        Ok(Entry {
            tip,
            parent: block.parent.clone(),
            changes,
        })
    }

    // A small direct extension can publish its rows and state in one
    // transaction. Never import a remote snapshot. Each child still verifies
    // against the immediately preceding, independently computed parent.
    // Forks and nodes with local pending payments use the usual single-block
    // path so selection, requeuing and nonce handling stay exactly the same.
    #[cfg(feature = "node")]
    pub(crate) fn accept_batch(&mut self, blocks: &[Block], now: u64) -> Result<()> {
        ensure!((1..=8).contains(&blocks.len()), "invalid batch length");
        if blocks.len() == 1 || blocks[0].parent != self.tip.id || !self.pool.pending.is_empty() {
            for block in blocks {
                self.insert(block.clone(), now)?;
            }
            return Ok(());
        }
        let mut balances = self.balances.clone();
        let mut tip = &self.tip;
        let mut entries = Vec::with_capacity(blocks.len());
        let mut path = Vec::with_capacity(blocks.len());
        let mut touched = BTreeSet::new();
        for block in blocks {
            let entry = self.verify_entry(tip, &mut balances, block, now)?;
            touched.extend(entry.changes.iter().map(|c| c.key.clone()));
            path.push(entry.tip.id.clone());
            entries.push(entry);
            tip = &entries.last().context("missing verified tip")?.tip;
        }
        let transition = disk::Transition {
            common: self.tip.height,
            path: &path,
            accounts: &balances,
            touched,
            pool: None,
        };
        self.disk.persist_many(&entries, blocks, Some(transition))?;
        self.tip = tip.clone();
        self.side = None;
        self.pool.projected = balances.clone();
        self.balances = balances;
        Ok(())
    }

    pub fn insert(&mut self, block: Block, now: u64) -> Result<bool> {
        let id = block.id();
        if self.disk.has(&id)? {
            return Ok(false);
        }
        let parent = self
            .disk
            .entry(&block.parent)
            .context("unknown block parent")?;
        let mut balances = self.parent_view(&parent)?;
        let entry = self.verify_entry(&parent.tip, &mut balances, &block, now)?;
        ensure!(entry.tip.id == id, "verified block ID mismatch");
        let wins = better(&entry.tip, &self.tip);
        if wins {
            let (common, mut path) = self.fork_path(&parent)?;
            let mut touched = BTreeSet::new();
            let mut detached = Vec::new();
            for h in common..self.tip.height {
                let old = self.disk.entry(&self.disk.at(h + 1)?)?;
                touched.extend(old.changes.iter().map(|c| c.key.clone()));
                if old.tip.height > self.disk.pruned && detached.len() < MAX_POOL {
                    detached.extend(
                        self.disk
                            .body(&old.tip)?
                            .transactions
                            .into_iter()
                            .take(MAX_POOL - detached.len()),
                    );
                }
            }
            for key in &path {
                touched.extend(self.disk.entry(key)?.changes.into_iter().map(|c| c.key));
            }
            touched.extend(entry.changes.iter().map(|c| c.key.clone()));
            path.push(id);
            // When nothing is pending, reuse the verified state directly.
            // Empty extensions cannot invalidate pending debits. Only a fork
            // or confirmed transfers can require a new pending table.
            let simple = common == self.tip.height && block.transactions.is_empty();
            let mut projected = balances.clone();
            let pool = if self.pool.pending.is_empty() && detached.is_empty() {
                None
            } else if simple {
                projected = self.pool.projected.clone();
                crate::payment::credit(
                    &mut projected,
                    &block.miner,
                    entry.tip.issued - self.tip.issued,
                )?;
                None
            } else {
                Some(Pool::rebuild(
                    &self.network,
                    entry.tip.height.saturating_add(1),
                    &balances,
                    &detached,
                    &self.pool.pending,
                ))
            };
            let transition = disk::Transition {
                common,
                path: &path,
                accounts: &balances,
                touched,
                pool: pool.as_ref(),
            };
            self.disk.persist(&entry, &block, Some(transition))?;
            self.side = None;
            self.tip = entry.tip;
            self.balances = balances;
            if let Some(pool) = pool {
                self.pool = pool
            } else {
                self.pool.projected = projected;
            }
        } else {
            self.disk.persist(&entry, &block, None)?;
            self.side = Some((id, balances));
        }
        Ok(wins)
    }

    pub fn submit(&mut self, tx: Payment) -> Result<bool> {
        self.network.admit(&tx, self.tip.height.saturating_add(1))?;
        let id = tx.id();
        if self.pool.ids.contains_key(&id) {
            return Ok(false);
        }
        if self
            .balances
            .get(&tx.sender)
            .is_some_and(|a| a.nonce >= tx.nonce)
        {
            tx.verify(&self.network.id())?;
            return Ok(false);
        }
        ensure!(self.pool.pending.len() < MAX_POOL, "payment pool full");
        let mut state = self.pool.projected.clone();
        tx.apply(&self.network.id(), &mut state)?;
        self.disk.pending(self.pool.pending.len(), &tx)?;
        self.pool.projected = state;
        self.pool.ids.insert(id, self.pool.pending.len());
        self.pool.pending.push(tx);
        Ok(true)
    }
}

fn better(tip: &Tip, other: &Tip) -> bool {
    tip.total_work > other.total_work || (tip.total_work == other.total_work && tip.id < other.id)
}

impl Pool {
    fn rebuild(
        net: &Network,
        height: u64,
        balances: &Accounts,
        detached: &[Payment],
        previous: &[Payment],
    ) -> Self {
        let network = net.id();
        let mut pool = Self {
            projected: balances.clone(),
            ..Self::default()
        };
        // Keep borrowed references until accepted. A V1 signature alone
        // accounts for more than 6 KiB in its hex representation.
        let mut candidates: Vec<_> = detached.iter().chain(previous).collect();
        loop {
            let count = pool.pending.len();
            candidates.retain(|&tx| {
                if pool.pending.len() == MAX_POOL {
                    return false;
                }
                let sender = pool.projected.get(&tx.sender).copied().unwrap_or_default();
                if tx.nonce <= sender.nonce {
                    return false;
                }
                if tx.nonce != sender.nonce + 1
                    || tx
                        .amount
                        .checked_add(tx.fee)
                        .is_none_or(|v| sender.balance < v)
                {
                    return true;
                }
                if net.admit(tx, height).is_ok() && tx.apply(&network, &mut pool.projected).is_ok()
                {
                    pool.ids.insert(tx.id(), pool.pending.len());
                    pool.pending.push(tx.clone());
                }
                false
            });
            if pool.pending.len() == count
                || pool.pending.len() == MAX_POOL
                || candidates.is_empty()
            {
                break;
            }
        }
        pool
    }
}

impl Entry {
    fn apply_delta(&self, accounts: &mut Accounts, forward: bool) -> Result<()> {
        for change in &self.changes {
            let (from, to) = if forward {
                (change.before, change.after)
            } else {
                (change.after, change.before)
            };
            ensure!(
                accounts.get(&change.key).copied() == from,
                "invalid account delta"
            );
            if let Some(account) = to {
                accounts.insert(change.key.clone(), account);
            } else {
                accounts.remove(&change.key);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
