//! Fully verified fork tree. Only the best tip and pending overlay keep complete
//! balances. Side branches store reversible deltas for the accounts they touch.
mod journal;
use crate::{
    payment::{Account, Accounts, Payment},
    pow::{Block, MAX_TX, Network, Tip},
};
use anyhow::{Context, Result, ensure};
use journal::Journal;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
};

pub const MAX_POOL: usize = 32 * MAX_TX;
pub const MAX_LOCATOR: usize = 74;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Block(Block),
    Payment(Payment),
}

struct Change {
    key: String,
    before: Option<Account>,
    after: Option<Account>,
}

struct Entry {
    tip: Tip,
    block: Option<Block>, // Genesis is an anchor, never a mined block.
    changes: Vec<Change>,
}

pub struct Chain {
    network: Network,
    entries: HashMap<String, Entry>,
    best: Vec<String>,
    balances: Accounts,
    confirmed: HashSet<String>,
    pending: Vec<Payment>,
    pending_ids: HashMap<String, usize>,
    projected: Accounts,
    journal: Option<Journal>, // Absent only during the initial replay.
}

impl Chain {
    pub fn open(dir: &Path, net: Network, now: u64) -> Result<Self> {
        let genesis = net.genesis();
        let id = genesis.id.clone();
        let first = Entry {
            tip: genesis,
            block: None,
            changes: vec![],
        };
        let mut chain = Self {
            network: net,
            entries: HashMap::from([(id.clone(), first)]),
            best: vec![id],
            balances: Accounts::default(),
            confirmed: HashSet::new(),
            pending: vec![],
            pending_ids: HashMap::new(),
            projected: Accounts::default(),
            journal: None,
        };
        let network = chain.network.id();
        let journal = Journal::open(dir, &network, |data| {
            match serde_json::from_slice(data)? {
                Event::Block(block) => {
                    ensure!(!chain.contains(&block.id()), "repeated block in journal");
                    chain.insert(block, now)?;
                }
                Event::Payment(tx) => ensure!(chain.submit(tx)?, "repeated payment in journal"),
            }
            Ok(())
        })?;
        chain.journal = Some(journal);
        Ok(chain)
    }

    pub fn net(&self) -> &Network {
        &self.network
    }

    pub fn tip(&self) -> &Tip {
        &self.entries[self.best.last().expect("genesis")].tip
    }

    pub fn accounts(&self) -> &Accounts {
        &self.balances
    }

    pub fn pool(&self) -> Vec<Payment> {
        self.pending.clone()
    }

    pub fn pool_ids(&self) -> Vec<String> {
        let mut ids = vec![String::new(); self.pending.len()];
        for (id, &position) in &self.pending_ids {
            ids[position].clone_from(id);
        }
        ids
    }

    pub fn payment(&self, id: &str) -> Option<Payment> {
        self.pending_ids.get(id).map(|&i| self.pending[i].clone())
    }

    pub fn block(&self, id: &str) -> Option<Block> {
        self.entries.get(id)?.block.clone()
    }

    pub fn contains(&self, id: &str) -> bool {
        self.entries.contains_key(id)
    }

    pub fn locator(&self) -> Vec<String> {
        self.locator_from(&self.tip().id)
    }

    /// Include the side-branch cursor while downloading a longer competing fork.
    pub fn locator_from(&self, id: &str) -> Vec<String> {
        let Some(mut entry) = self.entries.get(id) else {
            return vec![];
        };
        let mut result = Vec::new();
        let mut step = 1usize;
        loop {
            result.push(entry.tip.id.clone());
            if entry.tip.height == 0 {
                break;
            }
            if result.len() >= 10 {
                step = step.saturating_mul(2);
            }
            let target = entry.tip.height.saturating_sub(step as u64);
            while entry.tip.height > target {
                if self.active(&entry.tip) {
                    entry = &self.entries[&self.best[target as usize]];
                    break;
                }
                entry = &self.entries[&entry.block.as_ref().expect("non-genesis").parent];
            }
        }
        result
    }

    /// Return the selected branch, in height order, after the newest shared entry.
    pub fn after(&self, locator: &[String], limit: usize) -> Vec<Block> {
        let Some(height) = locator
            .iter()
            .filter_map(|id| self.entries.get(id))
            .filter(|entry| self.active(&entry.tip))
            .map(|entry| entry.tip.height as usize)
            .max()
        else {
            return Vec::new();
        };
        self.best[height + 1..]
            .iter()
            .take(limit)
            .filter_map(|id| self.block(id))
            .collect()
    }

    fn active(&self, tip: &Tip) -> bool {
        self.best.get(tip.height as usize) == Some(&tip.id)
    }

    /// Build the requested parent view from reversible per-block deltas.
    /// The normal extension path only needs a working copy of the current state.
    fn parent_view<'a>(&'a self, mut parent: &'a Entry) -> (Accounts, usize, Vec<String>) {
        let mut path = vec![];
        while !self.active(&parent.tip) {
            path.push(parent.tip.id.clone());
            parent = &self.entries[&parent.block.as_ref().expect("fork block").parent];
        }
        let common = parent.tip.height as usize;
        let mut accounts = self.balances.clone();
        for id in self.best[common + 1..].iter().rev() {
            for change in &self.entries[id].changes {
                change.restore(&mut accounts, change.before);
            }
        }
        path.reverse();
        for id in &path {
            for change in &self.entries[id].changes {
                change.restore(&mut accounts, change.after);
            }
        }
        (accounts, common, path)
    }

    /// Validate side branches too. A tie goes to the lexicographically smaller
    /// canonical block ID, independent of delivery order or local timestamps.
    pub fn insert(&mut self, block: Block, now: u64) -> Result<bool> {
        let id = block.id();
        if self.contains(&id) {
            return Ok(false);
        }
        ensure!(
            block.transactions.len() <= MAX_TX,
            "block transaction limit"
        );
        let parent = self
            .entries
            .get(&block.parent)
            .context("unknown block parent")?;
        let (mut balances, common, mut path) = self.parent_view(parent);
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
        let tip = self
            .network
            .verify(&parent.tip, &mut balances, &block, now)?;
        ensure!(tip.id == id, "verified block ID mismatch");
        for change in &mut changes {
            change.after = balances.get(&change.key).copied();
        }
        let best = self.tip();
        let wins =
            tip.total_work > best.total_work || (tip.total_work == best.total_work && id < best.id);
        if let Some(store) = &mut self.journal {
            store.append(&serde_json::to_vec(&Event::Block(block.clone()))?)?;
        }
        self.entries.insert(
            id.clone(),
            Entry {
                tip,
                block: Some(block),
                changes,
            },
        );
        if wins {
            path.push(id);
            let detached = self.best.split_off(common + 1);
            for old in &detached {
                for tx in &self.entries[old]
                    .block
                    .as_ref()
                    .expect("detached block")
                    .transactions
                {
                    self.confirmed.remove(&tx.id());
                }
            }
            for new in &path {
                for tx in &self.entries[new]
                    .block
                    .as_ref()
                    .expect("attached block")
                    .transactions
                {
                    self.confirmed.insert(tx.id());
                }
            }
            self.best.extend(path);
            self.balances = balances;
            self.rebuild_pool(&detached);
        }
        Ok(wins)
    }

    /// Restore detached payments oldest first, including their dependencies,
    /// before admitting the old pool. Never queue payments already spent by the
    /// new branch. A retry pass lets a later credit unlock an earlier payment.
    /// Above MAX_POOL, later detached payments remain in their archived blocks
    /// and can be submitted again once a slot opens.
    fn rebuild_pool(&mut self, detached: &[String]) {
        let previous = std::mem::take(&mut self.pending);
        self.projected.clone_from(&self.balances);
        self.pending_ids.clear();
        let network = self.net().id();
        let mut candidates: Vec<_> = detached
            .iter()
            .flat_map(|id| {
                &self.entries[id]
                    .block
                    .as_ref()
                    .expect("detached block")
                    .transactions
            })
            .chain(previous.iter())
            .collect();
        loop {
            let count = self.pending.len();
            candidates.retain(|&tx| {
                if self.pending.len() == MAX_POOL {
                    return false;
                }
                let sender = self.projected.get(&tx.sender).copied().unwrap_or_default();
                if tx.nonce <= sender.nonce {
                    return false;
                }
                if tx.nonce != sender.nonce + 1 || sender.balance < tx.amount + tx.fee {
                    return true;
                }
                if tx.apply(&network, &mut self.projected).is_ok() {
                    self.pending_ids.insert(tx.id(), self.pending.len());
                    self.pending.push(tx.clone());
                }
                false
            });
            if self.pending.len() == count
                || self.pending.len() == MAX_POOL
                || candidates.is_empty()
            {
                break;
            }
        }
    }

    pub fn submit(&mut self, tx: Payment) -> Result<bool> {
        let id = tx.id();
        if self.confirmed.contains(&id) || self.pending_ids.contains_key(&id) {
            return Ok(false);
        }
        ensure!(self.pending.len() < MAX_POOL, "payment pool full");
        let mut state = self.projected.clone();
        tx.apply(&self.network.id(), &mut state)?;
        if let Some(store) = &mut self.journal {
            store.append(&serde_json::to_vec(&Event::Payment(tx.clone()))?)?;
        }
        self.projected = state;
        self.pending_ids.insert(id, self.pending.len());
        self.pending.push(tx);
        Ok(true)
    }
}

impl Change {
    fn restore(&self, accounts: &mut Accounts, value: Option<Account>) {
        if let Some(account) = value {
            accounts.insert(self.key.clone(), account);
        } else {
            accounts.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests;
