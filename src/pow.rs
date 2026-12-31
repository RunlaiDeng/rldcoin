//! Genesis commits the public rules and, on V2, a fixed inscription.
//! Cumulative work and issuance are
//! derived from the parent, never accepted from a peer or local checkpoint.
use crate::{
    ATOMS, CAP,
    mint::{self, add_text},
    payment::{Accounts, Payment},
    valid_id,
};
use anyhow::{Context, Result, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_TX: usize = 32;
pub const MAX_BLOCK_BYTES: usize = 400 * 1024;
pub const WINDOW: u64 = 32;
pub const SLOW_SECONDS: u64 = 60;
const FAST_WINDOW: u64 = 8;
pub const INTERVAL: u64 = 10;
pub const FUTURE_SECONDS: u64 = 30;
const START: u64 = 1_798_588_800;
const RULES: &[u8] = b"RLD-OPEN-POW-1/MLDSA65/ARGON2ID19/ACCOUNTS/NO-ALLOC";
// Consensus bytes: one LF, no BOM or final newline, independent of checkout EOL.
const GENESIS_MESSAGE: &str = "铸造于地球\n愿有一天，地球二字不再多余";
const MAX_DIFFICULTY: u64 = 1 << 48;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    domain: String,
    start: u64,
    dev: bool,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            domain: "open-research".into(),
            start: START,
            dev: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub network: String,
    pub parent: String,
    pub height: u64,
    pub timestamp: u64,
    pub difficulty: u64,
    pub miner: String,
    pub transactions: Vec<Payment>,
    pub state_root: String,
    pub nonce: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tip {
    pub id: String,
    pub height: u64,
    /// Only the V2 height-zero record carries the inscription.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_message: Option<String>,
    pub timestamp: u64,
    pub total_work: u128,
    pub issued: u128,
    pub next_difficulty: u64,
    pub state_root: String,
    pub(crate) window_start: u64,
}

use crate::mint::state_root;

impl Block {
    // Count the canonical V1 JSON representation without allocating a
    // second block-sized buffer. An exhausted writer fails on the next byte.
    fn fits(&self, limit: usize) -> bool {
        struct Budget(usize);
        impl std::io::Write for Budget {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let n = self.0.min(bytes.len());
                self.0 -= n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        serde_json::to_writer(Budget(limit), self).is_ok()
    }

    fn prefix(&self) -> Sha256 {
        let mut h = Sha256::new();
        h.update(b"RLD-OPEN-BLOCK-1");
        add_text(&mut h, &self.network);
        add_text(&mut h, &self.parent);
        h.update(self.height.to_be_bytes());
        h.update(self.timestamp.to_be_bytes());
        h.update(self.difficulty.to_be_bytes());
        add_text(&mut h, &self.miner);
        add_text(&mut h, &self.state_root);
        h.update((self.transactions.len() as u64).to_be_bytes());
        for tx in &self.transactions {
            add_text(&mut h, &tx.id());
        }
        h
    }

    fn digest(&self) -> [u8; 32] {
        self.prefix()
            .chain_update(self.nonce.to_be_bytes())
            .finalize()
            .into()
    }

    pub fn id(&self) -> String {
        hex::encode(self.digest())
    }
}

impl Network {
    /// Public testing uses the production work parameters with its own
    /// genesis parent. A dev network with the same name always has a different ID.
    pub fn testnet() -> Self {
        Self {
            domain: "open-testnet-1".into(),
            start: START,
            dev: false,
        }
    }

    /// Opt-in, full-work, non-monetary upgrade rehearsal with its own genesis.
    pub fn rotation() -> Self {
        Self {
            domain: "open-rotation-1".into(),
            start: START,
            dev: false,
        }
    }

    pub fn is_rotation(&self) -> bool {
        !self.dev && self.domain == "open-rotation-1"
    }

    pub const ROTATION_HEIGHT: u64 = 3;

    /// A reorg always uses the height of the candidate branch.
    pub fn permits(&self, suite: crate::Suite, height: u64) -> bool {
        match suite {
            crate::Suite::MlDsa65 => true,
            crate::Suite::SlhDsaSha2_192s => self.is_v2() && height >= Self::ROTATION_HEIGHT,
            crate::Suite::MlDsa87 => self.is_rotation() && height >= Self::ROTATION_HEIGHT,
        }
    }

    /// Independent wallet check before broadcast. The chain also checks the
    /// nonce, balance, order and inclusion on its selected branch.
    pub fn verify_payment_at(&self, tx: &Payment, height: u64) -> Result<()> {
        ensure!(height != 0, "genesis contains no transfers");
        self.admit(tx, height)?;
        tx.verify(&self.id())
    }

    pub(crate) fn admit(&self, tx: &Payment, height: u64) -> Result<()> {
        let (suite, _) = crate::Suite::parse(&tx.public_key)?;
        ensure!(
            self.permits(suite, height),
            "spending suite inactive at this height"
        );
        Ok(())
    }

    /// Exercise a scheduled start without assigning a launch date or ever
    /// allowing rehearsal history to become a monetary chain.
    pub fn candidate(start: u64) -> Result<Self> {
        Self::scheduled("mainnet-rehearsal-2", start)
    }

    fn scheduled(domain: &str, start: u64) -> Result<Self> {
        ensure!(mint::valid_start(start), "invalid issuance schedule");
        Ok(Self {
            domain: domain.into(),
            start,
            dev: false,
        })
    }

    /// Compute the canonical production genesis for review. Creating a plan
    /// never activates a network. Work and validation require a matching build.
    pub fn mainnet_plan(start: u64) -> Result<Self> {
        Self::scheduled("open-mainnet-2", start)
    }

    /// These public constants identify a release, not a signing key or a
    /// remotely changeable setting. Ordinary test builds have neither pin.
    pub fn mainnet() -> Result<Self> {
        Self::from_pins(
            option_env!("RLD_MAINNET_START"),
            option_env!("RLD_MAINNET_ID"),
        )
    }

    fn from_pins(start: Option<&str>, expected: Option<&str>) -> Result<Self> {
        let (Some(start), Some(expected)) = (start, expected) else {
            anyhow::bail!("monetary mainnet is disabled in this build")
        };
        let net = Self::mainnet_plan(start.parse()?)?;
        ensure!(
            start == net.start.to_string() && net.id() == expected,
            "compiled mainnet genesis mismatch"
        );
        Ok(net)
    }

    fn require_launch(&self, now: u64) -> Result<()> {
        if self.is_mainnet() {
            ensure!(now >= self.start, "mainnet start pending");
            ensure!(
                *self == Self::mainnet()?,
                "mainnet plan does not match this build"
            );
        }
        Ok(())
    }

    pub fn is_mainnet(&self) -> bool {
        !self.dev && self.domain == "open-mainnet-2"
    }

    pub fn is_testnet(&self) -> bool {
        !self.dev && self.domain == "open-testnet-1"
    }

    pub fn is_candidate(&self) -> bool {
        !self.dev && self.domain == "mainnet-rehearsal-2"
    }

    pub fn is_v2(&self) -> bool {
        self.is_candidate() || self.is_mainnet()
    }

    pub fn window(&self) -> u64 {
        if self.is_v2() { FAST_WINDOW } else { WINDOW }
    }

    /// Compute only from local, verified balances. Caches contain no network
    /// or issuance data and can always be dropped and reconstructed.
    pub fn state_root(&self, accounts: &Accounts, issued: u128) -> Result<String> {
        if self.is_v2() {
            accounts.merkle_root(&self.id(), issued)
        } else {
            state_root(&self.id(), accounts, issued)
        }
    }

    pub fn directory(&self) -> String {
        if self.dev {
            format!("dev-{}", self.id())
        } else if self.is_candidate() || self.is_mainnet() {
            format!("{}-{}", self.domain, self.start)
        } else if self.is_testnet() || self.is_rotation() {
            self.domain.clone()
        } else {
            "open-pow".into()
        }
    }

    /// A separate, deliberately cheap test universe. No runtime parameter can
    /// select these costs for an open-research header.
    pub fn dev(name: &str, start: u64) -> Result<Self> {
        ensure!(
            (1..=64).contains(&name.len())
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
            "invalid dev chain name"
        );
        Ok(Self {
            domain: name.into(),
            start,
            dev: true,
        })
    }
    pub fn start(&self) -> u64 {
        self.start
    }
    pub fn domain(&self) -> &str {
        &self.domain
    }
    pub fn is_dev(&self) -> bool {
        self.dev
    }
    fn costs(&self) -> (u32, u32) {
        if self.dev { (64, 1) } else { (65_536, 3) }
    }
    fn initial_difficulty(&self) -> u64 {
        if self.dev || self.is_v2() { 4 } else { 64 }
    }

    // The existing research chain and development fixtures keep their original
    // genesis IDs. Every new profile commits both expanded limits in genesis.
    pub fn max_transactions(&self) -> usize {
        if self.is_rotation() {
            25
        } else if self.is_testnet() || self.is_candidate() || self.is_mainnet() {
            2 * MAX_TX
        } else {
            MAX_TX
        }
    }
    pub fn max_block_bytes(&self) -> usize {
        if self.is_rotation() {
            MAX_BLOCK_BYTES
        } else {
            self.max_transactions() * (MAX_BLOCK_BYTES / MAX_TX)
        }
    }

    pub fn id(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(RULES);
        if self.is_v2() {
            hash.update(b"/V2/MERKLE16/W8-SLOW60/SLH-DSA-SHA2-192s-TAG03");
            hash.update(Self::ROTATION_HEIGHT.to_be_bytes());
        }
        if self.is_rotation() {
            hash.update(b"/ADD-MLDSA87-TAG02");
            hash.update(Self::ROTATION_HEIGHT.to_be_bytes());
        }
        add_text(&mut hash, &self.domain);
        hash.update([u8::from(self.dev)]);
        hash.update(self.start.to_be_bytes());
        hash.update(self.costs().0.to_be_bytes());
        hash.update(self.costs().1.to_be_bytes());
        for n in [
            INTERVAL,
            self.window(),
            FUTURE_SECONDS,
            self.initial_difficulty(),
            MAX_DIFFICULTY,
            self.max_transactions() as u64,
            self.max_block_bytes() as u64,
        ] {
            hash.update(n.to_be_bytes());
        }
        hash.update(CAP.to_be_bytes());
        hash.update(ATOMS.to_be_bytes());
        if self.is_v2() {
            add_text(&mut hash, GENESIS_MESSAGE);
        }
        hex::encode(hash.finalize())
    }

    pub fn genesis(&self) -> Tip {
        let id = self.id();
        let root = self.state_root(&Accounts::new(), 0).expect("empty state");
        Tip {
            id,
            height: 0,
            genesis_message: self.is_v2().then(|| GENESIS_MESSAGE.to_owned()),
            timestamp: self.start,
            total_work: 0,
            issued: 0,
            next_difficulty: self.initial_difficulty(),
            state_root: root,
            window_start: self.start,
        }
    }

    /// Global serial slots open once per second. At most one is consumed by
    /// an accepted block. The next slot index is issued / ATOMS, never height.
    pub fn subsidy(&self, issued: u128, timestamp: u64) -> u128 {
        mint::subsidy(self.start, issued, timestamp)
    }

    fn argon(&self) -> Result<Argon2<'static>> {
        let (memory, iterations) = self.costs();
        let params =
            Params::new(memory, iterations, 1, Some(32)).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    fn transition(
        &self,
        parent: &Tip,
        accounts: &Accounts,
        block: &Block,
    ) -> Result<mint::Transition> {
        mint::transition(
            self,
            block.timestamp,
            parent.issued,
            accounts,
            &block.network,
            &block.miner,
            &block.transactions,
        )
    }

    // V2 uses elapsed header time to allow progress even if nearly all miners
    // disappear. Never credit the undiscounted difficulty. A future header
    // still has to pass the independent local time admission check.
    fn required_work(&self, parent: &Tip, timestamp: u64) -> u64 {
        if !self.is_v2() {
            return parent.next_difficulty;
        }
        let periods = timestamp.saturating_sub(parent.timestamp) / SLOW_SECONDS;
        (parent.next_difficulty >> periods.min(48)).max(1)
    }

    fn next_target(&self, parent: &Tip, block: &Block) -> (u64, u64) {
        if self.is_v2() {
            if block.height.is_multiple_of(FAST_WINDOW) {
                // Include the gap crossing each window boundary. Never halve
                // twice for a delayed last block.
                let span = block.timestamp.saturating_sub(parent.window_start);
                let next = if block.difficulty < parent.next_difficulty {
                    block.difficulty
                } else {
                    adjust(block.difficulty, span, FAST_WINDOW * INTERVAL)
                };
                return (block.timestamp, next);
            }
            return (parent.window_start, block.difficulty);
        }
        let window_start = if (block.height - 1).is_multiple_of(WINDOW) {
            block.timestamp
        } else {
            parent.window_start
        };
        let next = if block.height.is_multiple_of(WINDOW) {
            retarget(block.difficulty, block.timestamp - window_start)
        } else {
            block.difficulty
        };
        (window_start, next)
    }

    fn shape(&self, parent: &Tip, block: &Block) -> Result<()> {
        if self.is_v2() && parent.height == 0 {
            ensure!(parent == &self.genesis(), "genesis mismatch");
        }
        ensure!(
            block.network == self.id() && block.parent == parent.id,
            "wrong network or parent"
        );
        ensure!(
            parent.height.checked_add(1) == Some(block.height),
            "wrong height"
        );
        ensure!(block.timestamp >= parent.timestamp, "time regression");
        ensure!(
            block.difficulty == self.required_work(parent, block.timestamp),
            "unexpected difficulty"
        );
        ensure!(
            valid_id(&block.miner) && valid_id(&block.state_root),
            "invalid miner or state root"
        );
        ensure!(
            block.transactions.len() <= self.max_transactions()
                && block.fits(self.max_block_bytes()),
            "block exceeds limits"
        );
        for tx in &block.transactions {
            self.admit(tx, block.height)?;
        }
        Ok(())
    }

    /// Publish account changes only after every consensus check succeeds.
    pub fn verify(
        &self,
        parent: &Tip,
        accounts: &mut Accounts,
        block: &Block,
        now: u64,
    ) -> Result<Tip> {
        self.require_launch(now)?;
        self.shape(parent, block)?;
        ensure!(
            !self.is_candidate() || now >= self.start,
            "candidate start pending"
        );
        ensure!(
            block.timestamp <= now.saturating_add(FUTURE_SECONDS),
            "future block"
        );
        let digest = block.digest();
        ensure!(
            meets(&self.argon()?, &digest, block.difficulty)?,
            "insufficient proof of work"
        );
        let next = self.transition(parent, accounts, block)?;
        ensure!(next.state_root == block.state_root, "state root mismatch");
        let total_work = parent
            .total_work
            .checked_add(u128::from(block.difficulty))
            .context("work overflow")?;
        let (window_start, next_difficulty) = self.next_target(parent, block);
        *accounts = next.accounts;
        Ok(Tip {
            id: hex::encode(digest),
            height: block.height,
            genesis_message: None,
            timestamp: block.timestamp,
            issued: next.issued,
            total_work,
            next_difficulty,
            state_root: next.state_root,
            window_start,
        })
    }

    pub fn mine(
        &self,
        parent: &Tip,
        accounts: &Accounts,
        miner: &str,
        transactions: Vec<Payment>,
        timestamp: u64,
        max_tries: u64,
    ) -> Result<Option<Block>> {
        let mut job = self.job(parent, accounts, miner, transactions, timestamp)?;
        job.search(max_tries)
    }

    pub fn job(
        &self,
        parent: &Tip,
        accounts: &Accounts,
        miner: &str,
        transactions: Vec<Payment>,
        timestamp: u64,
    ) -> Result<Job> {
        self.require_launch(crate::now())?;
        let mut block = Block {
            network: self.id(),
            parent: parent.id.clone(),
            height: parent.height.checked_add(1).context("height exhausted")?,
            timestamp,
            difficulty: self.required_work(parent, timestamp),
            miner: miner.into(),
            transactions,
            state_root: parent.state_root.clone(),
            nonce: OsRng.next_u64(),
        };
        self.shape(parent, &block)?;
        block.state_root = self.transition(parent, accounts, &block)?.state_root;
        Ok(Job {
            prefix: block.prefix(),
            block,
            argon: self.argon()?,
        })
    }
}

// Every target has exactly 1/d of the 64-bit prefix space. This makes
// chainwork the exact sum of the required work, not an observed lucky hash.
fn meets(argon: &Argon2<'_>, id: &[u8], difficulty: u64) -> Result<bool> {
    ensure!(
        difficulty.is_power_of_two() && difficulty <= MAX_DIFFICULTY,
        "bad target"
    );
    let mut out = [0; 32];
    argon
        .hash_password_into(id, b"RLD-OPEN-POW-WORK-V1", &mut out)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let prefix = u64::from_be_bytes(out[..8].try_into()?);
    Ok(prefix <= u64::MAX / difficulty)
}

fn retarget(current: u64, elapsed: u64) -> u64 {
    adjust(current, elapsed, (WINDOW - 1) * INTERVAL)
}

fn adjust(current: u64, elapsed: u64, ideal: u64) -> u64 {
    if elapsed < ideal * 3 / 4 {
        (current * 2).min(MAX_DIFFICULTY)
    } else if elapsed > ideal * 3 / 2 {
        (current / 2).max(1)
    } else {
        current
    }
}

pub struct Job {
    prefix: Sha256,
    block: Block,
    argon: Argon2<'static>,
}

impl Job {
    /// Continue the same template while allowing the node to check for a
    /// new parent or new transactions between small batches.
    pub fn search(&mut self, tries: u64) -> Result<Option<Block>> {
        for _ in 0..tries {
            let id = self
                .prefix
                .clone()
                .chain_update(self.block.nonce.to_be_bytes())
                .finalize();
            if meets(&self.argon, &id, self.block.difficulty)? {
                let solved = self.block.clone();
                self.block.nonce = self.block.nonce.wrapping_add(1);
                return Ok(Some(solved));
            }
            self.block.nonce = self.block.nonce.wrapping_add(1);
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
