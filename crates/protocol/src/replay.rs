//! Full verification for small, isolated research ledgers. No succinct claim is
//! made. A verifier needs the canonical public inventory AND the entire history.
//! Never select this verifier by inspecting a seal or falling back on error.
use crate::{
    codec::{Blob, Id, decode, encode, encode_bounded},
    crypto,
    model::*,
    proof::{self, NativeInput, NativeStep},
    state::{State, genesis_id},
};
use anyhow::{Context, Result, ensure};
use std::{fs::File, io::Read, sync::Mutex};

pub const BACKEND: &str = "rld-research-full-replay-1";
pub const INVENTORY_LIMIT: usize = 20 * 1024 * 1024;
const MAX_STEPS: u64 = 64;

crate::record!(Transcript {backend:String => 0,genesis:DomainGenesis => 1,steps:Vec<NativeStep> => 2});

fn require_profile(c: &Currency) -> Result<()> {
    c.validate()?;
    ensure!(
        c.full_replay()
            && matches!(c.bootstrap_validators.len(), 1 | 4)
            && c.limits == Limits::default(),
        "full validation requires a bounded research currency"
    );
    Ok(())
}

fn commitment(c: &Currency, cfg: &Configuration, digest: Id) -> Blob {
    Blob(encode(&(BACKEND, c.id(), cfg.id(), digest)))
}

/// Recompute both key trees, all key validity checks and global uniqueness.
/// The returned reference is useless without the original public data.
pub fn admit(bytes: &[u8]) -> Result<(Currency, Configuration, Blob)> {
    let NativeInput::Admission(w) = decode(bytes, INVENTORY_LIMIT)? else {
        anyhow::bail!("expected public admission inventory")
    };
    require_profile(&w.currency)?;
    ensure!(
        w.configuration.domain == w.currency.bootstrap && w.configuration.epoch == 0,
        "bootstrap inventory only"
    );
    proof::execute_admission(&w)?;
    let link = commitment(&w.currency, &w.configuration, Id::digest(bytes));
    Ok((w.currency, w.configuration, link))
}

pub(crate) fn check_inventory(c: &Currency, cfg: &Configuration, link: &Blob) -> Result<()> {
    require_profile(c)?;
    let path = std::env::var_os("RLD_PUBLIC_INVENTORY").context("public inventory required")?;
    let file = File::open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= INVENTORY_LIMIT as u64,
        "public inventory size"
    );
    let mut bytes = Vec::new();
    file.take(INVENTORY_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= INVENTORY_LIMIT, "inventory limit");
    let digest = Id::digest(&bytes);
    ensure!(commitment(c, cfg, digest) == *link, "inventory commitment");
    // Only cache the last successful full check. Re-read and hash the public
    // data even on a hit. Each new process independently rebuilds both trees.
    static VERIFIED: Mutex<Option<(Id, Id, Id)>> = Mutex::new(None);
    let key = (c.id(), cfg.id(), digest);
    let mut cached = VERIFIED
        .lock()
        .map_err(|_| anyhow::anyhow!("inventory cache"))?;
    if *cached != Some(key) {
        let (currency, config, expected) = admit(&bytes)?;
        ensure!(
            currency == *c && config == *cfg && expected == *link,
            "wrong inventory context"
        );
        *cached = Some(key);
    }
    Ok(())
}

// Exclude cross-domain proofs, nested Mint certificates and handoffs. A full
// ledger is flat, bounded, and uses locally retained author records only.
pub(crate) fn check_batch(sequence: u64, batch: &Batch) -> Result<()> {
    ensure!(sequence < MAX_STEPS, "research transcript height limit");
    encode_bounded(batch, 8192)?;
    for op in &batch.operations {
        match &op.command {
            Command::Mint(_) => {}
            Command::LocalTransfer { fees, lifts, .. } => {
                ensure!(lifts.is_empty(), "local cover only");
                for evidence in fees.iter().filter_map(|f| f.mint.as_ref()) {
                    ensure!(
                        evidence.certified.is_none() && evidence.inclusion.is_none(),
                        "local Mint evidence only"
                    );
                }
            }
            _ => anyhow::bail!("unsupported operation in research replay"),
        }
    }
    Ok(())
}

pub fn transcript(g: &DomainGenesis, steps: Vec<NativeStep>) -> Result<Blob> {
    let evidence = Transcript {
        backend: BACKEND.into(),
        genesis: g.clone(),
        steps,
    };
    Ok(Blob(encode_bounded(&evidence, crate::MAX_RECEIPT)?))
}

pub(crate) fn check_checkpoint(c: &Currency, p: &Certified) -> Result<()> {
    require_profile(c)?;
    let t: Transcript = decode(&p.receipt.0, c.limits.receipt_bytes as usize)?;
    ensure!(
        t.backend == BACKEND
            && (1..=MAX_STEPS).contains(&p.header.sequence)
            && t.steps.len() as u64 == p.header.sequence
            && p.configuration == t.genesis.configuration
            && p.header.domain == c.bootstrap,
        "research transcript binding"
    );
    let last = t.steps.last().context("missing commit")?;
    ensure!(last.header == p.header && last.qc == p.qc, "commit binding");
    let mut state = State::genesis(c, &t.genesis)?;
    let mut parent = genesis_id(c.id(), &t.genesis);
    for step in t.steps {
        crypto::verify_quorum(
            &state.configuration,
            state.domain,
            None,
            &step.qc,
            3,
            step.header.id(),
        )?;
        ensure!(
            step.qc.votes[0].sequence == step.header.sequence,
            "commit sequence"
        );
        let (next, header) = state.execute_batch(c, parent, &step.batch)?;
        ensure!(header == step.header, "replayed transition differs");
        parent = header.id();
        state = next;
    }
    Ok(())
}
