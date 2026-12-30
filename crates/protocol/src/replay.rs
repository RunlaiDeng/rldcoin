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

pub const BACKEND: &str = "rld-v5-ml-dsa-65-segmented-replay-1";
pub const INVENTORY_LIMIT: usize = 20 * 1024 * 1024;
const SEGMENT: u64 = 16;
const MAX_STEPS: u64 = crate::KEY_COUNT as u64;

crate::record!(Transcript {backend:String => 0,genesis:DomainGenesis => 1,steps:Vec<NativeStep> => 2,prior:Option<Id> => 3});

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

fn local_fees(fees: &[Fee]) -> Result<()> {
    for proof in fees.iter().filter_map(|fee| fee.mint.as_ref()) {
        ensure!(
            proof.certified.is_none() && proof.inclusion.is_none(),
            "local Mint evidence only"
        );
    }
    Ok(())
}

// Exclude cross-domain proofs, nested Mint certificates and handoffs. A full
// ledger is flat, bounded, and uses locally retained author records only.
pub(crate) fn check_batch(sequence: u64, batch: &Batch) -> Result<()> {
    ensure!(sequence < MAX_STEPS, "research transcript height limit");
    encode_bounded(batch, 24 * 1024)?;
    for op in &batch.operations {
        match &op.command {
            Command::Mint(_) => ensure!(op.authorizations.is_empty(), "extra Mint authorization"),
            Command::LocalTransfer { fees, lifts, .. } => {
                ensure!(lifts.is_empty(), "local cover only");
                local_fees(fees)?;
            }
            // No nested histories. State::apply checks all funding, policy,
            // authorization, conservation and fee rules on each replay.
            Command::FundService { .. } | Command::RenewService { .. } | Command::Retire { .. } => {
            }
            Command::PayService { fees, .. } => local_fees(fees)?,
            _ => anyhow::bail!("unsupported operation in research replay"),
        }
    }
    Ok(())
}

// The currency's version fixes the replay horizon and segment boundaries.
// Only public, canonical segment bytes are archived. No serialized State is
// accepted as a starting point, including after a process restart.
use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub fn segment_start(height: u64) -> Result<u64> {
    ensure!((1..=MAX_STEPS).contains(&height), "V5 replay height");
    Ok((height - 1) / SEGMENT * SEGMENT)
}

fn check_shape(t: &Transcript, height: u64) -> Result<u64> {
    let start = segment_start(height)?;
    ensure!(
        t.backend == BACKEND
            && t.steps.len() as u64 == height - start
            && t.prior.is_some() == (start != 0)
            && t.steps
                .iter()
                .enumerate()
                .all(|(i, s)| s.header.sequence == start + i as u64 + 1),
        "V5 segment shape"
    );
    Ok(start)
}

pub fn transcript(g: &DomainGenesis, steps: Vec<NativeStep>, prior: Option<Id>) -> Result<Blob> {
    let height = steps.last().context("missing commit")?.header.sequence;
    let t = Transcript {
        backend: BACKEND.into(),
        genesis: g.clone(),
        steps,
        prior,
    };
    check_shape(&t, height)?;
    Ok(Blob(encode_bounded(&t, crate::MAX_RECEIPT)?))
}

fn archive() -> Result<PathBuf> {
    let inventory = PathBuf::from(
        std::env::var_os("RLD_PUBLIC_INVENTORY").context("public inventory required")?,
    );
    Ok(inventory
        .canonicalize()?
        .parent()
        .context("inventory parent")?
        .join("v5-segments"))
}

fn read_segment(dir: &Path, digest: Id) -> Result<Vec<u8>> {
    let path = dir.join(format!("{digest}.cbor"));
    ensure!(
        dir.symlink_metadata()?.is_dir(),
        "invalid segment directory"
    );
    ensure!(path.symlink_metadata()?.is_file(), "invalid segment path");
    let file = File::open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= crate::MAX_RECEIPT as u64,
        "segment size"
    );
    let mut bytes = Vec::new();
    file.take(crate::MAX_RECEIPT as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= crate::MAX_RECEIPT && Id::digest(&bytes) == digest,
        "segment digest"
    );
    Ok(bytes)
}

// Concurrent local observers can publish the same content. Never replace an
// existing entry and never treat the presence of an entry as verification.
fn publish(dir: &Path, bytes: &[u8]) -> Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    ensure!(bytes.len() <= crate::MAX_RECEIPT, "segment size");
    let digest = Id::digest(bytes);
    let target = dir.join(format!("{digest}.cbor"));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Ok(()) => File::open(dir.parent().context("archive parent")?)?.sync_all()?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    ensure!(
        dir.symlink_metadata()?.is_dir(),
        "invalid segment directory"
    );
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let (tmp, mut file) = loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(".{digest}.{}.{n}", std::process::id()));
        match options.open(&path) {
            Ok(file) => break (path, file),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    };
    let write = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        match fs::hard_link(&tmp, &target) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                ensure!(
                    read_segment(dir, digest)? == bytes,
                    "different archived segment"
                );
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    })();
    fs::remove_file(tmp)?;
    write?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Invoked by the local node only after independent verification of the commit.
pub fn retain_segment(p: &Certified) -> Result<()> {
    if p.header.sequence.is_multiple_of(SEGMENT) {
        publish(&archive()?, &p.receipt.0)?;
    }
    Ok(())
}

struct VerifiedPrefix {
    currency: Currency,
    transcript: Transcript,
    digest: Id,
    state: State,
}

fn apply_steps(
    c: &Currency,
    state: &mut State,
    parent: &mut Id,
    steps: &[NativeStep],
) -> Result<()> {
    for step in steps {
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
        let (next, header) = state.execute_batch(c, *parent, &step.batch)?;
        ensure!(header == step.header, "replayed transition differs");
        *parent = header.id();
        *state = next;
    }
    Ok(())
}

// Walk backwards with one segment in memory, retaining at most 4,095
// digests. Forward execution rereads and verifies each digest to prevent
// a changed file being used between the two passes.
fn history(dir: &Path, t: &Transcript, mut height: u64) -> Result<Vec<Id>> {
    let mut ids = Vec::new();
    let mut link = t.prior;
    while height > 0 {
        let id = link.context("missing segment link")?;
        let prev: Transcript = decode(&read_segment(dir, id)?, crate::MAX_RECEIPT)?;
        ensure!(prev.genesis == t.genesis, "segment genesis");
        height = check_shape(&prev, height)?;
        ids.push(id);
        link = prev.prior;
    }
    ensure!(link.is_none(), "unexpected segment link");
    ids.reverse();
    Ok(ids)
}

pub(crate) fn check_checkpoint(c: &Currency, p: &Certified) -> Result<()> {
    require_profile(c)?;
    let t: Transcript = decode(&p.receipt.0, c.limits.receipt_bytes as usize)?;
    let start = check_shape(&t, p.header.sequence)?;
    ensure!(
        p.configuration == t.genesis.configuration && p.header.domain == c.bootstrap,
        "research segment binding"
    );
    let last = t.steps.last().context("missing commit")?;
    ensure!(last.header == p.header && last.qc == p.qc, "commit binding");

    static LAST: Mutex<Option<VerifiedPrefix>> = Mutex::new(None);
    let mut cached = LAST
        .lock()
        .map_err(|_| anyhow::anyhow!("verified segment cache"))?;
    // A hit must match the complete decoded prefix or the exact digest of
    // the previously verified boundary. A failed extension cannot alter LAST.
    let hit = cached.as_ref().and_then(|old| {
        if old.currency != *c || old.transcript.genesis != t.genesis {
            None
        } else if old.transcript.prior == t.prior && t.steps.starts_with(&old.transcript.steps) {
            Some((old, old.transcript.steps.len()))
        } else if old.state.sequence == start && t.prior == Some(old.digest) {
            Some((old, 0))
        } else {
            None
        }
    });
    let (mut state, mut parent, skip) = if let Some((old, skip)) = hit {
        check_inventory(c, &t.genesis.configuration, &t.genesis.admission.receipt)?;
        if skip == 0 {
            read_segment(&archive()?, old.digest)?;
        }
        let parent = old
            .transcript
            .steps
            .last()
            .context("empty cached segment")?
            .header
            .id();
        (old.state.clone(), parent, skip)
    } else {
        let mut state = State::genesis(c, &t.genesis)?;
        let mut parent = genesis_id(c.id(), &t.genesis);
        if start != 0 {
            let dir = archive()?;
            for id in history(&dir, &t, start)? {
                let prior: Transcript = decode(&read_segment(&dir, id)?, crate::MAX_RECEIPT)?;
                apply_steps(c, &mut state, &mut parent, &prior.steps)?;
            }
        }
        (state, parent, 0)
    };
    apply_steps(c, &mut state, &mut parent, &t.steps[skip..])?;
    ensure!(
        state.sequence == p.header.sequence && parent == p.header.id(),
        "segment tip"
    );
    *cached = Some(VerifiedPrefix {
        currency: c.clone(),
        transcript: t,
        digest: Id::digest(&p.receipt.0),
        state,
    });
    Ok(())
}

#[cfg(test)]
mod longrun_tests {
    use super::*;

    #[test]
    fn boundaries_follow_the_fixed_key_pool() -> Result<()> {
        for (n, start) in [
            (1, 0),
            (16, 0),
            (17, 16),
            (32, 16),
            (33, 32),
            (65536, 65520),
        ] {
            assert_eq!(segment_start(n)?, start);
        }
        for n in [0, 65537, u64::MAX] {
            assert!(segment_start(n).is_err());
        }
        let empty = Batch { operations: vec![] };
        assert!(check_batch(65536, &empty).is_err());
        Ok(())
    }

    #[test]
    fn archive_is_durable_bounded_and_never_overwritten() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "rld-segment-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir(&root)?;
        let dir = root.join("segments");
        let body = b"public archive test";
        let id = Id::digest(body);
        let path = dir.join(format!("{id}.cbor"));
        assert!(read_segment(&dir, id).is_err());
        publish(&dir, body)?;
        publish(&dir, body)?;
        assert_eq!(read_segment(&dir, id)?.as_slice(), body);
        fs::write(&path, b"changed")?;
        assert!(read_segment(&dir, id).is_err());
        assert!(publish(&dir, body).is_err());
        assert_eq!(fs::read(&path)?.as_slice(), b"changed");
        let oversized = vec![0; crate::MAX_RECEIPT + 1];
        assert!(publish(&dir, &oversized).is_err());
        fs::write(&path, oversized)?;
        assert!(read_segment(&dir, id).is_err());
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
