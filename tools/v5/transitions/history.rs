// Only called after authenticated genesis in the standalone exporter. This
// second pass reads the source history again, checking each archived digest
// and signed header. It never takes a serialized State from the sender.
use super::v5_flow;
use anyhow::{Context, Result, ensure};
use rld_protocol::{
    MAX_CAPSULE, MAX_RECEIPT,
    codec::{Id, decode},
    crypto,
    model::{Certified, Currency},
    replay::{self, Transcript},
    state::State,
};
use std::{fs::File, io::Read, path::Path};

pub(super) fn read(path: &Path, bound: usize) -> Result<Vec<u8>> {
    ensure!(path.symlink_metadata()?.is_file(), "expected regular file");
    let file = File::open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file() && meta.len() <= bound as u64, "file limit");
    let mut bytes = Vec::new();
    file.take(bound as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= bound, "read limit");
    Ok(bytes)
}

pub(super) fn parse(
    bytes: &[u8], currency: &Currency, [c, home, config, tip]: [Id; 4],
) -> Result<(Certified, Transcript)> {
    let p: Certified = decode(bytes, MAX_CAPSULE)?;
    let h = &p.header;
    ensure!(
        ![c, home, config, tip].contains(&Id::ZERO)
            && currency.full_replay() && currency.id() == c && currency.bootstrap == home
            && p.configuration.currency == c && p.configuration.domain == home
            && p.configuration.id() == config && h.currency == c && h.domain == home
            && h.configuration == config && h.id() == tip && h.profile == "RLD-NATIVE-RELATION-1",
        "unexpected currency, home, configuration or checkpoint"
    );
    let transcript: Transcript = decode(&p.receipt.0, MAX_RECEIPT)?;
    let last = transcript.steps.last().context("empty segment")?;
    ensure!(
        transcript.genesis.configuration == p.configuration
            && last.header == p.header && last.qc == p.qc,
        "certificate does not match the transcript"
    );
    Ok((p, transcript))
}

fn archived(dir: &Path, digest: Id) -> Result<Transcript> {
    ensure!(dir.symlink_metadata()?.is_dir(), "expected archive directory");
    let bytes = read(&dir.join(format!("{digest}.cbor")), MAX_RECEIPT)?;
    ensure!(Id::digest(&bytes) == digest, "archive digest");
    decode(&bytes, MAX_RECEIPT)
}

pub(super) fn replay_suffix(
    currency: &Currency,
    mut state: State,
    mut prev: Id,
    latest: Transcript,
    archive: &Path,
    count: usize,
) -> Result<Vec<u8>> {
    // Bound simultaneous decoded batches to one history segment. A suffix
    // may cross a segment boundary. Prefix state is always replayed first.
    ensure!(matches!(count, 2 | 4 | 8 | 16), "unsupported suffix length");
    let tip = latest.steps.last().context("empty history")?.header.sequence;
    let cut = tip.checked_sub(count as u64).context("short history")?;
    let genesis = latest.genesis.clone();
    ensure!(state.sequence == 0 && state.configuration == genesis.configuration, "opening state");
    let mut start = replay::segment_start(tip)?;
    let mut ids = Vec::new();
    let mut link = latest.prior;
    while start > 0 {
        let digest = link.context("missing segment")?;
        let segment = archived(archive, digest)?;
        ids.push(digest);
        link = segment.prior;
        start = replay::segment_start(start)?;
    }
    ensure!(link.is_none(), "extra segment");
    let mut suffix = Vec::with_capacity(count);
    let mut height = 0;
    for item in ids.into_iter().rev().map(|d| archived(archive, d)).chain([Ok(latest)]) {
        let segment = item?;
        ensure!(segment.genesis == genesis && segment.backend == replay::BACKEND, "segment context");
        let last = segment.steps.last().context("empty segment")?.header.sequence;
        ensure!(
            last == tip.min(height + 16) && last == height + segment.steps.len() as u64,
            "segment extent"
        );
        for step in segment.steps {
            height += 1;
            crypto::verify_quorum(
                &state.configuration, state.domain, None, &step.qc, 3, step.header.id(),
            )?;
            ensure!(
                step.header.sequence == height && step.qc.votes[0].sequence == height,
                "commit sequence"
            );
            if height > cut {
                suffix.push((step.batch, step.header));
            } else {
                let (next, h) = state.execute_batch(currency, prev, &step.batch)?;
                ensure!(h == step.header, "prefix checkpoint");
                state = next;
                prev = h.id();
            }
        }
    }
    ensure!(height == tip && suffix.len() == count, "incomplete suffix");
    v5_flow::export(currency, &state, prev, &suffix)
}
