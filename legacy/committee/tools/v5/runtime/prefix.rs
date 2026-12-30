// A single, process-local verified prefix. Never accept state from disk or
// from a caller here. A cold process verifies from genesis. Equality covers
// complete decoded steps (including every authorization and every QC).
struct VerifiedPrefix {
    currency: Currency,
    transcript: Transcript,
    state: State,
}

impl VerifiedPrefix {
    fn matches(&self, c: &Currency, next: &Transcript) -> bool {
        self.currency == *c
            && self.transcript.backend == next.backend
            && self.transcript.genesis == next.genesis
            && next.steps.starts_with(&self.transcript.steps)
    }
}

fn verify_steps(c: &Currency, t: Transcript) -> Result<()> {
    static LAST: Mutex<Option<VerifiedPrefix>> = Mutex::new(None);
    let mut cached = LAST.lock().map_err(|_| anyhow::anyhow!("verified prefix cache"))?;
    let (mut state, mut parent, start) =
        if let Some(ok) = cached.as_ref().filter(|item| item.matches(c, &t)) {
            // Re-read the independently retained inventory even for an exact hit.
            check_inventory(c, &t.genesis.configuration, &t.genesis.admission.receipt)?;
            let steps = &ok.transcript.steps;
            let tip = steps.last().context("missing cached commit")?.header.id();
            (ok.state.clone(), tip, steps.len())
        } else {
            (State::genesis(c, &t.genesis)?, genesis_id(c.id(), &t.genesis), 0)
        };

    for step in &t.steps[start..] {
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
    *cached = Some(VerifiedPrefix { currency: c.clone(), transcript: t, state });
    Ok(())
}
