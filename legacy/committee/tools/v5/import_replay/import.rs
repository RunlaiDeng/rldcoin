// D2 imports an S5 export following the exact D1 reservation pinned by S4.
// The release already carries S4. Store only the final signed step's missing
// fields instead of putting a second and third copy of S4 inside the receipt.
crate::record!(ExportSuffix {
    backend:String => 0, nonce:Id => 1, header:Checkpoint => 2, qc:Quorum => 3
});

fn check_reservation(c: &Currency, destination: Id, parent: Id, r: &Release) -> Result<()> {
    let s4 = &r.creation.source;
    let ctl = &r.creation.controller;
    ensure!(
        s4.header.domain == c.bootstrap && s4.header.sequence == 4
            && ctl.source == c.bootstrap && ctl.ticket.destination == destination
            && ctl.coupon.destination == destination && ctl.ticket.kind == 0
            && ctl.ticket.range.is_none() && r.terminal.decision == 1,
        "only source payment releases to this destination"
    );
    let t: Transcript = decode(&s4.receipt.0, crate::MAX_RECEIPT)?;
    let [_, _, _, step] = t.steps.as_slice() else { anyhow::bail!("expected S4") };
    ensure!(
        t.backend == BACKEND && t.prior.is_none() && step.header == s4.header && step.qc == s4.qc,
        "mismatched source prefix"
    );
    let [op] = step.batch.operations.as_slice() else { anyhow::bail!("one source preparation") };
    let Command::PreparePayment { ticket, coupon, keys, material } = &op.command else {
        anyhow::bail!("missing payment")
    };
    let d1 = &coupon.certified.header;
    ensure!(
        d1.id() == parent && d1.domain == destination && d1.sequence == 1
            && ticket == &ctl.ticket && coupon.coupon == ctl.coupon && keys == &ctl.keys
            && material == &r.material,
        "source preparation does not reference this reservation"
    );
    Ok(())
}

// The suffix is a transport encoding, never sufficient to prove an export.
// Reconstruct all authenticated bytes. The producer and verifier both require
// exact equality of the original observed and reconstructed release.
pub(crate) fn reconstruct(c: &Currency, r: &Release) -> Result<(Certified, Release)> {
    let ctl = &r.creation.controller;
    let limit = ctl.limits.receipt_bytes.min(c.limits.receipt_bytes) as usize;
    let suffix: ExportSuffix = decode(&r.receipt.0, limit)?;
    let source = &r.creation.source;
    ensure!(
        suffix.backend == BACKEND && suffix.header.domain == c.bootstrap
            && suffix.header.sequence == 5 && suffix.header.predecessor == source.header.id()
            && source.header.domain == c.bootstrap && source.header.sequence == 4
            && suffix.header.configuration == source.configuration.id(),
        "wrong source export suffix"
    );
    let mut t: Transcript = decode(&source.receipt.0, limit)?;
    ensure!(t.backend == BACKEND && t.prior.is_none() && t.steps.len() == 4,
            "source prefix shape");
    let mut observed = r.clone();
    observed.receipt = Blob(encode_bounded(&proof::ControllerWitness {
        currency: c.clone(), creation: r.creation.clone(), terminal: r.terminal.clone(),
        material: r.material.clone(), covers: r.covers.clone(), cancellation_authorization: None,
    }, limit)?);
    let batch = Batch { operations: vec![Operation {
        currency: c.id(), home: c.bootstrap, nonce: suffix.nonce,
        command: Command::ObserveExport(observed.clone()), authorizations: vec![], covers: vec![],
    }] };
    ensure!(crate::codec::hash("RLD-BATCH", c.id(), &batch) == suffix.header.batch,
            "source tip committed to a different export");
    t.steps.push(NativeStep { batch, header: suffix.header.clone(), qc: suffix.qc.clone() });
    let s5 = Certified {
        header: suffix.header, qc: suffix.qc, configuration: source.configuration.clone(),
        receipt: Blob(encode_bounded(&t, c.limits.receipt_bytes as usize)?),
    };
    Ok((s5, observed))
}

pub(crate) fn verify_import(c: &Currency, r: &Release) -> Result<()> {
    require_profile(c)?;
    let (source, observed) = reconstruct(c, r)?;
    // S5 can only refer to S4, S4 to D1, D1 to S3. D2 cannot be a dependency.
    proof::Verifier { currency: c }.native(&source)?;
    verify_export(c, &observed)
}

/// Create an Import payload from a complete replayed S5 export. No ledger writes.
pub fn package_import(c: &Currency, source: &Certified) -> Result<Release> {
    require_profile(c)?;
    ensure!(source.header.domain == c.bootstrap && source.header.sequence == 5, "expected S5");
    proof::Verifier { currency: c }.native(source)?;
    let t: Transcript = decode(&source.receipt.0, crate::MAX_RECEIPT)?;
    let step = t.steps.last().context("missing S5")?;
    let [op] = step.batch.operations.as_slice() else { anyhow::bail!("expected one export") };
    let Command::ObserveExport(observed) = &op.command else { anyhow::bail!("no source export") };
    let mut r = observed.clone();
    r.receipt = Blob(encode_bounded(&ExportSuffix {
        backend: BACKEND.into(), nonce: op.nonce, header: source.header.clone(), qc: source.qc.clone(),
    }, crate::MAX_RECEIPT)?);
    let (rebuilt, release) = reconstruct(c, &r)?;
    ensure!(&rebuilt == source && &release == observed, "export reconstruction differs");
    verify_export(c, observed)?;
    Ok(r)
}
