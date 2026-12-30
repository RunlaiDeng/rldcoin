// Read-only, fixed-shape controller experiment. A proof can only refer to
// a strictly earlier step in this order, irrespective of the packet contents.
//  S1 Mint < S2 FundService < S3 FundService < D1 CreateFamily
//          < S4 PreparePayment < S5 ObserveExport or RedeemCancel.
pub(crate) fn check_batch(c: &Currency, home: Id, previous: u64, parent: Id, batch: &Batch) -> Result<()> {
    require_profile(c)?;
    ensure!(previous < 5 && batch.operations.len() == 1, "one bounded controller step");
    encode_bounded(batch, crate::MAX_RECEIPT)?;
    let op = &batch.operations[0];
    ensure!(op.home == home && op.currency == c.id(), "controller operation binding");
    let source = c.bootstrap;
    let owner = |who: &Owner| -> Result<()> {
        ensure!(
            op.authorizations.len() == 1 && op.authorizations[0].owner == *who,
            "one exact controller operation signer"
        );
        Ok(())
    };
    let no_extra = || -> Result<()> {
        ensure!(op.authorizations.is_empty() && op.covers.is_empty(), "extra terminal data");
        Ok(())
    };
    match (home == source, previous, &op.command) {
        (true, 0, Command::Mint(_)) => no_extra()?,
        (true, 1 | 2, Command::FundService { service, .. }) => {
            ensure!(op.covers.is_empty(), "funding cover");
            owner(&service.owner)?;
        }
        (false, 0, Command::CreateFamily(f)) => {
            let h = &f.source_funding.source.header;
            ensure!(
                h.domain == source && h.sequence == 3
                    && f.source_funding.source == f.funding.source
                    && f.family.source == source && f.family.destination == home
                    && f.family.count == 1 && f.coupons.len() == 1
                    && f.coupons[0].kind == 0 && op.covers.is_empty(),
                "one family funded by one authenticated bootstrap prefix"
            );
            owner(&f.family.issuer)?;
        }
        (true, 3, Command::PreparePayment { ticket, coupon, .. }) => {
            ensure!(
                ticket.destination != source && ticket.destination != Id::ZERO
                    && coupon.certified.header.domain == ticket.destination
                    && coupon.certified.header.sequence == 1
                    && ticket.fees.iter().filter_map(|f| f.mint.as_ref()).all(|m|
                        m.certified.is_none() && m.inclusion.is_none()),
                "payment requires a destination reservation and local Mint fees"
            );
            let remote: Transcript = decode(&coupon.certified.receipt.0, crate::MAX_RECEIPT)?;
            let [step] = remote.steps.as_slice() else { anyhow::bail!("one reservation step") };
            let [reservation] = step.batch.operations.as_slice() else {
                anyhow::bail!("one reservation operation")
            };
            let Command::CreateFamily(f) = &reservation.command else {
                anyhow::bail!("invalid reservation")
            };
            ensure!(f.source_funding.source.header.id() == parent,
                    "destination reservation refers to another source branch");
            owner(&ticket.creator)?;
        }
        (true, 4, Command::RedeemCancel(p)) => {
            no_extra()?;
            ensure!(p.source_header.id() == parent && p.source_header.domain == source && p.source_header.sequence == 4,
                    "cancellation birth height");
        }
        (true, 4, Command::ObserveExport(r)) => {
            no_extra()?;
            let h = &r.creation.source.header;
            ensure!(h.id() == parent && h.domain == source && h.sequence == 4, "export birth height");
        }
        _ => anyhow::bail!("unsupported controller topology, height or command"),
    }
    Ok(())
}

// Each nested call starts from a signed genesis, never a caller's serialized
// State or an in-progress cached prefix. No mutex is held across recursion.
pub(crate) fn check_checkpoint(c: &Currency, p: &Certified) -> Result<()> {
    require_profile(c)?;
    let max = if p.header.domain == c.bootstrap { 5 } else { 1 };
    ensure!((1..=max).contains(&p.header.sequence), "controller prefix bound");
    let t: Transcript = decode(&p.receipt.0, c.limits.receipt_bytes as usize)?;
    ensure!(
        t.backend == BACKEND && t.prior.is_none()
            && t.steps.len() as u64 == p.header.sequence
            && t.genesis.configuration == p.configuration
            && p.header.domain == p.configuration.domain,
        "complete controller history required"
    );
    let last = t.steps.last().context("missing commit")?;
    ensure!(last.header == p.header && last.qc == p.qc, "commit binding");
    let mut state = State::genesis(c, &t.genesis)?;
    let mut parent = genesis_id(c.id(), &t.genesis);
    apply_steps(c, &mut state, &mut parent, &t.steps)?;
    ensure!(state.sequence == p.header.sequence && parent == p.header.id(), "controller tip");
    Ok(())
}

// ObserveExport uses a canonical, uncompressed controller witness. It cannot
// be imported as a compact release or used for destination credit.
pub(crate) fn verify_export(c: &Currency, r: &Release) -> Result<()> {
    require_profile(c)?;
    let controller = &r.creation.controller;
    let limit = controller.limits.receipt_bytes.min(c.limits.receipt_bytes) as usize;
    let w: proof::ControllerWitness = decode(&r.receipt.0, limit)?;
    ensure!(
        w.currency == *c && w.creation == r.creation && w.material == r.material
            && w.covers == r.covers && w.terminal == r.terminal && w.terminal.decision == 1
            && w.cancellation_authorization.is_none()
            && w.creation.source.receipt.0.len() <= limit,
        "mismatched controller witness"
    );
    let max = controller.limits.capsule_bytes.min(c.limits.capsule_bytes) as usize;
    ensure!(encode_bounded(r, max)?.len() + crate::MAX_RECEIPT + 256 * 1024 <= max,
            "complete export carriage");
    let terminal = proof::execute_controller(&w)?;
    crypto::verify_quorum(
        &controller.configuration, controller.id, Some(controller.pool_index),
        &r.qc, 3, terminal.id(),
    )
}
