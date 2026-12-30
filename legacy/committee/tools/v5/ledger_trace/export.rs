// Compute the public statement exclusively from locally replayed, signed data.
// The caller already performed the reference check of both certified histories.
fn add_domain(out: &mut Vec<u8>, c: &Currency, t: &Transcript, source: bool) -> Result<()> {
    let mut state = State::genesis(c, &t.genesis)?;
    let mut previous = genesis_id(c.id(), &t.genesis);
    for (i, step) in t.steps.iter().enumerate() {
        let (next, h) = state.execute_batch(c, previous, &step.batch)?;
        ensure!(h == step.header && state.root()? == h.old_root && next.root()? == h.new_root
            && h.profile == "RLD-NATIVE-RELATION-1" && h.sequence == i as u64 + 1, "execution mismatch");
        next.invariants()?;
        let op = operation(step)?;
        let mut cross = Id::ZERO;
        let mut ctl = Id::ZERO;
        let mut terms = Id::ZERO;
        let mut held = Amount(0);
        let mut released = Amount(0);
        match (source,i,&op.command) {
            (true,0,Command::Mint(_)) | (true,1|2,Command::FundService { .. }) => {}
            (false,0,Command::CreateFamily(f)) => {
                cross = f.funding.source.header.id();
                ensure!(cross == f.source_funding.source.header.id(), "wrong funding");
            }
            (true,3,Command::PreparePayment { ticket, coupon, .. }) => {
                cross = coupon.certified.header.id();
                ctl = ticket.id;
                terms = ticket.digest(c.id());
                let controller = next.controllers.get(ctl)?.context("creation missing")?;
                ensure!(controller.ticket == *ticket, "ticket state");
                held = sum(&controller.escrow)?;
            }
            (true,4,Command::ObserveExport(r)) | (false,1,Command::Import(r)) => {
                cross = r.terminal.source_checkpoint;
                ctl = r.terminal.controller;
                terms = r.terminal.ticket_or_return;
                ensure!(r.terminal.decision == 1 && r.creation.controller.id == ctl
                        && r.creation.source.header.id() == cross, "wrong release");
                released = sum(&r.creation.controller.escrow)?;
            }
            _ => bail!("unexpected operation"),
        }
        let mut spendable = Amount(0);
        let mut reserved = Amount(0);
        for item in next.outputs.records() {
            spendable = spendable.try_add(sum(&item?.components)?)?;
        }
        for item in next.services.records() {
            reserved = reserved.try_add(sum(&item?.balance)?)?;
        }
        for id in [h.currency, h.domain, h.predecessor, h.old_root, h.new_root,
                   h.batch, h.configuration, h.material_root, h.id()] { out.extend(id.0); }
        out.extend(u32::try_from(h.sequence)?.to_be_bytes());
        for amount in [next.minted,spendable,reserved,held,released] {
            out.extend(amount.0.to_be_bytes());
        }
        for id in [cross,ctl,terms] { out.extend(id.0); }
        previous = h.id();
        state = next;
    }
    Ok(())
}
