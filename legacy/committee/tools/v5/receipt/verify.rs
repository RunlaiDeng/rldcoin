//! Read-only joint audit of two independent, full import-profile histories.
//! The local policy identifies one exact settlement, including the signed ticket.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail, ensure};
use rld_protocol::{
    MAX_CAPSULE, MAX_RECEIPT, REWARD,
    codec::{Amount, Id, decode, hash},
    crypto,
    model::{Allocation, Certified, Command, Currency, Operation, Release},
    proof::{NativeStep, Verifier},
    replay::{self, Transcript},
    state::{State, genesis_id, sum},
};
use std::{env, fs::File, io::Read, path::Path};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    currency: Id,
    destination: Id,
    source_configuration: Id,
    destination_configuration: Id,
    source_genesis: Id,
    destination_genesis: Id,
    s5: Id,
    d1: Id,
    d2: Id,
    controller: Id,
    ticket_digest: Id,
    recipient_atoms: Amount,
    destination_fee_atoms: Amount,
}

fn read(path: &str, max: usize) -> Result<Vec<u8>> {
    ensure!(Path::new(path).symlink_metadata()?.is_file(), "expected regular file");
    let input = File::open(path)?;
    let meta = input.metadata()?;
    ensure!(meta.is_file() && meta.len() <= max as u64, "file limit");
    let mut raw = Vec::new();
    input.take(max as u64 + 1).read_to_end(&mut raw)?;
    ensure!(raw.len() <= max && raw.len() as u64 == meta.len(), "file size changed");
    Ok(raw)
}

fn history(p: &Certified, currency: Id, domain: Id, config: Id, genesis: Id, tip: Id, length: usize)
    -> Result<Transcript>
{
    ensure!(![currency, domain, config, genesis, tip].contains(&Id::ZERO)
        && p.configuration.id() == config && p.configuration.currency == currency
        && p.configuration.domain == domain && p.header.id() == tip,
        "local policy mismatch");
    let t: Transcript = decode(&p.receipt.0, MAX_RECEIPT)?;
    ensure!(t.backend == replay::BACKEND && t.prior.is_none() && t.steps.len() == length
        && t.genesis.configuration == p.configuration && genesis_id(currency, &t.genesis) == genesis,
        "wrong genesis or incomplete history");
    let mut parent = genesis;
    for (index, step) in t.steps.iter().enumerate() {
        let h = &step.header;
        ensure!(h.domain == domain && h.currency == currency && h.configuration == config
            && h.predecessor == parent && h.sequence == index as u64 + 1
            && h.batch == hash("RLD-BATCH", currency, &step.batch), "checkpoint continuity");
        ensure!(step.qc.votes.first().is_some_and(|v| v.sequence == h.sequence), "vote sequence");
        crypto::verify_quorum(&p.configuration, domain, None, &step.qc, 3, h.id())?;
        parent = h.id();
    }
    let last = t.steps.last().context("empty history")?;
    ensure!(last.header == p.header && last.qc == p.qc, "tip mismatch");
    Ok(t)
}

fn prefix(p: &Certified, full: &Transcript, count: usize) -> Result<()> {
    let t: Transcript = decode(&p.receipt.0, MAX_RECEIPT)?;
    let expected = full.steps.get(..count).context("missing prefix")?;
    let last = expected.last().context("empty prefix")?;
    ensure!(t.backend == full.backend && t.prior.is_none() && t.genesis == full.genesis
        && p.configuration == t.genesis.configuration && t.steps.as_slice() == expected
        && p.header == last.header && p.qc == last.qc, "signed prefix mismatch");
    Ok(())
}

fn operation(step: &NativeStep) -> Result<&Operation> {
    let [op] = step.batch.operations.as_slice() else { bail!("expected exactly one operation") };
    Ok(op)
}

fn replay_state(c: &Currency, t: &Transcript) -> Result<State> {
    let mut state = State::genesis(c, &t.genesis)?;
    let mut parent = genesis_id(c.id(), &t.genesis);
    for step in &t.steps {
        let (next, header) = state.execute_batch(c, parent, &step.batch)?;
        ensure!(header == step.header && next.root()? == header.new_root, "execution mismatch");
        state = next;
        parent = header.id();
    }
    state.invariants()?;
    Ok(state)
}

fn credit(d: &State, op: Id, index: u32, allocation: &Allocation, expected: Amount) -> Result<Id> {
    let id = hash("RLD-OUTPUT-ID", d.currency, &(op, index));
    let out = d.outputs.get(id)?.context("missing destination output")?;
    ensure!(out.id == id && out.home == d.domain && out.owner == allocation.owner
        && out.components == allocation.components && sum(&out.components)? == expected,
        "incorrect credit, owner or cover");
    Ok(id)
}

fn balances(s: &State, d: &State, r: &Release, import: Id, p: &Policy) -> Result<serde_json::Value> {
    let ctl = &r.creation.controller;
    let ticket = &ctl.ticket;
    let id = ctl.id;
    ensure!(s.controllers.contains(ctl, p.currency)? && s.redemptions.get(id)?.is_none(),
            "unretained or already redeemed controller");
    let source = s.resolutions.get(id)?.context("unresolved controller")?;
    let destination = d.decisions.get(id)?.context("absent decision")?;
    let coupon = d.coupon_uses.get(ticket.coupon)?.context("missing coupon use")?;
    ensure!(source == destination && source.outcome == 1 && source.object == id
        && source.coupon == ticket.coupon && source.digest == p.ticket_digest
        && coupon.closed && coupon.controller == Some(id), "decision or coupon mismatch");
    ensure!(d.outputs.len() == 2 && d.services.is_empty() && d.minted == Amount(0),
            "unexpected destination ledger effects");
    let recipient = credit(d, import, 0, &ticket.recipient, p.recipient_atoms)?;
    let fee = credit(d, import, 1, &ticket.destination_fee, p.destination_fee_atoms)?;
    let credited = p.recipient_atoms.try_add(p.destination_fee_atoms)?;
    ensure!(credited == sum(&ctl.escrow)?, "exported escrow and credit differ");
    let mut spendable = Amount(0);
    for output in s.outputs.records() {
        spendable = spendable.try_add(sum(&output?.components)?)?;
    }
    let mut reserved = Amount(0);
    for service in s.services.records() {
        reserved = reserved.try_add(sum(&service?.balance)?)?;
    }
    // Released escrow is historical evidence. Count the two new outputs once.
    ensure!(s.minted == Amount(REWARD)
        && spendable.try_add(reserved)?.try_add(credited)? == s.minted,
        "combined monetary balance");
    Ok(serde_json::json!({
        "issued_atoms": s.minted, "source_unspent_atoms": spendable, "source_service_atoms": reserved,
        "destination_issued_atoms": d.minted, "destination_credit_atoms": credited,
        "recipient_output": recipient, "recipient_atoms": p.recipient_atoms,
        "destination_fee_output": fee, "destination_fee_atoms": p.destination_fee_atoms,
    }))
}

fn check(p: &Policy, c: &Currency, source: &Certified, destination: &Certified)
    -> Result<serde_json::Value>
{
    c.validate()?;
    ensure!(c.id() == p.currency && c.bootstrap != p.destination
        && ![p.d1, p.controller, p.ticket_digest].contains(&Id::ZERO), "untrusted policy");
    let s = history(source, p.currency, c.bootstrap, p.source_configuration, p.source_genesis, p.s5, 5)?;
    let d = history(destination, p.currency, p.destination, p.destination_configuration,
                    p.destination_genesis, p.d2, 2)?;
    ensure!(d.steps[0].header.id() == p.d1, "reservation mismatch");
    let Command::CreateFamily(f) = &operation(&d.steps[0])?.command else { bail!("no reservation") };
    prefix(&f.source_funding.source, &s, 3)?;
    prefix(&f.funding.source, &s, 3)?;
    let Command::PreparePayment { ticket, coupon, .. } = &operation(&s.steps[3])?.command
        else { bail!("no preparation") };
    prefix(&coupon.certified, &d, 1)?;
    ensure!(ticket.id == p.controller && ticket.digest(p.currency) == p.ticket_digest
        && ticket.destination == p.destination && ticket.source == c.bootstrap, "wrong ticket");
    let import = operation(&d.steps[1])?;
    let Command::Import(r) = &import.command else { bail!("no import") };
    prefix(&r.creation.source, &s, 4)?;
    ensure!(r.creation.controller.id == p.controller && &r.creation.controller.ticket == ticket,
            "import and preparation disagree");

    // These checks are mandatory even after matching every signed prefix.
    // package_import verifies source.native, reconstructs S5 and authenticates the export.
    let expected = replay::package_import(c, source)?;
    ensure!(r == &expected, "import payload differs from the independent source export");
    Verifier { currency: c }.native(destination)?;
    let src = replay_state(c, &s)?;
    let dst = replay_state(c, &d)?;
    let mint = operation(&s.steps[0])?;
    let Command::Mint(work) = &mint.command else { bail!("source issuance required") };
    let record = src.mints.get(mint.id())?.context("missing certified Mint")?;
    ensure!(record.owner == work.payout && record.grant == work.grant && record.slot == work.slot
        && src.mints.get_slot(record.root, record.slot)?.as_ref() == Some(&record)
        && src.mints.len() == 1, "source Mint record mismatch");
    let money = balances(&src, &dst, r, import.id(), p)?;
    Ok(serde_json::json!({
        "backend": replay::BACKEND, "currency": p.currency, "controller": p.controller,
        "mint": mint.id(), "mint_root": record.root, "mint_slot": record.slot,
        "source_export": p.s5, "reservation": p.d1, "destination_tip": p.d2,
        "source_root": src.root()?, "destination_root": dst.root()?, "amounts": money,
        "ledger_authority": false, "succinct": false, "both_histories_replayed": true,
    }))
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [pins, currency, source, destination] = args.as_slice() else {
        bail!("LOCAL_POLICY.json CURRENCY.cbor SOURCE_S5.cbor DESTINATION_D2.cbor")
    };
    let p: Policy = serde_json::from_slice(&read(pins, 16384)?)?;
    let c = decode(&read(currency, 65536)?, 65536)?;
    let source = decode(&read(source, MAX_CAPSULE)?, MAX_CAPSULE)?;
    let destination = decode(&read(destination, MAX_CAPSULE)?, MAX_CAPSULE)?;
    println!("{}", check(&p, &c, &source, &destination)?);
    Ok(())
}

#[cfg(test)]
#[path = "joint/tests.rs"]
mod tests;
