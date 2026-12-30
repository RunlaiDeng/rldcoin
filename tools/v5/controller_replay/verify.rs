//! Verify a controller or final effect against externally pinned identifiers.
//! Neither input is a serialized State. The verifier reconstructs both domains.
use anyhow::{Result, bail, ensure};
use rld_protocol::{
    MAX_CAPSULE, codec::{Id, decode}, model::{Certified, Command, Currency},
    proof::Verifier, replay::Transcript,
};
use std::{env, fs::File, io::Read};

fn read(path: &str, limit: usize) -> Result<Vec<u8>> {
    let f = File::open(path)?;
    ensure!(f.metadata()?.is_file(), "regular file required");
    let mut bytes = vec![];
    f.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "input size");
    Ok(bytes)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [currency, checkpoint, controller, decision, params, packet] = args.as_slice() else {
        bail!("CURRENCY_ID CHECKPOINT_ID CONTROLLER_ID prepare|release|cancel CURRENCY.cbor CERTIFIED.cbor")
    };
    let c: Currency = decode(&read(params, 65536)?, 65536)?;
    let p: Certified = decode(&read(packet, MAX_CAPSULE)?, MAX_CAPSULE)?;
    ensure!(c.id() == Id::parse(currency)? && p.header.id() == Id::parse(checkpoint)?
            && p.header.domain == c.bootstrap, "local policy mismatch");
    Verifier { currency: &c }.native(&p)?;
    let transcript: Transcript = decode(&p.receipt.0, rld_protocol::MAX_RECEIPT)?;
    let op = &transcript.steps.last().unwrap().batch.operations[0];
    let id = match (&op.command, decision.as_str()) {
        (Command::PreparePayment { ticket, .. }, "prepare") => ticket.id,
        (Command::ObserveExport(r), "release") => r.creation.controller.id,
        (Command::RedeemCancel(p), "cancel") => p.controller,
        _ => bail!("unexpected controller decision"),
    };
    ensure!(id == Id::parse(controller)?, "wrong controller");
    println!("{}", serde_json::json!({
        "currency": c.id(), "checkpoint": p.header.id(), "controller": id,
        "last_operation": op.id(), "outcome": decision, "ledger_authority": false,
        "succinct": false, "source_replayed": true, "destination_credit": false,
    }));
    Ok(())
}
