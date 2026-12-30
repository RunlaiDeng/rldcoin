//! Read-only import producer and verifier. Pins must come from local policy.
use anyhow::{Result, bail, ensure};
use rld_protocol::{
    MAX_CAPSULE, MAX_RECEIPT, codec::{Id, decode, encode_bounded},
    model::{Certified, Command, Currency}, proof::Verifier,
    replay::{ExportSuffix, Transcript, package_import},
};
use std::{env, fs::File, io::{Read, Write}};

fn read(path: &str, limit: usize) -> Result<Vec<u8>> {
    let f = File::open(path)?;
    ensure!(f.metadata()?.is_file(), "regular file required");
    let mut bytes = Vec::new();
    f.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "input size");
    Ok(bytes)
}

fn inputs(params: &str, packet: &str) -> Result<(Currency, Certified)> {
    Ok((decode(&read(params, 65536)?, 65536)?, decode(&read(packet, MAX_CAPSULE)?, MAX_CAPSULE)?))
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [mode, currency, s5, controller, params, packet] if mode == "package" => {
            let (c, source) = inputs(params, packet)?;
            ensure!(c.id() == Id::parse(currency)? && source.header.id() == Id::parse(s5)?,
                    "source policy mismatch");
            let r = package_import(&c, &source)?;
            ensure!(r.creation.controller.id == Id::parse(controller)?, "controller policy mismatch");
            std::io::stdout().lock().write_all(&encode_bounded(&r, MAX_RECEIPT)?)?;
        }
        [mode, currency, s5, d1, d2, controller, params, packet] if mode == "verify" => {
            let (c, p) = inputs(params, packet)?;
            ensure!(c.id() == Id::parse(currency)? && p.header.id() == Id::parse(d2)?
                && p.header.predecessor == Id::parse(d1)? && p.header.domain != c.bootstrap
                && p.header.sequence == 2, "destination policy mismatch");
            let t: Transcript = decode(&p.receipt.0, MAX_RECEIPT)?;
            let [_, last] = t.steps.as_slice() else { bail!("expected D2") };
            let [op] = last.batch.operations.as_slice() else { bail!("expected one import") };
            let Command::Import(r) = &op.command else { bail!("missing import") };
            let suffix: ExportSuffix = decode(&r.receipt.0, MAX_RECEIPT)?;
            ensure!(r.creation.controller.id == Id::parse(controller)?
                && suffix.header.id() == Id::parse(s5)?, "wrong controller or export tip");
            Verifier { currency: &c }.native(&p)?;
            println!("{}", serde_json::json!({
                "currency": c.id(), "destination": p.header.domain, "controller": r.creation.controller.id,
                "source_export": suffix.header.id(), "reservation": p.header.predecessor,
                "destination_checkpoint": p.header.id(), "operation": op.id(),
                "recipient": r.creation.controller.ticket.recipient,
                "destination_fee": r.creation.controller.ticket.destination_fee,
                "ledger_authority": false, "destination_credit_verified": true, "succinct": false,
            }));
        }
        _ => bail!("package CURRENCY S5 CONTROLLER CURRENCY.cbor SOURCE.cbor | verify CURRENCY S5 D1 D2 CONTROLLER CURRENCY.cbor DESTINATION.cbor"),
    }
    Ok(())
}
