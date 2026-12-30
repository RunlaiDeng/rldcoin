//! Offline V5 replay against a caller-pinned currency, genesis and checkpoint.
//! No node store, network, wallet, signer or trusted state snapshot.
use anyhow::{Result, ensure};
use clap::Parser;
use rld_node::store::read_bounded;
use rld_protocol::{
    MAX_CAPSULE,
    codec::{Id, decode},
    model::{Certified, Currency},
    replay,
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    about = "Rebuild a local V5 research ledger from public evidence. Set RLD_PUBLIC_INVENTORY to the genesis inventory, alongside v5-segments and v5-inventories."
)]
struct Args {
    /// Currency descriptor, in JSON.
    #[arg(long)]
    currency: PathBuf,
    /// Independently retained currency ID.
    #[arg(long)]
    currency_id: String,
    /// Independently retained genesis ID.
    #[arg(long)]
    genesis: String,
    /// Independently retained terminal checkpoint ID.
    #[arg(long)]
    checkpoint: String,
    /// Canonical CBOR from rld node certificate.
    #[arg(long)]
    certificate: PathBuf,
}

fn main() -> Result<()> {
    let a = Args::parse();
    let c: Currency = serde_json::from_slice(&read_bounded(&a.currency, MAX_CAPSULE)?)?;
    c.validate()?;
    ensure!(
        c.id() == Id::parse(&a.currency_id)? && rld_node::matches_executable(&c)?,
        "currency or executable mismatch"
    );
    let p: Certified = decode(&read_bounded(&a.certificate, MAX_CAPSULE)?, MAX_CAPSULE)?;
    let genesis = Id::parse(&a.genesis)?;
    let checkpoint = Id::parse(&a.checkpoint)?;
    let state = replay::verify_ledger(&c, &p, genesis, checkpoint)?;
    let report = serde_json::json!({
        "format": "RLD-V5-LOCAL-LEDGER-REPLAY-1",
        "network": c.network, "currency": c.id(), "genesis": genesis,
        "checkpoint": checkpoint, "state_root": state.root()?, "domain": state.domain,
        "height": state.sequence, "epoch": state.configuration.epoch,
        "configuration": state.configuration.id(),
        "remaining_keys": replay::remaining_keys(&state.configuration, state.sequence)?,
        "issued_atomic": state.minted, "retired_atomic": state.retired,
        "outputs": state.outputs.len(), "mint_records": state.mints.len(),
        "source_digest": rld_node::executable_source_digest(), "succinct": false
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
