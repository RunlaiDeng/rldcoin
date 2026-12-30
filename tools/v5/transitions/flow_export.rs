#![forbid(unsafe_code)]
//! Offline export from canonical V5 research inventory, certificate and segments.
//! Local currency, home, configuration and checkpoint pins are mandatory.
#[path = "flow/extract.rs"]
mod v5_flow;
#[path = "flow/history.rs"]
mod history;

use anyhow::{Context, Result, bail, ensure};
use rld_protocol::{
    MAX_CAPSULE,
    codec::{Id, decode},
    model::ProofProfile,
    proof::{NativeInput, Verifier},
    replay::INVENTORY_LIMIT,
    state::{State, genesis_id},
};
use std::{env, fs::File, io::Write, path::{Path, PathBuf}};

fn main() -> Result<()> {
    let a: Vec<_> = env::args().collect();
    ensure!(a.len() == 8, "usage: flow_export CERT CURRENCY HOME CONFIG TIP COUNT TRACE");
    let inventory = PathBuf::from(env::var_os("RLD_PUBLIC_INVENTORY").context("V5 inventory")?)
        .canonicalize()?;
    let archive = inventory.parent().context("missing parent")?.join("v5-segments");
    let NativeInput::Admission(w) = decode(&history::read(&inventory, INVENTORY_LIMIT)?, INVENTORY_LIMIT)?
        else { bail!("expected V5 admission inventory") };
    let pins = [Id::parse(&a[2])?, Id::parse(&a[3])?, Id::parse(&a[4])?, Id::parse(&a[5])?];
    let profile: serde_json::Value =
        serde_json::from_str(include_str!("../../../spec/EXECUTABLE_PROFILE.json"))?;
    let expected: ProofProfile = serde_json::from_value(profile["proof_profile"].clone())?;
    let c = &w.currency;
    ensure!(c.proof == expected, "unrecognized proof profile");
    let (p, latest) = history::parse(&history::read(Path::new(&a[1]), MAX_CAPSULE)?, c, pins)?;
    ensure!(p.configuration == w.configuration, "inventory configuration");
    // The normal verifier checks inventory, genesis, all QCs and the complete
    // history. No argument or proof can select the fixture opening state.
    Verifier { currency: c }.native(&p)?;
    let initial = State::genesis(c, &latest.genesis)?;
    let previous = genesis_id(c.id(), &latest.genesis);
    let trace = history::replay_suffix(c, initial, previous, latest, &archive, a[6].parse()?)?;
    File::create_new(&a[7])?.write_all(&trace)?;
    Ok(())
}
