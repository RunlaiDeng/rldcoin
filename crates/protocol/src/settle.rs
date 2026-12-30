//! Offline inspection of controller outcomes. This module has no state writes,
//! no balance authority, no wall clock, and no fallback from failed replay.
use crate::{
    codec::{Id, decode, encode_bounded, hash},
    crypto,
    model::*,
    proof::{self, ControllerWitness, Verifier},
};
use anyhow::{Result, ensure};

pub const AUDIT: &str = "RLD-V5-ANCHORED-CONTROLLER-AUDIT-1";
pub const REPLAY: &str = "RLD-V5-REPLAYED-CONTROLLER-AUDIT-1";

crate::record!(Policy {
    currency:Id => 0, source:Id => 1, destination:Id => 2, configuration:Id => 3,
    checkpoint:Id => 4, controller:Id => 5, decision:u8 => 6
});
crate::record!(Packet {profile:String => 0, witness:ControllerWitness => 1, quorum:Quorum => 2});
crate::record!(Observation {
    profile:String => 0, terminal:Id => 1, outcome:Id => 2, statement:Id => 3
});

/// The checkpoint ID and all routing pins must come from local verified history.
/// A packet cannot establish the trustworthiness of its own source checkpoint.
pub fn inspect_finalized(policy: &Policy, bytes: &[u8]) -> Result<Observation> {
    inspect(policy, bytes, AUDIT)
}

/// This path also verifies the full source history. It fails closed if this
/// build does not support a source transition or if a segment is unavailable.
pub fn inspect_history(policy: &Policy, bytes: &[u8]) -> Result<Observation> {
    inspect(policy, bytes, REPLAY)
}

pub fn pack_finalized(
    policy: &Policy,
    witness: ControllerWitness,
    quorum: Quorum,
) -> Result<Vec<u8>> {
    let packet = Packet {
        profile: AUDIT.into(),
        witness,
        quorum,
    };
    let bytes = encode_bounded(&packet, crate::MAX_CAPSULE)?;
    inspect_finalized(policy, &bytes)?;
    Ok(bytes)
}

fn inspect(policy: &Policy, bytes: &[u8], expected: &str) -> Result<Observation> {
    let p: Packet = decode(bytes, crate::MAX_CAPSULE)?;
    ensure!(p.profile == expected, "controller audit profile");
    let w = &p.witness;
    let source = &w.creation.source;
    let header = &source.header;
    let c = &w.creation.controller;
    let config = &source.configuration;
    w.currency.validate()?;
    config.validate()?;
    config.fee_policy.validate_for(&w.currency)?;
    ensure!(
        w.currency.full_replay()
            && w.currency.network == "research"
            && w.currency.id() == policy.currency
            && c.coupon.proof == w.currency.proof
            && config.currency == policy.currency
            && config.domain == policy.source
            && config.id() == policy.configuration
            && header.configuration == policy.configuration
            && header.currency == policy.currency
            && header.domain == policy.source
            && header.id() == policy.checkpoint
            && header.profile == "RLD-NATIVE-RELATION-1"
            && policy.source != Id::ZERO
            && policy.destination != Id::ZERO
            && policy.destination != policy.source
            && c.id == policy.controller
            && c.ticket.destination == policy.destination
            && c.coupon.source == policy.source
            && c.coupon.destination == policy.destination
            && w.terminal.decision == policy.decision,
        "wrong currency, source, controller, checkpoint or outcome"
    );
    ensure!(
        bytes.len() <= w.currency.limits.capsule_bytes as usize
            && bytes.len() <= c.limits.capsule_bytes as usize
            && source.receipt.0.len() <= c.limits.receipt_bytes as usize,
        "controller audit bounds"
    );
    match policy.decision {
        1 => ensure!(
            w.cancellation_authorization.is_none(),
            "unexpected cancellation data"
        ),
        2 => ensure!(
            w.material.0.is_empty()
                && w.covers.is_empty()
                && w.cancellation_authorization.is_some(),
            "noncanonical cancellation"
        ),
        _ => anyhow::bail!("unknown terminal outcome"),
    }
    crypto::verify_quorum(
        config,
        policy.source,
        None,
        &source.qc,
        3,
        policy.checkpoint,
    )?;
    ensure!(
        source.qc.votes[0].sequence == header.sequence,
        "source sequence"
    );

    let terminal = match expected {
        AUDIT => {
            // No unverified proof bytes may travel as part of an anchored audit.
            ensure!(
                source.receipt.0.is_empty(),
                "use the history verifier for a source receipt"
            );
            Verifier {
                currency: &w.currency,
            }
            .creation_membership(&w.creation)?;
            proof::controller_outcome(w)?
        }
        REPLAY => {
            ensure!(!source.receipt.0.is_empty(), "missing source history");
            proof::execute_controller(w)?
        }
        _ => anyhow::bail!("unsupported controller audit"),
    };
    crypto::verify_quorum(
        config,
        c.id,
        Some(c.pool_index),
        &p.quorum,
        3,
        terminal.id(),
    )?;
    ensure!(
        p.quorum
            .votes
            .iter()
            .all(|vote| c.keys.iter().any(|leaf| leaf == &vote.key)),
        "vote key must be in this controller's delegated roster"
    );
    // Stable across QC retransmissions, even if the subset of voting peers differs.
    let statement = hash(
        "RLD-V5-CONTROLLER-OBSERVATION-1",
        policy.currency,
        &(expected, policy, terminal.id()),
    );
    Ok(Observation {
        profile: p.profile,
        terminal: terminal.id(),
        outcome: terminal.ticket_or_return,
        statement,
    })
}
