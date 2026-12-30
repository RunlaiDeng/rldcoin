//! Local research integration only; this file is copied into a disposable checkout.
use crate::{
    codec::{self, Blob, Id, hash, tagged},
    model::{Batch, Command, Currency, Operation, Owner},
    record,
    state::State,
};
use anyhow::{Context, Result, ensure};
use libcrux_ml_dsa::ml_dsa_65::{MLDSA65Signature, MLDSA65VerificationKey, portable};
use std::collections::BTreeSet;

pub const FIXTURE_RELATION: &str = "RLD-LOCAL-MLDSA65-FIXTURE-1-NOT-A-PAYMENT-NETWORK";
const CONTEXT: &[u8] = b"RLD-RESEARCH-LOCAL-OWNER-AUTH-V1";
const VERSION_SUITE: [u8; 2] = [1, 1];
const PK_SIZE: usize = 1952;
const SIG_SIZE: usize = 3309;
const MAX_INPUTS: usize = 4;
const MAX_TOTAL_SIGS: usize = 8;
pub const MAX_FIXTURE_BYTES: usize = 192 * 1024;

record!(FixtureRequest {currency:Currency => 0,state:State => 1,predecessor:Id => 2,batch:Batch => 3});
record!(FixtureJournal {relation:String => 0,currency:Id => 1,domain:Id => 2,sequence:u64 => 3,predecessor:Id => 4,old_root:Id => 5,new_root:Id => 6,batch:Id => 7});

/// Both runners call this exact code. The supplied state is fixture input, not
/// a proven historical state. A journal is not a native receipt.
pub fn execute_fixture(bytes: &[u8]) -> Result<Vec<u8>> {
    let request: FixtureRequest = codec::decode(bytes, MAX_FIXTURE_BYTES)?;
    let (_, h) = request.state.execute_batch(&request.currency, request.predecessor, &request.batch)?;
    Ok(codec::encode(&FixtureJournal {
        relation: h.profile, currency: h.currency, domain: h.domain,
        sequence: h.sequence, predecessor: h.predecessor, old_root: h.old_root,
        new_root: h.new_root, batch: h.batch,
    }))
}

fn marker(kind: &str) -> Id {
    Id::digest(format!("{FIXTURE_RELATION}/{kind}").as_bytes())
}

pub(crate) fn preflight(state: &State, currency: &Currency, predecessor: Id, batch: &Batch) -> Result<()> {
    currency.validate()?;
    ensure!(
        currency.network == "research"
            && currency.proof.native_image == marker("native-sentinel")
            && currency.proof.controller_image == marker("controller-sentinel")
            && currency.proof.control_root == marker("control-sentinel")
            && currency.proof.verifier_parameters == marker("parameters-sentinel")
            && state.configuration.initial_anchor == marker("genesis")
            && state.domain == marker("domain")
            && currency.bootstrap == state.domain
            && predecessor != Id::ZERO,
        "not the dedicated no-value research profile"
    );
    ensure!(batch.operations.len() == 1, "one research transfer per batch");
    let op = &batch.operations[0];
    let Command::LocalTransfer { inputs, .. } = &op.command else {
        anyhow::bail!("only local transfer is supported in this fixture");
    };
    ensure!(
        op.currency == state.currency && op.home == state.domain && op.nonce != Id::ZERO
            && !inputs.is_empty() && inputs.len() <= MAX_INPUTS
            && codec::sorted_unique(inputs)
            && op.authorizations.len() <= MAX_INPUTS
            && op.authorizations.iter().all(|row| row.signatures.len() <= MAX_TOTAL_SIGS)
            && op.authorizations.iter().map(|row| row.signatures.len()).sum::<usize>() <= MAX_TOTAL_SIGS
            && op.authorizations.windows(2).all(|rows| rows[0].owner.id(op.currency) < rows[1].owner.id(op.currency)),
        "research transfer size, identity or order"
    );
    ensure!(state.applied.get(op.id())?.is_none(), "research transfer already applied");
    let expected = inputs.iter().map(|id| {
        let o = state.outputs.get(*id)?.context("research transfer input missing/spent")?;
        Ok(o.owner.id(op.currency))
    }).collect::<Result<BTreeSet<_>>>()?;
    let provided = op.authorizations.iter().map(|row| row.owner.id(op.currency)).collect::<BTreeSet<_>>();
    ensure!(provided == expected, "unexpected owner rows; exact per-input owner set required");
    Ok(())
}

fn key_id(currency: Id, pk: &[u8; PK_SIZE]) -> Id {
    hash("RLD-RESEARCH-MLDSA65-OWNER-KEY-V1", currency, &Blob(pk.to_vec()))
}

fn signing_bytes(state: &State, prestate: Id, predecessor: Id, sequence: u64, op: &Operation, owner: &Owner) -> Vec<u8> {
    tagged(
        "RLD-RESEARCH-LOCAL-OWNER-AUTH-V1",
        op.currency,
        &(
            VERSION_SUITE[0],
            VERSION_SUITE[1],
            state.configuration.initial_anchor,
            state.domain,
            state.configuration.id(),
            prestate,
            predecessor,
            sequence,
            op.id(),
            owner.id(op.currency),
        ),
    )
}

/// Resolve canonical public-key commitments against the actual UTXO owner.
/// There is no Ed25519 fallback and no caller-supplied trust/verification flag.
pub(crate) fn authorize(owner: &Owner, op: &Operation, state: &State, committed_prestate: Id, predecessor: Id) -> Result<()> {
    owner.validate()?;
    let row = op.authorizations.iter().find(|row| row.owner == *owner).context("missing PQ owner authorization")?;
    ensure!(
        row.signatures.len() >= usize::from(owner.threshold)
            && row.signatures.len() <= owner.keys.len()
            && row.signatures.windows(2).all(|w| w[0].key < w[1].key),
        "PQ owner threshold/duplicate/order"
    );
    let message = signing_bytes(state, committed_prestate, predecessor, state.sequence, op, owner);
    for sig in &row.signatures {
        let wire = &sig.bytes.0;
        ensure!(
            wire.len() == VERSION_SUITE.len() + PK_SIZE + SIG_SIZE && wire.starts_with(&VERSION_SUITE),
            "PQ owner suite/length (no legacy fallback)"
        );
        let pk: [u8; PK_SIZE] = wire[2..2 + PK_SIZE].try_into()?;
        let s: [u8; SIG_SIZE] = wire[2 + PK_SIZE..].try_into()?;
        ensure!(
            owner.keys.binary_search(&sig.key).is_ok() && sig.key == key_id(op.currency, &pk),
            "PQ owner key commitment"
        );
        portable::verify(&MLDSA65VerificationKey::new(pk), &message, CONTEXT, &MLDSA65Signature::new(s))
            .map_err(|_| anyhow::anyhow!("PQ owner authorization invalid"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

