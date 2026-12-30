// Staged research host only. Callers obtain the predecessor and initial state
// from authenticated replay, and authenticate the checkpoint chain separately.
// The export API takes no wire-encoded State and never adopts any state.
use anyhow::{Context, Result, bail, ensure};
use rld_protocol::{
    PROTOCOL, REWARD,
    codec::{Id, hash},
    model::{Batch, Checkpoint, Command, Component, Currency},
    state::State,
};

fn amount(parts: &[Component], cover: Id) -> Result<u128> {
    ensure!(parts.len() == 1 && parts[0].cover == cover, "single cover required");
    ensure!(parts[0].amount.0 > 0, "empty allocation");
    Ok(parts[0].amount.0)
}

pub fn export(
    currency: &Currency,
    initial: &State,
    mut previous: Id,
    steps: &[(Batch, Checkpoint)],
) -> Result<Vec<u8>> {
    currency.validate()?;
    ensure!(
        PROTOCOL == "RLD-PAYMENT-CTRL-5" && currency.full_replay()
            && currency.network == "research" && currency.id() == initial.currency,
        "V5 research ledger only"
    );
    ensure!(previous != Id::ZERO, "missing predecessor");
    ensure!(
        (2..=65_536).contains(&steps.len()) && steps.len().is_power_of_two(),
        "unsupported number of steps"
    );
    initial.invariants()?;
    initial.configuration.validate()?;
    ensure!(initial.applied.is_complete() && initial.outputs.is_complete(), "incomplete state");

    let mut trace = b"RLD-V5-FLOW-1".to_vec();
    let policy = &initial.configuration.fee_policy;
    let mut state = initial.clone();
    let mut prior = None;
    for (batch, expected) in steps {
        ensure!(batch.operations.len() == 1, "one operation per checkpoint");
        let op = &batch.operations[0];
        ensure!(state.applied.get(op.id())?.is_none(), "retained operation");
        let (next, h) = state.execute_batch(currency, previous, batch)?;
        ensure!(&h == expected && next.configuration == initial.configuration, "checkpoint mismatch");
        let output = hash("RLD-OUTPUT-ID", h.currency, &(op.id(), 0u32));
        let recipient = next.outputs.get(output)?.context("missing recipient")?;
        let cover = recipient.components.first().context("empty recipient")?.cover;
        let paid = amount(&recipient.components, cover)?;
        let (input_id, input, change, fees, root, slot, issued) = match &op.command {
            Command::LocalTransfer { inputs, outputs, fees, lifts } => {
                ensure!(
                    inputs.len() == 1 && (1..=2).contains(&outputs.len())
                        && fees.len() == 3 && lifts.is_empty(),
                    "unsupported payment shape"
                );
                let spent = state.outputs.get(inputs[0])?.context("missing input")?;
                let input = amount(&spent.components, cover)?;
                ensure!(next.outputs.get(inputs[0])?.is_none(), "unspent input");
                if let Some(boundary) = prior {
                    ensure!(boundary == (inputs[0], cover, input), "detached payment");
                }
                let change = match outputs.get(1) {
                    Some(a) => amount(&a.components, cover)?,
                    None => 0,
                };
                let mut totals = [0u128; 3];
                for fee in fees {
                    let fee_total = totals.get_mut(usize::from(fee.kind)).context("fee kind")?;
                    ensure!(*fee_total == 0, "multiple fees of the same kind");
                    *fee_total = amount(&fee.payout.components, cover)?;
                }
                (inputs[0], input, change, totals, 0, 0, 0)
            }
            Command::Mint(work) => {
                ensure!(prior.is_none() && paid == REWARD && work.cover == cover, "Mint shape");
                let grant = state.grants.get(work.grant).context("missing grant")?;
                (Id::ZERO, 0, 0, [0; 3], grant.root, work.slot, REWARD)
            }
            _ => bail!("unsupported operation"),
        };
        let count = u32::try_from(state.minted.0 / REWARD)?;
        let ids = [
            h.currency, h.domain, h.configuration, cover, h.predecessor, h.id(),
            h.old_root, h.new_root, input_id, output, h.batch,
        ];
        for (i, id) in ids.into_iter().enumerate() {
            ensure!(id != Id::ZERO || (i == 8 && issued > 0), "zero identifier");
            trace.extend_from_slice(&id.0);
        }
        for word in [u32::try_from(h.sequence)?, u32::from(issued > 0), root, slot, count] {
            trace.extend_from_slice(&word.to_be_bytes());
        }
        for atoms in [
            state.minted.0, next.minted.0, input, paid, change, fees[0], fees[1], fees[2],
            policy.minimum_service.0, policy.minimum_work_author.0, policy.minimum_archive.0, issued,
        ] {
            trace.extend_from_slice(&atoms.to_be_bytes());
        }
        prior = Some((output, cover, paid));
        previous = h.id();
        state = next;
    }
    Ok(trace)
}
