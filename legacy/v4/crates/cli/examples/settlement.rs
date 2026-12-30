//! Reconstruct two ephemeral, signerless research nodes from a public capture.
//! No network access, genesis generation, signing, mining or monetary state.
use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use rld_node::{
    runtime::{Committed, Initial, Node},
    state_index::CertifiedQuery,
    store::read_bounded,
};
use rld_protocol::{
    MAX_CAPSULE, REWARD,
    codec::{Amount, Id, decode, encode, hash},
    model::{Command, Operation, Output, Owner},
    state::{State, genesis_id, sum},
};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

#[derive(Parser)]
struct Args {
    /// Independently retained test plan, outside the capture directory.
    #[arg(long)]
    plan: PathBuf,
    /// Completed capture.py directory, containing no wallet or signing material.
    #[arg(long)]
    capture: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    currency: Id,
    domain: Id,
    genesis: Id,
    parties: [Id; 3],
    operations: [Id; 3],
    outputs: [Id; 3],
    payments: [Amount; 2],
    fees: [Amount; 3],
}

impl Plan {
    fn validate(&self) -> Result<()> {
        let mut used = BTreeSet::new();
        for id in [self.currency, self.domain, self.genesis]
            .into_iter()
            .chain(self.operations)
            .chain(self.outputs)
            .chain(self.parties)
        {
            ensure!(id != Id::ZERO && used.insert(id), "duplicate or zero ID");
        }
        for key in self.parties {
            rld_protocol::crypto::validate_public_key(key)?;
        }
        for (op, out) in self.operations.iter().zip(self.outputs) {
            ensure!(
                hash("RLD-OUTPUT-ID", self.currency, &(op, 0u32)) == out,
                "unexpected primary output"
            );
        }
        for n in self.payments.into_iter().chain(self.fees) {
            ensure!(n.0 > 0, "nonpositive fee or payment");
        }
        self.change(1)?;
        self.change(2)?;
        Ok(())
    }

    fn value(&self, i: usize) -> Amount {
        [Amount(REWARD), self.payments[0], self.payments[1]][i]
    }

    fn change(&self, i: usize) -> Result<Amount> {
        let left = self.value(i - 1).try_sub(self.value(i))?;
        self.fees.into_iter().try_fold(left, Amount::try_sub)
    }

    fn owner(&self, i: usize) -> Owner {
        Owner {
            threshold: 1,
            keys: vec![self.parties[i]],
        }
    }

    fn check_payment(&self, state: &State, op: &Operation, i: usize) -> Result<()> {
        let Command::LocalTransfer {
            inputs,
            outputs,
            fees,
            lifts,
        } = &op.command
        else {
            bail!("expected local payment");
        };
        let consumed = self.outputs[i - 1];
        let change = self.change(i)?;
        ensure!(
            inputs.as_slice() == [consumed]
                && state.outputs.get(consumed)?.is_none()
                && lifts.is_empty()
                && outputs.len() == 1 + usize::from(change.0 > 0),
            "payment must consume the exact previous output"
        );
        if change.0 > 0 {
            ensure!(
                outputs[1].owner == self.owner(i - 1) && sum(&outputs[1].components)? == change,
                "change amount or owner"
            );
        }
        ensure!(fees.len() == 3, "expected three fee allocations");
        for (kind, fee) in fees.iter().enumerate() {
            ensure!(
                usize::from(fee.kind) == kind && sum(&fee.payout.components)? == self.fees[kind],
                "unexpected fee or fee order"
            );
        }
        let mint = fees[1].mint.as_ref().context("work reward reference")?;
        ensure!(
            mint.record.event == self.operations[0] && fees[1].payout.owner == self.owner(0),
            "fee does not refer to the original miner"
        );
        let reserve = fees[2].reserve.as_ref().context("archive reserve")?;
        ensure!(
            state.services.get(reserve.id)?.as_ref() == Some(reserve),
            "missing locked reserve"
        );
        Ok(())
    }

    fn check_state(&self, state: &State, op: &Operation, i: usize) -> Result<Output> {
        ensure!(
            state.sequence == (i + 1) as u64
                && state.minted == Amount(REWARD)
                && state.retired == Amount(0)
                && state.applied.get(op.id())?.context("operation")?.digest
                    == Id::digest(&encode(op)),
            "operation or supply accounting"
        );
        if i == 0 {
            let Command::Mint(work) = &op.command else {
                bail!("expected a fresh Mint");
            };
            ensure!(work.payout == self.owner(0), "unexpected work author");
        } else {
            self.check_payment(state, op, i)?;
        }
        let output = state.outputs.get(self.outputs[i])?.context("credit")?;
        ensure!(
            output.owner == self.owner(i)
                && output.home == self.domain
                && sum(&output.components)? == self.value(i),
            "unexpected credit"
        );
        Ok(output)
    }
}

#[derive(Deserialize)]
struct Status {
    currency: Id,
    domain: Id,
    height: u64,
    checkpoint: Id,
    journal_head: Id,
    latest_execution_receipt: u64,
    protocol: String,
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn evidence(dir: &Path, name: &str) -> Result<Vec<u8>> {
    read_bounded(&dir.join(name), MAX_CAPSULE)
}

fn replay(plan: &Plan, dir: &Path) -> Result<([Id; 3], Id)> {
    let status: Status = serde_json::from_slice(&evidence(dir, "status.json")?)?;
    ensure!(
        status.protocol == rld_protocol::PROTOCOL
            && status.currency == plan.currency
            && status.domain == plan.domain
            && status.height == 3
            && status.latest_execution_receipt == 3
            && status.journal_head != Id::ZERO,
        "capture is not at the required tip"
    );
    let initial: Initial = decode(&evidence(dir, "initial.cbor")?, MAX_CAPSULE)?;
    ensure!(
        initial.currency.network == "research"
            && initial.currency.id() == plan.currency
            && initial.currency.bootstrap == plan.domain
            && initial.genesis.configuration.domain == plan.domain
            && initial.genesis.configuration.validators.len() >= 4
            && genesis_id(plan.currency, &initial.genesis) == plan.genesis,
        "expected the pinned multi-validator research genesis"
    );
    let blocks: Vec<Committed> = decode(&evidence(dir, "blocks.cbor")?, MAX_CAPSULE)?;
    ensure!(blocks.len() == 3, "expected exactly three blocks");
    let root = std::env::temp_dir().join(format!("rld-replay-{:032x}", rand::random::<u128>()));
    let mut options = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut options, 0o700);
    options.create(&root)?;
    let scratch = Scratch(root);
    let store = scratch.0.join("store");
    let anchor = scratch.0.join("head");
    let mut node = Node::initialize(&store, &anchor, initial)?;
    ensure!(
        node.core.head == plan.genesis && node.core.state.minted == Amount(0),
        "nonempty issuance"
    );
    let mut checkpoints = [Id::ZERO; 3];
    for (i, block) in blocks.into_iter().enumerate() {
        let at = i + 1;
        let [op] = block.batch.operations.as_slice() else {
            bail!("expected one operation per checkpoint");
        };
        ensure!(
            op.id() == plan.operations[i] && block.header.sequence == at as u64,
            "operation or sequence differs from plan"
        );
        // The node checks admission on initialize, then re-executes the work,
        // validates the checkpoint and checks the actual commit votes.
        node.accept_block(block.clone())?;
        checkpoints[i] = node.core.head;
        let output = plan.check_state(&node.core.state, op, i)?;
        let credit: CertifiedQuery =
            decode(&evidence(dir, &format!("credit-{at}.cbor"))?, MAX_CAPSULE)?;
        credit.verify(
            &node.core.initial.currency,
            node.core.head,
            "outputs",
            output.id,
        )?;
        let member = credit.query.member.context("absent recipient credit")?;
        ensure!(
            member.entry.value == hash("RLD-OUTPUT", plan.currency, &output),
            "recipient output commitment"
        );
        node.certificate(credit.source)?;
        if i > 0 {
            let spent: CertifiedQuery =
                decode(&evidence(dir, &format!("spent-{at}.cbor"))?, MAX_CAPSULE)?;
            spent.verify(
                &node.core.initial.currency,
                node.core.head,
                "outputs",
                plan.outputs[i - 1],
            )?;
            ensure!(spent.query.absence.is_some(), "spent credit still present");
        }
        // Re-delivery must not append, charge fees or issue a second reward.
        let tip = node.journal_tip();
        node.accept_block(block)?;
        ensure!(tip == node.journal_tip(), "replay changed journal");
        drop(node);
        node = Node::open(&store, &anchor, false)?;
        ensure!(
            node.core.head == checkpoints[i]
                && node.core.proofs.contains(at as u64)?
                && node.core.faults.is_empty()
                && node.last_error.is_none()
                && node.state_index_error().is_none(),
            "cold replay or retained receipt failure"
        );
    }
    ensure!(status.checkpoint == node.core.head, "reported tip mismatch");
    Ok((checkpoints, status.journal_head))
}

fn verify(args: Args) -> Result<()> {
    let raw = read_bounded(&args.plan, 16_384)?;
    ensure!(
        raw == evidence(&args.capture, "plan.json")?
            && evidence(&args.capture, "COLLECTED")? == b"unverified research capture v1\n",
        "different plan or incomplete collection"
    );
    let plan: Plan = serde_json::from_slice(&raw)?;
    plan.validate()?;
    let (a, journal_a) = replay(&plan, &args.capture.join("validator"))?;
    let (b, journal_b) = replay(&plan, &args.capture.join("observer"))?;
    ensure!(
        a == b && journal_a != journal_b,
        "inconsistent observations"
    );
    println!(
        "{}",
        serde_json::json!({
            "scope": "isolated_research_replay_only",
            "currency": plan.currency, "genesis": plan.genesis, "checkpoints": a,
            "operations": plan.operations, "outputs": plan.outputs,
            "issued_atomic": Amount(REWARD), "payments_atomic": plan.payments,
            "fees_per_payment_atomic": plan.fees,
            "operator_independence_verified": false, "mainnet_qualified": false
        })
    );
    Ok(())
}

fn main() -> Result<()> {
    verify(Args::parse())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn research_budget_accounts_for_all_three_fees_on_both_legs() -> Result<()> {
        let mut plan = Plan {
            currency: Id([1; 32]),
            domain: Id([2; 32]),
            genesis: Id([3; 32]),
            parties: [
                Id::parse("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")?,
                Id::parse("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")?,
                Id::parse("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")?,
            ],
            operations: [Id([4; 32]), Id([5; 32]), Id([6; 32])],
            outputs: [Id::ZERO; 3],
            payments: [Amount(60), Amount(20)],
            fees: [Amount(1), Amount(2), Amount(3)],
        };
        plan.outputs = plan
            .operations
            .map(|op| hash("RLD-OUTPUT-ID", plan.currency, &(op, 0u32)));
        plan.validate()?;
        plan.outputs.swap(0, 1);
        assert!(plan.validate().is_err());
        plan.outputs.swap(0, 1);
        assert_eq!(plan.change(1)?, Amount(REWARD - 66));
        assert_eq!(plan.change(2)?, Amount(34));
        plan.payments[1] = Amount(55);
        assert!(plan.change(2).is_err());
        assert!(plan.validate().is_err());
        Ok(())
    }

    #[test]
    fn missing_evidence_never_qualifies() {
        assert!(
            verify(Args {
                plan: PathBuf::new(),
                capture: PathBuf::new(),
            })
            .is_err()
        );
    }
}
