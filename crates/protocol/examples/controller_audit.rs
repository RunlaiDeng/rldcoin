//! Public research fixtures have synthetic source checkpoints, never real funds.
//! Fixture seeds are public. Never reuse a fixture ID as a real trust anchor.
use anyhow::{Result, bail, ensure};
use rld_protocol::{
    self as rld,
    codec::{Amount, Blob, Id, decode, encode, hash},
    crypto,
    merkle::{Entry, Map},
    model::*,
    pq,
    proof::{self, ControllerWitness},
    settle::{self, Policy},
};
use std::{
    env,
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

fn read(path: &str, max: usize) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    ensure!(file.metadata()?.is_file(), "regular file required");
    let mut bytes = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "file too large");
    Ok(bytes)
}

fn profile() -> Result<ProofProfile> {
    let binding: serde_json::Value =
        serde_json::from_str(include_str!("../../../spec/EXECUTABLE_PROFILE.json"))?;
    Ok(serde_json::from_value(binding["proof_profile"].clone())?)
}

fn leaf(v: Id, n: u8, controller: bool) -> KeyLeaf {
    let seed = n + if controller { 20 } else { 10 };
    KeyLeaf {
        validator: v,
        key: pq::public(&[seed; 32]),
        path: (0..16u8).map(|level| Id::digest(&[seed, level])).collect(),
    }
}

fn quorum(
    cfg: &Configuration,
    roster: &[(Id, u8)],
    namespace: Id,
    statement: Id,
    controller: bool,
) -> Result<Quorum> {
    let mut votes = vec![];
    for &(validator, n) in &roster[..cfg.quorum()?] {
        let key = leaf(validator, n, controller);
        let mut vote = Vote {
            currency: cfg.currency,
            namespace,
            configuration: cfg.id(),
            sequence: if controller { 0 } else { 1 },
            view: 4,
            phase: 3,
            statement,
            validator,
            signature: Signature {
                key: key.key,
                bytes: Blob::default(),
            },
            key,
        };
        let seed = n + if controller { 20 } else { 10 };
        vote.signature = pq::sign(&[seed; 32], &crypto::vote_bytes(&vote), [41; 32])?;
        votes.push(vote);
    }
    Ok(Quorum { votes })
}

// Build both membership paths over a synthetic post-creation map. This fixture
// tests the verifier boundary only and never claims that a ledger produced it.
fn inclusion(c: &Controller) -> Result<(Id, StateWitness, StateWitness)> {
    let curr = c.configuration.currency;
    let domain = c.source;
    let use_record = Delegation {
        coupon: c.ticket.coupon,
        controller: Some(c.id),
        closed: false,
    };
    let mut top = Map::new(curr, &format!("{domain}/state"));
    let mut rows = vec![];
    for (name, key, value) in [
        ("controllers", c.id, hash("RLD-CONTROLLER", curr, c)),
        (
            "coupon_uses",
            c.ticket.coupon,
            hash("RLD-DELEGATION", curr, &use_record),
        ),
    ] {
        let mut map = Map::new(curr, &format!("{domain}/{name}"));
        map.insert(Entry { key, value })?;
        let index = hash("RLD-COLLECTION", curr, &(domain, name));
        top.insert(Entry {
            key: index,
            value: map.root(),
        })?;
        rows.push((name, map.prove_key(key)?, index));
    }
    let path = |i: usize| -> Result<StateWitness> {
        let (name, entry, index) = rows[i].clone();
        Ok(StateWitness {
            collection: name.into(),
            entry,
            top: top.prove_key(index)?,
        })
    };
    Ok((top.root(), path(0)?, path(1)?))
}

fn fixture(decision: u8, capsule_bytes: u32) -> Result<(Policy, ControllerWitness, Quorum)> {
    ensure!(matches!(decision, 1 | 2), "decision");
    let offset = decision * 40;
    let owner = |n: u8| Owner {
        threshold: 1,
        keys: vec![pq::public(&[offset + n; 32])],
    };
    let mut roster: Vec<_> = (1..=4u8)
        .map(|i| (pq::public(&[offset + i; 32]), offset + i))
        .collect();
    roster.sort_unstable();
    let source = Id([1; 32]);
    let destination = Id([2; 32]);
    let currency = Currency {
        bootstrap: source,
        roots: rld::ROOTS,
        slots: rld::SLOTS,
        reward: Amount(rld::REWARD),
        atoms: Amount(rld::ATOMS),
        cap: Amount(rld::CAP),
        proof: profile()?,
        limits: Limits::default(),
        succession: Id::digest(b"RLD-HANDOFF-1"),
        work_profile: rld::work::profile_id(),
        encoding: rld::ENCODING.into(),
        bootstrap_validators: roster.iter().map(|p| p.0).collect(),
        network: "research".into(),
        issuance_start: 1_800_000_000,
    };
    let curr = currency.id();
    let fees = FeePolicy {
        service_owner: owner(5),
        archive_owner: owner(6),
        archive_custodians: owner(7),
        minimum_service: Amount(1),
        minimum_archive: Amount(1),
        minimum_work_author: Amount(1),
    };
    let mut cfg = Configuration {
        currency: curr,
        domain: source,
        epoch: 0,
        first_sequence: 1,
        pool_epoch: 0,
        validators: vec![],
        initial_anchor: Id([10; 32]),
        succession: currency.succession,
        signature_profile: Id::digest(b"RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"),
        custody_profile: Id::digest(b"RLD-SOFTWARE-CUSTODY-UNQUALIFIED-1"),
        limits: Limits::default(),
        fee_policy: fees.clone(),
    };
    let root = |id, n, pool| {
        let key = leaf(id, n, pool);
        let start = crypto::key_leaf(&cfg, id, pool, 0, key.key);
        key.path
            .iter()
            .fold(start, |v, peer| crypto::key_node(curr, v, *peer))
    };
    cfg.validators = roster
        .iter()
        .map(|&(identity, n)| Validator {
            identity,
            native_root: root(identity, n, false),
            controller_root: root(identity, n, true),
        })
        .collect();
    let source_family = FamilyRule {
        family: source,
        anchor: cfg.initial_anchor,
        succession: vec![cfg.succession],
        signatures: vec![cfg.signature_profile],
        custody: cfg.custody_profile,
    };
    let cover = Cover {
        families: vec![
            source_family.clone(),
            FamilyRule {
                family: destination,
                anchor: Id([11; 32]),
                ..source_family.clone()
            },
        ],
        proof_suites: vec![currency.proof.native_image],
        custody_rules: vec![cfg.custody_profile],
        incident_rule: Id([12; 32]),
    };
    let cid = cover.id(curr);
    let limits = Limits {
        capsule_bytes,
        ..Limits::default()
    };
    let coupon = Coupon {
        family: Id([13; 32]),
        index: 0,
        source,
        destination,
        recipient: owner(8),
        kind: 0,
        max_amount: Amount(100),
        max_slots: 0,
        roots: vec![],
        covers: vec![cid],
        use_policy: owner(9),
        source_family,
        fees: FeeSchedule {
            minimum_service: Amount(1),
            minimum_archive: Amount(1),
            minimum_work_author: Amount(1),
            cancel_max: Amount(1),
            recovery_max: Amount(1),
        },
        cancel_policy: owner(30),
        recovery_policy: owner(31),
        proof: currency.proof.clone(),
        limits: limits.clone(),
        source_fee_policy: fees.clone(),
        source_sponsor: Id([14; 32]),
        destination_fee_policy: fees,
        close_policy: owner(32),
    };
    let allocation = |n, value| Allocation {
        owner: owner(n),
        components: vec![Component {
            cover: cid,
            amount: Amount(value),
        }],
    };
    let mut ticket = Ticket {
        id: Id::ZERO,
        coupon: coupon.id(curr),
        source,
        destination,
        creator: owner(9),
        kind: 0,
        inputs: vec![Id([15; 32])],
        range: None,
        recipient: allocation(8, 92),
        destination_fee: allocation(5, 1),
        fees: vec![],
        change: vec![],
        lifts: vec![],
        cancel_policy: coupon.cancel_policy.clone(),
        recovery_policy: coupon.recovery_policy.clone(),
        cancel_fee: Amount(1),
        recovery_fee: Amount(1),
        nonce: Id([16; 32]),
        cancel_fee_payout: owner(5),
        recovery_fee_payout: owner(5),
    };
    ticket.id = ticket.identity(curr);
    let mut c = Controller {
        id: ticket.id,
        source,
        ticket,
        coupon,
        configuration: cfg.clone(),
        pool_index: 0,
        keys: roster.iter().map(|&(id, n)| leaf(id, n, true)).collect(),
        escrow: vec![Component {
            cover: cid,
            amount: Amount(93),
        }],
        material_root: Id::ZERO,
        limits,
    };
    let material = Blob(encode(&Material {
        ticket: c.ticket.clone(),
        coupon: c.coupon.clone(),
        covers: vec![cover.clone()],
        outputs: proof::material_outputs(&c),
    }));
    c.material_root = Id::digest(&material.0);
    let (new_root, delegation, coupon_use) = inclusion(&c)?;
    let header = Checkpoint {
        profile: "RLD-NATIVE-RELATION-1".into(),
        currency: curr,
        domain: source,
        sequence: 1,
        predecessor: Id([17; 32]),
        old_root: Id([18; 32]),
        new_root,
        batch: Id([19; 32]),
        configuration: cfg.id(),
        material_root: c.material_root,
    };
    let checkpoint = header.id();
    let policy = Policy {
        currency: curr,
        source,
        destination,
        configuration: cfg.id(),
        checkpoint,
        controller: c.id,
        decision,
    };
    let certified = Certified {
        header,
        receipt: Blob::default(),
        qc: quorum(&cfg, &roster, source, checkpoint, false)?,
        configuration: cfg.clone(),
    };
    let terminal = Terminal {
        currency: curr,
        controller: c.id,
        initial: hash("RLD-CONTROLLER", curr, &c),
        source_checkpoint: checkpoint,
        decision,
        ticket_or_return: if decision == 1 {
            c.ticket.digest(curr)
        } else {
            proof::cancellation_digest(&c)
        },
        material_root: if decision == 1 {
            c.material_root
        } else {
            Id::ZERO
        },
    };
    let authorization = if decision == 2 {
        Some(Authorization {
            owner: c.ticket.cancel_policy.clone(),
            signatures: vec![pq::sign(
                &[offset + 30; 32],
                &proof::cancellation_bytes(&c),
                [42; 32],
            )?],
        })
    } else {
        None
    };
    let qc = quorum(&cfg, &roster, c.id, terminal.id(), true)?;
    let w = ControllerWitness {
        currency,
        creation: Creation {
            controller: c,
            source: certified,
            delegation,
            coupon_use,
        },
        terminal,
        material: if decision == 1 {
            material
        } else {
            Blob::default()
        },
        covers: if decision == 1 { vec![cover] } else { vec![] },
        cancellation_authorization: authorization,
    };
    Ok((policy, w, qc))
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [mode, dir] if mode == "fixture" => {
            let dir = Path::new(dir);
            fs::create_dir(dir)?;
            for (name, decision) in [("release", 1), ("cancel", 2)] {
                let (pins, witness, qc) = fixture(decision, rld::MAX_CAPSULE as u32)?;
                let packet = settle::pack_finalized(&pins, witness, qc)?;
                File::create_new(dir.join(format!("{name}.policy")))?.write_all(&encode(&pins))?;
                File::create_new(dir.join(format!("{name}.cbor")))?.write_all(&packet)?;
            }
        }
        [mode, local, packet] if mode == "audit" || mode == "history" => {
            let pins: Policy = decode(&read(local, 1024)?, 1024)?;
            let bytes = read(packet, rld::MAX_CAPSULE)?;
            let observation = if mode == "audit" {
                settle::inspect_finalized(&pins, &bytes)?
            } else {
                settle::inspect_history(&pins, &bytes)?
            };
            println!(
                "{}",
                serde_json::json!({
                    "observation":observation, "bytes":bytes.len(), "packet_sha256":Id::digest(&bytes),
                    "ledger_authority":false, "source_replayed":mode == "history",
                    "currency":pins.currency, "source":pins.source, "destination":pins.destination,
                    "controller":pins.controller, "decision":pins.decision,
                })
            );
        }
        _ => {
            bail!("fixture DIRECTORY | audit TRUSTED_POLICY PACKET | history TRUSTED_POLICY PACKET")
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_and_cancel_require_both_quorums_and_trusted_routing() -> Result<()> {
        for decision in [1, 2] {
            let (pins, witness, qc) = fixture(decision, rld::MAX_CAPSULE as u32)?;
            let terminal = witness.terminal.id();
            let bytes = settle::pack_finalized(&pins, witness, qc)?;
            let packet: settle::Packet = decode(&bytes, rld::MAX_CAPSULE)?;
            let observed = settle::inspect_finalized(&pins, &bytes)?;
            assert_eq!(observed.terminal, terminal);
            assert_eq!(settle::inspect_finalized(&pins, &bytes)?, observed);
            assert!(settle::inspect_history(&pins, &bytes).is_err());
            let mut history = packet.clone();
            history.profile = settle::REPLAY.into();
            assert!(settle::inspect_history(&pins, &encode(&history)).is_err());
            history.witness.creation.source.receipt.0.push(0);
            assert!(settle::inspect_history(&pins, &encode(&history)).is_err());
            for wrong in [
                Policy {
                    checkpoint: Id::ZERO,
                    ..pins.clone()
                },
                Policy {
                    destination: pins.source,
                    ..pins.clone()
                },
                Policy {
                    source: pins.destination,
                    ..pins.clone()
                },
                Policy {
                    currency: Id::ZERO,
                    ..pins.clone()
                },
                Policy {
                    configuration: Id::ZERO,
                    ..pins.clone()
                },
                Policy {
                    controller: Id::ZERO,
                    ..pins.clone()
                },
                Policy {
                    decision: 3 - decision,
                    ..pins.clone()
                },
            ] {
                assert!(settle::inspect_finalized(&wrong, &bytes).is_err());
            }
            let reject = |change: fn(&mut settle::Packet)| {
                let mut bad = packet.clone();
                change(&mut bad);
                assert!(settle::inspect_finalized(&pins, &encode(&bad)).is_err());
            };
            reject(|p| p.profile = settle::REPLAY.into());
            reject(|p| p.witness.creation.source.receipt.0.push(0));
            reject(|p| p.witness.creation.source.qc.votes.truncate(2));
            reject(|p| p.witness.creation.source.qc.votes[0].signature.bytes.0[2000] ^= 1);
            reject(|p| p.witness.creation.delegation.entry.entry.value = Id::ZERO);
            reject(|p| p.witness.creation.coupon_use.top.entry.value = Id::ZERO);
            reject(|p| p.witness.terminal.ticket_or_return = Id::ZERO);
            reject(|p| p.quorum.votes.truncate(2));
            reject(|p| p.quorum.votes[1] = p.quorum.votes[0].clone());
            reject(|p| p.quorum.votes[0].phase = 2);
            reject(|p| p.quorum.votes[0].key.path[0] = Id::ZERO);
            reject(|p| p.quorum.votes[0].signature.bytes.0[2000] ^= 1);
            reject(|p| p.quorum.votes[0].signature.bytes.0.truncate(64));
            if decision == 1 {
                reject(|p| p.witness.material.0[0] ^= 1);
                reject(|p| p.witness.covers.clear());
                reject(|p| {
                    p.witness.cancellation_authorization = Some(Authorization {
                        owner: p.witness.creation.controller.ticket.cancel_policy.clone(),
                        signatures: vec![],
                    })
                });
            } else {
                reject(|p| p.witness.material.0.push(1));
                reject(|p| p.witness.cancellation_authorization = None);
                reject(|p| {
                    p.witness
                        .cancellation_authorization
                        .as_mut()
                        .unwrap()
                        .signatures[0]
                        .bytes
                        .0[2000] ^= 1
                });
            }
        }
        Ok(())
    }

    #[test]
    fn release_budget_covers_every_full_mldsa_opening_and_max_view() -> Result<()> {
        let (_, w, mut qc) = fixture(1, rld::MAX_CAPSULE as u32)?;
        assert_eq!(qc.votes.len(), 3);
        assert_eq!(qc.votes[0].signature.bytes.0.len(), 2 + 1952 + 3309);
        // A fourth vote is used solely to compute the maximal encoded size.
        qc.votes.push(qc.votes[0].clone());
        for vote in &mut qc.votes {
            vote.view = u64::MAX;
        }
        let prospective = Release {
            creation: w.creation,
            terminal: w.terminal,
            receipt: Blob::default(),
            qc,
            covers: w.covers,
            material: w.material,
        };
        let limit = (encode(&prospective).len() + 2 * rld::MAX_RECEIPT + 256 * 1024) as u32;
        for (bound, fits) in [(limit, true), (limit - 1, false)] {
            let (pins, witness, qc) = fixture(1, bound)?;
            assert_eq!(settle::pack_finalized(&pins, witness, qc).is_ok(), fits);
        }
        Ok(())
    }
}
