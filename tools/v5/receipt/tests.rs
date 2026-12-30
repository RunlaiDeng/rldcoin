use super::{Policy, check, credit, history, prefix, replay_state};
use anyhow::{Context, Result, ensure};
use rld_protocol::{
    codec::{Amount, Blob, Id, encode, hash, tagged},
    crypto, model::*, pq,
    proof::{self, NativeInput, NativeStep, Verifier},
    replay::{self, Transcript}, state::{State, genesis_id, initial_anchor},
};
use std::{env, fs::{self, File}, io::Write};

include!("domains.rs");

// Authentic keys sign an intentionally unsupported transfer. Its signatures
// are usable to test continuity only. It cannot pass the native state rules.
fn signed_history(c: &Currency, domain: &Domain, n: usize) -> Result<Certified> {
    let mut previous = genesis_id(c.id(), &domain.genesis);
    let cfg = &domain.genesis.configuration;
    let mut steps = vec![];
    for sequence in 1..=n {
        let op = Operation {
            currency: c.id(), home: cfg.domain, nonce: Id([sequence as u8; 32]),
            command: Command::LocalTransfer {
                inputs: vec![], outputs: vec![], fees: vec![], lifts: vec![],
            },
            authorizations: vec![], covers: vec![],
        };
        let material_root = hash("RLD-NATIVE-MATERIAL", c.id(), &vec![op.id()]);
        let batch = Batch { operations: vec![op] };
        let header = Checkpoint {
            profile: "RLD-NATIVE-RELATION-1".into(), currency: c.id(), domain: cfg.domain,
            sequence: sequence as u64, predecessor: previous, old_root: Id::ZERO,
            new_root: Id::ZERO, configuration: cfg.id(),
            batch: hash("RLD-BATCH", c.id(), &batch), material_root,
        };
        previous = header.id();
        let qc = domain.qc(cfg.domain, header.sequence, previous)?;
        steps.push(NativeStep { batch, header, qc });
    }
    let mut p = domain.certify(steps.last().unwrap().header.clone())?;
    p.qc = steps.last().unwrap().qc.clone();
    p.receipt = Blob(encode(&Transcript {
        genesis: domain.genesis.clone(), backend: replay::BACKEND.into(), steps, prior: None,
    }));
    Ok(p)
}

#[test]
fn signed_histories_and_prefixes_do_not_authorize_missing_work() -> Result<()> {
    let c = currency()?;
    let src = Domain::new(&c, 1, "RLD_PUBLIC_INVENTORY")?;
    let dst = Domain::new(&c, 21, "RLD_DESTINATION_INVENTORY")?;
    let s = State::genesis(&c, &src.genesis)?;
    let d = State::genesis(&c, &dst.genesis)?;
    assert_eq!(s.minted, Amount(0));
    assert_eq!(d.minted, Amount(0));
    let source = signed_history(&c, &src, 5)?;
    let dest = signed_history(&c, &dst, 2)?;
    let pins = Policy {
        currency: c.id(), destination: d.domain, source_configuration: s.configuration.id(),
        destination_configuration: d.configuration.id(),
        source_genesis: genesis_id(c.id(), &src.genesis),
        destination_genesis: genesis_id(c.id(), &dst.genesis),
        s5: source.header.id(), d2: dest.header.id(), d1: dest.header.predecessor,
        controller: Id([71; 32]), ticket_digest: Id([72; 32]),
        recipient_atoms: Amount(86), destination_fee_atoms: Amount(1),
    };
    let inspect = |p: &Certified| history(p, c.id(), s.domain, pins.source_configuration,
                                         pins.source_genesis, pins.s5, 5);
    let complete = inspect(&source)?;
    let d2 = history(&dest, c.id(), d.domain, pins.destination_configuration,
                     pins.destination_genesis, pins.d2, 2)?;
    let mut first = dest.clone();
    let mut cut = d2.clone();
    cut.steps.truncate(1);
    first.header = cut.steps[0].header.clone();
    first.qc = cut.steps[0].qc.clone();
    first.receipt = Blob(encode(&cut));
    prefix(&first, &d2, 1)?;
    assert!(prefix(&first, &complete, 1).is_err());
    assert!(prefix(&first, &d2, 2).is_err());
    assert!(prefix(&first, &d2, 0).is_err());
    assert!(inspect(&dest).is_err());
    assert!(history(&source, c.id(), s.domain, s.configuration.id(),
                     pins.destination_genesis, pins.s5, 5).is_err());
    assert!(history(&source, c.id(), s.domain, s.configuration.id(),
                     pins.source_genesis, pins.d2, 5).is_err());
    assert!(history(&source, c.id(), s.domain, s.configuration.id(),
                     pins.source_genesis, pins.s5, 4).is_err());
    for change in 0..6 {
        let mut tampered = complete.clone();
        match change {
            0 => tampered.steps[2].qc.votes[0].signature.bytes.0[2000] ^= 1,
            1 => tampered.steps[0].batch.operations[0].nonce = Id::ZERO,
            2 => tampered.steps[2].header.predecessor = Id::ZERO,
            3 => tampered.prior = Some(Id([42; 32])),
            4 => tampered.steps.swap(1, 2),
            _ => tampered.backend.push('!'),
        }
        let mut packet = source.clone();
        packet.receipt = Blob(encode(&tampered));
        assert!(inspect(&packet).is_err());
    }
    let mut trailing = source.clone();
    trailing.receipt.0.push(0);
    assert!(inspect(&trailing).is_err());
    assert!(replay_state(&c, &complete).is_err());
    assert!(replay::package_import(&c, &source).is_err());
    assert!(Verifier { currency: &c }.native(&dest).is_err());
    assert!(check(&pins, &c, &source, &dest).is_err());
    assert!(check(&pins, &c, &dest, &source).is_err());
    let allocation = Allocation { owner: owner(20), components: vec![] };
    assert!(credit(&d, Id([99;32]), 0, &allocation, Amount(1)).is_err());
    Ok(())
}
