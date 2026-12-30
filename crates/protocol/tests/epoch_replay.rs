//! Synthetic boundary test. Only the two handoff batches are executed. The
//! missing 65,535 predecessors are never supplied as proof of a real history.
use anyhow::Result;
use rld_protocol::{
    ATOMS, CAP, ENCODING, KEY_COUNT, REWARD, ROOTS, SLOTS,
    codec::{Amount, Blob, Id, encode, hash, tagged},
    crypto,
    model::*,
    pq,
    proof::NativeInput,
    replay,
    state::State,
    work,
};
use std::{env, fs, io::Write, process};

struct Epoch {
    cfg: Configuration,
    admission: InventoryAdmission,
    identity: [u8; 32],
    signing_key: [u8; 32],
    leaf: KeyLeaf,
}

impl Epoch {
    fn install(
        c: &Currency,
        domain: &DomainIdentity,
        mut cfg: Configuration,
        number: u8,
    ) -> Result<Self> {
        let identity = [number + 1; 32];
        let validator = pq::public(&identity);
        let signing_key = [number + 11; 32];
        // Each unused commitment is a distinct test identifier. Only opened
        // leaves have real key pairs. Both 65,536-leaf trees are fully rebuilt.
        let keys = |role| {
            (0..KEY_COUNT)
                .map(|i| {
                    let mut id = [0; 32];
                    id[..3].copy_from_slice(&[0xef, number, role]);
                    id[3..7].copy_from_slice(&i.to_be_bytes());
                    Id(id)
                })
                .collect::<Vec<_>>()
        };
        let mut native = keys(0);
        let controller = keys(1);
        let mut index = if number == 0 {
            KEY_COUNT as usize - 1
        } else {
            0
        };
        let key = pq::public(&signing_key);
        native[index] = key;
        let mut level: Vec<_> = native
            .iter()
            .enumerate()
            .map(|(i, k)| crypto::key_leaf(&cfg, validator, false, i as u32, *k))
            .collect();
        let mut path = Vec::new();
        while level.len() > 1 {
            path.push(level[index ^ 1]);
            level = level
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| crypto::key_node(cfg.currency, p[0], p[1]))
                .collect();
            index >>= 1;
        }
        cfg.validators = vec![Validator {
            identity: validator,
            native_root: level[0],
            controller_root: crypto::validate_inventory(&cfg, validator, true, &controller)?,
        }];
        if number == 0 {
            cfg.initial_anchor = hash("RLD-INITIAL-DESCRIPTOR", c.id(), &(domain, &cfg));
        }
        let witness = encode(&NativeInput::Admission(Box::new(AdmissionWitness {
            currency: c.clone(),
            configuration: cfg.clone(),
            inventories: vec![PublicInventory {
                validator,
                native,
                controller,
            }],
        })));
        let (_, checked, receipt) = if number == 0 {
            fs::File::create_new("genesis.cbor")?.write_all(&witness)?;
            replay::admit(&witness)?
        } else {
            replay::install_inventory(&witness)?
        };
        assert_eq!(checked, cfg);
        let admission = InventoryAdmission {
            configuration: cfg.id(),
            receipt,
        };
        Ok(Self {
            cfg,
            admission,
            identity,
            signing_key,
            leaf: KeyLeaf {
                validator,
                key,
                path,
            },
        })
    }

    fn handoff(&self, state: &State, incoming: &Epoch) -> Result<Batch> {
        let body = (self.cfg.id(), &incoming.cfg, state.root()?);
        let authorize = tagged("RLD-HANDOFF-AUTHORIZATION", state.currency, &body);
        let accept = tagged("RLD-HANDOFF-ACK", state.currency, &body);
        Ok(Batch {
            operations: vec![Operation {
                currency: state.currency,
                home: state.domain,
                nonce: incoming.cfg.id(),
                command: Command::Handoff(Handoff {
                    next: incoming.cfg.clone(),
                    admission: incoming.admission.clone(),
                    old_authorizations: vec![pq::sign(&self.identity, &authorize, [21; 32])?],
                    new_acknowledgments: vec![pq::sign(&incoming.identity, &accept, [22; 32])?],
                }),
                covers: vec![],
                authorizations: vec![],
            }],
        })
    }

    fn commit(&self, header: &Checkpoint) -> Result<Quorum> {
        let mut vote = Vote {
            currency: self.cfg.currency,
            namespace: self.cfg.domain,
            configuration: self.cfg.id(),
            sequence: header.sequence,
            view: 0,
            phase: 3,
            statement: header.id(),
            validator: self.leaf.validator,
            key: self.leaf.clone(),
            signature: Signature {
                key: self.leaf.key,
                bytes: Blob(vec![]),
            },
        };
        vote.signature = pq::sign(&self.signing_key, &crypto::vote_bytes(&vote), [23; 32])?;
        Ok(Quorum { votes: vec![vote] })
    }
}

fn run_boundary() -> Result<()> {
    let domain = DomainIdentity {
        key: pq::public(&[42; 32]),
        nonce: Id([17; 32]),
    };
    let profile: serde_json::Value =
        serde_json::from_str(include_str!("../../../spec/EXECUTABLE_PROFILE.json"))?;
    let c = Currency {
        bootstrap: domain.id(),
        roots: ROOTS,
        slots: SLOTS,
        reward: Amount(REWARD),
        atoms: Amount(ATOMS),
        cap: Amount(CAP),
        limits: Limits::default(),
        proof: serde_json::from_value(profile["proof_profile"].clone())?,
        succession: Id::digest(b"RLD-HANDOFF-1"),
        work_profile: work::profile_id(),
        encoding: ENCODING.into(),
        bootstrap_validators: vec![pq::public(&[1; 32])],
        network: "research".into(),
        issuance_start: 1_800_000_000,
    };
    let owner = Owner {
        threshold: 1,
        keys: vec![domain.key],
    };
    let first = Epoch::install(
        &c,
        &domain,
        Configuration {
            currency: c.id(),
            domain: domain.id(),
            epoch: 0,
            pool_epoch: 0,
            first_sequence: 1,
            initial_anchor: Id::ZERO,
            validators: vec![],
            succession: c.succession,
            signature_profile: Id::digest(b"RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"),
            custody_profile: Id::digest(b"RLD-SOFTWARE-CUSTODY-UNQUALIFIED-1"),
            limits: c.limits.clone(),
            fee_policy: FeePolicy {
                service_owner: owner.clone(),
                archive_owner: owner.clone(),
                archive_custodians: owner,
                minimum_service: Amount(1),
                minimum_archive: Amount(1),
                minimum_work_author: Amount(1),
            },
        },
        0,
    )?;
    let msg = tagged("RLD-DOMAIN-ADMISSION", c.id(), &(&domain, &first.cfg));
    let genesis = DomainGenesis {
        identity: domain.clone(),
        configuration: first.cfg.clone(),
        identity_signature: pq::sign(&[42; 32], &msg, [31; 32])?,
        attestations: vec![pq::sign(&first.identity, &msg, [32; 32])?],
        admission: first.admission.clone(),
    };
    let mut state = State::genesis(&c, &genesis)?;
    assert_eq!((state.sequence, state.minted), (0, Amount(0)));

    // Synthetic prestate and predecessor. No intermediate events are claimed.
    state.sequence = 65_535;
    let previous = Id::digest(b"synthetic predecessor at height 65535");
    assert_eq!(replay::remaining_keys(&first.cfg, state.sequence)?, 1);
    let successor = |epoch, height| Configuration {
        epoch,
        pool_epoch: epoch,
        first_sequence: height,
        ..first.cfg.clone()
    };
    let second = Epoch::install(&c, &domain, successor(1, 65_537), 1)?;
    let batch = first.handoff(&state, &second)?;
    for corrupt_ack in [false, true] {
        let mut invalid = batch.clone();
        let Command::Handoff(h) = &mut invalid.operations[0].command else {
            unreachable!()
        };
        let approvals = if corrupt_ack {
            &mut h.new_acknowledgments
        } else {
            &mut h.old_authorizations
        };
        approvals[0].bytes.0[3] ^= 1;
        assert!(state.execute_batch(&c, previous, &invalid).is_err());
    }
    let (rotated, h1) = state.execute_batch(&c, previous, &batch)?;
    assert_eq!(h1.sequence, 65_536);
    assert_eq!(h1.configuration, first.cfg.id());
    assert_eq!(rotated.configuration, second.cfg);
    let qc = first.commit(&h1)?;
    crypto::verify_quorum(&first.cfg, c.bootstrap, None, &qc, 3, h1.id())?;
    assert_eq!(replay::remaining_keys(&first.cfg, h1.sequence)?, 0);
    assert_eq!(replay::remaining_keys(&second.cfg, h1.sequence)?, 65_536);

    // With zero funds a second handoff is a legitimate next native batch.
    let third = Epoch::install(&c, &domain, successor(2, 65_538), 2)?;
    let next_batch = second.handoff(&rotated, &third)?;
    let (continued, h2) = rotated.execute_batch(&c, h1.id(), &next_batch)?;
    assert_eq!(h2.sequence, 65_537);
    assert_eq!(h2.predecessor, h1.id());
    assert_eq!(h2.old_root, h1.new_root);
    assert_eq!(h2.configuration, second.cfg.id());
    assert_eq!(continued.configuration, third.cfg);
    assert_eq!(continued.minted, Amount(0));
    let qc = second.commit(&h2)?;
    crypto::verify_quorum(&second.cfg, c.bootstrap, None, &qc, 3, h2.id())?;
    let old = first.commit(&h2)?;
    for cfg in [&first.cfg, &second.cfg] {
        assert!(crypto::verify_quorum(cfg, c.bootstrap, None, &old, 3, h2.id()).is_err());
    }
    Ok(())
}

#[test]
fn dual_signed_handoff_at_synthetic_height_65536() -> Result<()> {
    // Isolate the inventory path in a new process. No test mutates its parent
    // environment or uses the operator's inventory.
    const CHILD: &str = "RLD_EPOCH_BOUNDARY_TEST_CHILD";
    if env::var_os(CHILD).is_some() {
        assert_eq!(env::var_os("RLD_PUBLIC_INVENTORY").unwrap(), "genesis.cbor");
        return run_boundary();
    }
    let dir = env::temp_dir().join(format!("rld-epoch-boundary-{}", process::id()));
    fs::create_dir(&dir)?;
    let outcome = process::Command::new(env::current_exe()?)
        .current_dir(&dir)
        .env(CHILD, "1")
        .env("RLD_PUBLIC_INVENTORY", "genesis.cbor")
        .args(["--exact", "dual_signed_handoff_at_synthetic_height_65536"])
        .status();
    fs::remove_dir_all(dir)?;
    assert!(outcome?.success());
    Ok(())
}
