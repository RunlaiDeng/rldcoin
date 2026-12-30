// Tests only. Start with a synthetic post-Mint state, never an initial allocation.
// The two spends go through the real builder, PQ verifier and State::execute_batch.
fn fixture_currency() -> Currency {
    Currency {
        bootstrap: Id([32; 32]),
        roots: rld_protocol::ROOTS,
        slots: rld_protocol::SLOTS,
        reward: Amount(rld_protocol::REWARD),
        atoms: Amount(rld_protocol::ATOMS),
        cap: Amount(rld_protocol::CAP),
        proof: rld_node::executable_profile().unwrap(),
        limits: Limits::default(),
        succession: Id::digest(b"RLD-HANDOFF-1"),
        work_profile: rld_protocol::work::profile_id(),
        encoding: rld_protocol::ENCODING.into(),
        bootstrap_validators: vec![rld_protocol::pq::public(&[7; 32])],
        network: "research".into(),
        issuance_start: 1_800_000_000,
    }
}

#[test]
fn v5_two_real_transitions_from_synthetic_input() -> Result<()> {
    let currency = fixture_currency();
    currency.validate()?;
    let (mut state, _, request) = draft_fixture();
    let Request::LocalPayment { cover, fees, .. } = request else {
        unreachable!()
    };
    let mut input = Id([40; 32]);
    let mut previous = Id([1; 32]);
    let owner = |n| Owner {
        threshold: 1,
        keys: vec![rld_protocol::pq::public(&[n; 32])],
    };
    for (i, value) in [(7u8, 60), (8, 40)] {
        let mut op = build(
            &state,
            Id([i; 32]),
            Request::LocalPayment {
                inputs: vec![input],
                cover,
                recipient: owner(i + 1),
                amount: Amount(value),
                change: owner(i),
                fees: fees.clone(),
            },
        )?;
        let signed = rld_protocol::pq::sign(&[i; 32], &op.signing_bytes(), [1; 32])?;
        op.authorizations.push(Authorization {
            owner: owner(i),
            signatures: vec![signed],
        });
        let batch = Batch {
            operations: vec![op.clone()],
        };
        let mut wrong = batch.clone();
        wrong.operations[0].nonce.0[1] ^= 1;
        assert!(state.execute_batch(&currency, previous, &wrong).is_err());
        wrong = batch.clone();
        wrong.operations[0].authorizations[0].signatures[0].bytes = Blob(vec![0; 64]);
        assert!(state.execute_batch(&currency, previous, &wrong).is_err());
        wrong = batch.clone();
        let duplicate = wrong.operations[0].authorizations[0].clone();
        wrong.operations[0].authorizations.push(duplicate);
        assert!(state.execute_batch(&currency, previous, &wrong).is_err());
        let (next, header) = state.execute_batch(&currency, previous, &batch)?;
        assert_eq!(header.old_root, state.root()?);
        assert_eq!(header.new_root, next.root()?);
        assert!(next.outputs.get(input)?.is_none());
        previous = header.id();
        input = hash("RLD-OUTPUT-ID", currency.id(), &(op.id(), 0u32));
        let paid = next.outputs.get(input)?.unwrap();
        assert_eq!(paid.owner, owner(i + 1));
        assert_eq!(paid.components[0].amount, Amount(value));
        let mut double = batch.clone();
        let reissued = &mut double.operations[0];
        reissued.nonce.0[0] ^= 1;
        let sig = rld_protocol::pq::sign(&[i; 32], &reissued.signing_bytes(), [2; 32])?;
        reissued.authorizations[0].signatures[0] = sig;
        assert!(next.execute_batch(&currency, previous, &double).is_err());
        state = next;
    }
    Ok(())
}

#[test]
fn v5_no_legacy_or_monetary_ledger() {
    let c = fixture_currency();
    c.validate().unwrap();
    let mut wrong = c.clone();
    wrong.proof.backend = "rld-research-full-replay-1".into();
    assert!(wrong.validate().is_err());
    wrong = c.clone();
    wrong.network = "monetary".into();
    assert!(wrong.validate().is_err());
    wrong = c.clone();
    wrong.encoding = "RLD-CBOR-2".into();
    assert!(wrong.validate().is_err());
    let (state, _, _) = draft_fixture();
    let mut cfg = state.configuration;
    cfg.signature_profile = Id::digest(b"RLD-ED25519-HEIGHT-POOL-PBFT-SUMMARY-2");
    assert!(cfg.validate().is_err());
}

#[test]
fn v5_native_and_controller_quorums() -> Result<()> {
    use rld_protocol::{crypto, pq};
    let (state, _, _) = draft_fixture();
    let mut cfg = state.configuration;
    cfg.first_sequence = 1;
    let mut identities: Vec<_> = (1..=4u8).map(|n| (pq::public(&[n; 32]), n)).collect();
    identities.sort();
    let path = vec![Id([50; 32]); 16];
    let root = |identity, n, pool| {
        let seed = if pool { n + 20 } else { n + 10 };
        let key = pq::public(&[seed; 32]);
        let leaf = crypto::key_leaf(&cfg, identity, pool, 0, key);
        path.iter()
            .fold(leaf, |a, b| crypto::key_node(cfg.currency, a, *b))
    };
    cfg.validators = identities
        .iter()
        .map(|&(identity, n)| Validator {
            identity,
            native_root: root(identity, n, false),
            controller_root: root(identity, n, true),
        })
        .collect();
    let statement = Id([77; 32]);
    for pool in [false, true] {
        let namespace = if pool { Id([83; 32]) } else { cfg.domain };
        let position = pool.then_some(0);
        let mut qc = Quorum { votes: vec![] };
        for &(validator, n) in &identities[..3] {
            let seed = [if pool { n + 20 } else { n + 10 }; 32];
            let key = pq::public(&seed);
            let mut vote = Vote {
                currency: cfg.currency,
                namespace,
                configuration: cfg.id(),
                validator,
                sequence: if pool { 0 } else { 1 },
                view: 1,
                phase: 3,
                statement,
                key: KeyLeaf {
                    validator,
                    key,
                    path: path.clone(),
                },
                signature: Signature {
                    key,
                    bytes: Blob(vec![]),
                },
            };
            vote.signature = pq::sign(&seed, &crypto::vote_bytes(&vote), [4; 32])?;
            qc.votes.push(vote);
        }
        crypto::verify_quorum(&cfg, namespace, position, &qc, 3, statement)?;
        assert!(crypto::verify_quorum(&cfg, namespace, position, &qc, 2, statement).is_err());
        assert!(crypto::verify_quorum(&cfg, namespace, Some(1), &qc, 3, statement).is_err());
        let mut bad = qc.clone();
        bad.votes[0].signature.bytes.0[2] ^= 1;
        assert!(crypto::verify_quorum(&cfg, namespace, position, &bad, 3, statement).is_err());
        qc.votes.pop();
        assert!(crypto::verify_quorum(&cfg, namespace, position, &qc, 3, statement).is_err());
    }
    Ok(())
}

// A post-Mint synthetic UTXO is the only starting balance in this test.
// Nothing here fabricates a valid genesis, work solution or admitted ledger.
#[test]
fn v5_segmented_payments_replay_across_two_boundaries() -> Result<()> {
    use rld_protocol::{codec::decode, crypto, pq, proof::NativeStep, replay};
    let currency = fixture_currency();
    currency.validate()?;
    let (mut state, _, request) = draft_fixture();
    let Request::LocalPayment { cover, fees, .. } = request else {
        unreachable!()
    };
    state.sequence = 0;
    state.configuration.first_sequence = 1;
    let identity = state.configuration.validators[0].identity;
    let seed = |index: usize| [index as u8 + 100; 32];
    // Commit 64 fixture keys in a single native subtree, with a fixed test
    // sibling at each higher level. Each vote opens its own 16-level path.
    let mut level: Vec<Id> = (0..64)
        .map(|i| {
            crypto::key_leaf(
                &state.configuration,
                identity,
                false,
                i as u32,
                pq::public(&seed(i)),
            )
        })
        .collect();
    let mut paths = vec![Vec::new(); 64];
    for depth in 0..16 {
        if level.len() == 1 {
            level.push(Id([depth as u8 + 1; 32]));
        }
        for (i, path) in paths.iter_mut().enumerate() {
            path.push(level[(i >> depth) ^ 1]);
        }
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| crypto::key_node(state.currency, p[0], p[1]))
            .collect();
    }
    state.configuration.validators[0].native_root = level[0];
    state.configuration.validate()?;
    let genesis = DomainGenesis {
        identity: DomainIdentity {
            key: identity,
            nonce: Id::ZERO,
        },
        configuration: state.configuration.clone(),
        attestations: vec![],
        identity_signature: Signature {
            key: identity,
            bytes: Blob(vec![]),
        },
        admission: InventoryAdmission {
            configuration: state.configuration.id(),
            receipt: Blob(vec![]),
        },
    };
    let initial = state.clone();
    let mut parent = Id([1; 32]);
    let mut input = Id([40; 32]);
    let owner = |n| Owner {
        threshold: 1,
        keys: vec![pq::public(&[n; 32])],
    };
    let mut previous = None;
    let mut receipts = Vec::new();
    let mut steps = Vec::new();
    for (i, path) in paths.into_iter().take(33).enumerate() {
        let payer = if i % 2 == 0 { 7 } else { 8 };
        let amount = Amount(100 - 3 * (i as u128 + 1));
        let mut op = build(
            &state,
            Id([i as u8 + 1; 32]),
            Request::LocalPayment {
                inputs: vec![input],
                cover,
                recipient: owner(15 - payer),
                amount,
                change: owner(payer),
                fees: fees.clone(),
            },
        )?;
        let sig = pq::sign(&[payer; 32], &op.signing_bytes(), [2; 32])?;
        op.authorizations.push(Authorization {
            owner: owner(payer),
            signatures: vec![sig],
        });
        let out = hash("RLD-OUTPUT-ID", currency.id(), &(op.id(), 0u32));
        let batch = Batch {
            operations: vec![op],
        };
        let (next, header) = state.execute_batch(&currency, parent, &batch)?;
        assert!(next.outputs.get(input)?.is_none());
        assert_eq!(next.outputs.get(out)?.unwrap().components[0].amount, amount);
        let key = pq::public(&seed(i));
        let mut vote = Vote {
            currency: state.currency,
            namespace: state.domain,
            configuration: state.configuration.id(),
            validator: identity,
            sequence: header.sequence,
            view: 0,
            phase: 3,
            statement: header.id(),
            key: KeyLeaf {
                validator: identity,
                key,
                path,
            },
            signature: Signature {
                key,
                bytes: Blob(vec![]),
            },
        };
        vote.signature = pq::sign(&seed(i), &crypto::vote_bytes(&vote), [4; 32])?;
        let qc = Quorum { votes: vec![vote] };
        parent = header.id();
        steps.push(NativeStep { batch, header, qc });
        if i == 15 || i == 31 || i == 32 {
            let receipt = replay::transcript(&genesis, std::mem::take(&mut steps), previous)?;
            assert!(receipt.0.len() <= rld_protocol::MAX_RECEIPT);
            previous = Some(Id::digest(&receipt.0));
            receipts.push(receipt);
        }
        state = next;
        input = out;
    }

    let mut restored = initial;
    let mut parent = Id([1; 32]);
    let mut prior = None;
    for receipt in &receipts {
        let segment: replay::Transcript = decode(&receipt.0, rld_protocol::MAX_RECEIPT)?;
        assert_eq!(segment.prior, prior);
        let mut broken = segment.steps.clone();
        broken[0].header.sequence += 1;
        assert!(replay::transcript(&genesis, broken, prior).is_err());
        if prior.is_some() {
            assert!(replay::transcript(&genesis, segment.steps.clone(), None).is_err());
        }
        for step in segment.steps {
            crypto::verify_quorum(
                &restored.configuration,
                restored.domain,
                None,
                &step.qc,
                3,
                step.header.id(),
            )?;
            let (next, header) = restored.execute_batch(&currency, parent, &step.batch)?;
            assert_eq!(header, step.header);
            parent = header.id();
            restored = next;
        }
        prior = Some(Id::digest(&receipt.0));
    }
    assert_eq!(restored.sequence, 33);
    assert_eq!(restored.root()?, state.root()?);
    assert_eq!(restored.minted, state.minted);
    assert_eq!(
        restored.outputs.get(input)?.unwrap().components[0].amount,
        Amount(1)
    );
    Ok(())
}

#[test]
fn v5_replay_rejects_compact_receipts() -> Result<()> {
    use rld_protocol::{mints::index, proof::Verifier, replay};

    let currency = fixture_currency();
    currency.validate()?;
    assert_eq!(currency.proof.backend, replay::BACKEND);
    let mut legacy = currency.clone();
    legacy.proof.backend = "risc0-zkvm-3.2.0-succinct".into();
    assert!(legacy.validate().is_err());

    let (state, _, _) = draft_fixture();
    let config = state.configuration;
    let verifier = Verifier {
        currency: &currency,
    };
    for seal in [
        Blob(vec![]),
        Blob(vec![1; 32]),
        Blob(vec![2; rld_protocol::MAX_RECEIPT]),
    ] {
        let admission = InventoryAdmission {
            configuration: config.id(),
            receipt: seal.clone(),
        };
        assert!(verifier.admission(&config, &admission).is_err());
        let claim = index::Claim {
            currency: currency.id(),
            home: config.domain,
            events: Id::ZERO,
            slots: Id::ZERO,
            count: 0,
        };
        assert!(
            index::verify(
                &currency,
                &index::Certificate {
                    claim,
                    receipt: seal.clone()
                }
            )
            .is_err()
        );
        let header = Checkpoint {
            profile: "RLD-NATIVE-RELATION-1".into(),
            currency: currency.id(),
            domain: config.domain,
            sequence: 1,
            predecessor: Id::ZERO,
            old_root: Id::ZERO,
            new_root: Id::ZERO,
            batch: Id::ZERO,
            configuration: config.id(),
            material_root: Id::ZERO,
        };
        let p = Certified {
            header,
            configuration: config.clone(),
            qc: Quorum { votes: vec![] },
            receipt: seal,
        };
        assert!(verifier.native(&p).is_err());
    }
    Ok(())
}

#[test]
fn v5_reserve_the_last_key_and_continue_after_rollover() -> Result<()> {
    use rld_protocol::{pq, replay};
    let currency = fixture_currency();
    let (mut state, owner, request) = draft_fixture();
    let mut op = build(&state, Id([73; 32]), request)?;
    op.authorizations = vec![Authorization {
        signatures: vec![pq::sign(&[7; 32], &op.signing_bytes(), [17; 32])?],
        owner,
    }];
    let batch = Batch {
        operations: vec![op],
    };
    // This is a synthetic epoch-boundary unit test, not a 65,536-block run.
    let parent = Id([15; 32]);
    state.sequence = 65_534;
    assert_eq!(
        replay::remaining_keys(&state.configuration, state.sequence)?,
        2
    );
    state.execute_batch(&currency, parent, &batch)?;
    state.sequence = 65_535;
    assert_eq!(
        replay::remaining_keys(&state.configuration, state.sequence)?,
        1
    );
    assert!(
        state
            .execute_batch(&currency, parent, &batch)
            .unwrap_err()
            .to_string()
            .contains("reserved for validator handoff")
    );
    state.sequence = 65_536;
    assert_eq!(
        replay::remaining_keys(&state.configuration, state.sequence)?,
        0
    );
    assert!(state.execute_batch(&currency, parent, &batch).is_err());
    for epoch in [1, 2, 65_537, u64::from(u32::MAX) + 1] {
        state.sequence = epoch * 65_536;
        state.configuration.epoch = epoch;
        state.configuration.pool_epoch = epoch;
        state.configuration.first_sequence = state.sequence + 1;
        assert_eq!(
            replay::remaining_keys(&state.configuration, state.sequence)?,
            65_536
        );
        let (next, checkpoint) = state.execute_batch(&currency, parent, &batch)?;
        assert_eq!(checkpoint.sequence, epoch * 65_536 + 1);
        assert_eq!(
            replay::remaining_keys(&next.configuration, next.sequence)?,
            65_535
        );
        assert!(replay::remaining_keys(&state.configuration, state.sequence - 1).is_err());
    }
    Ok(())
}
