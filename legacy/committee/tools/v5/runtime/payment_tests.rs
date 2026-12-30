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
        let mut op = build(&state, Id([i; 32]), Request::LocalPayment {
            inputs: vec![input], cover, recipient: owner(i + 1),
            amount: Amount(value), change: owner(i), fees: fees.clone(),
        })?;
        let signed = rld_protocol::pq::sign(&[i; 32], &op.signing_bytes(), [1; 32])?;
        op.authorizations.push(Authorization { owner: owner(i), signatures: vec![signed] });
        let batch = Batch { operations: vec![op.clone()] };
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
        path.iter().fold(leaf, |a, b| crypto::key_node(cfg.currency, a, *b))
    };
    cfg.validators = identities.iter().map(|&(identity, n)| Validator {
        identity, native_root: root(identity, n, false), controller_root: root(identity, n, true),
    }).collect();
    let statement = Id([77; 32]);
    for pool in [false, true] {
        let namespace = if pool { Id([83; 32]) } else { cfg.domain };
        let position = pool.then_some(0);
        let mut qc = Quorum { votes: vec![] };
        for &(validator, n) in &identities[..3] {
            let seed = [if pool { n + 20 } else { n + 10 }; 32];
            let key = pq::public(&seed);
            let mut vote = Vote {
                currency: cfg.currency, namespace, configuration: cfg.id(), validator,
                sequence: if pool { 0 } else { 1 }, view: 1, phase: 3, statement,
                key: KeyLeaf { validator, key, path: path.clone() },
                signature: Signature { key, bytes: Blob(vec![]) },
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
