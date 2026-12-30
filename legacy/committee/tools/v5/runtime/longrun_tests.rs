// A post-Mint synthetic UTXO is the only starting balance in this test.
// Nothing here fabricates a valid genesis, work solution or admitted ledger.
#[test]
fn v5_segmented_payments_replay_across_two_boundaries() -> Result<()> {
    use rld_protocol::{codec::decode, crypto, pq, proof::NativeStep, replay};
    let currency = fixture_currency();
    currency.validate()?;
    let (mut state, _, request) = draft_fixture();
    let Request::LocalPayment { cover, fees, .. } = request else { unreachable!() };
    state.sequence = 0;
    state.configuration.first_sequence = 1;
    let identity = state.configuration.validators[0].identity;
    let seed = |index: usize| [index as u8 + 100; 32];
    // Commit 64 fixture keys in a single native subtree, with a fixed test
    // sibling at each higher level. Each vote opens its own 16-level path.
    let mut level: Vec<Id> = (0..64).map(|i| {
        crypto::key_leaf(&state.configuration, identity, false, i as u32, pq::public(&seed(i)))
    }).collect();
    let mut paths = vec![Vec::new(); 64];
    for depth in 0..16 {
        if level.len() == 1 {
            level.push(Id([depth as u8 + 1; 32]));
        }
        for (i, path) in paths.iter_mut().enumerate() {
            path.push(level[(i >> depth) ^ 1]);
        }
        level = level.chunks_exact(2).map(|p| crypto::key_node(state.currency, p[0], p[1])).collect();
    }
    state.configuration.validators[0].native_root = level[0];
    state.configuration.validate()?;
    let genesis = DomainGenesis {
        identity: DomainIdentity { key: identity, nonce: Id::ZERO },
        configuration: state.configuration.clone(),
        attestations: vec![],
        identity_signature: Signature { key: identity, bytes: Blob(vec![]) },
        admission: InventoryAdmission { configuration: state.configuration.id(), receipt: Blob(vec![]) },
    };
    let initial = state.clone();
    let mut parent = Id([1; 32]);
    let mut input = Id([40; 32]);
    let owner = |n| Owner { threshold: 1, keys: vec![pq::public(&[n; 32])] };
    let mut previous = None;
    let mut receipts = Vec::new();
    let mut steps = Vec::new();
    for (i, path) in paths.into_iter().take(33).enumerate() {
        let payer = if i % 2 == 0 { 7 } else { 8 };
        let amount = Amount(100 - 3 * (i as u128 + 1));
        let mut op = build(&state, Id([i as u8 + 1; 32]), Request::LocalPayment {
            inputs: vec![input], cover, recipient: owner(15 - payer),
            amount, change: owner(payer), fees: fees.clone(),
        })?;
        let sig = pq::sign(&[payer; 32], &op.signing_bytes(), [2; 32])?;
        op.authorizations.push(Authorization { owner: owner(payer), signatures: vec![sig] });
        let out = hash("RLD-OUTPUT-ID", currency.id(), &(op.id(), 0u32));
        let batch = Batch { operations: vec![op] };
        let (next, header) = state.execute_batch(&currency, parent, &batch)?;
        assert!(next.outputs.get(input)?.is_none());
        assert_eq!(next.outputs.get(out)?.unwrap().components[0].amount, amount);
        let key = pq::public(&seed(i));
        let mut vote = Vote {
            currency: state.currency, namespace: state.domain, configuration: state.configuration.id(),
            validator: identity, sequence: header.sequence, view: 0, phase: 3, statement: header.id(),
            key: KeyLeaf { validator: identity, key, path },
            signature: Signature { key, bytes: Blob(vec![]) },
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
            crypto::verify_quorum(&restored.configuration, restored.domain, None, &step.qc, 3, step.header.id())?;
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
    assert_eq!(restored.outputs.get(input)?.unwrap().components[0].amount, Amount(1));
    Ok(())
}
