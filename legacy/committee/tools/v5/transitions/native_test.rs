// Test-only, synthetic post-Mint input, real V5 payment authorizations and replay.
#[test]
fn v5_flow_export() -> Result<()> {
    use std::{fs::File, io::Write};
    let currency = fixture_currency();
    let (initial, _, request) = draft_fixture();
    let Request::LocalPayment { cover, fees, .. } = request else { unreachable!() };
    let owner = |n| Owner {
        threshold: 1,
        keys: vec![rld_protocol::pq::public(&[n; 32])],
    };
    let spend = |state: &State, previous: Id, input: Id, i: u8, nonce: u8, value: u128|
        -> Result<(State, (Batch, Checkpoint))> {
        let mut op = build(state, Id([nonce; 32]), Request::LocalPayment {
            inputs: vec![input], cover, recipient: owner(i + 1), amount: Amount(value),
            change: owner(i), fees: fees.clone(),
        })?;
        let signed = rld_protocol::pq::sign(&[i; 32], &op.signing_bytes(), [nonce; 32])?;
        op.authorizations.push(Authorization { owner: owner(i), signatures: vec![signed] });
        let batch = Batch { operations: vec![op] };
        let (next, h) = state.execute_batch(&currency, previous, &batch)?;
        Ok((next, (batch, h)))
    };
    let previous = Id([1; 32]);
    let (mid, first) = spend(&initial, previous, Id([40; 32]), 7, 7, 60)?;
    let output = |i: u32| hash("RLD-OUTPUT-ID", currency.id(), &(first.0.operations[0].id(), i));
    let (_, second) = spend(&mid, first.1.id(), output(0), 8, 8, 40)?;
    let (_, detached) = spend(&mid, first.1.id(), output(1), 7, 9, 34)?;
    let steps = [first.clone(), second];
    let export = |steps: &[(Batch, Checkpoint)]| v5_flow::export(&currency, &initial, previous, steps);
    let trace = export(&steps)?;
    let rows = trace.strip_prefix(b"RLD-V5-FLOW-1").context("trace tag")?;
    assert_eq!(rows.len(), 564 * 2);
    assert_eq!(&rows[..32], &currency.id().0);
    for (row, expected) in rows.chunks_exact(564).zip([[100, 60, 37], [60, 40, 17]]) {
        for (offset, value) in [101, 105, 109].into_iter().zip(expected) {
            assert_eq!(u128::from_be_bytes(row[offset*4..offset*4+16].try_into()?), value);
        }
    }
    let mut bad = steps.clone();
    bad[1].0.operations[0].nonce.0[1] ^= 1;
    assert!(export(&bad).is_err());
    let mut bad = steps.clone();
    bad[1].1.old_root.0[2] ^= 1;
    assert!(export(&bad).is_err());
    assert!(export(&steps[..1]).is_err());
    assert!(v5_flow::export(&currency, &initial, Id([2; 32]), &steps).is_err());
    assert!(export(&[first.clone(), detached]).is_err());
    let (_, duplicate_header) = mid.execute_batch(&currency, first.1.id(), &first.0)?;
    let duplicate = (first.0.clone(), duplicate_header);
    assert!(export(&[first, duplicate]).is_err());
    if let Some(path) = std::env::var_os("RLD_V5_FLOW_OUT") {
        File::create_new(path)?.write_all(&trace)?;
    }
    Ok(())
}
