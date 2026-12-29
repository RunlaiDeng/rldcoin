#[test]
fn v5_complete_inventory_equivalence() -> Result<()> {
    use rld_protocol::{crypto, packed, proof};
    let currency = fixture_currency();
    let (state, _, _) = draft_fixture();
    let mut config = state.configuration;
    let id = config.validators[0].identity;
    let pool = |start: u32| -> Vec<Id> {
        (start..start+rld_protocol::KEY_COUNT).map(|n| Id::digest(&n.to_be_bytes())).collect()
    };
    let native = pool(0);
    let controller = pool(rld_protocol::KEY_COUNT);
    config.validators[0].native_root = crypto::validate_inventory(&config, id, false, &native)?;
    config.validators[0].controller_root = crypto::validate_inventory(&config, id, true, &controller)?;
    let mut next = config.clone();
    next.epoch = u64::MAX;
    next.pool_epoch = 256;
    for lane in [false, true] {
        assert_eq!(packed::streaming_root(&next, id, lane, &native)?,
                   crypto::validate_inventory(&next, id, lane, &native)?);
    }
    assert!(packed::streaming_root(&next, id, true, &native[1..]).is_err());
    let mut empty = native.clone();
    empty[24] = Id::ZERO;
    assert!(packed::streaming_root(&next, id, true, &empty).is_err());
    let inv = PublicInventory {validator: id, native, controller};
    let w = AdmissionWitness {currency, configuration:config, inventories:vec![inv]};
    let expected = proof::execute_admission(&w)?;
    let mut wire = packed::pack(&w)?;
    let mut loaded = packed::unpack(&wire.descriptor, &wire.pools)?;
    assert_eq!(w, loaded);
    assert_eq!(proof::ordered_admission(&loaded, Some(&wire.order))?, expected);
    assert!(packed::unpack(&wire.descriptor, &wire.pools[1..]).is_err());
    wire.order.swap(1, 2);
    assert!(proof::ordered_admission(&loaded, Some(&wire.order)).is_err());
    wire.order.swap(1, 2);
    loaded.inventories[0].native.swap(0, 1);
    assert!(proof::ordered_admission(&loaded, Some(&wire.order)).is_err());
    Ok(())
}
