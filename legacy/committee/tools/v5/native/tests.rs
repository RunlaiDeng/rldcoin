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
    let verifier = Verifier { currency: &currency };
    for seal in [Blob(vec![]), Blob(vec![1; 32]), Blob(vec![2; rld_protocol::MAX_RECEIPT])] {
        for image in [currency.proof.native_image, currency.proof.controller_image] {
            assert!(verifier.receipt(image, b"journal", &seal).is_err());
            assert!(Verifier { currency: &legacy }.receipt(image, b"journal", &seal).is_err());
        }
        let admission = InventoryAdmission { configuration: config.id(), receipt: seal.clone() };
        assert!(verifier.admission(&config, &admission).is_err());
        let claim = index::Claim {
            currency: currency.id(), home: config.domain, events: Id::ZERO, slots: Id::ZERO, count: 0,
        };
        assert!(index::verify(&currency, &index::Certificate { claim, receipt: seal.clone() }).is_err());
        let header = Checkpoint {
            profile: "RLD-NATIVE-RELATION-1".into(), currency: currency.id(), domain: config.domain,
            sequence: 1, predecessor: Id::ZERO, old_root: Id::ZERO, new_root: Id::ZERO,
            batch: Id::ZERO, configuration: config.id(), material_root: Id::ZERO,
        };
        let p = Certified {
            header, configuration: config.clone(), qc: Quorum { votes: vec![] }, receipt: seal,
        };
        assert!(verifier.native(&p).is_err());
    }
    Ok(())
}
