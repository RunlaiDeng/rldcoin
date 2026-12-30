    // Alternate synthetic release branch. This deliberately lacks a valid
    // funding history. Even valid signatures cannot turn it into a proof.
    {
        use crate::codec::decode;
        use crate::replay::{ExportSuffix, Transcript};
        let mut prefix: Transcript = decode(&certified.receipt.0, crate::MAX_RECEIPT)?;
        let mut invalid_first = prefix.steps[0].clone();
        invalid_first.header.sequence = 1;
        invalid_first.qc = src.qc(source, 1, invalid_first.header.id())?;
        prefix.steps.insert(0, invalid_first); // a FundService in place of mandatory Mint
        prefix.steps.push(NativeStep {
            batch: batch(&op), header: birth.header.clone(), qc: birth.qc.clone(),
        });
        let mut birth_cert = birth.clone();
        birth_cert.receipt = Blob(encode(&prefix));
        let terminal = Terminal {
            currency, controller: ctl.id, initial, source_checkpoint: birth_id, decision: 1,
            ticket_or_return: ticket.digest(currency), material_root: ctl.material_root,
        };
        let witness = proof::ControllerWitness {
            currency: c.clone(),
            creation: Creation {
                controller: ctl.clone(), source: birth_cert,
                delegation: s.witness("controllers", ctl.id)?,
                coupon_use: s.witness("coupon_uses", ticket.coupon)?,
            },
            terminal: terminal.clone(), material: material.clone(), covers: vec![cover.clone()],
            cancellation_authorization: None,
        };
        let observed = Release {
            creation: witness.creation.clone(), terminal: terminal.clone(),
            receipt: Blob(encode(&witness)), qc: src.qc(ctl.id, 0, terminal.id())?,
            covers: witness.covers.clone(), material: witness.material.clone(),
        };
        let observe = operation(&s, Command::ObserveExport(observed.clone()), 72, None, vec![])?;
        let mut export = released.clone();
        export.sequence = 5;
        let mut s5 = src.certify(synthetic_header(&export, &observe, birth_id)?)?;
        prefix.steps.push(NativeStep {
            batch: batch(&observe), header: s5.header.clone(), qc: s5.qc.clone(),
        });
        s5.receipt = Blob(encode(&prefix));
        let suffix = ExportSuffix {
            backend: replay::BACKEND.into(), nonce: observe.nonce,
            header: s5.header.clone(), qc: s5.qc.clone(),
        };
        let mut payload = observed.clone();
        payload.receipt = Blob(encode(&suffix));
        let (rebuilt, original) = replay::reconstruct(&c, &payload)?;
        assert_eq!(rebuilt, s5);
        assert_eq!(original, observed);
        assert!(verifier.native(&s5).is_err());
        assert!(replay::package_import(&c, &s5).is_err());
        assert!(replay::verify_import(&c, &payload).is_err());
        assert!(verifier.import_release(&payload).is_err());

        let mut wrong = payload.clone();
        let mut forged = suffix.clone();
        forged.nonce = Id::ZERO;
        wrong.receipt = Blob(encode(&forged));
        assert!(replay::reconstruct(&c, &wrong).is_err());
        forged = suffix.clone();
        forged.header.predecessor = Id::ZERO;
        wrong.receipt = Blob(encode(&forged));
        assert!(replay::reconstruct(&c, &wrong).is_err());
        wrong = payload.clone();
        wrong.material.0[0] ^= 1;
        assert!(replay::reconstruct(&c, &wrong).is_err());

        let import = operation(&d, Command::Import(payload.clone()), 73, None, vec![])?;
        let d1 = remote.header.id();
        replay::check_batch(&c, destination, 1, d1, &batch(&import))?;
        assert!(replay::check_batch(&c, destination, 1, Id::ZERO, &batch(&import)).is_err());
        assert!(replay::check_batch(&c, source, 1, d1, &batch(&import)).is_err());
        assert!(replay::check_batch(&c, destination, 0, d1, &batch(&import)).is_err());
        let before = d.root()?;
        assert!(d.execute_batch(&c, d1, &batch(&import)).is_err());
        assert_eq!(d.root()?, before);
        assert_eq!(d.outputs.len(), 0);

        // Test only the private accounting effect. The public path above must
        // never accept the synthetic prefix, even when every QC is genuine.
        let mut credited = d.clone();
        credited.sequence = 2;
        let mut index = 0;
        credited.apply_destination(&import, &payload, false, &mut index)?;
        assert_eq!(index, 2);
        assert_eq!(credited.outputs.len(), 2);
        for (i, expected, value) in [
            (0u32, &ticket.recipient, 86u128), (1, &ticket.destination_fee, 1),
        ] {
            let out = credited.outputs.get(hash("RLD-OUTPUT-ID", currency, &(import.id(), i)))?.unwrap();
            assert_eq!(out.home, destination);
            assert_eq!(out.owner, expected.owner);
            assert_eq!(out.components, expected.components);
            assert_eq!(sum(&out.components)?, Amount(value));
        }
        assert_eq!(credited.minted, Amount(0));
        assert_eq!(credited.decisions.get(ctl.id)?.unwrap().outcome, 1);
        let used = credited.coupon_uses.get(ticket.coupon)?.unwrap();
        assert!(used.closed && used.controller == Some(ctl.id));
        credited.invariants()?;
        let committed = credited.root()?;
        let duplicate = operation(&d, Command::Import(payload.clone()), 74, None, vec![])?;
        credited.apply_destination(&duplicate, &payload, false, &mut index)?;
        assert_eq!(index, 2);
        assert_eq!(credited.root()?, committed);
        assert!(credited.execute_batch(&c, d1, &batch(&duplicate)).is_err());
        assert!(credited.apply_destination(&import, &payload, true, &mut index).is_err());
        assert_eq!(credited.root()?, committed);
        let mut consumed = d.clone();
        consumed.coupon_uses.insert(Delegation {
            coupon: ticket.coupon, controller: Some(Id([75; 32])), closed: true,
        })?;
        assert!(consumed.apply_destination(&import, &payload, false, &mut index).is_err());
        assert_eq!(consumed.outputs.len(), 0);
        wrong = payload.clone();
        wrong.creation.controller.ticket.destination = source;
        assert!(d.clone().apply_destination(&import, &wrong, false, &mut index).is_err());
        wrong = payload.clone();
        wrong.creation.controller.coupon.family = Id::ZERO;
        assert!(d.clone().apply_destination(&import, &wrong, false, &mut index).is_err());
    }
