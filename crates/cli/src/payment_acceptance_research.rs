//! Host component acceptance against the real wallet and native state executor.
//! The starting state is a test fixture, not a genesis or certified checkpoint.

use super::*;
use crate::balance_report;
use rld_node::custody::Vault;
use rld_protocol::{
    applied::AppliedIndex, codec::decode, incidents::Incidents, mints::Mints, mutable::Mutable,
    permanent::Permanent, proof::Verifier, table::Table, utxo::Outputs,
};

// Construct only a single-signer, previously unsigned test operation. Exercise
// the production vault and the wallet's group checks without reading stdin.
fn add_signature(op: &mut Operation, owner: Owner, vault: &Vault) -> Result<()> {
    ensure!(op.authorizations.is_empty(), "unsigned fixture required");
    crate::ensure_wallet_authorization_capacity(op, Some(&owner))?;
    let bytes = op.signing_bytes();
    let signature = vault.sign_owner(&owner, &bytes)?;
    let group = Authorization {
        owner,
        signatures: vec![signature],
    };
    crate::check_partial_authorization(&group, &bytes)?;
    op.authorizations.push(group);
    Ok(())
}

struct TemporaryWallets(std::path::PathBuf);
impl TemporaryWallets {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "rld-local-payments-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut options = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut options, 0o700);
        options.create(&dir)?;
        Ok(Self(dir))
    }
}
impl Drop for TemporaryWallets {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn two_payments_through_real_native_entry() -> Result<()> {
    // Generated one-run encrypted keys, explicitly synthetic balances. No signed
    // object leaves this process and no proof, node, mining or broadcast is used.
    let temp = TemporaryWallets::new()?;
    let wallet = |name: &str| -> Result<(Vault, Owner)> {
        let file = temp.0.join(name);
        let head = temp.0.join(format!("{name}.head"));
        let password = b"ephemeral isolated regression";
        let key = Vault::create_wallet(&file, &head, password)?;
        Ok((
            Vault::open(&file, &head, password)?,
            Owner {
                threshold: 1,
                keys: vec![key],
            },
        ))
    };
    let (alice_vault, alice) = wallet("alice")?;
    let (bob_vault, bob) = wallet("bob")?;
    let (_carol_vault, carol) = wallet("carol")?;
    let (currency, s0, sink, cover, mint, minted_input) = synthetic_state(&alice)?;
    let c = s0.currency;
    let d = s0.domain;
    let request =
        |input: Id, recipient: &Owner, amount: u128, prev_owner: &Owner| Request::LocalPayment {
            inputs: vec![input],
            cover,
            recipient: recipient.clone(),
            amount: Amount(amount),
            change: prev_owner.clone(),
            fees: Fees {
                mint_event: mint,
                service: Amount(1),
                work_author: Amount(1),
                archive: Amount(1),
                archive_horizon: 1,
            },
        };
    let n1 = Id([231; 32]);
    let n2 = Id([232; 32]);
    let predecessor = Id([233; 32]);
    let state_before = s0.root()?;
    let mut op1 = build(&s0, n1, request(minted_input, &bob, 60, &alice))?;
    assert!(
        s0.execute_batch(
            &currency,
            predecessor,
            &Batch {
                operations: vec![op1.clone()]
            }
        )
        .unwrap_err()
        .to_string()
        .contains("missing owner authorization")
    );
    add_signature(&mut op1, alice.clone(), &alice_vault)?;
    let first_bytes = encode(&op1);
    let op1_wire: Operation = decode(&first_bytes, rld_protocol::MAX_CAPSULE)?;
    let (s1, h1) = s0.execute_batch(
        &currency,
        predecessor,
        &Batch {
            operations: vec![op1_wire],
        },
    )?;
    assert_eq!(s0.root()?, state_before);
    assert_eq!(h1.old_root, state_before);
    assert_eq!(h1.new_root, s1.root()?);
    assert_eq!(h1.predecessor, predecessor);
    assert_eq!(balance_report(&s1, bob.keys[0])?["spendable_atomic"], "60");
    assert!(s1.outputs.get(minted_input)?.is_none());
    assert_eq!(
        s1.applied.get(op1.id())?.unwrap().digest,
        Id::digest(&first_bytes)
    );
    let first_out = hash("RLD-OUTPUT-ID", c, &(op1.id(), 0u32));
    let out_proof = s1.witness("outputs", first_out)?;
    let expected_first = Output {
        id: first_out,
        owner: bob.clone(),
        home: d,
        components: vec![Component {
            cover,
            amount: Amount(60),
        }],
    };
    assert_eq!(s1.outputs.get(first_out)?, Some(expected_first.clone()));
    Verifier {
        currency: &currency,
    }
    .witness(
        &h1,
        "outputs",
        first_out,
        hash("RLD-OUTPUT", c, &expected_first),
        &out_proof,
    )?;
    assert!(
        Verifier {
            currency: &currency
        }
        .witness(&h1, "outputs", first_out, Id::ZERO, &out_proof)
        .is_err()
    );

    // Reconstruct the first native state from its canonical CBOR, not a kept in-memory snapshot.
    let recovered: State = decode(&encode(&s1), rld_protocol::MAX_CAPSULE)?;
    recovered.invariants()?;
    assert_eq!(recovered.root()?, h1.new_root);
    let mut op2 = build(&recovered, n2, request(first_out, &carol, 20, &bob))?;
    add_signature(&mut op2, bob.clone(), &bob_vault)?;
    let second_bytes = encode(&op2);
    let op2_wire: Operation = decode(&second_bytes, rld_protocol::MAX_CAPSULE)?;
    let (s2, h2) = recovered.execute_batch(
        &currency,
        h1.id(),
        &Batch {
            operations: vec![op2_wire],
        },
    )?;
    assert_eq!(h2.old_root, h1.new_root);
    assert_eq!(h2.predecessor, h1.id());
    assert_eq!(h2.sequence, h1.sequence + 1);
    assert!(s2.outputs.get(first_out)?.is_none());
    assert_eq!(balance_report(&s2, bob.keys[0])?["spendable_atomic"], "37");
    assert_eq!(
        balance_report(&s2, carol.keys[0])?["spendable_atomic"],
        "20"
    );
    assert_eq!(
        balance_report(&s2, alice.keys[0])?["spendable_atomic"],
        (currency.reward.0 - 61).to_string()
    );
    assert_eq!(balance_report(&s2, sink.keys[0])?["spendable_atomic"], "2");
    assert_eq!(s2.minted, s0.minted);
    let reserves = [n1, n2]
        .iter()
        .try_fold(0u128, |total, nonce| -> Result<u128> {
            let id = hash("RLD-ARCHIVE-RESERVE", c, &(d, *nonce));
            Ok(total + sum(&s2.services.get(id)?.context("reserve")?.balance)?.0)
        })?;
    assert_eq!(reserves, 2);
    assert_eq!(
        (currency.reward.0 - 61) + 37 + 20 + 2 + reserves,
        currency.reward.0
    );
    assert_eq!(
        s2.applied.get(op2.id())?.unwrap().digest,
        Id::digest(&second_bytes)
    );
    let second_out = hash("RLD-OUTPUT-ID", c, &(op2.id(), 0u32));
    let witness = s2.witness("outputs", second_out)?;
    let expected_second = Output {
        id: second_out,
        owner: carol.clone(),
        home: d,
        components: vec![Component {
            cover,
            amount: Amount(20),
        }],
    };
    assert_eq!(s2.outputs.get(second_out)?, Some(expected_second.clone()));
    Verifier {
        currency: &currency,
    }
    .witness(
        &h2,
        "outputs",
        second_out,
        hash("RLD-OUTPUT", c, &expected_second),
        &witness,
    )?;

    // Exact operation replay advances the synthetic batch header but changes no funds.
    let (replay, _) = s2.execute_batch(
        &currency,
        h2.id(),
        &Batch {
            operations: vec![op2.clone()],
        },
    )?;
    assert_eq!(replay.collection("outputs")?, s2.collection("outputs")?);
    assert_eq!(replay.collection("services")?, s2.collection("services")?);
    assert_eq!(replay.collection("applied")?, s2.collection("applied")?);
    let mut changed_bytes_same_id = op2.clone();
    changed_bytes_same_id.authorizations.clear();
    assert_eq!(changed_bytes_same_id.id(), op2.id());
    assert!(
        s2.execute_batch(
            &currency,
            h2.id(),
            &Batch {
                operations: vec![changed_bytes_same_id]
            }
        )
        .unwrap_err()
        .to_string()
        .contains("changed bytes for retained operation")
    );
    let mut double = op2;
    double.nonce = Id([234; 32]);
    double.authorizations.clear();
    add_signature(&mut double, bob, &bob_vault)?;
    assert!(
        s2.execute_batch(
            &currency,
            h2.id(),
            &Batch {
                operations: vec![double]
            }
        )
        .unwrap_err()
        .to_string()
        .contains("input missing/spent")
    );
    println!(
        "native host component: two signed pays; canonical CBOR state round-trip and recipient re-spend; exact-cover fee/locked reserve conservation; two bound state witnesses; replay idempotence; changed bytes, unsigned input and double-spend rejected; no admission, PBFT, succinct receipt or monetary network"
    );
    Ok(())
}

fn synthetic_state(alice: &Owner) -> Result<(Currency, State, Owner, Id, Id, Id)> {
    let sink = Owner {
        threshold: 1,
        keys: vec![rld_protocol::pq::public(&[21; 32])],
    };
    let d = Id::digest(b"rld-only-local-native-payment-acceptance");
    let currency = Currency {
        bootstrap: d,
        roots: rld_protocol::ROOTS,
        slots: rld_protocol::SLOTS,
        reward: Amount(rld_protocol::REWARD),
        atoms: Amount(rld_protocol::ATOMS),
        cap: Amount(rld_protocol::CAP),
        proof: rld_node::executable_profile()?,
        limits: Limits::default(),
        succession: Id::digest(b"RLD-HANDOFF-1"),
        work_profile: rld_protocol::work::profile_id(),
        encoding: rld_protocol::ENCODING.to_owned(),
        bootstrap_validators: alice.keys.clone(),
        network: "research".into(),
        issuance_start: 1_800_000_000,
    };
    currency.validate()?;
    let c = currency.id();
    let cfg = Configuration {
        currency: c,
        domain: d,
        epoch: 0,
        first_sequence: 1,
        pool_epoch: 0,
        validators: vec![Validator {
            identity: alice.keys[0],
            native_root: Id([222; 32]),
            controller_root: Id([223; 32]),
        }],
        initial_anchor: Id([224; 32]),
        succession: currency.succession,
        signature_profile: Id::digest(b"RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"),
        custody_profile: Id([225; 32]),
        limits: Limits::default(),
        fee_policy: FeePolicy {
            service_owner: sink.clone(),
            archive_owner: sink.clone(),
            archive_custodians: sink.clone(),
            minimum_service: Amount(1),
            minimum_archive: Amount(1),
            minimum_work_author: Amount(1),
        },
    };
    cfg.validate()?;
    macro_rules! empty {
        ($ty:ident, $name:literal) => {
            $ty::new(c, &format!("{d}/{}", $name))
        };
    }
    let mut s0 = State {
        currency: c,
        domain: d,
        sequence: 1,
        configuration: cfg.clone(),
        outputs: Outputs::new(c, d),
        grants: empty!(Table, "grants"),
        segments: empty!(Table, "segments"),
        controllers: empty!(Permanent, "controllers"),
        births: empty!(Permanent, "births"),
        coupon_uses: empty!(Mutable, "coupon_uses"),
        families: empty!(Permanent, "families"),
        decisions: empty!(Permanent, "decisions"),
        redemptions: empty!(Permanent, "redemptions"),
        services: empty!(Mutable, "services"),
        covers: empty!(Permanent, "covers"),
        mints: Mints::new(c, d),
        applied: empty!(AppliedIndex, "applied"),
        incidents: Incidents::new(c, d),
        pool_next: 0,
        minted: Amount(rld_protocol::REWARD),
        pace: Default::default(),
        retired: Amount(0),
        used_funding: empty!(Permanent, "funding"),
        resolutions: empty!(Permanent, "resolutions"),
        fee_policies: empty!(Permanent, "fee_policies"),
    };
    s0.fee_policies.insert(cfg.fee_policy.clone())?;
    let mut suites = vec![currency.proof.native_image, currency.proof.controller_image];
    suites.sort();
    suites.dedup();
    let definition = Cover {
        families: vec![FamilyRule {
            family: d,
            anchor: cfg.initial_anchor,
            succession: vec![cfg.succession],
            signatures: vec![cfg.signature_profile],
            custody: cfg.custody_profile,
        }],
        proof_suites: suites,
        custody_rules: vec![cfg.custody_profile],
        incident_rule: Id::digest(b"RLD-CONSERVATIVE-FAMILY-INCIDENT-1"),
    };
    definition.validate()?;
    cfg.accepts(&definition)?;
    let cover = definition.id(c);
    s0.covers.insert(definition)?;
    let mint = Id::digest(b"synthetic-retained-mint-event-not-admitted");
    s0.mints.insert(MintRecord {
        event: mint,
        grant: Id([226; 32]),
        root: 0,
        slot: 0,
        owner: alice.clone(),
    })?;
    let minted_input = hash("RLD-OUTPUT-ID", c, &(mint, 0u32));
    s0.outputs.insert(Output {
        id: minted_input,
        owner: alice.clone(),
        home: d,
        components: vec![Component {
            cover,
            amount: currency.reward,
        }],
    })?;
    s0.invariants()?;
    Ok((currency, s0, sink, cover, mint, minted_input))
}

#[path = "payment_restart_research.rs"]
mod payment_restart_research;

#[test]
fn prepaid_archive_settlement_requires_both_policies_and_drains_once() -> Result<()> {
    let temp = TemporaryWallets::new()?;
    let wallet = |name: &str| -> Result<(Vault, Owner)> {
        let path = temp.0.join(name);
        let head = temp.0.join(format!("{name}.head"));
        let password = b"disposable archive settlement fixture";
        let key = Vault::create_wallet(&path, &head, password)?;
        let owner = Owner {
            threshold: 1,
            keys: vec![key],
        };
        Ok((Vault::open(&path, &head, password)?, owner))
    };
    let (payer_wallet, payer) = wallet("payer")?;
    let (custody_wallet, custodian) = wallet("custodian")?;
    assert_ne!(payer, custodian);
    let (currency, mut initial, sink, cover, mint, input) = synthetic_state(&payer)?;
    let c = initial.currency;
    let d = initial.domain;
    // The shared fixture's sink is a public key only. Install two independent
    // wallet policies before any payment creates a reserve in this test.
    initial.configuration.fee_policy.archive_owner = payer.clone();
    initial.configuration.fee_policy.archive_custodians = custodian.clone();
    initial.configuration.validate()?;
    let policy = initial.configuration.fee_policy.clone();
    initial.fee_policies.insert(policy.clone())?;
    initial.invariants()?;
    let execute = |state: &State, previous, op| {
        state.execute_batch(
            &currency,
            previous,
            &Batch {
                operations: vec![op],
            },
        )
    };
    let sign_both = |mut op: Operation| -> Result<Operation> {
        let mut other = op.clone();
        add_signature(&mut op, payer.clone(), &payer_wallet)?;
        add_signature(&mut other, custodian.clone(), &custody_wallet)?;
        crate::ensure_wallet_authorization_capacity(&op, Some(&custodian))?;
        op.authorizations.append(&mut other.authorizations);
        op.authorizations.sort_by_key(|a| a.owner.id(op.currency));
        Ok(op)
    };
    let costs = Fees {
        mint_event: mint,
        service: Amount(1),
        work_author: Amount(1),
        archive: Amount(5),
        archive_horizon: 1,
    };
    let previous = Id([201; 32]);
    let nonce = Id([202; 32]);
    let mut payment = build(
        &initial,
        nonce,
        Request::LocalPayment {
            inputs: vec![input],
            cover,
            recipient: sink.clone(),
            amount: Amount(20),
            change: payer.clone(),
            fees: costs.clone(),
        },
    )?;
    add_signature(&mut payment, payer.clone(), &payer_wallet)?;
    let (locked, header) = execute(&initial, previous, payment)?;
    let service = hash("RLD-ARCHIVE-RESERVE", c, &(d, nonce));
    let reserve = locked.services.get(service)?.context("missing reserve")?;
    assert_eq!(reserve.owner, payer);
    assert_eq!(reserve.custodians, custodian);
    assert_eq!(reserve.family, Id::ZERO);
    assert_eq!(sum(&reserve.balance)?, Amount(5));
    let payout = |n| allocation(custodian.clone(), cover, Amount(n));
    let draft = build(&locked, Id([203; 32]), Request::SettleArchive { service })?;
    assert_eq!(
        draft.command,
        Command::PayService {
            service,
            payouts: vec![payout(5)],
            fees: vec![],
        }
    );
    let signed = sign_both(draft.clone())?;
    for missing in 0..2 {
        let mut partial = signed.clone();
        partial.authorizations.remove(missing);
        assert!(
            execute(&locked, header.id(), partial)
                .unwrap_err()
                .to_string()
                .contains("missing owner authorization")
        );
    }
    // Re-sign each different intent, so a stale signature cannot explain rejection.
    for payouts in [
        vec![payout(0)],
        vec![payout(4)],
        vec![payout(6)],
        vec![payout(2), payout(3)],
        vec![allocation(payer.clone(), cover, Amount(5))],
    ] {
        let mut invalid = draft.clone();
        invalid.command = Command::PayService {
            service,
            payouts,
            fees: vec![],
        };
        assert!(execute(&locked, header.id(), sign_both(invalid)?).is_err());
    }

    let (paid, paid_header) = execute(&locked, header.id(), signed.clone())?;
    let output = hash("RLD-OUTPUT-ID", c, &(signed.id(), 0u32));
    let credit = paid
        .outputs
        .get(output)?
        .context("missing archive payout")?;
    assert_eq!(credit.owner, custodian);
    assert_eq!(credit.components, reserve.balance);
    assert_eq!(paid.outputs.len(), locked.outputs.len() + 1);
    assert_eq!(paid.services.len(), locked.services.len());
    assert!(paid.services.get(service)?.unwrap().balance.is_empty());
    assert_eq!(paid.minted, initial.minted);
    assert_eq!(paid.retired, initial.retired);
    assert_eq!(
        balance_report(&paid, custodian.keys[0])?["spendable_atomic"],
        "5"
    );
    assert_eq!(
        balance_report(&paid, sink.keys[0])?["spendable_atomic"],
        "21"
    );
    assert_eq!(
        balance_report(&paid, payer.keys[0])?["spendable_atomic"],
        (currency.reward.0 - 26).to_string()
    );
    let (replay, _) = execute(&paid, paid_header.id(), signed)?;
    for name in ["outputs", "services", "applied"] {
        assert_eq!(replay.collection(name)?, paid.collection(name)?);
    }
    let mut repeat = draft.clone();
    repeat.nonce = Id([204; 32]);
    assert!(build(&paid, repeat.nonce, Request::SettleArchive { service }).is_err());
    assert!(execute(&paid, paid_header.id(), sign_both(repeat)?).is_err());

    // Start a separate ordinary service from the original synthetic state.
    // Joint signatures cannot remove its fees. Its normal paid path still works.
    let mut funding = build(
        &initial,
        Id([205; 32]),
        Request::FundService {
            inputs: vec![input],
            cover,
            change: payer.clone(),
            owner: payer.clone(),
            beneficiary: d,
            family: Id([206; 32]),
            amount: Amount(5),
            capacity: 1,
            renewal_payer: payer.clone(),
            custodians: custodian.clone(),
            horizon: 1,
            fee_policy: policy.id(c),
        },
    )?;
    let Command::FundService { service, .. } = &funding.command else {
        unreachable!()
    };
    let ordinary = service.id;
    add_signature(&mut funding, payer.clone(), &payer_wallet)?;
    let (funded, funded_header) = execute(&initial, previous, funding)?;
    let mut withdrawal = draft;
    withdrawal.nonce = Id([207; 32]);
    let request = Request::SettleArchive { service: ordinary };
    assert!(build(&funded, withdrawal.nonce, request).is_err());
    withdrawal.command = Command::PayService {
        service: ordinary,
        payouts: vec![payout(5)],
        fees: vec![],
    };
    let free = sign_both(withdrawal.clone())?;
    assert!(execute(&funded, funded_header.id(), free).is_err());
    let charges = Fees {
        archive: Amount(1),
        ..costs
    };
    withdrawal.command = Command::PayService {
        service: ordinary,
        payouts: vec![payout(2)],
        fees: fees(&funded, withdrawal.nonce, cover, &charges, &policy)?,
    };
    add_signature(&mut withdrawal, custodian.clone(), &custody_wallet)?;
    let (normal, _) = execute(&funded, funded_header.id(), withdrawal)?;
    assert!(normal.services.get(ordinary)?.unwrap().balance.is_empty());
    assert_eq!(normal.services.len(), funded.services.len() + 1);
    assert_eq!(
        balance_report(&normal, custodian.keys[0])?["spendable_atomic"],
        "2"
    );
    Ok(())
}
