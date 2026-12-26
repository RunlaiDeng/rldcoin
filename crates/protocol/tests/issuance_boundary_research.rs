//! Isolated host research for the exact whitepaper issuance boundary.
//! Starting states are synthetic, not admitted genesis or certified history.
//! Only public fixture keys and detached signatures are used here.

use anyhow::Result;
use rld_protocol::{
    ATOMS, CAP, ENCODING, REWARD, ROOTS, SLOTS,
    applied::AppliedIndex,
    codec::{Amount, Blob, Id, decode, encode},
    incidents::Incidents,
    mints::Mints,
    model::*,
    mutable::Mutable,
    permanent::Permanent,
    state::State,
    table::Table,
    utxo::Outputs,
    work,
};

const PAPER_CAP: u128 = 21_000_000_000_000_000_000_000_000_000_000;
const PAPER_REWARD: u128 = 5_126_953_125_000_000_000_000;
const PAPER_IDENTITIES: u128 = 4_096_000_000;
const INPUT: Id = Id([21; 32]);
const GRANT: Id = Id([22; 32]);
const FRONTIER: Id = Id([23; 32]);
const PREDECESSOR: Id = Id([24; 32]);

fn fixture(exhausted: bool) -> Result<(Currency, State, Id, Owner)> {
    // Public key of this single synthetic fixture; no signing key is included.
    let public = Id::parse("b4740ba4e0f7e0576f11e8149dbbb2529c212213db679831fb5d1b221e84552d")?;
    let owner = Owner {
        threshold: 1,
        keys: vec![public],
    };
    let domain = Id([11; 32]);
    let currency = Currency {
        bootstrap: domain,
        roots: ROOTS,
        slots: SLOTS,
        reward: Amount(REWARD),
        atoms: Amount(ATOMS),
        cap: Amount(CAP),
        proof: ProofProfile {
            native_image: Id([12; 32]),
            controller_image: Id([13; 32]),
            control_root: Id([14; 32]),
            verifier_parameters: Id([15; 32]),
            backend: "risc0-zkvm-3.0.6-succinct".into(),
        },
        limits: Limits::default(),
        succession: Id::digest(b"RLD-HANDOFF-1"),
        work_profile: work::profile_id(),
        encoding: ENCODING.into(),
        bootstrap_validators: vec![public],
        network: "research".into(),
    };
    currency.validate()?;
    let c = currency.id();
    let configuration = Configuration {
        currency: c,
        domain,
        epoch: 0,
        first_sequence: 1,
        pool_epoch: 0,
        validators: vec![Validator {
            identity: public,
            native_root: Id([16; 32]),
            controller_root: Id([17; 32]),
        }],
        initial_anchor: Id([18; 32]),
        succession: currency.succession,
        signature_profile: Id::digest(b"RLD-ED25519-HEIGHT-POOL-PBFT-SUMMARY-2"),
        custody_profile: Id([19; 32]),
        limits: Limits::default(),
        fee_policy: FeePolicy {
            service_owner: owner.clone(),
            archive_owner: owner.clone(),
            archive_custodians: owner.clone(),
            minimum_service: Amount(1),
            minimum_archive: Amount(1),
            minimum_work_author: Amount(1),
        },
    };
    configuration.validate()?;
    macro_rules! empty {
        ($ty:ident,$name:ident) => {
            $ty::new(c, &format!("{domain}/{}", stringify!($name)))
        };
    }
    let mut state = State {
        currency: c,
        domain,
        sequence: 2,
        configuration,
        outputs: Outputs::new(c, domain),
        grants: empty!(Table, grants),
        segments: empty!(Table, segments),
        controllers: empty!(Permanent, controllers),
        births: empty!(Permanent, births),
        coupon_uses: empty!(Mutable, coupon_uses),
        families: empty!(Permanent, families),
        decisions: empty!(Permanent, decisions),
        redemptions: empty!(Permanent, redemptions),
        services: empty!(Mutable, services),
        covers: empty!(Permanent, covers),
        mints: Mints::new(c, domain),
        applied: empty!(AppliedIndex, applied),
        incidents: Incidents::new(c, domain),
        pool_next: 0,
        minted: Amount(if exhausted {
            PAPER_CAP
        } else {
            PAPER_CAP - PAPER_REWARD
        }),
        retired: Amount(PAPER_CAP - PAPER_REWARD),
        used_funding: Permanent::new(c, &format!("{domain}/funding")),
        resolutions: empty!(Permanent, resolutions),
        fee_policies: empty!(Permanent, fee_policies),
    };
    state
        .fee_policies
        .insert(state.configuration.fee_policy.clone())?;
    let cfg = &state.configuration;
    let definition = Cover {
        families: vec![FamilyRule {
            family: domain,
            anchor: cfg.initial_anchor,
            succession: vec![cfg.succession],
            signatures: vec![cfg.signature_profile],
            custody: cfg.custody_profile,
        }],
        proof_suites: vec![currency.proof.native_image],
        custody_rules: vec![cfg.custody_profile],
        incident_rule: Id::digest(b"RLD-CONSERVATIVE-FAMILY-INCIDENT-1"),
    };
    definition.validate()?;
    let cover = definition.id(c);
    state.covers.insert(definition)?;
    state.grants.insert(Grant {
        id: GRANT,
        root: ROOTS - 1,
        lo: 0,
        hi: SLOTS,
        home: domain,
        creation: Id([25; 32]),
        cover,
    })?;
    if exhausted {
        state.mints.insert(MintRecord {
            event: Id([26; 32]),
            grant: GRANT,
            root: ROOTS - 1,
            slot: SLOTS - 1,
            owner: owner.clone(),
        })?;
        state.outputs.insert(Output {
            id: INPUT,
            owner: owner.clone(),
            home: domain,
            components: vec![Component {
                cover,
                amount: Amount(PAPER_REWARD),
            }],
        })?;
    } else {
        state.segments.insert(Segment {
            grant: GRANT,
            lo: 0,
            hi: SLOTS,
            cursor: SLOTS - 1,
            mint_anchor: FRONTIER,
        })?;
    }
    state.invariants()?;
    Ok((currency, state, cover, owner))
}

fn signed_retire(s: &State, cover: Id, owner: &Owner, amount: u128) -> Operation {
    let mut op = Operation {
        currency: s.currency,
        home: s.domain,
        nonce: Id([27; 32]),
        command: Command::Retire {
            inputs: vec![INPUT],
            change: vec![],
            retired: vec![Component {
                cover,
                amount: Amount(amount),
            }],
        },
        covers: vec![],
        authorizations: vec![],
    };
    let sig = match amount {
        PAPER_REWARD => {
            "e8f3b78bf9510591e081741673953176a0dcacf251ce34c77127de9894a1001605e60b991c976b66648e161a142a6a6ec29fd7e157d84b8fe9866b442ddcc30c"
        }
        n if n == PAPER_REWARD + 1 => {
            "e071a297a6a549ab81bc77cf5c134f646546ff48b7ed4022630fff482be84a964a4c56f15b6bab1ee0553d32c41cf6084775ee84cccf84bcd2afe8b35e15b60b"
        }
        _ => panic!("undocumented Retire fixture"),
    };
    op.authorizations.push(Authorization {
        owner: owner.clone(),
        signatures: vec![Signature {
            key: owner.keys[0],
            bytes: Blob(hex::decode(sig).expect("public fixture signature encoding")),
        }],
    });
    op
}

fn attempt_mint(s: &State, cover: Id, owner: &Owner, slot: u32) -> Batch {
    Batch {
        operations: vec![Operation {
            currency: s.currency,
            home: s.domain,
            nonce: Id([28; 32]),
            command: Command::Mint(Work {
                grant: GRANT,
                slot,
                home: s.domain,
                anchor: FRONTIER,
                payout: owner.clone(),
                cover,
                nonce: Id([29; 32]),
                signature: Signature {
                    key: Id::ZERO,
                    bytes: Blob(vec![]),
                },
            }),
            covers: vec![],
            authorizations: vec![],
        }],
    }
}

#[test]
fn production_amount_and_descriptor_admit_exact_paper_cap_not_one_atom_more() -> Result<()> {
    let (currency, _, _, _) = fixture(false)?;
    assert_eq!(
        u128::from(ROOTS).checked_mul(u128::from(SLOTS)),
        Some(PAPER_IDENTITIES)
    );
    assert_eq!(REWARD, PAPER_REWARD);
    assert_eq!(ATOMS, 10u128.pow(24));
    assert_eq!(PAPER_IDENTITIES.checked_mul(REWARD), Some(PAPER_CAP));
    assert_eq!(CAP, PAPER_CAP);
    assert_eq!(
        Amount(PAPER_CAP - PAPER_REWARD).add(Amount(PAPER_REWARD))?,
        Amount(PAPER_CAP)
    );
    assert!(Amount(PAPER_CAP).add(Amount(1)).is_err());
    assert!(Amount(u128::MAX).add(Amount(1)).is_err());
    let encoded = encode(&Amount(PAPER_CAP));
    assert_eq!(decode::<Amount>(&encoded, 64)?, Amount(PAPER_CAP));
    assert!(decode::<Amount>(&encode(&Amount(PAPER_CAP + 1)), 64).is_err());
    assert_eq!(
        serde_json::from_str::<Amount>(&format!("\"{PAPER_CAP}\""))?,
        Amount(PAPER_CAP)
    );
    assert!(serde_json::from_str::<Amount>(&format!("\"{}\"", PAPER_CAP + 1)).is_err());
    for n in [
        Currency {
            roots: ROOTS + 1,
            ..currency.clone()
        },
        Currency {
            slots: SLOTS + 1,
            ..currency.clone()
        },
        Currency {
            reward: Amount(REWARD + 1),
            ..currency.clone()
        },
        Currency {
            cap: Amount(CAP + 1),
            ..currency.clone()
        },
    ] {
        assert_eq!(n.validate().unwrap_err().to_string(), "monetary constants");
    }
    Ok(())
}

#[test]
fn production_executor_no_tail_frontier_before_or_after_schedule_end() -> Result<()> {
    for exhausted in [false, true] {
        let (c, s, cover, owner) = fixture(exhausted)?;
        let root = s.root()?;
        for slot in [SLOTS, u32::MAX] {
            let err = s
                .execute_batch(&c, PREDECESSOR, &attempt_mint(&s, cover, &owner, slot))
                .unwrap_err();
            assert_eq!(err.to_string(), "stale Mint frontier");
        }
        let edge = s
            .execute_batch(&c, PREDECESSOR, &attempt_mint(&s, cover, &owner, SLOTS - 1))
            .unwrap_err();
        assert_eq!(
            edge.to_string(),
            if exhausted {
                "stale Mint frontier"
            } else {
                "Mint author/payout binding"
            }
        );
        assert_eq!(s.root()?, root);
    }
    Ok(())
}

#[test]
fn production_retire_at_cap_is_conservative_atomic_and_does_not_reopen_issuance() -> Result<()> {
    let (c, state, cover, owner) = fixture(true)?;
    let original_root = state.root()?;
    let bad = signed_retire(&state, cover, &owner, PAPER_REWARD + 1);
    let mut bad_batch = Batch {
        operations: vec![bad],
    };
    assert_eq!(
        state
            .execute_batch(&c, PREDECESSOR, &bad_batch)
            .unwrap_err()
            .to_string(),
        "cover/amount conservation"
    );
    assert_eq!(state.root()?, original_root);

    let good = signed_retire(&state, cover, &owner, PAPER_REWARD);
    let batch = Batch {
        operations: vec![good.clone()],
    };
    bad_batch.operations.insert(0, good);
    assert!(state.execute_batch(&c, PREDECESSOR, &bad_batch).is_err());
    assert_eq!(state.root()?, original_root);
    assert!(state.outputs.get(INPUT)?.is_some());

    let (post, h) = state.execute_batch(&c, PREDECESSOR, &batch)?;
    assert_eq!(post.minted, Amount(PAPER_CAP));
    assert_eq!(post.retired, Amount(PAPER_CAP));
    assert_eq!(post.outputs.len(), 0);
    assert_eq!(post.segments.len(), 0);
    assert_eq!(post.grants.len(), 1);
    assert_eq!(post.mints.len(), 1);
    assert_eq!(h.old_root, original_root);
    assert_eq!(h.new_root, post.root()?);
    let (again, _) = post.execute_batch(&c, Id([30; 32]), &batch)?;
    assert_eq!((again.minted, again.retired), (post.minted, post.retired));
    assert_eq!(again.outputs.len(), 0);
    for slot in [SLOTS - 1, SLOTS] {
        assert_eq!(
            again
                .execute_batch(&c, PREDECESSOR, &attempt_mint(&again, cover, &owner, slot))
                .unwrap_err()
                .to_string(),
            "stale Mint frontier"
        );
    }
    Ok(())
}

#[test]
fn production_post_issuance_payment_reallocates_existing_value_and_all_fee_atoms() -> Result<()> {
    let (c, mut state, cover, owner) = fixture(true)?;
    // Aggregate pre-existing synthetic value into one output to check the exact
    // integer cap once; this does not exercise the historical Mint sequence.
    state.retired = Amount(0);
    let mut input = state.outputs.remove(INPUT)?.unwrap();
    input.components[0].amount = Amount(PAPER_CAP);
    state.outputs.insert(input)?;
    state.invariants()?;
    let start = state.root()?;
    let one = vec![Component {
        cover,
        amount: Amount(1),
    }];
    let terminal_mint = state.mints.get_slot(ROOTS - 1, SLOTS - 1)?.unwrap();
    let reserve_id = Id([37; 32]);
    let build = |principal: u128, omit_archive: bool| {
        let payout = Allocation {
            owner: owner.clone(),
            components: one.clone(),
        };
        let mut fees = vec![
            Fee {
                kind: 0,
                payout: payout.clone(),
                mint: None,
                reserve: None,
            },
            Fee {
                kind: 1,
                payout: payout.clone(),
                mint: Some(MintEvidence {
                    record: terminal_mint.clone(),
                    certified: None,
                    inclusion: None,
                }),
                reserve: None,
            },
        ];
        if !omit_archive {
            fees.push(Fee {
                kind: 2,
                payout,
                mint: None,
                reserve: Some(Service {
                    id: reserve_id,
                    owner: owner.clone(),
                    beneficiary: state.domain,
                    family: Id::ZERO,
                    balance: one.clone(),
                    capacity: 1,
                    reserved: 1,
                    renewal_payer: owner.clone(),
                    custodians: owner.clone(),
                    horizon: 1,
                    fee_policy: state.configuration.fee_policy.id(state.currency),
                }),
            });
        }
        let mut op = Operation {
            currency: state.currency,
            home: state.domain,
            nonce: Id([38; 32]),
            command: Command::LocalTransfer {
                inputs: vec![INPUT],
                outputs: vec![Allocation {
                    owner: owner.clone(),
                    components: vec![Component {
                        cover,
                        amount: Amount(principal),
                    }],
                }],
                fees,
                lifts: vec![],
            },
            covers: vec![],
            authorizations: vec![],
        };
        let sig = match (PAPER_CAP - principal, omit_archive) {
            (2, false) => {
                "0e7477569755140521f01b8a5814effd429792ec57bc26625cc6aa3e63e78a181be83557896ad47aaf1551c1ad16fd7fcfcbed84721c57430d4a2f8d4e8c090e"
            }
            (2, true) => {
                "bf1f253340274973562e5acca08f5e47cf02fb591dc458e3909f6a155c0a0d6846d5f0e951bb818cc03e56655db1c414640f5c16bf96b0f62621791512173308"
            }
            (3, false) => {
                "b5c3cbcc260cbcf04163dc52390025efd871feae475644bdfa6d45d72a2da5bdc66e0069f0a7402965053d46e8932e0e6d9fe602b2d5f4ad2643351e4929220f"
            }
            _ => panic!("undocumented payment fixture"),
        };
        op.authorizations.push(Authorization {
            owner: owner.clone(),
            signatures: vec![Signature {
                key: owner.keys[0],
                bytes: Blob(hex::decode(sig).expect("public fixture signature encoding")),
            }],
        });
        op
    };
    let batch = |principal, omit_archive| Batch {
        operations: vec![build(principal, omit_archive)],
    };
    assert_eq!(
        state
            .execute_batch(&c, PREDECESSOR, &batch(PAPER_CAP - 2, false))
            .unwrap_err()
            .to_string(),
        "amount overflow"
    );
    assert_eq!(
        state
            .execute_batch(&c, PREDECESSOR, &batch(PAPER_CAP - 2, true))
            .unwrap_err()
            .to_string(),
        "positive service/work-author/archive fees required"
    );
    assert_eq!(state.root()?, start);

    let exact = batch(PAPER_CAP - 3, false);
    let op_id = exact.operations[0].id();
    let wire: Batch = decode(&encode(&exact), rld_protocol::MAX_CAPSULE)?;
    let (post, _) = state.execute_batch(&c, PREDECESSOR, &wire)?;
    let output = |index| {
        post.outputs.get(rld_protocol::codec::hash(
            "RLD-OUTPUT-ID",
            state.currency,
            &(op_id, index),
        ))
    };
    let principal = output(0u32)?.unwrap().components;
    let service_fee = output(1u32)?.unwrap().components;
    let work_fee = output(2u32)?.unwrap().components;
    let archival_fee = post.services.get(reserve_id)?.unwrap().balance;
    assert_eq!(
        principal,
        vec![Component {
            cover,
            amount: Amount(PAPER_CAP - 3)
        }]
    );
    assert_eq!(service_fee, one);
    assert_eq!(work_fee, one);
    assert_eq!(archival_fee, one);
    assert_eq!(post.outputs.len(), 3);
    assert_eq!(post.services.len(), 1);
    assert_eq!(post.mints.len(), 1);
    assert_eq!(post.segments.len(), 0);
    assert!(post.outputs.get(INPUT)?.is_none());
    assert_eq!((post.minted, post.retired), (Amount(PAPER_CAP), Amount(0)));
    Ok(())
}
