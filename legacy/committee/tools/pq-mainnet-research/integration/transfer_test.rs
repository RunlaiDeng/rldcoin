use super::*;
use crate::{codec::Amount, model::*};
use ed25519_dalek::{Signer, SigningKey};
use libcrux_ml_dsa::ml_dsa_65::MLDSA65KeyPair;
use serde_json::json;

struct Case {
    state: State,
    currency: Currency,
    predecessor: Id,
    sender_keys: [MLDSA65KeyPair; 3],
    recipient_key: MLDSA65KeyPair,
    recipient: Owner,
    service: Owner,
    input: Id,
    cover: Id,
    mint: MintRecord,
}
fn key(seed: u8) -> MLDSA65KeyPair {
    // Public deterministic fixture; never usable on a live network.
    portable::generate_key_pair([seed; 32])
}
fn owner(currency: Id, threshold: u16, keys: &[&MLDSA65KeyPair]) -> Owner {
    let mut keys = keys.iter().map(|k| key_id(currency, k.verification_key.as_ref())).collect::<Vec<_>>();
    keys.sort_unstable();
    Owner { threshold, keys }
}
fn case() -> Case {
    let domain = marker("domain");
    let identity = Id(SigningKey::from_bytes(&[1;32]).verifying_key().to_bytes());
    let succession = Id::digest(b"RLD-HANDOFF-1");
    let currency = Currency {
        bootstrap: domain, roots: crate::ROOTS, slots: crate::SLOTS, reward: Amount(crate::REWARD),
        atoms: Amount(crate::ATOMS), cap: Amount(crate::CAP),
        proof: ProofProfile {
            native_image: marker("native-sentinel"), controller_image: marker("controller-sentinel"),
            control_root: marker("control-sentinel"), verifier_parameters: marker("parameters-sentinel"),
            backend: "risc0-zkvm-3.0.6-succinct".into(),
        },
        limits: Limits::default(), succession, work_profile: crate::work::profile_id(),
        encoding: crate::ENCODING.into(), bootstrap_validators: vec![identity], network: "research".into(),
    };
    let c = currency.id();
    let sender_keys = [key(11), key(12), key(13)];
    let recipient_key = key(14);
    let service_key = key(15);
    let sender = owner(c, 2, &sender_keys.iter().collect::<Vec<_>>());
    let recipient = owner(c, 1, &[&recipient_key]);
    let service = owner(c, 1, &[&service_key]);
    let fee_policy = FeePolicy {
        service_owner: service.clone(), archive_owner: service.clone(), archive_custodians: service.clone(),
        minimum_service: Amount(1), minimum_work_author: Amount(1), minimum_archive: Amount(1),
    };
    let cfg = Configuration {
        currency: c, domain, epoch: 0, first_sequence: 1, pool_epoch: 0,
        validators: vec![Validator {identity, native_root: marker("native-inventory"), controller_root: marker("controller-inventory")}],
        initial_anchor: marker("genesis"), succession,
        signature_profile: Id::digest(b"RLD-ED25519-HEIGHT-POOL-PBFT-SUMMARY-2"),
        custody_profile: marker("custody"), limits: Limits::default(), fee_policy: fee_policy.clone(),
    };
    let cover = Cover {
        families: vec![FamilyRule {
            family: domain, anchor: cfg.initial_anchor, succession: vec![cfg.succession],
            signatures: vec![cfg.signature_profile], custody: cfg.custody_profile,
        }],
        proof_suites: vec![currency.proof.native_image],
        custody_rules: vec![cfg.custody_profile], incident_rule: marker("incident"),
    };
    let mint = MintRecord { event: marker("synthetic-mint"), grant: marker("synthetic-grant"), root: 0, slot: 0, owner: service.clone() };
    let input = marker("synthetic-input");
    let output = Output { id: input, owner: sender, home: domain, components: components(cover.id(c), 100) };
    let state: State = serde_json::from_value(json!({
        "currency": c, "domain": domain, "sequence": 0, "configuration": cfg,
        "outputs": [output], "grants": [], "segments": [], "controllers": [], "births": [],
        "coupon_uses": [], "families": [], "decisions": [], "redemptions": [], "services": [],
        "covers": [cover], "mints": [mint], "applied": [], "incidents": [], "pool_next": 0,
        "minted": Amount(100), "retired": Amount(0), "used_funding": [], "resolutions": [], "fee_policies": [fee_policy]
    })).expect("synthetic state uses the original deserializer");
    state.invariants().unwrap();
    let cover = cover.id(c);
    Case { state, currency, predecessor: marker("trusted-previous-checkpoint"), sender_keys, recipient_key, recipient, service, input, cover, mint }
}
fn components(cover: Id, n: u128) -> Vec<Component> {
    vec![Component { cover, amount: Amount(n) }]
}
impl Case {
    fn operation(&self, source: Id, destination: &Owner, amount: u128, step: u8) -> Operation {
        let payout = Allocation {owner: self.service.clone(), components: components(self.cover, 1)};
        let reserve = Service {
            id: Id::digest(&[b'r', step]), owner: self.service.clone(), beneficiary: self.state.domain, family: Id::ZERO,
            balance: payout.components.clone(), capacity: 1, reserved: 1, renewal_payer: self.service.clone(),
            custodians: self.service.clone(), horizon: 10, fee_policy: self.state.configuration.fee_policy.id(self.state.currency),
        };
        Operation {
            currency: self.state.currency, home: self.state.domain, nonce: Id::digest(&[b't', step]), covers: vec![],
            command: Command::LocalTransfer {
                inputs: vec![source], outputs: vec![Allocation {owner: destination.clone(), components: components(self.cover, amount)}],
                fees: vec![
                    Fee {kind: 0, payout: payout.clone(), mint: None, reserve: None},
                    Fee {kind: 1, payout: payout.clone(), mint: Some(MintEvidence {record: self.mint.clone(), certified: None, inclusion: None}), reserve: None},
                    Fee {kind: 2, payout, mint: None, reserve: Some(reserve)},
                ],
                lifts: vec![],
            },
            authorizations: vec![],
        }
    }
    fn signed_first(&self) -> Operation {
        let mut op = self.operation(self.input, &self.recipient, 97, 1);
        let owner = self.state.outputs.get(self.input).unwrap().unwrap().owner;
        sign(&self.state, self.predecessor, &mut op, &owner, &[&self.sender_keys[0], &self.sender_keys[1]]);
        op
    }
    fn execute(&self, op: Operation) -> Result<(State, Checkpoint)> {
        self.state.execute_batch(&self.currency, self.predecessor, &Batch {operations: vec![op]})
    }
}
fn sign(state: &State, predecessor: Id, op: &mut Operation, owner: &Owner, keys: &[&MLDSA65KeyPair]) {
    sign_with_root(state, state.root().unwrap(), predecessor, op, owner, keys);
}
fn sign_with_root(state: &State, prestate: Id, predecessor: Id, op: &mut Operation, owner: &Owner, keys: &[&MLDSA65KeyPair]) {
    let msg = signing_bytes(state, prestate, predecessor, state.sequence.checked_add(1).unwrap(), op, owner);
    let mut signatures = keys.iter().map(|key| {
        let p = key.verification_key.as_ref();
        let sig = portable::sign(&key.signing_key, &msg, CONTEXT, [29;32]).unwrap();
        let mut wire = VERSION_SUITE.to_vec();
        wire.extend_from_slice(p);
        wire.extend_from_slice(sig.as_ref());
        Signature {key: key_id(op.currency, p), bytes: Blob(wire)}
    }).collect::<Vec<_>>();
    signatures.sort_unstable_by_key(|s| s.key);
    op.authorizations = vec![Authorization {owner: owner.clone(), signatures}];
}
fn fail(r: Result<(State, Checkpoint)>, reason: &str) {
    let e = r.expect_err("fixture must reject");
    assert!(format!("{e:#}").contains(reason), "{e:#}");
}

#[test]
fn native_execution_applies_payment_then_spends_the_exact_received_output() {
    let c = case();
    let op = c.signed_first();
    let out = hash("RLD-OUTPUT-ID", op.currency, &(op.id(), 0u32));
    let (s1, h) = c.execute(op).unwrap();
    assert!(s1.outputs.get(c.input).unwrap().is_none());
    let received = s1.outputs.get(out).unwrap().unwrap();
    assert_eq!((&received.owner, &received.components), (&c.recipient, &components(c.cover,97)));
    assert_eq!(h.profile, FIXTURE_RELATION);
    assert_eq!(h.new_root, s1.root().unwrap());
    let destination = c.state.outputs.get(c.input).unwrap().unwrap().owner;
    let mut second = c.operation(out, &destination, 94, 2);
    sign(&s1, h.id(), &mut second, &c.recipient, &[&c.recipient_key]);
    let return_id = hash("RLD-OUTPUT-ID", second.currency, &(second.id(),0u32));
    let (s2, h2) = s1.execute_batch(&c.currency, h.id(), &Batch {operations:vec![second.clone()]}).unwrap();
    assert!(s2.outputs.get(out).unwrap().is_none());
    assert_eq!(s2.outputs.get(return_id).unwrap().unwrap().components, components(c.cover,94));
    assert_eq!(h2.old_root, h.new_root);
    assert_eq!(s2.minted, c.state.minted);
    assert_eq!(s2.retired, c.state.retired);
    if let Ok(directory) = std::env::var("RLD_PQ_FIXTURE_OUTPUT") {
        let d = std::path::PathBuf::from(directory);
        let request = codec::encode(&FixtureRequest {
            currency: c.currency, state: s1, predecessor: h.id(),
            batch: Batch {operations: vec![second]},
        });
        let expected = execute_fixture(&request).unwrap();
        let report: FixtureJournal = codec::decode(&expected,4096).unwrap();
        assert_eq!(report.old_root,h.new_root);
        assert_eq!(report.new_root,h2.new_root);
        std::fs::write(d.join("respend.cbor"), request).unwrap();
        std::fs::write(d.join("expected-respend-journal.cbor"), expected).unwrap();
    }
}
#[test]
fn canonical_fixture_wire_uses_same_guest_entry_function() {
    let c = case();
    let op = c.signed_first();
    let (_, h) = c.execute(op.clone()).unwrap();
    let req = FixtureRequest {currency:c.currency, state:c.state, predecessor:c.predecessor,batch:Batch{operations:vec![op]}};
    let mut bytes = codec::encode(&req);
    let journal = execute_fixture(&bytes).unwrap();
    let report: FixtureJournal = codec::decode(&journal, 4096).unwrap();
    assert_eq!(report.relation, FIXTURE_RELATION);
    assert_eq!(report.new_root, h.new_root);
    assert_eq!(report.old_root, h.old_root);
    if let Ok(directory) = std::env::var("RLD_PQ_FIXTURE_OUTPUT") {
        let d = std::path::PathBuf::from(directory);
        std::fs::write(d.join("request.cbor"), &bytes).unwrap();
        std::fs::write(d.join("expected-journal.cbor"), journal).unwrap();
        let signer = &req.batch.operations[0].authorizations[0].signatures[0].bytes.0;
        let mut bad_cases = Vec::new();
        for (name, mutate) in [
            ("wrong-suite", 0u8), ("bad-signature", 1), ("threshold", 2), ("wrong-predecessor", 3),
        ] {
            let mut bad: FixtureRequest = codec::decode(&bytes, MAX_FIXTURE_BYTES).unwrap();
            let row = &mut bad.batch.operations[0].authorizations[0].signatures;
            match mutate {
                0 => row[0].bytes.0[1] = 2,
                1 => row[0].bytes.0[signer.len()-1] ^= 1,
                2 => { row.pop(); },
                _ => bad.predecessor = marker("other-predecessor"),
            }
            bad_cases.push((name,codec::encode(&bad)));
        }
        for (name, invalid) in bad_cases {
            assert!(execute_fixture(&invalid).is_err());
            std::fs::write(d.join(format!("{name}.cbor")),invalid).unwrap();
        }
        std::fs::write(d.join("expected-reject.bin"),b"RLD-LOCAL-MLDSA65-FIXTURE-1-REJECTED").unwrap();
    }
    bytes.push(0);
    assert!(execute_fixture(&bytes).is_err());
    assert!(execute_fixture(&vec![0;MAX_FIXTURE_BYTES+1]).is_err());
}
#[test]
fn threshold_duplicate_wrong_purpose_and_legacy_owner_fail_closed() {
    let c = case();
    let mut short = c.signed_first();
    short.authorizations[0].signatures.pop();
    fail(c.execute(short), "threshold");
    let mut duplicate = c.signed_first();
    duplicate.authorizations[0].signatures[1] = duplicate.authorizations[0].signatures[0].clone();
    fail(c.execute(duplicate), "duplicate");
    let mut legacy = c.signed_first();
    let ed = SigningKey::from_bytes(&[42;32]);
    let signature = ed.sign(&legacy.signing_bytes());
    legacy.authorizations[0].signatures[0].bytes = Blob(signature.to_bytes().to_vec());
    fail(c.execute(legacy), "no legacy fallback");
    let mut wrong = c.signed_first();
    wrong.authorizations[0].signatures[0].bytes.0[1] = 2;
    fail(c.execute(wrong), "no legacy fallback");
    let mut key_commit = c.signed_first();
    key_commit.authorizations[0].signatures[0].bytes.0[2] ^= 1;
    fail(c.execute(key_commit), "key commitment");
}
#[test]
fn wrong_domain_wrong_prestate_wrong_operation_and_replays_reject() {
    let c = case();
    let original = c.signed_first();
    let mut wrong_domain = original.clone();
    wrong_domain.home = marker("wrong-domain");
    fail(c.execute(wrong_domain), "identity");
    let mut wrong_payload = original.clone();
    wrong_payload.nonce = marker("payload-edited");
    fail(c.execute(wrong_payload), "authorization invalid");
    fail(c.state.execute_batch(&c.currency,marker("other-predecessor"),&Batch {operations: vec![original.clone()]}), "authorization invalid");
    let mut other_state = c.state.clone();
    other_state.sequence += 1;
    fail(other_state.execute_batch(&c.currency,c.predecessor,&Batch {operations: vec![original.clone()]}), "authorization invalid");
    // Independently sign with the wrong domain context while leaving the actual
    // transport fields correct so this case reaches ML-DSA verification.
    let mut wrong_signature = original.clone();
    let mut signer_view=c.state.clone();
    signer_view.domain=marker("wrong-domain");
    let owner=original.authorizations[0].owner.clone();
    sign_with_root(&signer_view,c.state.root().unwrap(),c.predecessor,&mut wrong_signature,&owner,&[&c.sender_keys[0],&c.sender_keys[1]]);
    fail(c.execute(wrong_signature),"authorization invalid");
    let (next,h)=c.execute(original.clone()).unwrap();
    fail(next.execute_batch(&c.currency,h.id(),&Batch {operations: vec![original.clone()]}), "already applied");
    let mut spend_again = original;
    spend_again.nonce = marker("new-nonce-old-input");
    sign(&next,h.id(),&mut spend_again,&owner,&[&c.sender_keys[0],&c.sender_keys[1]]);
    fail(next.execute_batch(&c.currency,h.id(),&Batch {operations: vec![spend_again]}), "missing/spent");
}
#[test]
fn original_conservation_and_archival_fee_requirements_are_not_bypassed() {
    let c = case();
    let owner = c.state.outputs.get(c.input).unwrap().unwrap().owner;
    let mut inflation = c.operation(c.input, &c.recipient, 98, 1);
    sign(&c.state,c.predecessor,&mut inflation,&owner,&[&c.sender_keys[0],&c.sender_keys[1]]);
    fail(c.execute(inflation), "conservation");
    let mut missing_archive = c.operation(c.input, &c.recipient, 98, 1);
    if let Command::LocalTransfer{fees,..} = &mut missing_archive.command { fees.pop(); }
    sign(&c.state,c.predecessor,&mut missing_archive,&owner,&[&c.sender_keys[0],&c.sender_keys[1]]);
    fail(c.execute(missing_archive), "positive service/work-author/archive fees");
}
#[test]
fn dedicated_research_profile_and_budget_are_enforced() {
    let c = case();
    let op = c.signed_first();
    let mut other = c.currency.clone();
    other.network = "monetary".into();
    let mut other_state = c.state.clone();
    other_state.currency = other.id();
    fail(other_state.execute_batch(&other,c.predecessor,&Batch {operations: vec![op.clone()]}), "dedicated no-value");
    fail(c.state.execute_batch(&c.currency,c.predecessor,&Batch {operations: vec![op.clone(),op.clone()]}), "one research transfer");
    let mut oversized = op.clone();
    oversized.authorizations[0].signatures = vec![op.authorizations[0].signatures[0].clone(); MAX_TOTAL_SIGS+1];
    fail(c.execute(oversized), "research transfer size");
}

// Multiplicity fixtures exercise the real LocalTransfer state path, not a mock verifier.
fn set_input_ids(op: &mut Operation, mut ids: Vec<Id>) {
    ids.sort_unstable();
    let Command::LocalTransfer { inputs, .. } = &mut op.command else {
        panic!("only transfer fixtures");
    };
    *inputs = ids;
}
fn add_input(c: &mut Case, id: Id, owner: &Owner, amount: u128) {
    c.state.outputs.insert(Output {
        id, owner: owner.clone(), home: c.state.domain, components: components(c.cover, amount),
    }).unwrap();
    c.state.minted = c.state.minted.try_add(Amount(amount)).unwrap();
}
fn emit_multiplicity(c: &Case, name: &str, op: Operation, accept: bool) {
    let req = codec::encode(&FixtureRequest {
        currency: c.currency.clone(), state: c.state.clone(), predecessor: c.predecessor,
        batch: Batch { operations: vec![op] },
    });
    let result = execute_fixture(&req);
    assert_eq!(result.is_ok(), accept, "{name}: {result:?}");
    if let Ok(dir) = std::env::var("RLD_PQ_MULTIPLICITY_OUTPUT") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::write(dir.join(format!("{name}.cbor")), req).unwrap();
        if let Ok(journal) = result {
            std::fs::write(dir.join(format!("{name}.journal")), journal).unwrap();
        }
    }
}
#[test]
fn multiplicity_four_inputs_one_two_of_three_policy_and_duplicate_input() {
    let mut c = case();
    let payer = c.state.outputs.get(c.input).unwrap().unwrap().owner;
    let mut ids = vec![c.input];
    for tag in ["same-owner-extra-1", "same-owner-extra-2", "same-owner-extra-3"] {
        let id = marker(tag);
        add_input(&mut c,id,&payer,100);
        ids.push(id);
    }
    let mut op = c.operation(c.input,&c.recipient,397,31);
    set_input_ids(&mut op,ids.clone());
    sign(&c.state,c.predecessor,&mut op,&payer,&[&c.sender_keys[0],&c.sender_keys[1]]);
    let out_id = hash("RLD-OUTPUT-ID", op.currency, &(op.id(), 0u32));
    let (after,_) = c.execute(op.clone()).unwrap();
    for old in &ids {
        assert!(after.outputs.get(*old).unwrap().is_none());
    }
    assert_eq!(after.outputs.get(out_id).unwrap().unwrap().components,components(c.cover,397));
    assert_eq!(after.minted, c.state.minted);
    let mut duplicate = op.clone();
    set_input_ids(&mut duplicate,vec![ids[0],ids[0],ids[1],ids[2]]);
    sign(&c.state,c.predecessor,&mut duplicate,&payer,&[&c.sender_keys[0],&c.sender_keys[1]]);
    fail(c.execute(duplicate.clone()),"research transfer size, identity or order");
    emit_multiplicity(&c,"four-input-same-owner",op,true);
    emit_multiplicity(&c,"duplicate-input",duplicate,false);
}
#[test]
fn multiplicity_mixed_owners_cannot_reuse_authorizations() {
    let mut c = case();
    let payer = owner(c.state.currency,1,&[&c.sender_keys[0]]);
    let second_owner = c.recipient.clone();
    let mut first = c.state.outputs.remove(c.input).unwrap().unwrap();
    first.owner=payer.clone();
    c.state.outputs.insert(first).unwrap();
    let second = marker("different-owner-extra");
    add_input(&mut c,second,&second_owner,100);
    let mut op=c.operation(c.input,&c.service,197,32);
    set_input_ids(&mut op,vec![c.input,second]);
    sign(&c.state,c.predecessor,&mut op,&payer,&[&c.sender_keys[0]]);
    let payer_rows=std::mem::take(&mut op.authorizations);
    sign(&c.state,c.predecessor,&mut op,&second_owner,&[&c.recipient_key]);
    op.authorizations.extend(payer_rows);
    let currency=op.currency;
    op.authorizations.sort_by_key(|row|row.owner.id(currency));
    assert_eq!(op.authorizations.len(),2);
    assert_ne!(payer, second_owner);
    let mut missing=op.clone();
    missing.authorizations.retain(|row|row.owner==payer);
    fail(c.execute(missing.clone()),"unexpected owner rows");
    let mut copied=op.clone();
    let other=copied.authorizations.iter().find(|row|row.owner==payer).unwrap().signatures[0].clone();
    copied.authorizations.iter_mut().find(|row|row.owner==second_owner).unwrap().signatures[0]=other;
    fail(c.execute(copied.clone()),"PQ owner key commitment");
    let mut different_op=op.clone();
    different_op.nonce=marker("same-inputs-altered-operation");
    fail(c.execute(different_op.clone()),"authorization invalid");
    emit_multiplicity(&c,"mixed-owners",op,true);
    emit_multiplicity(&c,"missing-owner",missing,false);
    emit_multiplicity(&c,"copied-owner-signature",copied,false);
    emit_multiplicity(&c,"different-operation",different_op,false);
}

