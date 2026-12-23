//! Pure B09 descriptor/cover prerequisite. No signing, receipt verification,
//! node initialization, proof execution, transactions, or real funds.
use rld_protocol::{codec::{Amount, Id}, model::{Configuration, Cover, Currency, FamilyRule, FeePolicy, Limits, Owner, ProofProfile, Validator}};
use std::collections::BTreeSet;

fn id(label: &str) -> Id { Id::digest(label.as_bytes()) }
// RFC 8032 test vector 1 public verification key only.
fn public_key() -> Id { Id::parse("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap() }

fn descriptor() -> Currency {
    let binding: serde_json::Value = serde_json::from_str(include_str!("../../../spec/EXECUTABLE_PROFILE.json")).unwrap();
    let proof: ProofProfile = serde_json::from_value(binding["proof_profile"].clone()).unwrap();
    Currency {
        bootstrap: id("B09 fixture not a genesis"),
        roots: rld_protocol::ROOTS, slots: rld_protocol::SLOTS,
        reward: Amount(rld_protocol::REWARD), atoms: Amount(rld_protocol::ATOMS), cap: Amount(rld_protocol::CAP),
        proof, limits: Limits::default(), succession: id("RLD-HANDOFF-1"),
        work_profile: rld_protocol::work::profile_id(), encoding: rld_protocol::ENCODING.to_owned(),
        bootstrap_validators: vec![public_key()], network: "research".to_owned(),
    }
}
fn config(currency: Id) -> Configuration {
    let owner = Owner { threshold: 1, keys: vec![public_key()] };
    Configuration {
        currency, domain: id("B09 synthetic domain"), epoch: 1, first_sequence: 1, pool_epoch: 1,
        validators: vec![Validator { identity: public_key(), native_root: id("B09 synthetic native root"), controller_root: id("B09 synthetic controller root") }],
        initial_anchor: id("B09 synthetic anchor"), succession: id("RLD-HANDOFF-1"),
        signature_profile: id("RLD-ED25519-HEIGHT-POOL-PBFT-SUMMARY-2"),
        custody_profile: id("B09 synthetic custody"), limits: Limits::default(),
        fee_policy: FeePolicy { service_owner: owner.clone(), archive_owner: owner.clone(), archive_custodians: owner, minimum_service: Amount(1), minimum_archive: Amount(1), minimum_work_author: Amount(1) },
    }
}
fn cover_for(c: &Configuration) -> Cover {
    Cover {
        families: vec![FamilyRule { family: c.domain, anchor: c.initial_anchor, succession: vec![c.succession], signatures: vec![c.signature_profile], custody: c.custody_profile }],
        proof_suites: vec![id("B09 synthetic proof suite")], custody_rules: vec![id("B09 synthetic custody rules")], incident_rule: id("B09 synthetic incident rules"),
    }
}

#[test]
fn descriptor_identity_binds_purpose_and_four_proof_fields() {
    let a = descriptor();
    a.validate().unwrap(); // Shape only: not admitted.
    assert_eq!(a.id(), a.clone().id());
    let mut variants = vec![a.clone(); 5];
    variants[0].network = "monetary".into(); // String discrimination only.
    variants[1].proof.native_image = id("B09 other native image");
    variants[2].proof.controller_image = id("B09 other controller image");
    variants[3].proof.control_root = id("B09 other control root");
    variants[4].proof.verifier_parameters = id("B09 other parameters");
    let mut ids = BTreeSet::from([a.id()]);
    for v in variants {
        // A nonzero changed proof ID can have valid syntax. It is not an executable authorization.
        v.validate().unwrap();
        assert!(ids.insert(v.id()), "descriptor identity alias");
    }
    assert_eq!(ids.len(), 6);
    println!("six distinct shape-valid IDs");
}

#[test]
fn descriptor_rejects_invalid_purpose_encoding_backend_and_unbound_fields() {
    let a = descriptor();
    let mut v = vec![a; 7];
    v[0].network = "unrecognized-purpose".into();
    v[1].encoding = "B09 unknown encoding".into();
    v[2].proof.backend = "B09 unknown backend".into();
    v[3].proof.native_image = Id::ZERO;
    v[4].proof.controller_image = Id::ZERO;
    v[5].proof.control_root = Id::ZERO;
    v[6].proof.verifier_parameters = Id::ZERO;
    for (i, item) in v.iter().enumerate() {
        assert_eq!(item.validate().unwrap_err().to_string(), if i == 0 { "network purpose" } else { "unbound proof programs" });
    }
    println!("seven malformed descriptor cases rejected");
}

#[test]
fn unchanged_family_profiles_can_cover_new_epoch_without_proving_handoff() {
    let a = descriptor();
    let old = config(a.id());
    old.validate().unwrap(); // Shape only.
    let cover = cover_for(&old);
    cover.validate().unwrap();
    old.accepts(&cover).unwrap();

    let mut next = old.clone();
    next.epoch += 1; next.pool_epoch += 1; next.first_sequence += 100;
    next.validate().unwrap();
    assert_ne!(next.id(), old.id());
    next.accepts(&cover).unwrap(); // Coverage predicate, NOT authorized succession.

    let mut other = a.clone();
    other.proof.native_image = id("B09 different image");
    assert_ne!(other.id(), a.id());
    assert_ne!(cover.id(a.id()), cover.id(other.id()));
    let mut other_config = old.clone();
    other_config.currency = other.id();
    assert_ne!(other_config.id(), old.id());
    // Cover acceptance has no currency argument; its ID is separately scoped.
    println!("distinct epoch/configuration and cross-currency cover IDs");
}

#[test]
fn old_cover_rejects_mismatched_family_anchor_custody_and_profiles() {
    let old = config(descriptor().id());
    let cover = cover_for(&old);
    let mut v = vec![old; 5];
    v[0].domain = id("B09 other family");
    v[1].initial_anchor = id("B09 other anchor");
    v[2].custody_profile = id("B09 other custody");
    v[3].signature_profile = id("B09 other signature");
    v[4].succession = id("B09 other succession");
    for (i, item) in v.iter().enumerate() {
        assert_eq!(item.accepts(&cover).unwrap_err().to_string(), if i == 0 { "executing family not covered" } else { "authority cover mismatch" });
    }
    println!("five incompatible coverage cases rejected");
}

#[test]
fn advertised_unknown_profiles_are_not_executable_configurations() {
    let old = config(descriptor().id());
    let mut v = old.clone();
    v.signature_profile = id("B09 unknown signature");
    let mut c = cover_for(&old);
    c.families[0].signatures.push(v.signature_profile);
    c.families[0].signatures.sort();
    c.validate().unwrap(); v.accepts(&c).unwrap();
    assert_eq!(v.validate().unwrap_err().to_string(), "unsupported executable consensus/signature profile");

    let mut v = old.clone();
    v.succession = id("B09 unknown succession");
    let mut c = cover_for(&old);
    c.families[0].succession.push(v.succession);
    c.families[0].succession.sort();
    c.validate().unwrap(); v.accepts(&c).unwrap();
    assert_eq!(v.validate().unwrap_err().to_string(), "unsupported executable consensus/signature profile");
    println!("two advertised but unsupported configuration profiles rejected");
}
