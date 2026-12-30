//! Synthetic record fields exercise codecs only, without claiming valid ledger evidence.
use minicbor::{Decode, Encode};
use rld_protocol::{
    CAP,
    codec::{Amount, Id, decode, encode, hash},
    consensus::{Message, Payload},
    merkle::branch_hash,
    model::{Batch, Checkpoint, Command, Limits},
    proof::NativeInput,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

// The legacy CBOR enum was [tag, [record]]. Build that frame from the unboxed
// record, independently of the enum encoder. JSON uses the variant name.
fn boxed<T, W>(tag: u8, name: &str, wrap: fn(Box<W>) -> T, fields: Value)
where
    T: Encode<()> + for<'a> Decode<'a, ()> + Serialize + PartialEq + std::fmt::Debug,
    W: Encode<()> + DeserializeOwned + Serialize,
{
    let record: W = serde_json::from_value(fields).unwrap();
    let bytes = encode(&(tag, (&record,)));
    let envelope = json!({(name): record});
    let value = wrap(Box::new(record));
    assert_eq!(encode(&value), bytes, "{name}");
    assert_eq!(decode::<T>(&bytes, bytes.len()).unwrap(), value);
    assert_eq!(serde_json::to_value(value).unwrap(), envelope);
}

const ID: Id = Id([7; 32]);

fn header() -> Value {
    json!(["checkpoint", ID, ID, 17, ID, ID, ID, ID, ID, ID])
}

fn policy() -> Value {
    let owner = json!([1, [ID]]);
    json!([owner, owner, owner, "1", "2", "3"])
}

fn config() -> Value {
    let limits = Limits::default();
    let fees = policy();
    json!([ID, ID, 0, 1, 2, [], ID, ID, ID, ID, limits, fees])
}

#[test]
fn consensus_and_redemption_keep_legacy_frames() {
    let vote = json!([ID, ID, ID, 17, 2, 4, ID, ID, [ID, ID, []], [ID, "ab"]]);
    boxed(
        2,
        "ViewChange",
        Message::ViewChange,
        json!([ID, 17, 3, null, vote]),
    );

    let batch = Batch { operations: vec![] };
    let checkpoint: Checkpoint = serde_json::from_value(header()).unwrap();
    let bytes = encode(&(0u8, (&batch, &checkpoint)));
    let envelope = json!({"Native": {"batch": batch, "header": checkpoint}});
    let native = Payload::Native {
        batch,
        header: Box::new(checkpoint),
    };
    assert_eq!(encode(&native), bytes);
    assert_eq!(decode::<Payload>(&bytes, bytes.len()).unwrap(), native);
    assert_eq!(serde_json::to_value(native).unwrap(), envelope);

    let owner = json!([1, [ID]]);
    let membership = json!([[ID, ID], [0, 1, [], [], []]]);
    let witness = json!(["outputs", membership, membership]);
    let terminal = json!([ID, ID, ID, ID, 1, ID, ID]);
    let qc = json!([[]]);
    let auth = json!([owner, []]);
    let cancel = json!([ID, terminal, qc, auth, header(), qc, witness, witness]);
    boxed(2, "Cancel", Payload::Cancel, cancel);

    let ticket = json!({
        "id": ID, "coupon": ID, "source": ID, "destination": ID, "creator": owner,
        "kind": 0, "inputs": [], "range": null, "recipient": [owner, []],
        "destination_fee": [owner, []], "fees": [], "change": [], "lifts": [],
        "cancel_policy": owner, "recovery_policy": owner, "cancel_fee": "1",
        "recovery_fee": "2", "nonce": ID, "cancel_fee_payout": owner, "recovery_fee_payout": owner
    });
    let limits = Limits::default();
    let coupon = json!({
        "family": ID, "index": 0, "source": ID, "destination": ID, "recipient": owner,
        "kind": 0, "max_amount": "3", "max_slots": 4, "roots": [], "covers": [],
        "use_policy": owner, "source_family": [ID, ID, [], [], ID], "fees": ["1", "2", "3", "4", "5"],
        "cancel_policy": owner, "recovery_policy": owner, "proof": [ID, ID, ID, ID, "backend"],
        "limits": limits, "source_fee_policy": policy(), "source_sponsor": ID,
        "destination_fee_policy": policy(), "close_policy": owner
    });
    let controller = json!([ID, ID, ticket, coupon, config(), 0, [], [], ID, limits]);
    let certified = json!([header(), "cd", [[]], config()]);
    let creation = json!([controller, certified, witness, witness]);
    let release = json!([creation, terminal, "ab", [[]], [], "ef"]);
    let rejected = json!([release, certified, witness, witness]);
    boxed(1, "Export", Payload::Export, release);
    boxed(8, "RedeemRejected", Command::RedeemRejected, rejected);
}

#[test]
fn all_native_input_tags_keep_their_original_record_encoding() {
    use NativeInput::*;
    let proof = json!([ID, ID, ID, ID, "backend"]);
    let currency = json!({
        "bootstrap": ID, "roots": 1, "slots": 2, "reward": "3", "atoms": "4", "cap": "5",
        "proof": proof, "limits": Limits::default(), "succession": ID, "work_profile": ID,
        "encoding": "v1", "bootstrap_validators": [], "network": "research", "issuance_start": 1_800_000_000
    });
    let state = json!({
        "currency": ID, "domain": ID, "sequence": 17, "configuration": config(),
        "outputs": [], "grants": [], "segments": [], "controllers": [], "births": [],
        "coupon_uses": [], "families": [], "decisions": [], "redemptions": [], "services": [],
        "covers": [], "mints": [], "applied": [], "incidents": [], "pool_next": 0,
        "minted": "0", "retired": "0", "used_funding": [], "resolutions": [], "fee_policies": [],
        "pace": [0, 0, 0, 1, Id::ZERO]
    });
    let certified = json!([header(), "ab", [[]], config()]);
    let access = json!(["access", ID, 0, [], null]);
    let indexed = json!([currency, certified, state, [], ["applied", ID, 0, []]]);
    let permanent = json!([indexed, [access, access, access, access, access]]);
    let utxo = json!([permanent, access]);
    let mints = json!([[[ID, ID, ID, ID, 0], "ab"], access, access]);
    let definitions = json!([utxo, null, [access, access]]);
    let service = json!([definitions, [access, access, access]]);
    let controllers = json!([service, [access, access]]);

    boxed(
        0,
        "Execution",
        Execution,
        json!([currency, null, null, state, []]),
    );
    boxed(1, "Admission", Admission, json!([currency, config(), []]));
    boxed(2, "IndexedExecution", IndexedExecution, indexed);
    boxed(3, "IndexedPermanent", IndexedPermanent, permanent);
    boxed(4, "IndexedUtxo", IndexedUtxo, utxo.clone());
    boxed(
        5,
        "MintIndex",
        MintIndex,
        json!([currency, ID, null, null, []]),
    );
    boxed(6, "IndexedMint", IndexedMint, json!([utxo, mints]));
    boxed(7, "IndexedDefinitions", IndexedDefinitions, definitions);
    boxed(8, "IndexedService", IndexedService, service);
    boxed(9, "IndexedControllers", IndexedControllers, controllers);
}

#[test]
fn branch_commitment_keeps_flat_left_count_right_count_order() {
    let left = Id([0x11; 32]);
    let right = Id([0x22; 32]);
    let mut prefix = Id::ZERO;
    prefix.0[..2].copy_from_slice(&[0xab, 0xa0]); // First 11 bits of ab ab ...
    let flat = ("outputs", 11u8, prefix, left, 3u64, right, 257u64);
    assert_eq!(
        branch_hash(ID, "outputs", 11, Id([0xab; 32]), (left, 3), (right, 257)),
        hash("RLD-MAP-PREFIX-NODE-1", ID, &flat)
    );
}

#[test]
fn checked_amounts_keep_cap_and_cbor_integer_boundaries() {
    assert_eq!(rld_protocol::REWARD, rld_protocol::ATOMS);
    assert_eq!(CAP, 4_096_000_000 * rld_protocol::ATOMS);
    let full = Amount(CAP);
    let wire = encode(&full);
    assert_eq!(decode::<Amount>(&wire, 16).unwrap(), full);
    assert_eq!(serde_json::to_value(full).unwrap(), CAP.to_string());
    let large = Amount(u64::MAX.into()).try_add(Amount(1)).unwrap();
    assert_eq!(encode(&large), [0xc2, 0x49, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(large.try_sub(Amount(1)).unwrap(), Amount(u64::MAX.into()));
    assert_eq!(Amount(CAP - 1).try_add(Amount(1)).unwrap(), Amount(CAP));
    assert!(Amount(CAP).try_add(Amount(1)).is_err());
    assert!(Amount(0).try_sub(Amount(1)).is_err());
}
