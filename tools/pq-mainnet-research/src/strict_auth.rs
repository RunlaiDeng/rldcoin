//! Isolated proof-of-interface, not a wallet, node, signing service, or consensus implementation.
use libcrux_ml_dsa::ml_dsa_65::{portable, MLDSA65Signature, MLDSA65VerificationKey};
use minicbor::{Decoder, Encoder};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub type Id = [u8; 32];
pub const PK_BYTES: usize = 1_952;
pub const SIG_BYTES: usize = 3_309;
pub const MAX_COMMITTEE: usize = 127;
pub const MAX_WIRE: usize = 440_000;
const MAX_STATEMENT: usize = 256;
const VERSION: u8 = 1;
const SUITE_ML_DSA_65: u8 = 1;
const CONTEXT: &[u8] = b"RLD-RESEARCH-ONLY-PQ-AUTH-V1";

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    OwnerTransfer = 1,
    NativePrepare = 2,
    NativeCommit = 3,
    NativeViewChange = 4,
    ControllerPrepare = 5,
    ControllerCommit = 6,
    ControllerViewChange = 7,
}
impl Purpose {
    fn ceiling(self) -> usize {
        if self == Self::OwnerTransfer { 16 } else { MAX_COMMITTEE }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Statement {
    pub purpose: Purpose,
    pub currency: Id,
    pub genesis: Id,
    pub domain: Id,
    pub authority: Id,
    pub predecessor: Id,
    pub operation: Id,
    pub epoch: u64,
    pub sequence: u64,
    pub view: u64,
}
impl Statement {
    fn bytes_with_header(&self, version: u8, suite: u8) -> Vec<u8> {
        let mut e = Encoder::new(Vec::new());
        e.array(12).unwrap()
            .u8(version).unwrap().u8(suite).unwrap().u8(self.purpose as u8).unwrap()
            .bytes(&self.currency).unwrap().bytes(&self.genesis).unwrap()
            .bytes(&self.domain).unwrap().bytes(&self.authority).unwrap()
            .bytes(&self.predecessor).unwrap().bytes(&self.operation).unwrap()
            .u64(self.epoch).unwrap().u64(self.sequence).unwrap().u64(self.view).unwrap();
        e.into_writer()
    }
    pub fn signing_bytes(&self) -> Vec<u8> {
        self.bytes_with_header(VERSION, SUITE_ML_DSA_65)
    }
    fn well_formed(&self) -> bool {
        [self.currency, self.genesis, self.domain, self.authority, self.predecessor, self.operation]
            .iter().all(|id| *id != [0; 32])
            && (self.purpose != Purpose::OwnerTransfer || self.view == 0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reject {
    Size,
    Shape,
    Noncanonical,
    WrongStatement,
    WrongPolicy,
    Count,
    DuplicateOrUnsorted,
    UnknownSigner,
    Signature,
}

/// Approved keys are supplied by trusted state, not by the envelope. This is
/// a toy registry: derivation of authority from a chain and custody are unimplemented.
pub struct Policy {
    purpose: Purpose,
    threshold: usize,
    keys: BTreeMap<Id, [u8; PK_BYTES]>,
    id: Id,
}
pub fn key_id(key: &[u8; PK_BYTES]) -> Id {
    let mut h = Sha256::new();
    h.update(b"RLD-RESEARCH-PQ-KEY-ID-V1");
    h.update([SUITE_ML_DSA_65]);
    h.update(key);
    h.finalize().into()
}
impl Policy {
    pub fn new(purpose: Purpose, threshold: usize, keys: &[[u8; PK_BYTES]]) -> Result<Self, Reject> {
        let n = keys.len();
        if n == 0 || n > purpose.ceiling() || threshold == 0 || threshold > n {
            return Err(Reject::WrongPolicy);
        }
        if purpose != Purpose::OwnerTransfer
            && ((n - 1) % 3 != 0 || threshold != 2 * ((n - 1) / 3) + 1)
        {
            return Err(Reject::WrongPolicy);
        }
        let mut approved = BTreeMap::new();
        for key in keys {
            if approved.insert(key_id(key), *key).is_some() {
                return Err(Reject::WrongPolicy);
            }
        }
        let mut e = Encoder::new(Vec::new());
        e.array(5).unwrap().u8(VERSION).unwrap().u8(SUITE_ML_DSA_65).unwrap()
            .u8(purpose as u8).unwrap().u16(threshold as u16).unwrap()
            .array(n as u64).unwrap();
        for id in approved.keys() { e.bytes(id).unwrap(); }
        let mut h = Sha256::new();
        h.update(b"RLD-RESEARCH-PQ-POLICY-ID-V1");
        h.update(e.into_writer());
        Ok(Self { purpose, threshold, keys: approved, id: h.finalize().into() })
    }
    pub fn id(&self) -> Id { self.id }
}

type Vote<'a> = (Id, &'a [u8; SIG_BYTES]);

/// Deterministic CBOR byte envelope, not compatible with production RLD.
pub fn encode(statement: &[u8], votes: &[Vote<'_>]) -> Result<Vec<u8>, Reject> {
    if statement.len() > MAX_STATEMENT || votes.len() > MAX_COMMITTEE {
        return Err(Reject::Size);
    }
    let mut e = Encoder::new(Vec::new());
    e.array(2).unwrap().bytes(statement).unwrap().array(votes.len() as u64).unwrap();
    for (id, signature) in votes {
        e.array(2).unwrap().bytes(id).unwrap().bytes(*signature).unwrap();
    }
    let bytes = e.into_writer();
    if bytes.len() > MAX_WIRE { Err(Reject::Size) } else { Ok(bytes) }
}

/// Returns only the number of valid keys for the expected scope. It never
/// commits, changes state or protects against replay of the very same scope.
pub fn verify(wire: &[u8], expected: &Statement, policy: &Policy) -> Result<usize, Reject> {
    if wire.len() > MAX_WIRE { return Err(Reject::Size); }
    if expected.purpose != policy.purpose || expected.authority != policy.id || !expected.well_formed() {
        return Err(Reject::WrongPolicy);
    }
    let mut d = Decoder::new(wire);
    if d.array().map_err(|_| Reject::Shape)? != Some(2) { return Err(Reject::Shape); }
    let statement = d.bytes().map_err(|_| Reject::Shape)?;
    if statement.len() > MAX_STATEMENT { return Err(Reject::Size); }
    // Compare against full trusted canonical statement. Wire never selects a
    // provider, suite, purpose, epoch or predecessor, and cannot opt out of PQ.
    if statement != expected.signing_bytes() { return Err(Reject::WrongStatement); }
    let n = d.array().map_err(|_| Reject::Shape)?.ok_or(Reject::Shape)?;
    if n < policy.threshold as u64 || n > policy.keys.len() as u64 {
        return Err(Reject::Count);
    }
    let mut votes: Vec<Vote<'_>> = Vec::with_capacity(n as usize);
    for _ in 0..n {
        if d.array().map_err(|_| Reject::Shape)? != Some(2) { return Err(Reject::Shape); }
        let id: Id = d.bytes().map_err(|_| Reject::Shape)?.try_into().map_err(|_| Reject::Shape)?;
        let signature: &[u8; SIG_BYTES] = d.bytes().map_err(|_| Reject::Shape)?
            .try_into().map_err(|_| Reject::Shape)?;
        if votes.last().is_some_and(|(previous, _)| *previous >= id) {
            return Err(Reject::DuplicateOrUnsorted);
        }
        if !policy.keys.contains_key(&id) { return Err(Reject::UnknownSigner); }
        votes.push((id, signature));
    }
    if d.position() != wire.len() || encode(statement, &votes)? != wire {
        return Err(Reject::Noncanonical);
    }
    for (id, sig) in &votes {
        let pk = policy.keys.get(id).ok_or(Reject::UnknownSigner)?;
        portable::verify(
            &MLDSA65VerificationKey::new(*pk), statement, CONTEXT, &MLDSA65Signature::new(**sig)
        ).map_err(|_| Reject::Signature)?;
    }
    Ok(votes.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use libcrux_ml_dsa::ml_dsa_65::MLDSA65KeyPair;

    // Deliberately public deterministic fixture seeds. No wallet or network keys.
    fn fixtures(count: u8) -> Vec<MLDSA65KeyPair> {
        (1..=count).map(|n| portable::generate_key_pair([n; 32])).collect()
    }
    fn policy(purpose: Purpose, t: usize, keys: &[MLDSA65KeyPair]) -> Policy {
        let raw: Vec<_> = keys.iter().map(|k| *k.verification_key.as_ref()).collect();
        Policy::new(purpose, t, &raw).unwrap()
    }
    fn statement(policy: &Policy) -> Statement {
        Statement {
            purpose: policy.purpose, currency: [11; 32], genesis: [12; 32],
            domain: [13; 32], authority: policy.id(), predecessor: [14; 32],
            operation: [15; 32], epoch: 2, sequence: 6,
            view: if policy.purpose == Purpose::OwnerTransfer { 0 } else { 4 },
        }
    }
    fn sign(keys: &[MLDSA65KeyPair], msg: &[u8], context: &[u8]) -> Vec<(Id, [u8; SIG_BYTES])> {
        let mut votes: Vec<_> = keys.iter().map(|k| (
            key_id(k.verification_key.as_ref()),
            *portable::sign(&k.signing_key, msg, context, [7; 32]).unwrap().as_ref(),
        )).collect();
        votes.sort_unstable_by_key(|v| v.0);
        votes
    }
    fn package(msg: &[u8], signed: &[(Id, [u8; SIG_BYTES])]) -> Vec<u8> {
        let borrowed: Vec<_> = signed.iter().map(|(id, sig)| (*id, sig)).collect();
        encode(msg, &borrowed).unwrap()
    }

    #[test]
    fn deterministic_owner_encoding_and_threshold_approval() {
        let k = fixtures(3);
        let p = policy(Purpose::OwnerTransfer, 2, &k);
        let s = statement(&p);
        let raw = s.signing_bytes();
        let votes = sign(&k[..2], &raw, CONTEXT);
        let wire = package(&raw, &votes);
        assert_eq!(verify(&wire, &s, &p), Ok(2));
        assert_eq!(verify(&package(&raw, &votes[..1]), &s, &p), Err(Reject::Count));
        let rev: Vec<_> = k.iter().rev().map(|v| *v.verification_key.as_ref()).collect();
        assert_eq!(Policy::new(Purpose::OwnerTransfer, 2, &rev).unwrap().id(), p.id());
    }

    #[test]
    fn distinct_four_member_native_and_controller_quorum_scopes() {
        let k = fixtures(4);
        for purpose in [Purpose::NativePrepare, Purpose::NativeCommit, Purpose::NativeViewChange,
            Purpose::ControllerPrepare, Purpose::ControllerCommit, Purpose::ControllerViewChange] {
            let p = policy(purpose, 3, &k);
            let s = statement(&p);
            let bytes = s.signing_bytes();
            let votes = sign(&k[..3], &bytes, CONTEXT);
            assert_eq!(verify(&package(&bytes, &votes), &s, &p), Ok(3));
            assert_eq!(verify(&package(&bytes, &votes[..2]), &s, &p), Err(Reject::Count));
        }
        let n = policy(Purpose::NativeCommit, 3, &k);
        let c = policy(Purpose::ControllerCommit, 3, &k);
        let bytes = statement(&n).signing_bytes();
        assert_ne!(n.id(), c.id());
        assert_eq!(verify(&package(&bytes, &sign(&k[..3], &bytes, CONTEXT)), &statement(&c), &c),
            Err(Reject::WrongStatement));
        let raw: Vec<_> = k.iter().map(|k| *k.verification_key.as_ref()).collect();
        assert!(matches!(Policy::new(Purpose::NativeCommit, 2, &raw), Err(Reject::WrongPolicy)));
        assert!(matches!(Policy::new(Purpose::NativeCommit, 2, &raw[..3]), Err(Reject::WrongPolicy)));
    }

    #[test]
    fn rejects_legacy_other_version_scope_and_context() {
        let k = fixtures(1);
        let p = policy(Purpose::OwnerTransfer, 1, &k);
        let s = statement(&p);
        for (version, suite) in [(0, 1), (2, 1), (1, 0), (1, 2)] {
            let bytes = s.bytes_with_header(version, suite);
            assert_eq!(verify(&package(&bytes, &sign(&k, &bytes, CONTEXT)), &s, &p),
                Err(Reject::WrongStatement));
        }
        let bytes = s.signing_bytes();
        let wire = package(&bytes, &sign(&k, &bytes, CONTEXT));
        for changed in [
            Statement { currency: [91; 32], ..s.clone() },
            Statement { genesis: [92; 32], ..s.clone() },
            Statement { domain: [93; 32], ..s.clone() },
            Statement { predecessor: [94; 32], ..s.clone() },
            Statement { operation: [95; 32], ..s.clone() },
            Statement { epoch: 7, ..s.clone() },
            Statement { sequence: 99, ..s.clone() },
        ] {
            assert_eq!(verify(&wire, &changed, &p), Err(Reject::WrongStatement));
        }
        let body = package(&bytes, &sign(&k, &bytes, b"not-the-authorized-context"));
        assert_eq!(verify(&body, &s, &p), Err(Reject::Signature));
    }

    #[test]
    fn rejects_duplicate_unsorted_unknown_tampered_and_classic_length() {
        let k = fixtures(3);
        let p = policy(Purpose::OwnerTransfer, 2, &k[..2]);
        let s = statement(&p);
        let bytes = s.signing_bytes();
        let votes = sign(&k[..2], &bytes, CONTEXT);
        let dup = [votes[0], votes[0]];
        let reverse = [votes[1], votes[0]];
        assert_eq!(verify(&package(&bytes, &dup), &s, &p), Err(Reject::DuplicateOrUnsorted));
        assert_eq!(verify(&package(&bytes, &reverse), &s, &p), Err(Reject::DuplicateOrUnsorted));
        let wrong = sign(&k[1..], &bytes, CONTEXT);
        assert_eq!(verify(&package(&bytes, &wrong), &s, &p), Err(Reject::UnknownSigner));
        let mut tampered = votes.clone();
        tampered[0].1[0] ^= 1;
        assert_eq!(verify(&package(&bytes, &tampered), &s, &p), Err(Reject::Signature));
        let mut e = Encoder::new(Vec::new());
        e.array(2).unwrap().bytes(&bytes).unwrap().array(2).unwrap()
            .array(2).unwrap().bytes(&votes[0].0).unwrap().bytes(&[0; 64]).unwrap()
            .array(2).unwrap().bytes(&votes[1].0).unwrap().bytes(&votes[1].1).unwrap();
        assert_eq!(verify(&e.into_writer(), &s, &p), Err(Reject::Shape));
    }

    #[test]
    fn rejects_noncanonical_indefinite_oversized_and_truncated_wire_before_crypto() {
        let k = fixtures(1);
        let p = policy(Purpose::OwnerTransfer, 1, &k);
        let s = statement(&p);
        let bytes = s.signing_bytes();
        let wire = package(&bytes, &sign(&k, &bytes, CONTEXT));
        let mut nonminimal = vec![0x98, 2];
        nonminimal.extend_from_slice(&wire[1..]);
        let mut trailing = wire.clone();
        trailing.push(0);
        let mut indefinite = wire.clone();
        indefinite[0] = 0x9f;
        assert_eq!(verify(&nonminimal, &s, &p), Err(Reject::Noncanonical));
        assert_eq!(verify(&trailing, &s, &p), Err(Reject::Noncanonical));
        assert_eq!(verify(&indefinite, &s, &p), Err(Reject::Shape));
        assert_eq!(verify(&wire[..wire.len() - 1], &s, &p), Err(Reject::Shape));
        assert_eq!(verify(&vec![0; MAX_WIRE + 1], &s, &p), Err(Reject::Size));
        let mut e = Encoder::new(Vec::new());
        e.array(2).unwrap().bytes(&bytes).unwrap().array(u64::MAX).unwrap();
        assert_eq!(verify(&e.into_writer(), &s, &p), Err(Reject::Count));
    }

    #[test]
    fn emit_public_interop_fixture() {
        // The known seed fixture keys and randomness are public; never export secret keys.
        let k = fixtures(4);
        let p = policy(Purpose::NativeCommit, 3, &k);
        let statement = statement(&p);
        let raw = statement.signing_bytes();
        let wire = package(&raw, &sign(&k[..3], &raw, CONTEXT));
        assert_eq!(verify(&wire, &statement, &p), Ok(3));
        if std::env::var_os("RLD_PQ_EMIT_PUBLIC_FIXTURE").is_some() {
            fn hex(bytes: &[u8]) -> String {
                use std::fmt::Write;
                let mut out = String::with_capacity(2 * bytes.len());
                for b in bytes { write!(out, "{b:02x}").unwrap(); }
                out
            }
            println!("RLD_PUBLIC_FIXTURE statement {}", hex(&raw));
            println!("RLD_PUBLIC_FIXTURE wire {}", hex(&wire));
            for key in &k {
                let pk = key.verification_key.as_ref();
                println!("RLD_PUBLIC_FIXTURE key {} {}", hex(&key_id(pk)), hex(pk));
            }
        }
    }
}
