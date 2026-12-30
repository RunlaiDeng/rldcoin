//! V5 research replay. The roster stores suite-bound commitments, never
//! Ed25519 public keys. Reveal and authenticate a complete key on each use.
use crate::{
    codec::{Blob, Id},
    model::Signature,
};
use anyhow::{Result, ensure};
use libcrux_ml_dsa::ml_dsa_65::{MLDSA65Signature, MLDSA65VerificationKey, portable};
use sha2::{Digest, Sha256};

const CONTEXT: &[u8] = b"RLD-V5-RESEARCH-REPLAY-MLDSA65-CBOR5";
const HEADER: [u8; 2] = [5, 1];
const PUBLIC: usize = 1952;
const SIG: usize = 3309;
pub(crate) const SIZE: usize = HEADER.len() + PUBLIC + SIG;

fn commitment(key: &[u8; PUBLIC]) -> Id {
    let mut h = Sha256::new();
    h.update(b"RLD-RESEARCH-PQ-KEY-ID-V1");
    h.update([HEADER[1]]);
    h.update(key);
    Id(h.finalize().into())
}

pub fn public(seed: &[u8; 32]) -> Id {
    let pair = portable::generate_key_pair(*seed);
    commitment(pair.verification_key.as_ref())
}

pub fn sign(seed: &[u8; 32], message: &[u8], randomness: [u8; 32]) -> Result<Signature> {
    let pair = portable::generate_key_pair(*seed);
    let pk = pair.verification_key.as_ref();
    let signature = portable::sign(&pair.signing_key, message, CONTEXT, randomness)
        .map_err(|_| anyhow::anyhow!("ML-DSA-65 signing failed"))?;
    let mut wire = Vec::with_capacity(SIZE);
    wire.extend_from_slice(&HEADER);
    wire.extend_from_slice(pk);
    wire.extend_from_slice(signature.as_ref());
    let signed = Signature {
        key: commitment(pk),
        bytes: Blob(wire),
    };
    verify_signature(&signed, message)?;
    Ok(signed)
}

/// Admission can only check commitments. No public-key parsing or possession
/// is inferred here. A missing or mismatched opening can never count as a vote.
pub fn validate_public_key(id: Id) -> Result<()> {
    ensure!(id != Id::ZERO, "empty ML-DSA-65 key commitment");
    Ok(())
}

pub fn verify_signature(signature: &Signature, message: &[u8]) -> Result<()> {
    let bytes = &signature.bytes.0;
    ensure!(
        bytes.len() == SIZE && bytes.starts_with(&HEADER),
        "V5 signature format"
    );
    let (pk, sig) = bytes[HEADER.len()..].split_at(PUBLIC);
    let key: &[u8; PUBLIC] = pk.try_into()?;
    validate_public_key(signature.key)?;
    ensure!(
        commitment(key) == signature.key,
        "ML-DSA-65 public key binding"
    );
    portable::verify(
        &MLDSA65VerificationKey::new(*key),
        message,
        CONTEXT,
        &MLDSA65Signature::new(sig.try_into()?),
    )
    .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 signature"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{authorize, verify_signature};
    use crate::model::{Authorization, Owner};

    #[test]
    fn binds_algorithm_key_context_and_exact_message() {
        let msg = b"RLD-V5 test statement";
        let signed = sign(&[42; 32], msg, [8; 32]).unwrap();
        assert_eq!(signed.key, public(&[42; 32]));
        assert_eq!(signed.bytes.0.len(), SIZE);
        verify_signature(&signed, msg).unwrap();
        assert!(verify_signature(&signed, b"changed").is_err());
        for at in [0, 1, 2, PUBLIC + 2, SIZE - 1] {
            let mut bad = signed.clone();
            bad.bytes.0[at] ^= 1;
            assert!(verify_signature(&bad, msg).is_err());
        }
        for len in [0, 64, SIZE - 1, SIZE + 1] {
            let mut bad = signed.clone();
            bad.bytes.0.resize(len, 0);
            assert!(verify_signature(&bad, msg).is_err());
        }
        let mut bad = signed.clone();
        bad.key = public(&[43; 32]);
        assert!(verify_signature(&bad, msg).is_err());
        let other = portable::generate_key_pair([42; 32]);
        let sig = portable::sign(&other.signing_key, msg, b"other", [8; 32]).unwrap();
        bad = signed;
        bad.bytes.0[2 + PUBLIC..].copy_from_slice(sig.as_ref());
        assert!(verify_signature(&bad, msg).is_err());
    }

    #[test]
    fn threshold_requires_distinct_authorized_pq_signatures() {
        let msg = b"payment";
        let mut signatures: Vec<_> = (1..=3)
            .map(|n| sign(&[n; 32], msg, [n + 1; 32]).unwrap())
            .collect();
        signatures.sort_by_key(|s| s.key);
        let owner = Owner {
            threshold: 2,
            keys: signatures.iter().map(|s| s.key).collect(),
        };
        let check = |signatures| {
            authorize(
                &owner,
                &[Authorization {
                    owner: owner.clone(),
                    signatures,
                }],
                msg,
            )
        };
        check(signatures[..2].to_vec()).unwrap();
        assert!(check(signatures[..1].to_vec()).is_err());
        assert!(check(vec![signatures[0].clone(); 2]).is_err());
        signatures.reverse();
        assert!(check(signatures).is_err());
    }
}
