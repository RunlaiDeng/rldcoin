//! Public V1 address derivation and spend authorization. Full nodes must
//! verify spending signatures even when compiled without any wallet code.
use anyhow::{Result, anyhow, ensure};
use libcrux_ml_dsa::ml_dsa_65::{MLDSA65Signature, MLDSA65VerificationKey, portable};
use sha2::{Digest, Sha256};

pub(crate) const PAY: &[u8] = b"RLD-POW-MLDSA65-PAYMENT-V1";

pub(crate) fn address(public: &MLDSA65VerificationKey) -> String {
    let mut hash = Sha256::new();
    hash.update(b"RLD-POW-MLDSA65-ADDRESS-V1");
    hash.update(public.as_slice());
    hex::encode(hash.finalize())
}

fn decode(text: &str, out: &mut [u8]) -> Result<()> {
    ensure!(
        text.len() == out.len() * 2
            && text
                .bytes()
                .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)),
        "expected canonical hex"
    );
    hex::decode_to_slice(text, out)?;
    Ok(())
}

pub(crate) fn verify_payment(public: &str, sig: &str, msg: &[u8]) -> Result<String> {
    let mut key = MLDSA65VerificationKey::zero();
    let mut signature = MLDSA65Signature::zero();
    decode(public, key.as_mut_slice())?;
    decode(sig, signature.as_mut_slice())?;
    portable::verify(&key, msg, PAY, &signature)
        .map_err(|_| anyhow!("invalid ML-DSA-65 signature"))?;
    Ok(address(&key))
}
