//! Closed list of spending suites. Only the isolated rehearsal permits suite 2.
//! A transaction signature does not, by itself, establish admission at a height.
use anyhow::{Result, anyhow, ensure};
use libcrux_ml_dsa::{
    ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey},
    ml_dsa_87::{self, MLDSA87Signature, MLDSA87VerificationKey},
};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    MlDsa65,
    MlDsa87,
}

impl Suite {
    pub const fn key_size(self) -> usize {
        match self {
            Self::MlDsa65 => MLDSA65VerificationKey::len(),
            Self::MlDsa87 => MLDSA87VerificationKey::len(),
        }
    }

    pub const fn signature_size(self) -> usize {
        match self {
            Self::MlDsa65 => MLDSA65Signature::len(),
            Self::MlDsa87 => MLDSA87Signature::len(),
        }
    }

    pub(crate) fn context(self) -> &'static [u8] {
        match self {
            Self::MlDsa65 => b"RLD-POW-MLDSA65-PAYMENT-V1",
            Self::MlDsa87 => b"RLD-POW-MLDSA87-PAYMENT-V1",
        }
    }

    // V1 keys have no tag. New keys always include the suite byte.
    pub(crate) fn parse(encoded: &str) -> Result<(Self, &str)> {
        if encoded.len() == 2 * Self::MlDsa65.key_size() {
            return Ok((Self::MlDsa65, encoded));
        }
        let key = encoded
            .strip_prefix("02")
            .ok_or_else(|| anyhow!("unknown spending suite"))?;
        ensure!(
            key.len() == 2 * Self::MlDsa87.key_size(),
            "wrong public key length"
        );
        Ok((Self::MlDsa87, key))
    }

    #[cfg(any(feature = "wallet", feature = "storage"))]
    pub(crate) fn encode(self, raw: &[u8]) -> String {
        match self {
            Self::MlDsa65 => hex::encode(raw),
            Self::MlDsa87 => format!("02{}", hex::encode(raw)),
        }
    }

    pub(crate) fn address(self, key: &[u8]) -> String {
        let mut hash = Sha256::new();
        hash.update(match self {
            Self::MlDsa65 => b"RLD-POW-MLDSA65-ADDRESS-V1",
            Self::MlDsa87 => b"RLD-POW-MLDSA87-ADDRESS-V1",
        });
        hash.update(key);
        hex::encode(hash.finalize())
    }
}

fn decode(text: &str, out: &mut [u8]) -> Result<()> {
    ensure!(
        text.len() == out.len() * 2
            && text
                .bytes()
                .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)),
        "expected canonical hex"
    );
    hex::decode_to_slice(text, &mut *out)?;
    Ok(())
}

pub(crate) fn verify_payment(network: &str, public: &str, sig: &str, msg: &[u8]) -> Result<String> {
    let (suite, raw) = Suite::parse(public)?;
    match suite {
        Suite::MlDsa65 => {
            let mut key = MLDSA65VerificationKey::zero();
            let mut signature = MLDSA65Signature::zero();
            decode(raw, key.as_mut_slice())?;
            decode(sig, signature.as_mut_slice())?;
            ml_dsa_65::portable::verify(&key, msg, suite.context(), &signature)
                .map_err(|_| anyhow!("invalid ML-DSA-65 signature"))?;
            Ok(suite.address(key.as_slice()))
        }
        Suite::MlDsa87 => {
            ensure!(
                network == crate::pow::Network::rotation().id(),
                "suite outside rehearsal network"
            );
            let mut key = MLDSA87VerificationKey::zero();
            let mut signature = MLDSA87Signature::zero();
            decode(raw, key.as_mut_slice())?;
            decode(sig, signature.as_mut_slice())?;
            ml_dsa_87::portable::verify(&key, msg, suite.context(), &signature)
                .map_err(|_| anyhow!("invalid ML-DSA-87 signature"))?;
            Ok(suite.address(key.as_slice()))
        }
    }
}
