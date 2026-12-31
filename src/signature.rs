//! Closed list of spending suites. The network and candidate height set policy.
//! A transaction signature does not, by itself, establish admission at a height.
use anyhow::{Result, anyhow, ensure};
use fips205::{
    slh_dsa_sha2_192s as slh,
    traits::{SerDes, Verifier},
};
use libcrux_ml_dsa::{
    ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey},
    ml_dsa_87::{self, MLDSA87Signature, MLDSA87VerificationKey},
};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    MlDsa65,
    MlDsa87,
    SlhDsaSha2_192s,
}

impl Suite {
    pub const fn key_size(self) -> usize {
        match self {
            Self::MlDsa65 => MLDSA65VerificationKey::len(),
            Self::MlDsa87 => MLDSA87VerificationKey::len(),
            Self::SlhDsaSha2_192s => slh::PK_LEN,
        }
    }

    pub const fn signature_size(self) -> usize {
        match self {
            Self::MlDsa65 => MLDSA65Signature::len(),
            Self::MlDsa87 => MLDSA87Signature::len(),
            Self::SlhDsaSha2_192s => slh::SIG_LEN,
        }
    }

    pub(crate) fn context(self) -> &'static [u8] {
        match self {
            Self::MlDsa65 => b"RLD-POW-MLDSA65-PAYMENT-V1",
            Self::MlDsa87 => b"RLD-POW-MLDSA87-PAYMENT-V1",
            Self::SlhDsaSha2_192s => b"RLD-POW-SLHDSA-SHA2-192S-PAYMENT-V1",
        }
    }

    // V1 keys have no tag. New keys always include the suite byte.
    pub(crate) fn parse(encoded: &str) -> Result<(Self, &str)> {
        if encoded.len() == 2 * Self::MlDsa65.key_size() {
            return Ok((Self::MlDsa65, encoded));
        }
        let (suite, key) = match encoded.split_at_checked(2) {
            Some(("02", key)) => (Self::MlDsa87, key),
            Some(("03", key)) => (Self::SlhDsaSha2_192s, key),
            _ => anyhow::bail!("unknown spending suite"),
        };
        ensure!(key.len() == 2 * suite.key_size(), "wrong public key length");
        Ok((suite, key))
    }

    #[cfg(any(feature = "wallet", feature = "storage"))]
    pub(crate) fn encode(self, raw: &[u8]) -> String {
        match self {
            Self::MlDsa65 => hex::encode(raw),
            Self::MlDsa87 => format!("02{}", hex::encode(raw)),
            Self::SlhDsaSha2_192s => format!("03{}", hex::encode(raw)),
        }
    }

    pub(crate) fn address(self, key: &[u8]) -> String {
        let mut hash = Sha256::new();
        let domain: &[u8] = match self {
            Self::MlDsa65 => b"RLD-POW-MLDSA65-ADDRESS-V1",
            Self::MlDsa87 => b"RLD-POW-MLDSA87-ADDRESS-V1",
            Self::SlhDsaSha2_192s => b"RLD-POW-SLHDSA-SHA2-192S-ADDRESS-V1",
        };
        hash.update(domain);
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
        Suite::SlhDsaSha2_192s => {
            // V2 network IDs depend on the genesis time. Network::admit
            // checks the exact ruleset and activation before consensus use.
            let mut raw_key = [0; slh::PK_LEN];
            let mut signature = [0; slh::SIG_LEN];
            decode(raw, &mut raw_key)?;
            decode(sig, &mut signature)?;
            let key = slh::PublicKey::try_from_bytes(raw_key)
                .map_err(|_| anyhow!("invalid SLH-DSA-SHA2-192s key"))?;
            ensure!(
                key.verify(msg, &signature, suite.context()),
                "invalid SLH-DSA-SHA2-192s signature"
            );
            Ok(suite.address(&raw_key))
        }
    }
}
