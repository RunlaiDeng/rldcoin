//! Local ML-DSA-65 spending keys. This wallet has no consensus role.
use crate::payment::Payment;
use anyhow::{Result, anyhow, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305};
use libcrux_ml_dsa::ml_dsa_65::{
    MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey, portable,
};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0u8; N]);
    OsRng
        .try_fill_bytes(&mut *bytes)
        .map_err(|_| anyhow!("OS randomness unavailable"))?;
    Ok(bytes)
}

fn cipher(password: &[u8], salt: &[u8; 32]) -> Result<XChaCha20Poly1305> {
    ensure!(
        !password.is_empty() && password.len() <= 4096,
        "wallet password length"
    );
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|e| anyhow!("{e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut *key)
        .map_err(|e| anyhow!("{e}"))?;
    Ok(XChaCha20Poly1305::new((&*key).into()))
}

const PAY: &[u8] = b"RLD-POW-MLDSA65-PAYMENT-V1";
// The format fixes Argon2id v19 (64 MiB, 3 iterations, p=1) and XChaCha20-Poly1305.
// Header and tag lengths are fixed. No untrusted KDF settings or legacy import.
const MAGIC: &[u8] = b"RLD-POW-MLDSA65-WALLET-V1";
const HEADER: usize = MAGIC.len() + 32 + 24;
const SIZE: usize = HEADER + 32 + 16;

pub struct Wallet {
    signing: Zeroizing<[u8; MLDSA65SigningKey::len()]>,
    public: MLDSA65VerificationKey,
}

pub(crate) fn address(public: &MLDSA65VerificationKey) -> String {
    let mut hash = Sha256::new();
    hash.update(b"RLD-POW-MLDSA65-ADDRESS-V1");
    hash.update(public.as_slice());
    hex::encode(hash.finalize())
}

impl Wallet {
    fn from_seed(seed: &[u8; 32]) -> Self {
        let mut signing = Zeroizing::new([0u8; MLDSA65SigningKey::len()]);
        let mut public = MLDSA65VerificationKey::zero();
        portable::generate_key_pair_mut(*seed, &mut signing, public.as_ref_mut());
        Self { signing, public }
    }

    pub fn generate() -> Self {
        Self::from_seed(&random::<32>().expect("OS randomness unavailable"))
    }

    pub fn address(&self) -> String {
        address(&self.public)
    }

    fn sign(&self, msg: &[u8]) -> Result<(String, String)> {
        let mut signature = MLDSA65Signature::zero();
        portable::sign_mut(
            &self.signing,
            msg,
            PAY,
            *random::<32>()?,
            signature.as_ref_mut(),
        )
        .map_err(|_| anyhow!("ML-DSA-65 signing failed"))?;
        Ok((
            hex::encode(self.public.as_slice()),
            hex::encode(signature.as_slice()),
        ))
    }

    pub fn pay(
        &self,
        network: &str,
        recipient: &str,
        amount: u128,
        fee: u128,
        nonce: u64,
    ) -> Result<Payment> {
        let mut payment = Payment {
            network: network.to_owned(),
            recipient: recipient.to_owned(),
            sender: self.address(),
            amount,
            fee,
            nonce,
            public_key: String::new(),
            signature: String::new(),
        };
        payment.check_fields(network)?;
        (payment.public_key, payment.signature) = self.sign(&payment.message())?;
        payment.verify(network)?;
        Ok(payment)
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

impl Wallet {
    /// Create a fresh encrypted seed without replacing an existing wallet.
    pub fn create(path: &Path, password: &[u8]) -> Result<Self> {
        let mut seed = random::<32>()?;
        let salt = random::<32>()?;
        let nonce = random::<24>()?;
        let cipher = cipher(password, &salt)?;
        let wallet = Self::from_seed(&seed);
        let mut bytes = Vec::with_capacity(SIZE);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&*salt);
        bytes.extend_from_slice(&*nonce);
        let tag = cipher
            .encrypt_in_place_detached((&*nonce).into(), &bytes, &mut *seed)
            .map_err(|_| anyhow!("wallet encryption failed"))?;
        bytes.extend_from_slice(&*seed);
        bytes.extend_from_slice(&tag);

        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut out = options.open(path)?;
        out.write_all(&bytes)?;
        out.sync_all()?;
        #[cfg(unix)]
        {
            let dir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            File::open(dir)?.sync_all()?;
        }
        Ok(wallet)
    }

    pub fn open(path: &Path, password: &[u8]) -> Result<Self> {
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() == SIZE as u64,
            "invalid wallet size"
        );
        let mut bytes = [0u8; SIZE];
        file.read_exact(&mut bytes)?;
        ensure!(
            bytes.starts_with(MAGIC) && file.read(&mut [0])? == 0,
            "invalid wallet format"
        );
        let (header, payload) = bytes.split_at(HEADER);
        let (salt, nonce) = header[MAGIC.len()..].split_at(32);
        let (encrypted, tag) = payload.split_at(32);
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(encrypted);
        let nonce: &[u8; 24] = nonce.try_into()?;
        let tag: &[u8; 16] = tag.try_into()?;
        cipher(password, salt.try_into()?)?
            .decrypt_in_place_detached(nonce.into(), header, &mut *seed, tag.into())
            .map_err(|_| anyhow!("wallet authentication failed"))?;
        Ok(Self::from_seed(&seed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn encrypted_wallet_reopens_authenticates_and_never_overwrites() -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("rld-pow-test-{}", hex::encode(*random::<16>()?)));
        let password = b"for testing only";
        assert!(Wallet::create(&path, b"").is_err());
        assert!(!path.exists());
        let original = Wallet::create(&path, password)?;
        let bytes = fs::read(&path)?;
        assert_eq!(bytes.len(), SIZE);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o077, 0);
        }
        let reopened = Wallet::open(&path, password)?;
        assert_eq!(reopened.address(), original.address());
        let network = "ab".repeat(32);
        let payment = reopened.pay(&network, &"cd".repeat(32), 1, 1, 1)?;
        assert_eq!(payment.sender, original.address());
        payment.verify(&network)?;
        assert!(Wallet::create(&path, password).is_err());
        assert_eq!(fs::read(&path)?, bytes);
        assert!(Wallet::open(&path, b"wrong").is_err());
        for offset in [0, HEADER - 1, HEADER, SIZE - 1] {
            let mut altered = bytes.clone();
            altered[offset] ^= 1;
            fs::write(&path, altered)?;
            assert!(Wallet::open(&path, password).is_err());
        }
        fs::write(&path, b"RLD-V5-MLDSA65-CUSTODY-1")?;
        assert!(Wallet::open(&path, password).is_err());
        fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn signing_context_is_specific_to_spending() -> Result<()> {
        let wallet = Wallet::generate();
        let mut signature = MLDSA65Signature::zero();
        portable::sign_mut(
            &wallet.signing,
            b"payload",
            b"different-context",
            *random::<32>()?,
            signature.as_ref_mut(),
        )
        .map_err(|_| anyhow!("test signing failed"))?;
        assert!(
            verify_payment(
                &hex::encode(wallet.public.as_slice()),
                &hex::encode(signature.as_slice()),
                b"payload"
            )
            .is_err()
        );
        Ok(())
    }
}
