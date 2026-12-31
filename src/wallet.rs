//! Local spending keys. This wallet has no consensus role.
use crate::{Suite, payment::Payment};
use anyhow::{Result, anyhow, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305};
use fips205::{
    slh_dsa_sha2_192s as slh,
    traits::{KeyGen, SerDes, Signer},
};
use libcrux_ml_dsa::ml_dsa_65::{
    MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey, portable,
};
use libcrux_ml_dsa::ml_dsa_87::{
    self, MLDSA87Signature, MLDSA87SigningKey, MLDSA87VerificationKey,
};
use rand::{RngCore, rngs::OsRng};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
};
use zeroize::{Zeroize, Zeroizing};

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

// The format fixes Argon2id v19 (64 MiB, 3 iterations, p=1) and XChaCha20-Poly1305.
// Header and tag lengths are fixed. No untrusted KDF settings or legacy import.
const MAGIC: &[u8] = b"RLD-POW-MLDSA65-WALLET-V1";
const MAGIC87: &[u8; MAGIC.len()] = b"RLD-POW-MLDSA87-WALLET-V1";
const MAGIC_SLH: &[u8; MAGIC.len()] = b"RLD-POW-SLH192S-WALLET-V1";
const HEADER: usize = MAGIC.len() + 32 + 24;
const SIZE: usize = HEADER + 32 + 16;
const SLH_SIZE: usize = HEADER + 3 * slh::N + 16;

impl Suite {
    fn wallet_size(self) -> usize {
        match self {
            Self::MlDsa65 | Self::MlDsa87 => SIZE,
            Self::SlhDsaSha2_192s => SLH_SIZE,
        }
    }

    fn fresh_seed(self) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(vec![0; self.wallet_size() - HEADER - 16]);
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| anyhow!("OS randomness unavailable"))?;
        Ok(bytes)
    }
}

struct Secret87(MLDSA87SigningKey);

impl Drop for Secret87 {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

enum Keys {
    MlDsa65(
        Box<Zeroizing<[u8; MLDSA65SigningKey::len()]>>,
        Box<MLDSA65VerificationKey>,
    ),
    MlDsa87(Box<Secret87>, Box<MLDSA87VerificationKey>),
    Slh(Box<slh::PrivateKey>, [u8; slh::PK_LEN]),
}

pub struct Wallet(Keys);

impl Wallet {
    fn from_seed(seed: &[u8], suite: Suite) -> Result<Self> {
        Ok(Self(match suite {
            Suite::MlDsa65 => {
                let mut secret = Box::new(Zeroizing::new([0u8; MLDSA65SigningKey::len()]));
                let mut public = Box::new(MLDSA65VerificationKey::zero());
                portable::generate_key_pair_mut(seed.try_into()?, &mut secret, public.as_ref_mut());
                Keys::MlDsa65(secret, public)
            }
            Suite::MlDsa87 => {
                let mut secret = Box::new(Secret87(MLDSA87SigningKey::zero()));
                let mut public = Box::new(MLDSA87VerificationKey::zero());
                ml_dsa_87::portable::generate_key_pair_mut(
                    seed.try_into()?,
                    secret.0.as_ref_mut(),
                    public.as_ref_mut(),
                );
                Keys::MlDsa87(secret, public)
            }
            Suite::SlhDsaSha2_192s => {
                // Three independent, uniformly random FIPS 205 seed components.
                let ([sk_seed, sk_prf, pk_seed], []) = seed.as_chunks::<{ slh::N }>() else {
                    anyhow::bail!("invalid SLH-DSA seed size");
                };
                let (pk, sk) = slh::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
                Keys::Slh(Box::new(sk), pk.into_bytes())
            }
        }))
    }

    pub fn generate() -> Self {
        Self::generate_with_suite(Suite::MlDsa65).expect("OS randomness unavailable")
    }

    pub fn generate_with_suite(suite: Suite) -> Result<Self> {
        Self::from_seed(&suite.fresh_seed()?, suite)
    }

    fn public(&self) -> (Suite, &[u8]) {
        match &self.0 {
            Keys::MlDsa65(_, key) => (Suite::MlDsa65, key.as_slice()),
            Keys::MlDsa87(_, key) => (Suite::MlDsa87, key.as_slice()),
            Keys::Slh(_, key) => (Suite::SlhDsaSha2_192s, key),
        }
    }

    pub fn suite(&self) -> Suite {
        self.public().0
    }

    pub fn address(&self) -> String {
        let (suite, key) = self.public();
        suite.address(key)
    }

    fn sign(&self, msg: &[u8]) -> Result<(String, String)> {
        let (suite, public) = self.public();
        let sig = match &self.0 {
            Keys::MlDsa65(secret, _) => {
                let mut signature = MLDSA65Signature::zero();
                portable::sign_mut(
                    secret,
                    msg,
                    suite.context(),
                    *random::<32>()?,
                    signature.as_ref_mut(),
                )
                .map_err(|_| anyhow!("ML-DSA-65 signing failed"))?;
                hex::encode(signature.as_slice())
            }
            Keys::MlDsa87(secret, _) => {
                let mut signature = MLDSA87Signature::zero();
                ml_dsa_87::portable::sign_mut(
                    &secret.0,
                    msg,
                    suite.context(),
                    *random::<32>()?,
                    signature.as_ref_mut(),
                )
                .map_err(|_| anyhow!("ML-DSA-87 signing failed"))?;
                hex::encode(signature.as_slice())
            }
            Keys::Slh(secret, _) => hex::encode(
                secret
                    .try_sign_with_rng(&mut OsRng, msg, suite.context(), true)
                    .map_err(|_| anyhow!("SLH-DSA-SHA2-192s signing failed"))?,
            ),
        };
        Ok((suite.encode(public), sig))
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

    /// Create a fresh encrypted seed without replacing an existing wallet.
    pub fn create(path: &Path, password: &[u8]) -> Result<Self> {
        Self::create_with_suite(path, password, Suite::MlDsa65)
    }

    pub fn create_with_suite(path: &Path, password: &[u8], suite: Suite) -> Result<Self> {
        let mut seed = suite.fresh_seed()?;
        let salt = random::<32>()?;
        let nonce = random::<24>()?;
        let cipher = cipher(password, &salt)?;
        let wallet = Self::from_seed(&seed, suite)?;
        let mut bytes = Vec::with_capacity(suite.wallet_size());
        bytes.extend_from_slice(match suite {
            Suite::MlDsa65 => MAGIC,
            Suite::MlDsa87 => MAGIC87,
            Suite::SlhDsaSha2_192s => MAGIC_SLH,
        });
        bytes.extend_from_slice(&*salt);
        bytes.extend_from_slice(&*nonce);
        let tag = cipher
            .encrypt_in_place_detached((&*nonce).into(), &bytes, &mut seed)
            .map_err(|_| anyhow!("wallet encryption failed"))?;
        bytes.extend_from_slice(&seed);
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
            meta.is_file() && [SIZE as u64, SLH_SIZE as u64].contains(&meta.len()),
            "invalid wallet size"
        );
        let mut bytes = vec![0u8; meta.len() as usize];
        file.read_exact(&mut bytes)?;
        ensure!(file.read(&mut [0])? == 0, "invalid wallet format");
        let suite = if bytes.starts_with(MAGIC) {
            Suite::MlDsa65
        } else if bytes.starts_with(MAGIC87) {
            Suite::MlDsa87
        } else if bytes.starts_with(MAGIC_SLH) {
            Suite::SlhDsaSha2_192s
        } else {
            anyhow::bail!("unknown wallet format");
        };
        ensure!(
            bytes.len() == suite.wallet_size(),
            "wallet suite size mismatch"
        );
        let (header, payload) = bytes.split_at(HEADER);
        let (salt, nonce) = header[MAGIC.len()..].split_at(32);
        let (encrypted, tag) = payload.split_at(payload.len() - 16);
        let mut seed = Zeroizing::new(encrypted.to_vec());
        let nonce: &[u8; 24] = nonce.try_into()?;
        let tag: &[u8; 16] = tag.try_into()?;
        cipher(password, salt.try_into()?)?
            .decrypt_in_place_detached(nonce.into(), header, &mut seed, tag.into())
            .map_err(|_| anyhow!("wallet authentication failed"))?;
        Self::from_seed(&seed, suite)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::verify_payment;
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
    fn rotation_is_opt_in_height_bound_and_backward_readable() -> Result<()> {
        use crate::pow::Network;
        let net = Network::rotation();
        let first = Network::ROTATION_HEIGHT;
        let old = Wallet::from_seed(&[7; 32], Suite::MlDsa65)?;
        let new = Wallet::from_seed(&[8; 32], Suite::MlDsa87)?;
        let incoming = old.pay(&net.id(), &new.address(), 99, 1, 1)?;
        let outgoing = new.pay(&net.id(), &old.address(), 42, 1, 1)?;
        assert!(outgoing.public_key.starts_with("02"));
        assert_eq!(
            outgoing.signature.len(),
            2 * Suite::MlDsa87.signature_size()
        );
        assert!(serde_json::to_vec(&outgoing)?.len() < 16_384);
        for height in [1, first - 1, first, first + 1, u64::MAX] {
            net.admit(&incoming, height)?;
            assert_eq!(net.admit(&outgoing, height).is_ok(), height >= first);
        }
        for other in [
            Network::default(),
            Network::testnet(),
            Network::dev(net.domain(), net.start())?,
            Network::candidate(net.start())?,
            Network::mainnet_plan(net.start())?,
        ] {
            assert_ne!(other.id(), net.id());
            assert!(other.admit(&outgoing, u64::MAX).is_err());
            assert!(new.pay(&other.id(), &old.address(), 1, 1, 1).is_err());
        }
        let mut unknown = outgoing.clone();
        unknown.public_key.replace_range(..2, "03");
        assert!(unknown.verify(&net.id()).is_err());
        let mut short = outgoing.clone();
        short.signature.truncate(incoming.signature.len());
        assert!(short.verify(&net.id()).is_err());
        let mut crossed = outgoing.clone();
        crossed.public_key = incoming.public_key;
        assert!(crossed.verify(&net.id()).is_err());
        let mut parent = net.genesis();
        let mut accounts = crate::payment::Accounts::new();
        crate::payment::credit(&mut accounts, &new.address(), crate::ATOMS)?;
        parent.height = 1;
        parent.issued = crate::ATOMS;
        let build = |tip: &crate::pow::Tip| {
            net.job(
                tip,
                &accounts,
                &old.address(),
                vec![outgoing.clone()],
                net.start() + 5,
            )
        };
        assert!(build(&parent).is_err());
        parent.height = 2;
        build(&parent)?;
        Ok(())
    }

    #[test]
    fn slh_keygen_matches_nist_acvp_and_address_vector() -> Result<()> {
        // NIST ACVP SLH-DSA-keyGen-FIPS205 sample group 5, case 41.
        // These published test seeds must never be used to hold funds.
        let seed = hex::decode(concat!(
            "040266529c1864088925506c20a624a2b6d50cd77c1c6f0d",
            "2841150ae8157512ef34a343ffea77ff7d9e814b45a8b414",
            "64462665f4202886206a8f632267186ca6a1cad08a2b9a86",
        ))?;
        let wallet = Wallet::from_seed(&seed, Suite::SlhDsaSha2_192s)?;
        assert_eq!(
            hex::encode(wallet.public().1),
            concat!(
                "64462665f4202886206a8f632267186ca6a1cad08a2b9a86",
                "2c6a7bc4ac4aaa84accef60d529f0311274f205e8da642c9",
            )
        );
        assert_eq!(
            wallet.address(),
            "6be383125f2cd878b6ad7af44346d0ea0c3ae0f2a8a7cd84ece3a36c53f71c4e"
        );
        assert!(Wallet::from_seed(&seed[..32], Suite::SlhDsaSha2_192s).is_err());
        Ok(())
    }

    #[test]
    fn slh_wallet_reopens_and_spends_only_from_activation_on_v2() -> Result<()> {
        use crate::pow::Network;
        let path = std::env::temp_dir().join(format!("rld-slh-{}", hex::encode(*random::<16>()?)));
        let suite = Suite::SlhDsaSha2_192s;
        let password = b"SLH-DSA test only";
        let original = Wallet::create_with_suite(&path, password, suite)?;
        let new = Wallet::open(&path, password)?;
        assert_eq!(new.suite(), suite);
        assert_eq!(new.address(), original.address());
        assert!(Wallet::open(&path, b"wrong").is_err());
        let mut bytes = fs::read(&path)?;
        assert!(bytes.starts_with(MAGIC_SLH));
        bytes[HEADER] ^= 1;
        fs::write(&path, &bytes)?;
        assert!(Wallet::open(&path, password).is_err());
        bytes[..MAGIC.len()].copy_from_slice(MAGIC);
        fs::write(&path, &bytes)?;
        assert!(Wallet::open(&path, password).is_err());
        fs::remove_file(&path)?;

        let net = Network::candidate(1_900_000_000)?;
        let old = Wallet::generate();
        let incoming = old.pay(&net.id(), &new.address(), 99, 1, 1)?;
        let outgoing = new.pay(&net.id(), &old.address(), 25, 1, 1)?;
        assert_eq!(outgoing.public_key.len(), 98);
        assert!(outgoing.public_key.starts_with("03"));
        assert_eq!(outgoing.signature.len(), 32_448);
        assert!(serde_json::to_vec(&outgoing)?.len() < 34 * 1024);
        for height in [1, 2, 3, 4, u64::MAX] {
            net.verify_payment_at(&incoming, height)?;
            assert_eq!(
                net.verify_payment_at(&outgoing, height).is_ok(),
                height >= 3
            );
        }
        let plan = Network::mainnet_plan(net.start())?;
        assert!(!plan.permits(suite, 2));
        assert!(plan.permits(suite, 3));
        assert!(plan.verify_payment_at(&outgoing, 3).is_err());
        for other in [
            Network::default(),
            Network::testnet(),
            Network::rotation(),
            Network::dev(net.domain(), net.start())?,
        ] {
            assert!(!other.permits(suite, u64::MAX));
        }
        let mut changed = outgoing.clone();
        changed.amount += 1;
        assert!(net.verify_payment_at(&changed, 3).is_err());
        let mut changed = outgoing.clone();
        changed.public_key.replace_range(..2, "02");
        assert!(net.verify_payment_at(&changed, 3).is_err());
        let mut changed = outgoing;
        changed.signature.pop();
        assert!(net.verify_payment_at(&changed, 3).is_err());
        Ok(())
    }

    #[test]
    fn signing_context_is_specific_to_spending() -> Result<()> {
        let wallet = Wallet::generate();
        let mut signature = MLDSA65Signature::zero();
        portable::sign_mut(
            match &wallet.0 {
                Keys::MlDsa65(key, _) => key,
                _ => unreachable!(),
            },
            b"payload",
            b"different-context",
            *random::<32>()?,
            signature.as_ref_mut(),
        )
        .map_err(|_| anyhow!("test signing failed"))?;
        assert!(
            verify_payment(
                &"ab".repeat(32),
                &hex::encode(wallet.public().1),
                &hex::encode(signature.as_slice()),
                b"payload"
            )
            .is_err()
        );
        Ok(())
    }
}
