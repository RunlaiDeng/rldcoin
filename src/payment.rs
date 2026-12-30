//! Account payments. Consensus encodes integers in big-endian fixed width;
//! the JSON wire format uses decimal strings for lossless atom amounts.
use crate::{CAP, signature::verify_payment, valid_id};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod accounts;
pub use accounts::Accounts;

mod decimal {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
        let text = String::deserialize(deserializer)?;
        let value: u128 = text.parse().map_err(D::Error::custom)?;
        if text != value.to_string() {
            return Err(D::Error::custom("noncanonical amount"));
        }
        Ok(value)
    }
}

#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    #[serde(with = "decimal")]
    pub balance: u128,
    /// Last spent nonce. An untouched account starts at zero.
    pub nonce: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Payment {
    pub network: String,
    pub sender: String,
    pub recipient: String,
    #[serde(with = "decimal")]
    pub amount: u128,
    #[serde(with = "decimal")]
    pub fee: u128,
    pub nonce: u64,
    pub public_key: String,
    pub signature: String,
}

impl Payment {
    pub(crate) fn message(&self) -> Vec<u8> {
        let mut bytes = b"RLD-POW-PAYMENT-V1".to_vec();
        for field in [&self.network, &self.sender, &self.recipient] {
            bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
            bytes.extend_from_slice(field.as_bytes());
        }
        bytes.extend_from_slice(&self.amount.to_be_bytes());
        bytes.extend_from_slice(&self.fee.to_be_bytes());
        bytes.extend_from_slice(&self.nonce.to_be_bytes());
        bytes
    }

    pub fn id(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"RLD-POW-PAYMENT-ID-V1");
        hash.update(self.message());
        for field in [&self.public_key, &self.signature] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        hex::encode(hash.finalize())
    }

    pub(crate) fn check_fields(&self, network: &str) -> Result<u128> {
        ensure!(
            valid_id(network) && self.network == network,
            "wrong payment network"
        );
        ensure!(
            valid_id(&self.sender) && valid_id(&self.recipient),
            "invalid payment address"
        );
        ensure!(self.sender != self.recipient, "self payment");
        ensure!(
            self.nonce > 0 && self.amount > 0 && self.fee > 0,
            "invalid payment terms"
        );
        self.amount
            .checked_add(self.fee)
            .filter(|v| *v <= CAP)
            .context("payment exceeds supply")
    }

    fn verified_debit(&self, network: &str) -> Result<u128> {
        let debit = self.check_fields(network)?;
        let signer = verify_payment(network, &self.public_key, &self.signature, &self.message())?;
        ensure!(signer == self.sender, "sender key mismatch");
        Ok(debit)
    }

    /// Checks the signature and signed terms. Use Network::verify_payment_at for
    /// height-specific admission. Neither method checks a balance or finality.
    pub fn verify(&self, network: &str) -> Result<()> {
        self.verified_debit(network).map(|_| ())
    }

    /// Debit and credit together. The block accounts for the fee separately.
    pub fn apply(&self, network: &str, accounts: &mut Accounts) -> Result<()> {
        let debit = self.verified_debit(network)?;
        let sender = accounts.get(&self.sender).context("missing sender")?;
        ensure!(
            sender.nonce.checked_add(1) == Some(self.nonce),
            "payment nonce"
        );
        let balance = sender
            .balance
            .checked_sub(debit)
            .context("insufficient balance")?;
        // Finish all fallible checks before publishing either account change.
        credit(accounts, &self.recipient, self.amount)?;
        accounts.insert(
            self.sender.clone(),
            Account {
                balance,
                nonce: self.nonce,
            },
        );
        Ok(())
    }
}

pub fn credit(accounts: &mut Accounts, owner: &str, amount: u128) -> Result<()> {
    ensure!(valid_id(owner), "invalid account address");
    if amount == 0 {
        return Ok(());
    }
    let mut account = accounts.get(owner).copied().unwrap_or_default();
    account.balance = account
        .balance
        .checked_add(amount)
        .filter(|v| *v <= CAP)
        .context("account balance limit")?;
    accounts.insert(owner.to_owned(), account);
    Ok(())
}

#[cfg(all(test, feature = "wallet"))]
mod tests {
    use super::*;
    use crate::{ATOMS, wallet::Wallet};

    #[test]
    fn atomic_debit_credit_and_nonce_progression() -> Result<()> {
        let network = "ab".repeat(32);
        let a = Wallet::generate();
        let b = Wallet::generate();
        let mut accounts = Accounts::new();
        credit(&mut accounts, &a.address(), ATOMS)?;
        let first = a.pay(&network, &b.address(), ATOMS - 1, 1, 1)?;
        let future = a.pay(&network, &b.address(), 2, 1, 2)?;
        let initial = accounts.clone();
        assert!(future.apply(&network, &mut accounts).is_err());
        assert_eq!(accounts, initial);
        first.apply(&network, &mut accounts)?;
        assert_eq!(
            accounts[&a.address()],
            Account {
                balance: 0,
                nonce: 1
            }
        );
        assert_eq!(
            accounts[&b.address()],
            Account {
                balance: ATOMS - 1,
                nonce: 0
            }
        );
        let after = accounts.clone();
        assert!(first.apply(&network, &mut accounts).is_err());
        assert!(future.apply(&network, &mut accounts).is_err());
        assert_eq!(accounts, after);
        b.pay(&network, &a.address(), 3, 2, 1)?
            .apply(&network, &mut accounts)?;
        assert_eq!(accounts[&a.address()].nonce, 1);
        future.apply(&network, &mut accounts)?;
        assert_eq!(
            accounts[&a.address()],
            Account {
                balance: 0,
                nonce: 2
            }
        );
        assert_eq!(
            accounts[&b.address()],
            Account {
                balance: ATOMS - 4,
                nonce: 1
            }
        );
        Ok(())
    }

    #[test]
    fn signature_binds_network_sender_terms_and_recipient() -> Result<()> {
        let network = "12".repeat(32);
        let other = "34".repeat(32);
        let original = Wallet::generate().pay(&network, &"cd".repeat(32), 4, 2, 1)?;
        assert!(valid_id(&original.id()));
        assert!(original.verify(&other).is_err());
        for field in 0..8 {
            let mut changed = original.clone();
            match field {
                0 => changed.network = other.clone(),
                1 => changed.sender = other.clone(),
                2 => changed.recipient = other.clone(),
                3 => changed.amount += 1,
                4 => changed.fee += 1,
                5 => changed.nonce += 1,
                6 => changed.public_key = changed.public_key.to_uppercase(),
                _ => changed.signature.truncate(64),
            }
            assert_ne!(changed.id(), original.id());
            assert!(changed.verify(&changed.network).is_err());
        }
        Ok(())
    }

    #[test]
    fn canonical_json_keeps_large_atom_values_exact() -> Result<()> {
        let network = "ab".repeat(32);
        let payment = Wallet::generate().pay(&network, &"cd".repeat(32), CAP - 1, 1, u64::MAX)?;
        let mut json = serde_json::to_value(&payment)?;
        assert_eq!(json["amount"], (CAP - 1).to_string());
        assert_eq!(json["fee"], "1");
        let decoded: Payment = serde_json::from_value(json.clone())?;
        assert_eq!(decoded, payment);
        decoded.verify(&network)?;
        for invalid in ["1", "1.0", r#""+1""#, r#""01""#, r#""-1""#, "null"] {
            json["fee"] = serde_json::from_str(invalid)?;
            assert!(serde_json::from_value::<Payment>(json.clone()).is_err());
        }
        json["fee"] = "1".into();
        json["unknown"] = 0.into();
        assert!(serde_json::from_value::<Payment>(json).is_err());
        Ok(())
    }

    #[test]
    fn reject_invalid_terms_and_never_partially_apply() -> Result<()> {
        let network = "ab".repeat(32);
        let recipient = "cd".repeat(32);
        let a = Wallet::generate();
        for (amount, fee, nonce) in [
            (0, 1, 1),
            (1, 0, 1),
            (1, 1, 0),
            (CAP, 1, 1),
            (u128::MAX, 2, 1),
        ] {
            assert!(a.pay(&network, &recipient, amount, fee, nonce).is_err());
        }
        assert!(a.pay(&network, &a.address(), 1, 1, 1).is_err());
        assert!(a.pay(&network, &"0".repeat(64), 1, 1, 1).is_err());
        let mut accounts = Accounts::new();
        assert!(credit(&mut accounts, "", 1).is_err());
        assert!(credit(&mut accounts, &recipient, CAP + 1).is_err());
        assert!(accounts.is_empty());
        credit(&mut accounts, &a.address(), 2)?;
        let payment = a.pay(&network, &recipient, 1, 1, 1)?;
        // An invalid starting state still must not permit a partial debit.
        credit(&mut accounts, &recipient, CAP)?;
        let before = accounts.clone();
        assert!(payment.apply(&network, &mut accounts).is_err());
        assert_eq!(accounts, before);
        accounts.get_mut(&a.address()).unwrap().nonce = u64::MAX;
        assert!(payment.apply(&network, &mut accounts).is_err());
        Ok(())
    }
}
