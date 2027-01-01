//! Optional local key management. Only signed, public transactions leave this module.
use super::print_json;
use anyhow::{Result, ensure};
use clap::{Args, Subcommand};
use rld::{Suite, pow::Network, wallet::Wallet};
use serde_json::json;
use std::{
    fs::File,
    io::{self, BufRead, Read, Write},
    path::PathBuf,
};
use zeroize::Zeroizing;

#[derive(Args)]
pub(super) struct Key {
    /// Local encrypted key file. Do not share with the node.
    #[arg(long)]
    wallet: PathBuf,
    /// Read one password line from standard input instead of a private prompt.
    #[arg(long)]
    password_stdin: bool,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Create a spending key. Use SLH-DSA on the rehearsal or mainnet and ML-DSA-87 with --rotation.
    Wallet {
        #[command(flatten)]
        key: Key,
        #[arg(long, value_parser=["ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-192s"],default_value="ml-dsa-65")]
        suite: String,
    },
    /// Recover the public address from an encrypted wallet.
    Address(Key),
    /// Sign an exact transfer offline. Amounts and fee are integer atomic units.
    Sign {
        #[command(flatten)]
        key: Key,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u128,
        #[arg(long)]
        fee: u128,
        /// Last confirmed spend nonce plus one, starting at 1.
        #[arg(long)]
        nonce: u64,
        #[arg(long)]
        out: PathBuf,
    },
}

impl Key {
    fn password(&self, create: bool) -> Result<Zeroizing<String>> {
        if !self.password_stdin {
            let password = Zeroizing::new(rpassword::prompt_password("Wallet password: ")?);
            if create {
                let confirmation = Zeroizing::new(rpassword::prompt_password("Repeat password: ")?);
                ensure!(*password == *confirmation, "passwords do not match");
            }
            return Ok(password);
        }
        let mut password = Zeroizing::new(String::new());
        io::stdin().lock().take(4099).read_line(&mut password)?;
        if password.ends_with('\n') {
            password.pop();
            if password.ends_with('\r') {
                password.pop();
            }
        }
        Ok(password)
    }
    fn open(&self) -> Result<Wallet> {
        Wallet::open(&self.wallet, self.password(false)?.as_bytes())
    }
}

pub(super) fn run(command: Command, net: &Network) -> Result<()> {
    match command {
        Command::Wallet { key, suite } => {
            let suite = match suite.as_str() {
                "ml-dsa-65" => Suite::MlDsa65,
                "ml-dsa-87" => Suite::MlDsa87,
                "slh-dsa-sha2-192s" => Suite::SlhDsaSha2_192s,
                _ => anyhow::bail!("unknown spending suite"),
            };
            ensure!(
                net.permits(suite, u64::MAX),
                "spending suite incompatible with selected network"
            );
            let wallet =
                Wallet::create_with_suite(&key.wallet, key.password(true)?.as_bytes(), suite)?;
            print_json(&json!({"address":wallet.address()}))
        }
        Command::Address(key) => {
            let wallet = key.open()?;
            ensure!(
                net.permits(wallet.suite(), u64::MAX),
                "wallet incompatible with selected network"
            );
            print_json(&json!({"address":wallet.address()}))
        }
        Command::Sign {
            key,
            to,
            amount,
            fee,
            nonce,
            out,
        } => {
            let wallet = key.open()?;
            ensure!(
                net.permits(wallet.suite(), u64::MAX),
                "wallet incompatible with selected network"
            );
            let tx = wallet.pay(&net.id(), &to, amount, fee, nonce)?;
            let mut file = File::create_new(out)?;
            serde_json::to_writer(&file, &tx)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            print_json(
                &json!({"txid":tx.id(),"network":net.id(),"sender":tx.sender,
                "recipient":to,"amount":amount.to_string(),"fee":fee.to_string(),"nonce":nonce}),
            )
        }
    }
}
