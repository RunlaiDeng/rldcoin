//! Thin local client. Wallet passwords and signing keys never cross the network.
use anyhow::{Result, ensure};
use clap::{Args, Parser, Subcommand};
use rld::{
    ATOMS, CAP, archive,
    chain::Chain,
    now,
    payment::Payment,
    peer,
    pow::{MAX_TX, Network},
    valid_id,
    wallet::Wallet,
};
use serde_json::json;
use std::{
    fs::File,
    io::{self, BufRead, Read, Write},
    net::{SocketAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Rldcoin open PoW research network. No monetary mainnet."
)]
struct Cli {
    /// Explicitly isolated development domain with reduced work costs.
    #[arg(long, global = true)]
    devnet: Option<String>,
    /// Development slot schedule start (Unix seconds). Included in network ID.
    #[arg(long, global = true, requires = "devnet")]
    start: Option<u64>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Key {
    /// Local encrypted key file. Do not share with the node.
    #[arg(long)]
    wallet: PathBuf,
    /// Read one password line from standard input instead of a private prompt.
    #[arg(long)]
    password_stdin: bool,
}

#[derive(Args)]
struct Store {
    /// A dedicated directory. The first open initializes an empty, zero-allocation ledger.
    #[arg(long, default_value = "var/open-pow")]
    data: PathBuf,
}

#[derive(Subcommand)]
enum Command {
    /// Show the public protocol and domain before joining or signing.
    Network,
    /// Create a fresh ML-DSA-65 spending wallet.
    Wallet(Key),
    /// Recover the public address from an encrypted wallet.
    Address(Key),
    /// Run a full node. Mining is optional and needs only a payout address.
    Node {
        #[command(flatten)]
        store: Store,
        #[arg(long, default_value = "0.0.0.0:9736")]
        listen: SocketAddr,
        /// Optional known peers (hostname:port or IP:port), repeatable.
        #[arg(long)]
        seed: Vec<String>,
        /// Publicly reachable address, for example when forwarding a port.
        #[arg(long)]
        advertise: Option<SocketAddr>,
        #[arg(long)]
        mine_to: Option<String>,
        /// Stop mining after this many local wins but continue serving peers.
        #[arg(long,requires="mine_to",value_parser=clap::value_parser!(u64).range(1..))]
        blocks: Option<u64>,
    },
    /// Mine on a stopped local database. Use node --mine-to to mine while connected.
    Mine {
        #[command(flatten)]
        store: Store,
        #[arg(long)]
        to: String,
        #[arg(long,default_value_t=1,value_parser=clap::value_parser!(u64).range(1..))]
        blocks: u64,
    },
    /// Query an online peer. Prefer your own fully verified node.
    Status {
        #[arg(long, default_value = "127.0.0.1:9736")]
        peer: SocketAddr,
        #[arg(long)]
        address: Option<String>,
    },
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
    /// Relay a signed transfer to any reachable peer.
    Submit {
        #[arg(long, default_value = "127.0.0.1:9736")]
        peer: SocketAddr,
        #[arg(long)]
        input: PathBuf,
    },
    /// Replay a stopped database and report the independently selected chain.
    Audit {
        #[command(flatten)]
        store: Store,
        #[arg(long)]
        address: Option<String>,
    },
    /// Export the selected chain for delayed delivery (stopped local database).
    Export {
        #[command(flatten)]
        store: Store,
        #[arg(long)]
        out: PathBuf,
    },
    /// Independently verify same-domain history, then apply normal chain selection.
    Import {
        #[command(flatten)]
        store: Store,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        expected_tip: String,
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

fn print_json(value: &serde_json::Value) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn open(path: &Path, net: Network, create: bool) -> Result<Chain> {
    if !create {
        ensure!(path.join("HEAD").is_file(), "no existing open PoW database");
    }
    if path.exists() && !path.join("HEAD").exists() && !path.join("LOCK").exists() {
        ensure!(
            std::fs::read_dir(path)?.next().is_none(),
            "select an empty directory for a new PoW ledger"
        );
    }
    Chain::open(path, net, now())
}

fn summary(c: &Chain, address: Option<&str>) -> Result<serde_json::Value> {
    let t = c.tip();
    let mut value = json!({"network":c.net().id(),"height":t.height,"tip":t.id,"state_root":t.state_root,
        "issued":t.issued.to_string(),"total_work":t.total_work.to_string(),"next_difficulty":t.next_difficulty,
        "pending":c.pool_ids().len(),"accounts":c.accounts().len()});
    if let Some(address) = address {
        ensure!(valid_id(address), "invalid account");
        let account = c.accounts().get(address).copied().unwrap_or_default();
        value["balance"] = json!(account.balance.to_string());
        value["nonce"] = json!(account.nonce);
    }
    Ok(value)
}

fn lock(chain: &Mutex<Chain>) -> Result<MutexGuard<'_, Chain>> {
    chain
        .lock()
        .map_err(|_| anyhow::anyhow!("node interrupted"))
}

/// Never hold the ledger lock during proof search. Refresh work regularly
/// and independently validate even a locally constructed block on insert.
fn mine(chain: &Mutex<Chain>, address: &str, limit: Option<u64>) -> Result<()> {
    ensure!(valid_id(address), "invalid mining address");
    let mut won = 0u64;
    while limit.is_none_or(|n| won < n) {
        let (network, parent, accounts, transactions) = {
            let c = lock(chain)?;
            let mut txs = c.pool();
            txs.truncate(MAX_TX);
            (c.net().clone(), c.tip().clone(), c.accounts().clone(), txs)
        };
        let timestamp = now().max(parent.timestamp);
        ensure!(
            timestamp <= now().saturating_add(rld::pow::FUTURE_SECONDS),
            "waiting for network genesis"
        );
        let mut job = network.job(&parent, &accounts, address, transactions, timestamp)?;
        loop {
            if let Some(block) = job.search(if network.is_dev() { 64 } else { 1 })? {
                let mut c = lock(chain)?;
                if c.tip().id == parent.id && c.insert(block, now())? {
                    won += 1;
                    let mut report = summary(&c, Some(address))?;
                    report["event"] = json!("mined");
                    report["subsidy"] = json!((c.tip().issued - parent.issued).to_string());
                    print_json(&report)?;
                }
                break;
            }
            if now() > timestamp.saturating_add(5) || lock(chain)?.tip().id != parent.id {
                break;
            }
        }
    }
    Ok(())
}

// The peer cache contains untrusted contact hints, never votes, keys or checkpoints.
// Its loss or corruption cannot affect full local replay.
fn contacts(path: &Path, listen: SocketAddr, seeds: Vec<String>) -> Result<Vec<SocketAddr>> {
    let mut peers = vec![];
    for endpoint in seeds {
        match endpoint.to_socket_addrs() {
            Ok(addrs) => peers.extend(addrs.take(32)),
            Err(e) => eprintln!("Skipping unavailable peer {endpoint}: {e}"),
        }
    }
    peers.sort_unstable();
    peers.dedup();
    ensure!(peers.len() <= 32, "at most 32 explicit peer addresses");
    if let Ok(file) = File::open(path) {
        if let Ok(hints) = serde_json::from_reader(file.take(4096)) {
            for hint in peer::cached_seeds(listen, hints) {
                if peers.len() < 32 && !peers.contains(&hint) {
                    peers.push(hint);
                }
            }
        }
    }
    Ok(peers)
}

fn cache_contacts(path: &Path, hints: &[SocketAddr]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{:016x}", rand::random::<u64>()));
    let file = File::create_new(&tmp)?;
    serde_json::to_writer(&file, hints)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(tmp, path)?;
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let net = match cli.devnet {
        Some(name) => Network::dev(&name, cli.start.unwrap_or(Network::default().start()))?,
        None => Network::default(),
    };
    match cli.command {
        Command::Network => print_json(&json!({"network":net.id(),"domain":net.domain(),
            "start":net.start(),"development":net.is_dev(),"monetary":false,
            "atoms_per_rld":ATOMS.to_string(),"issuance_cap_atoms":CAP.to_string(),
            "mining":"Argon2id","initial_difficulty":net.genesis().next_difficulty,
            "target_seconds":rld::pow::INTERVAL,"window":rld::pow::WINDOW,
            "spending":"ML-DSA-65","transport":"TLS1.3/X25519MLKEM768/ML-DSA-65"})),
        Command::Wallet(key) => {
            let wallet = Wallet::create(&key.wallet, key.password(true)?.as_bytes())?;
            print_json(&json!({"address":wallet.address()}))
        }
        Command::Address(key) => print_json(&json!({"address":key.open()?.address()})),
        Command::Sign {
            key,
            to,
            amount,
            fee,
            nonce,
            out,
        } => {
            let tx = key.open()?.pay(&net.id(), &to, amount, fee, nonce)?;
            let mut file = File::create_new(out)?;
            serde_json::to_writer(&file, &tx)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            print_json(
                &json!({"txid":tx.id(),"network":net.id(),"sender":tx.sender,
                "recipient":to,"amount":amount.to_string(),"fee":fee.to_string(),"nonce":nonce}),
            )
        }
        Command::Submit { peer: addr, input } => {
            let mut data = Vec::new();
            File::open(input)?.take(16385).read_to_end(&mut data)?;
            ensure!(data.len() <= 16384, "payment file too large");
            let tx: Payment = serde_json::from_slice(&data)?;
            tx.verify(&net.id())?;
            let id = tx.id();
            peer::push(addr, &net.id(), tx)?;
            print_json(&json!({"relayed":id,"confirmed":false}))
        }
        Command::Audit { store, address } => {
            let c = open(&store.data, net, false)?;
            print_json(&summary(&c, address.as_deref())?)
        }
        Command::Mine { store, to, blocks } => {
            ensure!(valid_id(&to), "invalid mining address");
            let c = open(&store.data, net, true)?;
            mine(&Mutex::new(c), &to, Some(blocks))
        }
        Command::Export { store, out } => {
            let c = open(&store.data, net, false)?;
            archive::export(&c, &out)?;
            print_json(&summary(&c, None)?)
        }
        Command::Import {
            store,
            input,
            expected_tip,
        } => {
            let mut c = open(&store.data, net, true)?;
            archive::import(&mut c, &input, &expected_tip, now())?;
            print_json(&summary(&c, None)?)
        }
        Command::Status {
            peer: addr,
            address,
        } => {
            ensure!(address.as_deref().is_none_or(valid_id), "invalid account");
            print_json(&peer::status(addr, &net.id(), address.as_deref())?)
        }
        Command::Node {
            store,
            listen,
            seed,
            advertise,
            mine_to,
            blocks,
        } => {
            ensure!(
                mine_to.as_deref().is_none_or(valid_id),
                "invalid mining address"
            );
            let chain = Arc::new(Mutex::new(open(&store.data, net.clone(), true)?));
            let cache = store.data.join("peers.json");
            let seeds = contacts(&cache, listen, seed)?;
            let bootstrap = !seeds.is_empty();
            let node = peer::start(Arc::clone(&chain), listen, seeds, advertise)?;
            print_json(
                &json!({"event":"listening","listen":node.local_addr(),"network":net.id(),
                             "mining":mine_to.is_some(),"monetary":false}),
            )?;
            let mut worker = mine_to.map(|address| {
                thread::spawn(move || {
                    if bootstrap {
                        thread::sleep(Duration::from_secs(2));
                    }
                    mine(&chain, &address, blocks)
                })
            });
            let mut last_saved = Vec::new();
            loop {
                if worker.as_ref().is_some_and(thread::JoinHandle::is_finished) {
                    worker
                        .take()
                        .expect("worker")
                        .join()
                        .map_err(|_| anyhow::anyhow!("mining stopped unexpectedly"))??;
                }
                let hints = peer::cached_seeds(node.local_addr(), node.peers());
                if !hints.is_empty() && hints != last_saved {
                    if let Err(e) = cache_contacts(&cache, &hints) {
                        eprintln!("Could not persist peer hints: {e}");
                    }
                    last_saved = hints;
                }
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
}
