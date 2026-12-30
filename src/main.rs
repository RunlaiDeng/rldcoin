//! Thin local client. Wallet passwords and signing keys never cross the network.
mod discovery;
use anyhow::{Result, ensure};
use clap::{Args, Parser, Subcommand};
use rld::{
    ATOMS, CAP, archive, chain::Chain, now, payment::Payment, peer, pow::Network, valid_id,
    wallet::Wallet,
};
use serde_json::json;
use std::{
    fs::File,
    io::{self, BufRead, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Rldcoin open PoW research and public test network. No monetary mainnet."
)]
struct Cli {
    /// Use the monetary network only if the binary has an explicit, matching genesis.
    #[arg(long, global = true, conflicts_with_all = ["devnet", "mainnet_candidate", "testnet", "start"])]
    mainnet: bool,
    /// Join the public test network. Test balances have no monetary value.
    #[arg(long, global = true, conflicts_with_all = ["devnet", "mainnet_candidate"])]
    testnet: bool,
    /// Rehearse a candidate genesis at a Unix timestamp. Separate, non-monetary chain.
    #[arg(
        long,
        global = true,
        conflicts_with = "devnet",
        value_name = "UNIX_SECONDS"
    )]
    mainnet_candidate: Option<u64>,
    /// Explicitly isolated development domain with reduced work costs.
    #[arg(long, global = true)]
    devnet: Option<String>,
    /// Unix seconds. Only available for --devnet or the read-only mainnet-plan command.
    #[arg(long, global = true)]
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
    #[arg(long)]
    data: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Print future monetary genesis parameters using --start. Does not open a ledger or join a network.
    MainnetPlan,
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
        /// Local JSON contact list bound to this network ID. Repeat for independent sources.
        #[arg(long)]
        seed_file: Vec<PathBuf>,
        /// Opt in to local pruning. Old bodies cannot be served, audited or exported.
        #[arg(long, value_parser=clap::value_parser!(u64).range(32..))]
        prune_keep: Option<u64>,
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
    /// Read a stopped node's local state, including pruned stores. Does not replay history.
    Inspect {
        #[command(flatten)]
        store: Store,
        #[arg(long)]
        address: Option<String>,
    },
    /// Remove old block bodies from a stopped node. A full replay or export then needs an archive.
    Prune {
        #[command(flatten)]
        store: Store,
        /// Keep at least this many recent block heights.
        #[arg(long, value_parser=clap::value_parser!(u64).range(32..))]
        keep: u64,
    },
    /// Verify and rewrite legacy or correctable bodies in a stopped, unpruned database.
    Repack {
        #[command(flatten)]
        store: Store,
    },
    /// Write a portable, protected copy of every stored branch from a stopped archive.
    Backup {
        #[command(flatten)]
        store: Store,
        #[arg(long)]
        out: PathBuf,
    },
    /// Replay a stopped archive directory or portable backup into a NEW directory.
    Recover {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        data: PathBuf,
        /// Compare the replay against a separately recorded block ID.
        #[arg(
            long,
            required_unless_present = "use_stored_tip",
            conflicts_with = "use_stored_tip"
        )]
        expected_tip: Option<String>,
        /// Check against the sole surviving copy. Cannot establish its freshness.
        #[arg(long)]
        use_stored_tip: bool,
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

enum Access {
    Audit,
    Existing,
    Create,
}

impl Store {
    fn directory(&self, net: &Network) -> PathBuf {
        self.data
            .clone()
            .unwrap_or_else(|| Path::new("var").join(net.directory()))
    }

    fn open(self, net: Network, mode: Access) -> Result<Chain> {
        let path = &self.directory(&net);
        let existing = path.join("HEAD").is_file() || path.join("ledger.redb").is_file();
        if !matches!(mode, Access::Create) {
            ensure!(existing, "no existing open PoW database");
        }
        if path.exists() && !existing && !path.join("LOCK").exists() {
            ensure!(
                std::fs::read_dir(path)?.next().is_none(),
                "select an empty directory for a new PoW ledger"
            );
        }
        match mode {
            Access::Audit => Chain::open(path, net, now()),
            _ => Chain::open_fast(path, net, now()),
        }
    }
}

fn summary(c: &Chain, address: Option<&str>) -> Result<serde_json::Value> {
    let t = c.tip();
    let mut value = json!({"network":c.net().id(),"height":t.height,"tip":t.id,"state_root":t.state_root,
        "issued":t.issued.to_string(),"total_work":t.total_work.to_string(),"next_difficulty":t.next_difficulty,
        "storage_bytes":c.storage_bytes(),"pruned_through":c.pruned_through(),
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
            let txs = c.block_payments();
            (c.net().clone(), c.tip().clone(), c.accounts().clone(), txs)
        };
        ensure!(
            !(network.is_candidate() || network.is_mainnet()) || now() >= network.start(),
            "network start pending"
        );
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
fn cache_contacts(path: &Path, hints: &[SocketAddr]) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{:016x}", rand::random::<u64>()));
    let file = File::create_new(&tmp)?;
    serde_json::to_writer(&file, hints)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(tmp, path)?;
    Ok(())
}

fn network_report(net: &Network, plan: bool) -> Result<()> {
    print_json(&json!({
        "network":net.id(), "domain":net.domain(), "start":net.start(),
        "development":net.is_dev(), "monetary":net.is_mainnet() && !plan,
        "plan_only":plan, "testnet":net.is_testnet(), "candidate":net.is_candidate(),
        "genesis_parent":net.id(), "genesis_state":net.genesis().state_root, "genesis_allocation":"0",
        "max_transactions":net.max_transactions(), "max_block_bytes":net.max_block_bytes(),
        "atoms_per_rld":ATOMS.to_string(), "issuance_cap_atoms":CAP.to_string(),
        "mining":"Argon2id", "initial_difficulty":net.genesis().next_difficulty,
        "target_seconds":rld::pow::INTERVAL, "window":rld::pow::WINDOW,
        "spending":"ML-DSA-65", "transport":"TLS1.3/X25519MLKEM768/ML-DSA-65"
    }))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let planning = matches!(cli.command, Command::MainnetPlan);
    ensure!(
        cli.start.is_none() || cli.devnet.is_some() || planning,
        "--start requires --devnet or mainnet-plan"
    );
    let net = match (
        cli.devnet,
        cli.testnet,
        cli.mainnet_candidate,
        cli.mainnet,
        planning,
    ) {
        (None, false, None, false, true) => Network::mainnet_plan(
            cli.start
                .ok_or_else(|| anyhow::anyhow!("mainnet-plan requires --start"))?,
        )?,
        (Some(name), false, None, false, false) => {
            Network::dev(&name, cli.start.unwrap_or(Network::default().start()))?
        }
        (None, true, None, false, false) => Network::testnet(),
        (None, false, Some(time), false, false) => Network::candidate(time)?,
        (None, false, None, true, false) => Network::mainnet()?,
        (None, false, None, false, false) => Network::default(),
        _ => anyhow::bail!("select only one network"),
    };
    match cli.command {
        Command::Network | Command::MainnetPlan => network_report(&net, planning),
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
            let c = store.open(net, Access::Audit)?;
            print_json(&summary(&c, address.as_deref())?)
        }
        Command::Mine { store, to, blocks } => {
            ensure!(valid_id(&to), "invalid mining address");
            let c = store.open(net, Access::Create)?;
            mine(&Mutex::new(c), &to, Some(blocks))
        }
        Command::Inspect { store, address } => {
            let c = store.open(net, Access::Existing)?;
            print_json(&summary(&c, address.as_deref())?)
        }
        Command::Prune { store, keep } => {
            let mut c = store.open(net, Access::Existing)?;
            let removed = c.prune(keep)?;
            let mut report = summary(&c, None)?;
            report["removed_bodies"] = json!(removed);
            print_json(&report)
        }
        Command::Repack { store } => {
            let mut c = store.open(net, Access::Existing)?;
            let stats = c.repack(now())?;
            let mut report = summary(&c, None)?;
            report["archive"] = json!(stats);
            print_json(&report)
        }
        Command::Backup { store, out } => {
            let c = store.open(net, Access::Existing)?;
            let stats = c.backup(&out, now())?;
            let mut report = summary(&c, None)?;
            report["archive"] = json!(stats);
            print_json(&report)
        }
        Command::Recover {
            source,
            data,
            expected_tip,
            use_stored_tip,
        } => {
            let (c, stats) = Chain::recover(&source, &data, net, expected_tip.as_deref(), now())?;
            let mut report = summary(&c, None)?;
            report["archive"] = json!(stats);
            report["independent_tip_supplied"] = json!(!use_stored_tip);
            print_json(&report)
        }
        Command::Export { store, out } => {
            let c = store.open(net, Access::Existing)?;
            ensure!(
                c.pruned_through() == 0,
                "export requires an unpruned archive"
            );
            archive::export(&c, &out)?;
            print_json(&summary(&c, None)?)
        }
        Command::Import {
            store,
            input,
            expected_tip,
        } => {
            let mut c = store.open(net, Access::Create)?;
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
            seed_file,
            prune_keep,
            advertise,
            mine_to,
            blocks,
        } => {
            ensure!(
                mine_to.as_deref().is_none_or(valid_id),
                "invalid mining address"
            );
            let sources = discovery::Sources {
                network: net.id(),
                listen,
                manual: seed,
                files: seed_file,
            };
            let mut seeds = sources.resolve()?;
            let cache = store.directory(&net).join("peers.json");
            let chain = Arc::new(Mutex::new(store.open(net.clone(), Access::Create)?));
            discovery::add_cache(&cache, listen, &mut seeds);
            let bootstrap = sources.configured() || !seeds.is_empty();
            ensure!(
                !net.is_mainnet() || mine_to.is_none() || bootstrap,
                "online mainnet mining requires a bootstrap contact"
            );
            let wait_sync =
                bootstrap && (net.is_testnet() || net.is_candidate() || net.is_mainnet());
            let wait_time = (net.is_candidate() || net.is_mainnet()) && now() < net.start();
            let node = Arc::new(peer::start(Arc::clone(&chain), listen, seeds, advertise)?);
            if !bootstrap {
                eprintln!(
                    "No bootstrap peers. Until contacted this node runs in isolation and local blocks may be replaced."
                );
            }
            let waiting = mine_to.is_some() && (wait_sync || wait_time);
            print_json(
                &json!({"event":"listening","listen":node.local_addr(),"network":net.id(),
                         "domain":net.domain(), "bootstrap":bootstrap, "waiting":waiting,
                         "mining":mine_to.is_some() && !waiting,"monetary":net.is_mainnet()}),
            )?;
            let mut worker = mine_to.map(|address| {
                let mining_node = Arc::clone(&node);
                let chain = Arc::clone(&chain);
                thread::spawn(move || {
                    if waiting {
                        while now() < net.start() || (wait_sync && !mining_node.caught_up()) {
                            thread::sleep(Duration::from_millis(250));
                        }
                        print_json(&json!({"event":"mining_ready","network":net.id()}))?;
                    } else if bootstrap {
                        thread::sleep(Duration::from_secs(2));
                    }
                    drop(mining_node);
                    mine(&chain, &address, blocks)
                })
            });
            let mut refresh = Instant::now();
            let mut last_saved = Vec::new();
            loop {
                if worker.as_ref().is_some_and(thread::JoinHandle::is_finished) {
                    worker
                        .take()
                        .expect("worker")
                        .join()
                        .map_err(|_| anyhow::anyhow!("mining stopped unexpectedly"))??;
                }
                if let Some(keep) = prune_keep {
                    let mut c = lock(&chain)?;
                    let cutoff = c.pruned_through().saturating_add(keep).saturating_add(64);
                    if c.tip().height > cutoff {
                        let removed = c.prune_incremental(keep)?;
                        print_json(&json!({"event":"pruned","removed_bodies":removed,
                                          "pruned_through":c.pruned_through()}))?;
                    }
                }
                if sources.configured() && refresh.elapsed() >= Duration::from_secs(60) {
                    match sources.resolve() {
                        Ok(peers) if !peers.is_empty() => node.refresh_seeds(peers)?,
                        Ok(_) => eprintln!("No seed answers, retaining existing contacts."),
                        Err(e) => eprintln!("Could not refresh seed list: {e}"),
                    }
                    refresh = Instant::now();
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
