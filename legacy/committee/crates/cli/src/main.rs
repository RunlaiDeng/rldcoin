mod builder;
use anyhow::{Context, Result, bail, ensure};
use clap::{Args as ClapArgs, Parser, Subcommand};
use rand::{RngCore, rngs::OsRng};
use rld_node::{
    custody::{Binding, Vault},
    runtime::{Initial, Node},
    service,
    store::{MAX_RECORD, private_create, read_bounded},
    work_pages::{self, WorkCursor},
};
use rld_protocol::{
    codec::{Amount, Blob, Id, decode, encode, hash},
    crypto,
    model::*,
    proof::{self, NativeInput},
    work,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "rld",
    version,
    about = "RLD V5 research node, ML-DSA-65 wallet, public-work miner and operator tools",
    after_help = "Experimental software; not a launched monetary network. The package version is not proof-profile or release qualification. Use `rld profile` for the pinned host profile."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Show this build's pinned V5 segmented replay profile
    Profile,
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    Currency {
        #[command(subcommand)]
        command: CurrencyCommand,
    },
    Domain {
        #[command(subcommand)]
        command: DomainCommand,
    },
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
    Wallet {
        #[command(subcommand)]
        command: WalletCommand,
    },
    Controller {
        #[command(subcommand)]
        command: ControllerCommand,
    },
    /// Search for candidate issuance work (experimental)
    #[command(
        long_about = "Search for candidate issuance work using a previously configured node and local encrypted wallet. Experimental software; not a launched monetary network.",
        after_help = "Requires an independently authenticated currency descriptor and intended node. Supply the required certificate and pin for pinned HTTPS. A found solution or queue acknowledgement is not an earned RLD reward; certified inclusion is required. Mining may earn nothing."
    )]
    Mine(MineArgs),
    /// Check miner configuration offline before opening a wallet
    #[command(
        after_help = "Reads the local public currency descriptor and required TLS certificate. Does not contact a node, open a wallet, mine, or qualify a release."
    )]
    MineCheck(MiningConfig),
    Draft {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        nonce: Option<String>,
        #[arg(long)]
        output: PathBuf,
    },
    ClaimWork {
        #[command(flatten)]
        key: KeyFile,
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        template: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    FamilyId {
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        source: String,
        #[arg(long)]
        destination: String,
        #[arg(long)]
        nonce: String,
        #[arg(long)]
        issuer: PathBuf,
    },
    Handoff {
        #[command(subcommand)]
        action: HandoffAction,
    },
    Relay {
        #[command(flatten)]
        key: KeyFile,
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        spool: PathBuf,
        #[arg(long, default_value_t = 268435456)]
        capacity_bytes: u64,
        #[command(subcommand)]
        action: RelayAction,
    },
    Encode {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Decode {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        input: PathBuf,
    },
}
#[derive(Subcommand)]
enum HandoffAction {
    Draft {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long, required = true)]
        inventory: Vec<PathBuf>,
        #[arg(long)]
        fee_policy: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Build the next public inventory in canonical CBOR from a reviewed draft.
    Inventory {
        #[arg(long)]
        draft: PathBuf,
        #[arg(long, required = true)]
        inventory: Vec<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify and archive a successor inventory beside RLD_PUBLIC_INVENTORY.
    Install {
        #[arg(long)]
        draft: PathBuf,
        #[arg(long)]
        input: PathBuf,
        /// Write the bound admission receipt for handoff assembly.
        #[arg(long)]
        output: PathBuf,
    },
    Attest {
        #[command(flatten)]
        key: KeyFile,
        #[arg(long)]
        draft: PathBuf,
        #[arg(long)]
        new: bool,
        /// Incoming validator vault. With --password-stdin both vaults must share the password.
        #[arg(long, required_if_eq("new", "true"), requires = "new")]
        signer: Option<PathBuf>,
        /// Separately retained head of the incoming validator vault.
        #[arg(long, required_if_eq("new", "true"), requires = "new")]
        signer_head: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify all attestations and include the first quorum in identity order on each side.
    Assemble {
        #[arg(long)]
        draft: PathBuf,
        #[arg(long)]
        admission: PathBuf,
        #[arg(long, required = true)]
        old_attestation: Vec<PathBuf>,
        #[arg(long, required = true)]
        new_attestation: Vec<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoffDraft {
    currency: Currency,
    previous: Configuration,
    prestate: Id,
    next: Configuration,
}

impl HandoffDraft {
    fn validate(&self) -> Result<()> {
        self.currency.validate()?;
        ensure!(
            rld_node::matches_executable(&self.currency)?,
            "handoff profile"
        );
        for config in [&self.previous, &self.next] {
            config.validate()?;
            ensure!(
                config.currency == self.currency.id()
                    && config.domain == self.currency.bootstrap
                    && config.limits == self.currency.limits
                    && config.epoch == config.pool_epoch
                    && config.first_sequence > config.epoch
                    && (config.epoch != 0 || config.first_sequence == 1)
                    && matches!(config.validators.len(), 1 | 4),
                "handoff currency, domain, limits or validator roster"
            );
            config.fee_policy.validate_for(&self.currency)?;
        }
        let (old, new) = (&self.previous, &self.next);
        ensure!(
            self.prestate != Id::ZERO
                && old.initial_anchor == new.initial_anchor
                && old.custody_profile == new.custody_profile
                && old.succession == new.succession
                && old.signature_profile == new.signature_profile
                && old.epoch.checked_add(1) == Some(new.epoch)
                && old.pool_epoch.checked_add(1) == Some(new.pool_epoch),
            "handoff prestate, profiles or epoch"
        );
        let height = new
            .first_sequence
            .checked_sub(2)
            .context("handoff position")?;
        ensure!(
            rld_protocol::replay::remaining_keys(old, height)? > 0,
            "no current key for handoff"
        );
        Ok(())
    }

    fn quorum(&self, mut signatures: Vec<Signature>, incoming: bool) -> Result<Vec<Signature>> {
        let (config, tag) = if incoming {
            (&self.next, "RLD-HANDOFF-ACK")
        } else {
            (&self.previous, "RLD-HANDOFF-AUTHORIZATION")
        };
        signatures.sort_by_key(|s| s.key);
        crypto::identity_attestations(
            config,
            &signatures,
            &rld_protocol::codec::tagged(
                tag,
                self.currency.id(),
                &(self.previous.id(), &self.next, self.prestate),
            ),
        )?;
        // Only after authenticating all supplied signatures can we reduce
        // the sorted list to a deterministic, bounded quorum.
        signatures.truncate(config.quorum()?);
        Ok(signatures)
    }

    fn admission_input(&self, paths: &[PathBuf]) -> Result<Vec<u8>> {
        self.validate()?;
        ensure!(
            paths.len() == self.next.validators.len(),
            "handoff inventories"
        );
        let mut inventories = paths
            .iter()
            .map(|p| json::<PublicInventory>(p))
            .collect::<Result<Vec<_>>>()?;
        inventories.sort_by_key(|i| i.validator);
        let witness = AdmissionWitness {
            currency: self.currency.clone(),
            configuration: self.next.clone(),
            inventories,
        };
        proof::execute_admission(&witness)?;
        rld_protocol::codec::encode_bounded(
            &NativeInput::Admission(Box::new(witness)),
            rld_protocol::replay::INVENTORY_LIMIT,
        )
    }

    fn install(&self, bytes: &[u8]) -> Result<Blob> {
        self.validate()?;
        // Check the reviewed target before publishing anything to the archive.
        let NativeInput::Admission(witness) = decode(bytes, rld_protocol::replay::INVENTORY_LIMIT)?
        else {
            bail!("expected a validator inventory")
        };
        ensure!(
            witness.currency == self.currency && witness.configuration == self.next,
            "inventory differs from handoff draft"
        );
        drop(witness);
        let (_, _, receipt) = rld_protocol::replay::install_inventory(bytes)?;
        Ok(receipt)
    }
}
#[derive(Subcommand)]
enum RelayAction {
    Export {
        #[arg(long, default_value_t = 0)]
        cursor: usize,
        #[arg(long)]
        output: PathBuf,
    },
    Import {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        pinned_sender: String,
        #[arg(long)]
        receipt: PathBuf,
    },
}
#[derive(Clone, ClapArgs)]
struct KeyFile {
    /// Encrypted local key vault file
    #[arg(long)]
    key: PathBuf,
    /// Separately retained latest-head file for that vault
    #[arg(long)]
    key_head: PathBuf,
    /// Read the vault password from standard input instead of the terminal prompt
    #[arg(long)]
    password_stdin: bool,
}
#[derive(Clone, ClapArgs)]
struct StoreArgs {
    #[arg(long)]
    store: PathBuf,
    #[arg(long)]
    latest_head: PathBuf,
}
#[derive(Clone, ClapArgs)]
struct Api {
    /// Pinned HTTPS node URL (TLS 1.3, X25519MLKEM768)
    #[arg(long)]
    node: String,
    /// Trusted TLS certificate PEM file; supply together with --tls-pin
    #[arg(long)]
    tls_certificate: Option<PathBuf>,
    /// SHA-256 digest of the intended server end-entity certificate in DER form (hex)
    #[arg(long)]
    tls_pin: Option<String>,
}
#[derive(Subcommand)]
enum KeyCommand {
    Create(KeyFile),
    Public(KeyFile),
    Recover(KeyFile),
    Validator {
        #[command(flatten)]
        output: KeyFile,
        #[arg(long)]
        identity_key: PathBuf,
        #[arg(long)]
        identity_head: PathBuf,
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        domain: String,
        #[arg(long, default_value_t = 0)]
        epoch: u64,
        #[arg(long, default_value_t = 0)]
        pool_epoch: u64,
        #[arg(long)]
        public_inventory: PathBuf,
    },
}
#[derive(Subcommand)]
enum CurrencyCommand {
    Draft {
        #[arg(long)]
        bootstrap_identity: PathBuf,
        #[arg(long, required = true)]
        bootstrap_validator: Vec<String>,
        /// Optional independent copy of this binary's pinned V5 profile
        #[arg(long)]
        proof_profile: Option<PathBuf>,
        #[arg(long, default_value = "research", value_parser = ["research"])]
        network: String,
        /// First eligible research Mint in Unix seconds.
        #[arg(long)]
        issuance_start: Option<u64>,
        #[arg(long)]
        output: PathBuf,
    },
    Inspect {
        #[arg(long)]
        input: PathBuf,
    },
}
#[derive(Subcommand)]
enum DomainCommand {
    /// Verify the full public inventory of a new V5 research domain.
    ReplayAdmission {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Identity {
        #[command(flatten)]
        key: KeyFile,
        #[arg(long)]
        nonce: Option<String>,
        #[arg(long)]
        output: PathBuf,
    },
    Draft {
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long, required = true)]
        inventory: Vec<PathBuf>,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        fee_policy: Option<PathBuf>,
    },
    Admission {
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        configuration: PathBuf,
        #[arg(long, required = true)]
        inventory: Vec<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    Attest {
        #[command(flatten)]
        key: KeyFile,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long)]
        configuration: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Assemble {
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long)]
        configuration: PathBuf,
        #[arg(long)]
        admission: PathBuf,
        #[arg(long, required = true)]
        attestation: Vec<PathBuf>,
        #[arg(long)]
        identity_signature: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
}
#[derive(Subcommand)]
enum NodeCommand {
    Init {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        genesis: PathBuf,
    },
    Serve {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        signer: Vec<PathBuf>,
        #[arg(long)]
        signer_head: Vec<PathBuf>,
        #[arg(long)]
        transport_key: PathBuf,
        #[arg(long)]
        transport_head: PathBuf,
        #[arg(long)]
        password_stdin: bool,
    },
    Recover(StoreArgs),
    Inspect(StoreArgs),
    Archive(StoreArgs),
    RecoveryDraft {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        controller: String,
        #[arg(long)]
        output: PathBuf,
    },
    Closure {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        at: u64,
        #[arg(long)]
        coupon: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    StateWitness {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        at: u64,
        #[arg(long)]
        collection: String,
        #[arg(long)]
        key: String,
        #[arg(long)]
        output: PathBuf,
    },
    StateProof {
        #[command(flatten)]
        api: Api,
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        checkpoint: String,
        #[arg(long)]
        at: u64,
        #[arg(long)]
        collection: String,
        #[arg(long)]
        key: String,
        #[arg(long)]
        output: PathBuf,
    },
    Funding {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        at: u64,
        #[arg(long)]
        service: String,
        #[arg(long)]
        output: PathBuf,
    },
    Coupon {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        at: u64,
        #[arg(long)]
        family: PathBuf,
        #[arg(long)]
        index: u32,
        #[arg(long)]
        output: PathBuf,
    },
    Witness {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        at: u64,
        #[arg(long)]
        output: PathBuf,
    },
    /// Export a bounded, complete Mint index from local history
    MintIndexWitness {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        at: u64,
        #[arg(long)]
        output: PathBuf,
    },
    /// Rebuild and verify the complete Mint index locally
    MintIndexCertificate {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        at: u64,
        #[arg(long)]
        output: PathBuf,
    },
    /// Export a verified checkpoint as canonical CBOR for independent replay.
    Certificate {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        at: u64,
        /// Instead attach an explicit receipt and write the assembled certificate as JSON.
        #[arg(long)]
        receipt: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Read a node's reported status without certifying its state
    #[command(
        after_help = "Checks the response shape and protocol only. A status report is not verification of a checkpoint, node readiness, or release qualification."
    )]
    Status(Api),
    Submit {
        #[command(flatten)]
        api: Api,
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        operation: PathBuf,
    },
}
#[derive(Subcommand)]
enum WalletCommand {
    Sign {
        #[command(flatten)]
        key: KeyFile,
        #[arg(long)]
        operation: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    Balance {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        public_key: String,
    },
    /// Prepare an unsigned research-domain payment at a trusted certified checkpoint.
    RemoteDraft {
        #[command(flatten)]
        api: Api,
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        domain: String,
        #[arg(long)]
        height: u64,
        #[arg(long)]
        checkpoint: String,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    RemoteBalance {
        #[command(flatten)]
        api: Api,
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        public_key: String,
    },
}
#[derive(Subcommand)]
enum ControllerCommand {
    Witness {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        controller: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify a native controller witness locally and propose its release
    Release {
        #[command(flatten)]
        api: Api,
        #[arg(long)]
        witness: PathBuf,
    },
    CancelDraft {
        #[command(flatten)]
        store: StoreArgs,
        #[arg(long)]
        controller: String,
        #[arg(long)]
        output: PathBuf,
    },
    CancelFetch {
        #[command(flatten)]
        api: Api,
        #[arg(long)]
        currency: PathBuf,
        #[arg(long)]
        original_operation: PathBuf,
        #[arg(long)]
        controller_output: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    CancelSign {
        #[command(flatten)]
        key: KeyFile,
        #[arg(long)]
        controller: PathBuf,
        #[arg(long)]
        draft: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    CancelSubmit {
        #[command(flatten)]
        api: Api,
        #[arg(long)]
        input: PathBuf,
    },
}
#[derive(ClapArgs)]
struct MineArgs {
    /// Exit after the first submission attempt, including an uncertain reply
    #[arg(long)]
    stop_after_submit: bool,
    /// Read a single password line and stop when the parent closes stdin
    #[arg(long, requires = "password_stdin")]
    stop_on_stdin_eof: bool,
    #[command(flatten)]
    config: MiningConfig,
    #[command(flatten)]
    key: KeyFile,
}
#[derive(ClapArgs)]
struct MiningConfig {
    #[command(flatten)]
    api: Api,
    /// Independently authenticated currency descriptor JSON
    #[arg(long)]
    currency: PathBuf,
    /// Require this domain ID on every work page before spending CPU
    #[arg(long, value_parser = Id::parse)]
    expected_domain: Option<Id>,
    /// Signed research domain genesis to verify locally with the three expected IDs
    #[arg(long)]
    genesis: Option<PathBuf>,
    /// Independently authenticated genesis checkpoint ID
    #[arg(long, value_parser = Id::parse)]
    expected_genesis: Option<Id>,
    /// Permanent configuration anchor to check on every page, including after handoffs
    #[arg(long, value_parser = Id::parse)]
    expected_initial_anchor: Option<Id>,
    /// CPU workers, 1-64; at least 64 MiB per worker plus process overhead
    #[arg(long, default_value_t = 1)]
    threads: usize,
    /// Target search-round seconds, 1-60, before refreshing available work
    #[arg(long, default_value_t = 2)]
    refresh_seconds: u64,
}
fn random() -> Id {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    Id(bytes)
}
fn json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&read_bounded(path, MAX_RECORD)?)?)
}
fn save<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    #[cfg(windows)]
    {
        rld_node::store::windows::publish_new(path, &bytes)
    }
    #[cfg(not(windows))]
    {
        private_create(path, &bytes)?;
        rld_node::store::sync_dir(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )
    }
}
fn password(stdin: bool, label: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = if stdin {
        let mut value = Vec::new();
        io::stdin().take(4097).read_to_end(&mut value)?;
        while value.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            value.pop();
        }
        value
    } else {
        rpassword::prompt_password(format!("Password for {}: ", label.display()))?.into_bytes()
    };
    ensure!(!bytes.is_empty() && bytes.len() <= 4096, "password length");
    Ok(Zeroizing::new(bytes))
}
fn open_key(args: &KeyFile) -> Result<Vault> {
    let secret = password(args.password_stdin, &args.key)?;
    Vault::open(&args.key, &args.key_head, &secret)
}
fn open_node(args: &StoreArgs) -> Result<Node> {
    Node::open(&args.store, &args.latest_head, false)
}
fn read_currency(path: &Path) -> Result<Currency> {
    let c: Currency = json(path)?;
    ensure!(c.network == "research", "V5 requires a research currency");
    c.validate()?;
    ensure!(
        rld_node::matches_executable(&c)?,
        "currency program binding differs from this executable; retain old currency/state and use its matching release"
    );
    Ok(c)
}
fn client(api: &Api) -> Result<reqwest::Client> {
    let url = reqwest::Url::parse(&api.node)?;
    ensure!(url.scheme() == "https", "pinned HTTPS required");
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "plain node endpoint required"
    );
    if let (Some(cert), Some(pin)) = (&api.tls_certificate, &api.tls_pin) {
        return service::peer_client(&rld_node::transport::Peer {
            identity: Id::ZERO,
            domain: Id::ZERO,
            endpoint: api.node.clone(),
            certificate_pem: cert.to_string_lossy().into_owned(),
            certificate_sha256: Id::parse(pin)?,
        });
    }
    bail!("TLS certificate and pin must be supplied together (--tls-certificate and --tls-pin)")
}
async fn response(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let status = response.status();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes
                .len()
                .checked_add(chunk.len())
                .is_some_and(|n| n <= rld_protocol::MAX_CAPSULE),
            "response size"
        );
        bytes.extend_from_slice(&chunk);
    }
    ensure!(
        status.is_success(),
        "node rejected request: {}",
        String::from_utf8_lossy(&bytes)
    );
    Ok(bytes)
}
async fn get(api: &Api, path: &str) -> Result<Vec<u8>> {
    let client = client(api)?;
    let url = format!("{}{}", api.node.trim_end_matches('/'), path);
    let mut reply = client.get(&url).send().await?;
    if reply.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        // Only this read-only GET may be retried. A long server request is
        // not silently shortened, and a signed submission never uses get().
        let delay = mining_retry_after(reply.headers()).unwrap_or(Duration::from_secs(1));
        if delay <= Duration::from_secs(2) {
            drop(reply);
            tokio::time::sleep(delay).await;
            reply = client.get(&url).send().await?;
        }
        ensure!(
            reply.status() != reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "node temporarily unavailable (HTTP 503); no verified result"
        );
    }
    response(reply).await
}
// Only require the fields that identify a status observation. Leave other
// fields intact for operators and allow nodes to add diagnostics over time.
#[derive(serde::Deserialize)]
struct NodeStatusHeader {
    protocol: String,
    #[serde(rename = "currency")]
    _currency: Id,
    #[serde(rename = "domain")]
    _domain: Id,
    #[serde(rename = "height")]
    _height: u64,
    #[serde(rename = "checkpoint")]
    _checkpoint: Id,
}

fn node_status_observation(bytes: Vec<u8>) -> Result<String> {
    let body = String::from_utf8(bytes).context("invalid RLD node status response")?;
    ensure!(
        body.trim_start().starts_with('{'),
        "expected an RLD node status JSON object"
    );
    let header: NodeStatusHeader =
        serde_json::from_str(&body).context("invalid RLD node status response")?;
    ensure!(
        header.protocol == rld_protocol::PROTOCOL,
        "unexpected protocol in node status response"
    );
    Ok(body)
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct CandidateQueueAcknowledgement {
    queued: bool,
    settled: bool,
}

async fn submit_controller_candidate(
    api: &Api,
    payload: &rld_protocol::consensus::Payload,
) -> Result<()> {
    let client = client(api)?;
    let url = format!("{}/v1/candidate", api.node.trim_end_matches('/'));
    let ack = async {
        let body = post_queue_acknowledgement(&client, &url, payload).await?;
        let pending: CandidateQueueAcknowledgement =
            serde_json::from_slice(&body).context("invalid controller queue acknowledgement")?;
        ensure!(pending.queued && !pending.settled, "controller candidate was not acknowledged as pending");
        Ok::<_, anyhow::Error>(pending)
    }
    .await
    .context("Controller queue acknowledgement not confirmed; check the certified outcome before trying again")?;
    println!("{}", serde_json::to_string(&ack)?);
    Ok(())
}
fn ensure_wallet_authorization_capacity(op: &Operation, requested: Option<&Owner>) -> Result<()> {
    // Match the native cap on owner authorization groups, not the separate
    // threshold or member limit inside each group.
    const MAX_OWNER_GROUPS: usize = 64;
    ensure!(
        op.authorizations.len() <= MAX_OWNER_GROUPS,
        "authorization group limit (64): draft already exceeds the native limit"
    );
    if let Some(policy) = requested {
        ensure!(
            op.authorizations.len() < MAX_OWNER_GROUPS
                || op.authorizations.iter().any(|group| &group.owner == policy),
            "authorization group limit (64): cannot add another owner policy"
        );
    }
    Ok(())
}

// A cosigner may still be missing, but every existing signature must already
// satisfy the native membership, ordering and uniqueness requirements.
fn check_partial_authorization(group: &Authorization, bytes: &[u8]) -> Result<()> {
    group.owner.validate()?;
    ensure!(
        group.signatures.len() <= group.owner.keys.len()
            && group
                .signatures
                .windows(2)
                .all(|pair| pair[0].key < pair[1].key),
        "duplicate or unsorted prior signatures"
    );
    for sig in &group.signatures {
        ensure!(group.owner.keys.contains(&sig.key), "unknown prior signer");
        crypto::verify_signature(sig, bytes)?;
    }
    Ok(())
}

fn check_cancel_draft(c: &Controller, cancel: &Cancellation) -> Result<()> {
    ensure!(
        cancel.controller == c.id
            && cancel.authorization.owner == c.ticket.cancel_policy
            && cancel.source_header.currency == c.configuration.currency
            && cancel.source_header.domain == c.source
            && cancel.source_header.configuration == c.configuration.id()
            && cancel.qc.votes.is_empty(),
        "cancellation draft does not match controller, birth or owner policy"
    );
    c.configuration.validate()?;
    ensure!(
        c.coupon.proof == rld_node::executable_profile()?,
        "cancellation must use this executable's V5 profile"
    );
    proof::validate_controller(c)?;
    proof::validate_terminal(c, cancel.source_header.id(), &cancel.terminal, 2)?;
    check_partial_authorization(&cancel.authorization, &proof::cancellation_bytes(c))
}

fn add_signature(op: &mut Operation, policy: Option<Owner>, key: &KeyFile) -> Result<()> {
    let bytes = op.signing_bytes();
    let mut groups = std::collections::BTreeSet::new();
    for group in &op.authorizations {
        ensure!(
            groups.insert(group.owner.id(op.currency)),
            "duplicate owner authorization group"
        );
        check_partial_authorization(group, &bytes)?;
    }
    let vault = open_key(key)?;
    let policy = policy.unwrap_or_else(|| Owner {
        threshold: 1,
        keys: vec![vault.binding().identity],
    });
    policy.validate()?;
    ensure_wallet_authorization_capacity(op, Some(&policy))?;
    let signature = vault.sign_owner(&policy, &bytes)?;
    if let Some(a) = op.authorizations.iter_mut().find(|a| a.owner == policy) {
        if !a.signatures.iter().any(|s| s.key == signature.key) {
            a.signatures.push(signature);
            a.signatures.sort_by_key(|s| s.key);
        }
    } else {
        op.authorizations.push(Authorization {
            owner: policy,
            signatures: vec![signature],
        });
    }
    op.authorizations.sort_by_key(|a| a.owner.id(op.currency));
    Ok(())
}
fn mint_index_witness(node: &Node, at: u64) -> Result<rld_protocol::mints::index::Witness> {
    let state = node.core.state_at(at)?;
    let currency = &node.core.initial.currency;
    let budget =
        rld_protocol::permanent::capture::Budget::new(currency.limits.receipt_bytes as usize, 0)?;
    let mut records = Vec::new();
    for record in state.mints.records() {
        let record = record?;
        budget.charge(&record)?;
        records.push(record);
    }
    Ok(rld_protocol::mints::index::Witness {
        currency: currency.clone(),
        home: state.domain,
        predecessor: None,
        complete: Some(records),
        steps: vec![],
    })
}

fn controller_witness(node: &Node, id: Id) -> Result<proof::ControllerWitness> {
    let creation = node.core.creation(id)?;
    let c = &creation.controller;
    let birth = node
        .core
        .state
        .births
        .get(id)?
        .context("controller birth")?;
    let record = node
        .core
        .history
        .at(birth.sequence)?
        .context("preparation record")?;
    let material = record
        .batch
        .operations
        .iter()
        .find_map(|op| match &op.command {
            CommandProtocol::PreparePayment {
                ticket, material, ..
            }
            | CommandProtocol::PrepareClaim {
                ticket, material, ..
            } if ticket.id == id => Some(material.clone()),
            _ => None,
        })
        .context("preparation material")?;
    let m: Material = decode(&material.0, rld_protocol::MAX_CAPSULE)?;
    let terminal = Terminal {
        currency: node.core.state.currency,
        controller: id,
        initial: hash("RLD-CONTROLLER", node.core.state.currency, c),
        source_checkpoint: creation.source.header.id(),
        decision: 1,
        ticket_or_return: c.ticket.digest(node.core.state.currency),
        material_root: c.material_root,
    };
    Ok(proof::ControllerWitness {
        currency: node.core.initial.currency.clone(),
        creation,
        terminal,
        material,
        covers: m.covers,
        cancellation_authorization: None,
    })
}
use rld_protocol::model::Command as CommandProtocol;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = Cli::parse();
    match args.command {
        Command::Profile => {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({"source_digest":rld_node::executable_source_digest(),"proof_profile":rld_node::executable_profile()?})
                )?
            )
        }
        Command::Handoff { action } => match action {
            HandoffAction::Draft {
                store,
                inventory,
                fee_policy,
                output,
            } => {
                let node = open_node(&store)?;
                let state = &node.core.state;
                ensure!(
                    matches!(inventory.len(), 1 | 4),
                    "handoff requires one or four validators"
                );
                let mut inventories = inventory
                    .iter()
                    .map(|p| json::<PublicInventory>(p))
                    .collect::<Result<Vec<_>>>()?;
                inventories.sort_by_key(|i| i.validator);
                let mut next = state.configuration.clone();
                next.epoch = next.epoch.checked_add(1).context("epoch exhaustion")?;
                next.pool_epoch = next
                    .pool_epoch
                    .checked_add(1)
                    .context("pool epoch exhaustion")?;
                next.first_sequence = state
                    .sequence
                    .checked_add(2)
                    .context("sequence exhaustion")?;
                next.validators = inventories
                    .iter()
                    .map(|i| Validator {
                        identity: i.validator,
                        native_root: Id::ZERO,
                        controller_root: Id::ZERO,
                    })
                    .collect();
                if let Some(p) = fee_policy {
                    next.fee_policy = json(&p)?;
                }
                for (i, inv) in inventories.iter().enumerate() {
                    next.validators[i].native_root =
                        crypto::validate_inventory(&next, inv.validator, false, &inv.native)?;
                    next.validators[i].controller_root =
                        crypto::validate_inventory(&next, inv.validator, true, &inv.controller)?;
                }
                let draft = HandoffDraft {
                    currency: node.core.initial.currency.clone(),
                    previous: state.configuration.clone(),
                    prestate: state.root()?,
                    next,
                };
                draft.validate()?;
                save(&output, &draft)?;
            }
            HandoffAction::Inventory {
                draft,
                inventory,
                output,
            } => {
                let draft: HandoffDraft = json(&draft)?;
                private_create(&output, &draft.admission_input(&inventory)?)?;
            }
            HandoffAction::Install {
                draft,
                input,
                output,
            } => {
                let draft: HandoffDraft = json(&draft)?;
                let bytes = read_bounded(&input, rld_protocol::replay::INVENTORY_LIMIT)?;
                let receipt = draft.install(&bytes)?;
                private_create(&output, &encode(&receipt))?;
                println!(
                    "{}",
                    serde_json::json!({
                        "configuration": draft.next.id(),
                        "epoch": draft.next.epoch,
                        "inventory_sha256": Id::digest(&bytes),
                        "first_sequence": draft.next.first_sequence,
                    })
                );
            }
            HandoffAction::Attest {
                key,
                draft,
                new,
                signer,
                signer_head,
                output,
            } => {
                let draft: HandoffDraft = json(&draft)?;
                draft.validate()?;
                let config = if new { &draft.next } else { &draft.previous };
                let secret = password(key.password_stdin, &key.key)?;
                let mut vault = Vault::open(&key.key, &key.key_head, &secret)?;
                ensure!(
                    vault.binding().purpose == "wallet-identity"
                        && config
                            .validators
                            .iter()
                            .any(|v| v.identity == vault.binding().identity),
                    "use the designated handoff identity wallet"
                );
                if new {
                    let path = signer.context("missing incoming validator vault")?;
                    let head = signer_head.context("missing incoming validator head")?;
                    let pass = if key.password_stdin {
                        secret
                    } else {
                        password(false, &path)?
                    };
                    let incoming = Vault::open(&path, &head, &pass)?;
                    ensure!(
                        incoming.binding().identity == vault.binding().identity,
                        "incoming signer and identity wallet differ"
                    );
                    let start = config
                        .first_sequence
                        .checked_sub(1)
                        .context("incoming height")?;
                    incoming.activation_cursor(config, start)?;
                } else {
                    ensure!(
                        signer.is_none() && signer_head.is_none(),
                        "incoming signer requires --new"
                    );
                }
                let tag = if new {
                    "RLD-HANDOFF-ACK"
                } else {
                    "RLD-HANDOFF-AUTHORIZATION"
                };
                let bytes = rld_protocol::codec::tagged(
                    tag,
                    draft.currency.id(),
                    &(draft.previous.id(), &draft.next, draft.prestate),
                );
                let scope = hash(
                    "RLD-HANDOFF-APPROVAL-SCOPE",
                    draft.currency.id(),
                    &(
                        tag,
                        draft.next.domain,
                        draft.next.epoch,
                        draft.next.first_sequence,
                    ),
                );
                save(&output, &vault.sign_approval(scope, &bytes)?)?;
            }
            HandoffAction::Assemble {
                draft,
                admission,
                old_attestation,
                new_attestation,
                output,
            } => {
                let draft: HandoffDraft = json(&draft)?;
                draft.validate()?;
                let old = old_attestation
                    .iter()
                    .map(|p| json::<Signature>(p))
                    .collect::<Result<Vec<_>>>()?;
                let new = new_attestation
                    .iter()
                    .map(|p| json::<Signature>(p))
                    .collect::<Result<Vec<_>>>()?;
                let old = draft.quorum(old, false)?;
                let new = draft.quorum(new, true)?;
                let admission = InventoryAdmission {
                    configuration: draft.next.id(),
                    receipt: decode(
                        &read_bounded(&admission, rld_protocol::MAX_RECEIPT + 128)?,
                        rld_protocol::MAX_RECEIPT + 128,
                    )?,
                };
                proof::Verifier {
                    currency: &draft.currency,
                }
                .admission(&draft.next, &admission)?;
                let op = Operation {
                    currency: draft.currency.id(),
                    home: draft.next.domain,
                    nonce: random(),
                    command: CommandProtocol::Handoff(Handoff {
                        next: draft.next,
                        new_acknowledgments: new,
                        admission,
                        old_authorizations: old,
                    }),
                    covers: vec![],
                    authorizations: vec![],
                };
                save(&output, &op)?;
            }
        },
        Command::Relay {
            key,
            currency,
            spool,
            capacity_bytes,
            action,
        } => {
            let currency = read_currency(&currency)?;
            let mut vault = open_key(&key)?;
            let spool =
                rld_node::transport::Spool::open(&spool, currency.id(), capacity_bytes, 4096)?;
            match action {
                RelayAction::Export { cursor, output } => {
                    let bundle =
                        rld_node::offline::export(&spool, currency.id(), &mut vault, cursor)?;
                    private_create(&output, &encode(&bundle))?;
                }
                RelayAction::Import {
                    input,
                    pinned_sender,
                    receipt,
                } => {
                    let bundle: rld_node::offline::Bundle = decode(
                        &read_bounded(&input, rld_protocol::MAX_CAPSULE)?,
                        rld_protocol::MAX_CAPSULE,
                    )?;
                    let ack = rld_node::offline::import(
                        &spool,
                        currency.id(),
                        &mut vault,
                        Id::parse(&pinned_sender)?,
                        &bundle,
                    )?;
                    save(&receipt, &ack)?;
                    println!(
                        "bytes durably retained; ledger acceptance and spendability require native verification"
                    );
                }
            }
        }
        Command::Draft {
            store,
            request,
            nonce,
            output,
        } => {
            let node = open_node(&store)?;
            let nonce = nonce
                .map(|s| Id::parse(&s))
                .transpose()?
                .unwrap_or_else(random);
            let op = builder::build(&node.core.state, nonce, json(&request)?)?;
            save(&output, &op)?;
            println!("unsigned draft {}; inputs remain unreserved", op.id());
        }
        Command::FamilyId {
            currency,
            source,
            destination,
            nonce,
            issuer,
        } => {
            let c = read_currency(&currency)?;
            println!(
                "{}",
                builder::family_id(
                    c.id(),
                    Id::parse(&source)?,
                    Id::parse(&destination)?,
                    Id::parse(&nonce)?,
                    &json::<Owner>(&issuer)?
                )
            );
        }
        Command::ClaimWork {
            key,
            currency,
            template,
            output,
        } => {
            let currency = read_currency(&currency)?;
            let vault = open_key(&key)?;
            let mut w: PlacementWork = json(&template)?;
            ensure!(
                w.claimant.threshold == 1 && w.claimant.keys == vec![vault.binding().identity],
                "single-owner work search; threshold owners may independently combine exact raw claim authorizations"
            );
            let weight = w.range.hi.checked_sub(w.range.lo).context("range bounds")?;
            ensure!((1..=256).contains(&weight), "claim range size");
            loop {
                let bytes = work::claim_bytes(currency.id(), &w);
                if work::meets(work::evaluate(currency.id(), &bytes)?, weight) {
                    w.authorization = Authorization {
                        owner: w.claimant.clone(),
                        signatures: vec![vault.sign_owner(&w.claimant, &bytes)?],
                    };
                    work::verify_claim(currency.id(), &w)?;
                    save(&output, &w)?;
                    println!("placement work found; no slots or money have moved");
                    break;
                }
                w.nonce = random();
            }
        }
        Command::Key { command } => match command {
            KeyCommand::Create(args) => {
                let secret = password(args.password_stdin, &args.key)?;
                let key = Vault::create_wallet(&args.key, &args.key_head, &secret)?;
                println!(
                    "{}",
                    serde_json::json!({"public_key":key,"private_key_written_to":args.key,"latest_head":args.key_head})
                );
            }
            KeyCommand::Recover(args) => {
                let secret = password(args.password_stdin, &args.key)?;
                Vault::recover_publication(&args.key, &args.key_head, &secret)?;
                println!("retained publication reconciled; no new signature created");
            }
            KeyCommand::Public(args) => {
                let vault = open_key(&args)?;
                println!("{}", vault.binding().identity);
            }
            KeyCommand::Validator {
                output,
                identity_key,
                identity_head,
                currency,
                domain,
                epoch,
                pool_epoch,
                public_inventory,
            } => {
                let currency = read_currency(&currency)?;
                let secret = password(output.password_stdin, &output.key)?;
                let identity = Vault::open(&identity_key, &identity_head, &secret)?;
                let binding = Binding {
                    currency: currency.id(),
                    domain: Id::parse(&domain)?,
                    identity: identity.binding().identity,
                    epoch,
                    pool_epoch,
                    purpose: "validator".into(),
                };
                let inventory = Vault::create_validator(
                    &output.key,
                    &output.key_head,
                    &secret,
                    binding,
                    &identity,
                )?;
                save(&public_inventory, &inventory)?;
                println!("public inventory: {}", public_inventory.display());
            }
        },
        Command::Currency { command } => match command {
            CurrencyCommand::Draft {
                bootstrap_identity,
                bootstrap_validator,
                proof_profile,
                network,
                issuance_start,
                output,
            } => {
                let identity: DomainIdentity = json(&bootstrap_identity)?;
                let mut validators = bootstrap_validator
                    .iter()
                    .map(|s| Id::parse(s))
                    .collect::<Result<Vec<_>>>()?;
                validators.sort();
                let issuance_start = issuance_start.unwrap_or(utc_seconds()?);
                let proof = match proof_profile {
                    Some(path) => json(&path)?,
                    None => rld_node::executable_profile()?,
                };
                let currency = Currency {
                    bootstrap: identity.id(),
                    roots: rld_protocol::ROOTS,
                    slots: rld_protocol::SLOTS,
                    reward: Amount(rld_protocol::REWARD),
                    atoms: Amount(rld_protocol::ATOMS),
                    cap: Amount(rld_protocol::CAP),
                    proof,
                    limits: Limits::default(),
                    succession: Id::digest(b"RLD-HANDOFF-1"),
                    work_profile: work::profile_id(),
                    encoding: rld_protocol::ENCODING.into(),
                    bootstrap_validators: validators,
                    network,
                    issuance_start,
                };
                currency.validate()?;
                ensure!(
                    rld_node::matches_executable(&currency)?,
                    "draft must use this executable's pinned V5 profile"
                );
                save(&output, &currency)?;
                println!("{}", currency.id());
            }
            CurrencyCommand::Inspect { input } => {
                let currency = read_currency(&input)?;
                println!(
                    "{}",
                    serde_json::json!({
                        "currency": currency.id(),
                        "cap_RLD": (currency.cap.0 / currency.atoms.0).to_string(),
                        "reward_RLD": (currency.reward.0 / currency.atoms.0).to_string(),
                        "unique_slots": u64::from(currency.roots) * u64::from(currency.slots),
                        "initial_allocation_RLD": "0",
                        "network": currency.network,
                        "proof": currency.proof,
                    })
                );
            }
        },
        Command::Domain { command } => match command {
            DomainCommand::Identity { key, nonce, output } => {
                let vault = open_key(&key)?;
                let identity = DomainIdentity {
                    key: vault.binding().identity,
                    nonce: nonce
                        .map(|s| Id::parse(&s))
                        .transpose()?
                        .unwrap_or_else(random),
                };
                save(&output, &identity)?;
                println!("{}", identity.id());
            }
            DomainCommand::Draft {
                currency,
                identity,
                inventory,
                output,
                fee_policy,
            } => {
                let currency = read_currency(&currency)?;
                let identity: DomainIdentity = json(&identity)?;
                let mut inventories = inventory
                    .iter()
                    .map(|p| json::<PublicInventory>(p))
                    .collect::<Result<Vec<_>>>()?;
                inventories.sort_by_key(|i| i.validator);
                let validators = inventories
                    .iter()
                    .map(|i| Validator {
                        identity: i.validator,
                        native_root: Id::ZERO,
                        controller_root: Id::ZERO,
                    })
                    .collect();
                let mut config = Configuration {
                    currency: currency.id(),
                    domain: identity.id(),
                    epoch: 0,
                    first_sequence: 1,
                    pool_epoch: 0,
                    validators,
                    initial_anchor: Id::ZERO,
                    succession: Id::digest(b"RLD-HANDOFF-1"),
                    signature_profile: Id::digest(b"RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"),
                    custody_profile: Id::digest(b"RLD-SOFTWARE-CUSTODY-UNQUALIFIED-1"),
                    limits: Limits::default(),
                    fee_policy: if let Some(path) = fee_policy {
                        json(&path)?
                    } else {
                        let owner = Owner {
                            threshold: 1,
                            keys: vec![identity.key],
                        };
                        FeePolicy {
                            service_owner: owner.clone(),
                            archive_owner: owner.clone(),
                            archive_custodians: owner,
                            minimum_service: Amount(1),
                            minimum_archive: Amount(1),
                            minimum_work_author: Amount(1),
                        }
                    },
                };
                config.fee_policy.validate_for(&currency)?;
                for (i, inventory) in inventories.iter().enumerate() {
                    let id = inventory.validator;
                    config.validators[i].native_root =
                        crypto::validate_inventory(&config, id, false, &inventory.native)?;
                    config.validators[i].controller_root =
                        crypto::validate_inventory(&config, id, true, &inventory.controller)?;
                }
                let draft = DomainGenesis {
                    identity,
                    configuration: config.clone(),
                    attestations: vec![],
                    identity_signature: Signature {
                        key: Id::ZERO,
                        bytes: Blob(vec![]),
                    },
                    admission: InventoryAdmission {
                        configuration: Id::ZERO,
                        receipt: Blob(vec![]),
                    },
                };
                config.initial_anchor = rld_protocol::state::initial_anchor(currency.id(), &draft);
                config.validate()?;
                save(&output, &config)?;
                println!("{}", config.id());
            }
            DomainCommand::ReplayAdmission { input, output } => {
                let bytes = read_bounded(&input, rld_protocol::replay::INVENTORY_LIMIT)?;
                let (currency, _, reference) = rld_protocol::replay::admit(&bytes)?;
                ensure!(
                    rld_node::matches_executable(&currency)?,
                    "research program binding"
                );
                private_create(&output, &encode(&reference))?;
                println!(
                    "{}",
                    serde_json::json!({
                        "backend": currency.proof.backend,
                        "inventory_sha256": Id::digest(&bytes),
                        "receipt_bytes": reference.0.len(),
                    })
                );
            }
            DomainCommand::Admission {
                currency,
                configuration,
                inventory,
                output,
            } => {
                let currency = read_currency(&currency)?;
                let configuration: Configuration = json(&configuration)?;
                configuration.validate()?;
                ensure!(
                    configuration.currency == currency.id(),
                    "admission currency mismatch"
                );
                let mut inventories = inventory
                    .iter()
                    .map(|p| json::<PublicInventory>(p))
                    .collect::<Result<Vec<_>>>()?;
                inventories.sort_by_key(|i| i.validator);
                configuration.fee_policy.validate_for(&currency)?;
                let input = NativeInput::Admission(Box::new(AdmissionWitness {
                    currency,
                    configuration,
                    inventories,
                }));
                private_create(&output, &encode(&input))?;
            }
            DomainCommand::Attest {
                key,
                identity,
                configuration,
                output,
            } => {
                let identity: DomainIdentity = json(&identity)?;
                let config: Configuration = json(&configuration)?;
                config.validate()?;
                ensure!(config.domain == identity.id(), "domain identity mismatch");
                let mut vault = open_key(&key)?;
                let signer = vault.binding().identity;
                ensure!(
                    signer == identity.key
                        || config.validators.iter().any(|v| v.identity == signer),
                    "not a domain or validator identity"
                );
                let signature = vault.sign_approval(
                    rld_protocol::codec::hash(
                        "RLD-DOMAIN-ADMISSION-SCOPE",
                        config.currency,
                        &identity.id(),
                    ),
                    &rld_protocol::codec::tagged(
                        "RLD-DOMAIN-ADMISSION",
                        config.currency,
                        &(identity, &config),
                    ),
                )?;
                save(&output, &signature)?;
            }
            DomainCommand::Assemble {
                currency,
                identity,
                configuration,
                admission,
                attestation,
                identity_signature,
                output,
            } => {
                let currency = read_currency(&currency)?;
                let configuration: Configuration = json(&configuration)?;
                let receipt: Blob = decode(
                    &read_bounded(&admission, rld_protocol::MAX_RECEIPT + 128)?,
                    rld_protocol::MAX_RECEIPT + 128,
                )?;
                let mut signatures = attestation
                    .iter()
                    .map(|p| json::<Signature>(p))
                    .collect::<Result<Vec<_>>>()?;
                signatures.sort_by_key(|s| s.key);
                let g = DomainGenesis {
                    identity: json(&identity)?,
                    admission: InventoryAdmission {
                        configuration: configuration.id(),
                        receipt,
                    },
                    configuration,
                    attestations: signatures,
                    identity_signature: json(&identity_signature)?,
                };
                rld_protocol::state::State::genesis(&currency, &g)?;
                save(&output, &g)?;
            }
        },
        Command::Node { command } => match command {
            NodeCommand::Init {
                store,
                currency,
                genesis,
            } => {
                let initial = Initial {
                    currency: read_currency(&currency)?,
                    genesis: json(&genesis)?,
                };
                let n = Node::initialize(&store.store, &store.latest_head, initial)?;
                println!(
                    "{}",
                    serde_json::json!({"currency":n.core.state.currency,"domain":n.core.state.domain,"issued_RLD":"0","network":n.core.initial.currency.network})
                );
            }
            NodeCommand::Serve {
                store,
                config,
                signer,
                signer_head,
                transport_key,
                transport_head,
                password_stdin,
            } => {
                ensure!(
                    signer.len() == signer_head.len(),
                    "one separately retained head per signer"
                );
                let mut node = open_node(&store)?;
                let config: service::Config = json(&config)?;
                let secret = password(password_stdin, &transport_key)?;
                let transport = Vault::open(&transport_key, &transport_head, &secret)?;
                for (path, head) in signer.iter().zip(&signer_head) {
                    let pass = if password_stdin {
                        Zeroizing::new(secret.to_vec())
                    } else {
                        password(false, path)?
                    };
                    node.add_signer(Vault::open(path, head, &pass)?)?;
                }
                service::serve(node, transport, config).await?;
            }
            NodeCommand::Recover(store) => {
                let node = Node::open(&store.store, &store.latest_head, true)?;
                println!("{}", node.journal_tip());
            }
            NodeCommand::Archive(store) => {
                let mut node = open_node(&store)?;
                let mut count = 0u64;
                while node.archive_history()? {
                    count = count.checked_add(1).context("archive count exhaustion")?;
                }
                println!(
                    "{}",
                    serde_json::json!({"sealed_segments":count,"journal_head":node.journal_tip(),"monetary_state_unchanged":true})
                );
            }
            NodeCommand::Inspect(store) => {
                let node = open_node(&store)?;
                let state = &node.core.state;
                let cfg = &state.configuration;
                println!(
                    "{}",
                    serde_json::json!({
                        "currency": state.currency, "domain": state.domain,
                        "height": state.sequence, "head": node.core.head,
                        "queued": node.core.pending.len(), "proofs": node.core.proofs.len(),
                        "failed_requests": node.core.failed,
                        "configuration": cfg.id(), "epoch": cfg.epoch,
                        "pool_epoch": cfg.pool_epoch, "first_sequence": cfg.first_sequence,
                        "remaining_keys": rld_protocol::replay::remaining_keys(cfg, state.sequence)?,
                    })
                );
            }
            NodeCommand::RecoveryDraft {
                store,
                controller,
                output,
            } => {
                let node = open_node(&store)?;
                let id = Id::parse(&controller)?;
                let rejected = node
                    .core
                    .rejections
                    .iter()
                    .find(|v| v.release.creation.controller.id == id)
                    .context("certified destination rejection has not arrived")?
                    .clone();
                let op = Operation {
                    currency: node.core.state.currency,
                    home: node.core.state.domain,
                    nonce: random(),
                    command: CommandProtocol::RedeemRejected(Box::new(rejected)),
                    covers: vec![],
                    authorizations: vec![],
                };
                save(&output, &op)?;
                println!(
                    "unsigned recovery; original recovery owner must authorize this exact operation"
                );
            }
            NodeCommand::Closure {
                store,
                at,
                coupon,
                output,
            } => {
                let node = open_node(&store)?;
                let state = node.core.state_at(at)?;
                let coupon: CouponEvidence = json(&coupon)?;
                let id = coupon.coupon.id(state.currency);
                let delegation = state
                    .coupon_uses
                    .get(id)?
                    .filter(|v| v.closed)
                    .context("source closure is not committed")?
                    .clone();
                let source = node
                    .core
                    .proofs
                    .get(at)?
                    .context("exact closure execution receipt not ready")?
                    .as_ref()
                    .clone();
                save(
                    &output,
                    &CapabilityClosure {
                        coupon,
                        source,
                        delegation,
                        inclusion: state.witness("coupon_uses", id)?,
                    },
                )?;
            }
            NodeCommand::StateWitness {
                store,
                at,
                collection,
                key,
                output,
            } => {
                let node = open_node(&store)?;
                save(
                    &output,
                    &node
                        .core
                        .proof_context()
                        .witness_at(at, &collection, Id::parse(&key)?)?,
                )?;
            }
            NodeCommand::StateProof {
                api,
                currency,
                checkpoint,
                at,
                collection,
                key,
                output,
            } => {
                let currency = read_currency(&currency)?;
                ensure!(
                    rld_protocol::state::COLLECTIONS.contains(&collection.as_str()),
                    "state collection"
                );
                let key = Id::parse(&key)?;
                let checkpoint = Id::parse(&checkpoint)?;
                let bytes = get(
                    &api,
                    &format!("/v1/state-proof?at={at}&collection={collection}&key={key}"),
                )
                .await?;
                let proof: rld_node::state_index::CertifiedQuery =
                    decode(&bytes, rld_protocol::MAX_CAPSULE)?;
                proof.verify(&currency, checkpoint, &collection, key)?;
                ensure!(
                    proof.query.collection == collection && proof.source.header.sequence == at,
                    "query collection/position differs from request"
                );
                save(&output, &proof)?;
            }
            NodeCommand::Funding {
                store,
                at,
                service,
                output,
            } => {
                let node = open_node(&store)?;
                let state = node.core.state_at(at)?;
                let id = Id::parse(&service)?;
                let service = state.services.get(id)?.context("service")?.clone();
                let source = node
                    .core
                    .proofs
                    .get(at)?
                    .context("exact execution receipt not ready")?
                    .as_ref()
                    .clone();
                save(
                    &output,
                    &Funding {
                        source,
                        service,
                        inclusion: state.witness("services", id)?,
                    },
                )?;
            }
            NodeCommand::Coupon {
                store,
                at,
                family,
                index,
                output,
            } => {
                let node = open_node(&store)?;
                let state = node.core.state_at(at)?;
                let f: FamilyFunding = json(&family)?;
                ensure!(
                    state.families.contains(&f.family, state.currency)?,
                    "family not present at exact checkpoint"
                );
                let coupon = f
                    .coupons
                    .iter()
                    .find(|c| c.index == index)
                    .context("coupon index")?
                    .clone();
                let mut leaves: Vec<_> = f
                    .coupons
                    .iter()
                    .map(|c| rld_protocol::merkle::Entry {
                        key: hash("RLD-COUPON-INDEX", state.currency, &c.index),
                        value: c.digest(state.currency),
                    })
                    .collect();
                leaves.sort_by_key(|e| e.key);
                let key = hash("RLD-COUPON-INDEX", state.currency, &index);
                let position = leaves
                    .binary_search_by_key(&key, |e| e.key)
                    .map_err(|_| anyhow::anyhow!("coupon leaf"))?;
                let certified = node
                    .core
                    .proofs
                    .get(at)?
                    .context("exact family receipt not ready")?
                    .as_ref()
                    .clone();
                let evidence = CouponEvidence {
                    coupon,
                    family: f.family.clone(),
                    leaf: rld_protocol::merkle::prove(
                        state.currency,
                        &format!("{}/coupons", f.family.id),
                        &leaves,
                        position,
                    )?,
                    certified,
                    reservation: state.witness("families", f.family.id)?,
                };
                proof::Verifier {
                    currency: &node.core.initial.currency,
                }
                .coupon(&evidence)?;
                save(&output, &evidence)?;
            }
            NodeCommand::Witness { store, at, output } => {
                let node = open_node(&store)?;
                private_create(
                    &output,
                    &rld_protocol::codec::encode_bounded(
                        &node.core.native_input(at)?,
                        rld_node::store::MAX_RECORD,
                    )?,
                )?;
            }
            NodeCommand::MintIndexWitness { store, at, output } => {
                let node = open_node(&store)?;
                private_create(
                    &output,
                    &rld_protocol::codec::encode_bounded(
                        &NativeInput::MintIndex(Box::new(mint_index_witness(&node, at)?)),
                        rld_node::store::MAX_RECORD,
                    )?,
                )?;
            }
            NodeCommand::MintIndexCertificate { store, at, output } => {
                use rld_protocol::mints::index;
                let mut node = open_node(&store)?;
                let witness = mint_index_witness(&node, at)?;
                let certificate = index::certify(&witness)?;
                index::verify(&witness.currency, &certificate)?;
                ensure!(
                    certificate.claim == node.core.proof_context().mint_claim_at(at)?,
                    "local Mint index mismatch"
                );
                node.mint_index_certificate(at, certificate.clone())?;
                save(&output, &certificate)?;
            }
            NodeCommand::Certificate {
                store,
                at,
                receipt,
                output,
            } => {
                let mut node = open_node(&store)?;
                let h = node.core.history.at(at)?.context("height not retained")?;
                let Some(receipt) = receipt else {
                    let p = node
                        .core
                        .proofs
                        .get(at)?
                        .context("certificate not retained")?;
                    ensure!(
                        p.header == h.header && p.configuration == h.configuration && p.qc == h.qc,
                        "certificate differs from committed history"
                    );
                    proof::Verifier {
                        currency: &node.core.initial.currency,
                    }
                    .native(&p)?;
                    return private_create(&output, &encode(p.as_ref()));
                };
                let p = Certified {
                    header: h.header.clone(),
                    qc: h.qc.clone(),
                    configuration: h.configuration.clone(),
                    receipt: decode(
                        &read_bounded(&receipt, rld_protocol::MAX_RECEIPT + 128)?,
                        rld_protocol::MAX_RECEIPT + 128,
                    )?,
                };
                node.certificate(p.clone())?;
                save(&output, &p)?;
            }
            NodeCommand::Status(api) => {
                println!(
                    "{}",
                    node_status_observation(get(&api, "/v1/status").await?)?
                )
            }
            NodeCommand::Submit {
                api,
                currency,
                operation,
            } => {
                let currency = read_currency(&currency)?;
                let op: Operation = json(&operation)?;
                ensure!(op.currency == currency.id(), "foreign operation currency");
                let client = client(&api)?;
                let url = format!("{}/v1/submit", api.node.trim_end_matches('/'));
                let id = op.id();
                let acknowledgement = submit_operation_for_queue(&client, &url, &op)
                    .await
                    .with_context(|| {
                        format!("Queue acknowledgement not confirmed for {id}; check the certified outcome")
                    })?;
                if acknowledgement.operation != id {
                    eprintln!(
                        "Node reported a retained operation {} for this wrapper; check its certified outcome",
                        acknowledgement.operation
                    );
                }
                println!("{}", serde_json::to_string(&acknowledgement)?);
            }
        },
        Command::Wallet { command } => match command {
            WalletCommand::Sign {
                key,
                operation,
                policy,
                output,
            } => {
                let mut op: Operation = json(&operation)?;
                let policy = policy.as_deref().map(json::<Owner>).transpose()?;
                ensure_wallet_authorization_capacity(&op, policy.as_ref())?;
                rld_protocol::codec::encode_bounded(&op, rld_protocol::MAX_CAPSULE)
                    .context("operation exceeds the node transport limit; refusing to sign")?;
                add_signature(&mut op, policy, &key)?;
                // The accepted upload bound is on the exact signed wire
                // bytes, not the unsigned intent or its JSON representation.
                rld_protocol::codec::encode_bounded(&op, rld_protocol::MAX_CAPSULE)
                    .context("signed operation exceeds the node transport limit")?;
                save(&output, &op)?;
                println!("{}", op.id());
            }
            WalletCommand::Balance { store, public_key } => {
                let node = open_node(&store)?;
                print_balance(&node.core.state, Id::parse(&public_key)?)?;
            }
            WalletCommand::RemoteDraft {
                api,
                currency,
                domain,
                height,
                checkpoint,
                request,
                output,
            } => {
                let currency = read_currency(&currency)?;
                ensure!(currency.network == "research", "research currency required");
                let expected = (Id::parse(&domain)?, height, Id::parse(&checkpoint)?);
                ensure!(
                    expected.0 != Id::ZERO && height > 0 && expected.2 != Id::ZERO,
                    "explicit domain and certified checkpoint required"
                );
                let request: builder::Request = json(&request)?;
                ensure!(
                    matches!(&request, builder::Request::LocalPayment { .. }),
                    "only local payments are supported"
                );
                let (state, head) = certified_view(&api, &currency).await?;
                ensure!(
                    (state.domain, state.sequence, head) == expected,
                    "unexpected payment checkpoint"
                );
                let op = builder::build(&state, random(), request)?;
                save(&output, &op)?;
                println!("{}", op.id());
            }
            WalletCommand::RemoteBalance {
                api,
                currency,
                public_key,
            } => {
                let currency = read_currency(&currency)?;
                let (state, head) = certified_view(&api, &currency).await?;
                let mut report = balance_report(&state, Id::parse(&public_key)?)?;
                report["checkpoint"] = serde_json::json!(head);
                report["initial_anchor"] = serde_json::json!(state.configuration.initial_anchor);
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        },
        Command::Controller { command } => match command {
            ControllerCommand::Witness {
                store,
                controller,
                output,
            } => {
                let node = open_node(&store)?;
                private_create(
                    &output,
                    &rld_protocol::codec::encode_bounded(
                        &controller_witness(&node, Id::parse(&controller)?)?,
                        node.core.initial.currency.limits.receipt_bytes as usize,
                    )?,
                )?;
            }
            ControllerCommand::Release { api, witness } => {
                let raw = read_bounded(&witness, rld_protocol::MAX_RECEIPT)?;
                let w: proof::ControllerWitness = decode(&raw, rld_protocol::MAX_RECEIPT)?;
                w.currency.validate()?;
                ensure!(
                    rld_node::matches_executable(&w.currency)?
                        && w.cancellation_authorization.is_none()
                        && raw.len() <= w.currency.limits.receipt_bytes as usize,
                    "invalid V5 release witness"
                );
                let r = Release {
                    creation: w.creation,
                    terminal: w.terminal,
                    receipt: Blob(raw),
                    qc: Quorum { votes: vec![] },
                    covers: w.covers,
                    material: w.material,
                };
                proof::Verifier {
                    currency: &w.currency,
                }
                .release_candidate(&r)?;
                submit_controller_candidate(
                    &api,
                    &rld_protocol::consensus::Payload::Export(Box::new(r)),
                )
                .await?;
            }
            ControllerCommand::CancelDraft {
                store,
                controller,
                output,
            } => {
                let node = open_node(&store)?;
                let (_, cancel) = node.core.cancel_draft(Id::parse(&controller)?)?;
                save(&output, &cancel)?;
            }
            ControllerCommand::CancelFetch {
                api,
                currency,
                original_operation,
                controller_output,
                output,
            } => {
                let currency = read_currency(&currency)?;
                let op: Operation = json(&original_operation)?;
                ensure!(op.currency == currency.id(), "original currency");
                let ticket = match &op.command {
                    CommandProtocol::PreparePayment { ticket, .. }
                    | CommandProtocol::PrepareClaim { ticket, .. } => ticket,
                    _ => bail!("original preparation operation required"),
                };
                let (controller, cancel): (Controller, Cancellation) = decode(
                    &get(&api, &format!("/v1/cancel/{}", ticket.id)).await?,
                    rld_protocol::MAX_CAPSULE,
                )?;
                ensure!(
                    controller.ticket == *ticket
                        && controller.configuration.currency == currency.id()
                        && controller.source == op.home
                        && cancel.source_header.domain == op.home
                        && cancel.source_header.configuration == controller.configuration.id(),
                    "cancel draft differs from original owner intent"
                );
                check_cancel_draft(&controller, &cancel)?;
                crypto::verify_quorum(
                    &controller.configuration,
                    op.home,
                    None,
                    &cancel.source_qc,
                    3,
                    cancel.source_header.id(),
                )?;
                ensure!(
                    cancel.source_qc.votes[0].sequence == cancel.source_header.sequence,
                    "birth certificate position"
                );
                let verifier = proof::Verifier {
                    currency: &currency,
                };
                verifier.witness(
                    &cancel.source_header,
                    "controllers",
                    controller.id,
                    hash("RLD-CONTROLLER", currency.id(), &controller),
                    &cancel.delegation,
                )?;
                let use_record = Delegation {
                    coupon: ticket.coupon,
                    controller: Some(ticket.id),
                    closed: false,
                };
                verifier.witness(
                    &cancel.source_header,
                    "coupon_uses",
                    ticket.coupon,
                    hash("RLD-DELEGATION", currency.id(), &use_record),
                    &cancel.coupon_use,
                )?;
                save(&controller_output, &controller)?;
                save(&output, &cancel)?;
            }
            ControllerCommand::CancelSign {
                key,
                controller,
                draft,
                output,
            } => {
                let c: Controller = json(&controller)?;
                let mut cancellation: Cancellation = json(&draft)?;
                check_cancel_draft(&c, &cancellation)?;
                let vault = open_key(&key)?;
                let message = proof::cancellation_bytes(&c);
                let signature = vault.sign_owner(&c.ticket.cancel_policy, &message)?;
                if !cancellation
                    .authorization
                    .signatures
                    .iter()
                    .any(|s| s.key == signature.key)
                {
                    cancellation.authorization.signatures.push(signature);
                    cancellation.authorization.signatures.sort_by_key(|s| s.key);
                }
                save(&output, &cancellation)?;
            }
            ControllerCommand::CancelSubmit { api, input } => {
                let c: Cancellation = json(&input)?;
                submit_controller_candidate(
                    &api,
                    &rld_protocol::consensus::Payload::Cancel(Box::new(c)),
                )
                .await?;
            }
        },
        Command::Mine(args) => mine(args).await?,
        Command::MineCheck(config) => mine_check(&config)?,
        Command::Encode {
            kind,
            input,
            output,
        } => codec_command(&kind, &input, Some(&output))?,
        Command::Decode { kind, input } => codec_command(&kind, &input, None)?,
    }
    Ok(())
}

async fn certified_view(
    api: &Api,
    currency: &Currency,
) -> Result<(rld_protocol::state::State, Id)> {
    let state: rld_protocol::state::State =
        decode(&get(api, "/v1/state").await?, rld_protocol::MAX_CAPSULE)?;
    let p: Certified = decode(&get(api, "/v1/certified").await?, rld_protocol::MAX_CAPSULE)?;
    proof::Verifier { currency }.native(&p)?;
    ensure!(
        state.currency == currency.id()
            && state.domain == p.header.domain
            && state.sequence == p.header.sequence
            && state.root()? == p.header.new_root,
        "state is not the certified current checkpoint"
    );
    state.invariants()?;
    Ok((state, p.header.id()))
}

fn print_balance(state: &rld_protocol::state::State, key: Id) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&balance_report(state, key)?)?
    );
    Ok(())
}

fn balance_report(state: &rld_protocol::state::State, key: Id) -> Result<serde_json::Value> {
    let mut owned = Amount(0);
    let mut shared = Amount(0);
    let mut quarantined = Amount(0);
    let mut outputs = Vec::new();
    for out in state.outputs.records() {
        let out = out?;
        if !out.owner.keys.contains(&key) {
            continue;
        }
        let n = rld_protocol::state::sum(&out.components)?;
        let mut blocked = false;
        for component in &out.components {
            if builder::cover_quarantined(state, component.cover)? {
                blocked = true;
                break;
            }
        }
        if blocked {
            quarantined = quarantined.try_add(n)?;
        } else if out.owner.threshold == 1 {
            owned = owned.try_add(n)?;
        } else {
            shared = shared.try_add(n)?;
        }
        outputs.push(out);
    }
    Ok(serde_json::json!({
        "currency": state.currency,
        "domain": state.domain,
        "height": state.sequence,
        "spendable_atomic": owned,
        "threshold_shared_atomic": shared,
        "quarantined_atomic": quarantined,
        "outputs": outputs,
        "prepared_escrow_excluded": true,
    }))
}
fn codec_command(kind: &str, input: &Path, output: Option<&Path>) -> Result<()> {
    macro_rules! convert {
        ($t:ty) => {{
            if let Some(path) = output {
                let v: $t = json(input)?;
                private_create(path, &encode(&v))?;
            } else {
                let v: $t = decode(&read_bounded(input, MAX_RECORD)?, MAX_RECORD)?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            Ok(())
        }};
    }
    match kind {
        "operation" => convert!(Operation),
        "currency" => convert!(Currency),
        "genesis" => convert!(DomainGenesis),
        "configuration" => convert!(Configuration),
        "release" => convert!(Release),
        "cancellation" => convert!(Cancellation),
        "certificate" => convert!(Certified),
        "native-input" => convert!(NativeInput),
        "controller-witness" => convert!(proof::ControllerWitness),
        "state" => convert!(rld_protocol::state::State),
        "coupon" => convert!(CouponEvidence),
        _ => bail!("unsupported typed codec kind"),
    }
}
// Retry only acquisition of fresh work, never signed submissions. Untrusted
// or wrong-network responses remain fatal; no stale work is kept across polls.
fn retryable_mining_transport(error: &reqwest::Error) -> bool {
    use std::{error::Error, io::ErrorKind};

    if error.is_timeout() {
        return true;
    }
    let mut cause = error.source();
    while let Some(err) = cause {
        if err.downcast_ref::<io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
            )
        }) {
            return true;
        }
        cause = err.source();
    }
    // Certificate, endpoint and protocol errors must not silently loop.
    false
}

const MAX_MINING_BACKOFF: Duration = Duration::from_secs(60);
const MAX_MINING_RETRY_AFTER_SECS: u64 = 60 * 60;

fn utc_seconds() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

enum MiningPoll {
    Snapshot {
        pace: work::MintPace,
        tasks: Vec<(Grant, Segment)>,
        page: Option<Option<WorkCursor>>,
        domain: Id,
    },
    Unavailable(Option<Duration>),
}

#[derive(Clone, Copy, Default)]
struct MiningWorkRequest {
    limit: Option<usize>,
    after: Option<WorkCursor>,
    expected_initial_anchor: Option<Id>,
}

#[derive(Default)]
struct MiningPager {
    expected_domain: Option<Id>,
    expected_initial_anchor: Option<Id>,
    pace: work::MintPace,
    started: bool,
    enabled: bool,
    after: Option<WorkCursor>,
    domain: Option<Id>,
}

fn work_page_headers(headers: &reqwest::header::HeaderMap) -> Result<Option<Option<WorkCursor>>> {
    let one = |name: &str| -> Result<Option<&str>> {
        let values = headers.get_all(name);
        let mut values = values.iter();
        let value = values.next().map(|value| value.to_str()).transpose()?;
        ensure!(values.next().is_none(), "ambiguous work pagination header");
        Ok(value)
    };
    let page = one(work_pages::PAGE_HEADER)?;
    let next = one(work_pages::NEXT_HEADER)?
        .map(WorkCursor::parse)
        .transpose()?;
    ensure!(
        page.is_none_or(|v| v == "1") && (page.is_some() || next.is_none()),
        "unsupported work pagination"
    );
    Ok(page.map(|_| next))
}

fn validate_work_page(
    tasks: &[(Grant, Segment)],
    page: Option<Option<WorkCursor>>,
    request: MiningWorkRequest,
) -> Result<()> {
    if let Some(next) = page {
        ensure!(
            tasks.len() <= request.limit.unwrap_or(work_pages::MAX_PAGE),
            "work page length"
        );
        let key = |item: &(Grant, Segment)| WorkCursor::from_segment(&item.1);
        let first = tasks.first().map(key);
        let last = tasks.last().map(key);
        ensure!(
            tasks.windows(2).all(|pair| key(&pair[0]) < key(&pair[1]))
                && first.is_none_or(|first| request.after.is_none_or(|after| after < first))
                && next.is_none_or(|next| Some(next) == last),
            "inconsistent work continuation or page order"
        );
    }
    Ok(())
}

fn mining_retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let all = headers.get_all(reqwest::header::RETRY_AFTER);
    let mut values = all.iter();
    let header = values.next()?;
    let seconds = header.as_bytes();
    // Only delta-seconds are supported. Unknown forms (such as HTTP dates)
    // and multiple field values get a conservative local delay.
    if seconds.is_empty() || !seconds.iter().all(u8::is_ascii_digit) || values.next().is_some() {
        return Some(MAX_MINING_BACKOFF);
    }
    let seconds = std::str::from_utf8(seconds)
        .ok()
        .and_then(|seconds| seconds.parse::<u64>().ok())
        .unwrap_or(MAX_MINING_RETRY_AFTER_SECS);
    Some(Duration::from_secs(
        seconds.min(MAX_MINING_RETRY_AFTER_SECS),
    ))
}

// Check this response in isolation before spending CPU on it. A consistent
// advertisement still cannot establish that a slot is live or certified.
fn validate_mining_frontiers(
    currency: &Currency,
    config: &Configuration,
    covers: &[Cover],
    tasks: &[(Grant, Segment)],
) -> Result<()> {
    config.validate().context("invalid mining configuration")?;
    let mut missing = std::collections::BTreeSet::new();
    let mut live = Vec::with_capacity(tasks.len());
    for (grant, segment) in tasks {
        ensure!(
            grant.id == segment.grant
                && grant.home == config.domain
                && grant.root < currency.roots
                && grant.lo <= segment.lo
                && segment.lo <= segment.cursor
                && segment.cursor < segment.hi
                && segment.hi <= grant.hi
                && grant.hi <= currency.slots,
            "invalid issuance frontier relationship or bounds"
        );
        // Genesis and relocated grants use the same native ID derivation.
        let terms = (
            grant.root,
            grant.lo,
            grant.hi,
            grant.home,
            grant.creation,
            grant.cover,
        );
        ensure!(
            grant.id == hash("RLD-GRANT-ID", config.currency, &terms),
            "inconsistent issuance grant ID"
        );
        missing.insert(grant.cover);
        live.push((grant.root, segment.cursor, segment.hi));
    }
    // Match State::invariants even when different grants share a root. The
    // consumed prefix [lo, cursor) is no longer part of the live interval.
    live.sort_unstable();
    ensure!(
        live.windows(2)
            .all(|w| w[0].0 != w[1].0 || w[0].2 <= w[1].1),
        "overlapping issuance frontiers"
    );
    for cover in covers {
        if missing.remove(&cover.id(config.currency)) {
            cover.validate()?;
            // This miner always uses grant.cover as its Mint payout cover.
            config.accepts(cover)?;
        }
    }
    ensure!(missing.is_empty(), "missing mining cover definition");
    Ok(())
}

async fn poll_mining_work(
    client: &reqwest::Client,
    work_url: &str,
    currency: &Currency,
    page_request: MiningWorkRequest,
) -> Result<MiningPoll> {
    let mut request = client.get(work_url);
    if let Some(limit) = page_request.limit {
        request = request.query(&[("limit", limit)]);
    }
    if let Some(after) = page_request.after {
        request = request.query(&[("after", after.to_string())]);
    }
    let res = match request.send().await {
        Ok(res) => res,
        Err(error) if retryable_mining_transport(&error) => {
            return Ok(MiningPoll::Unavailable(None));
        }
        Err(error) => return Err(error.into()),
    };
    if matches!(res.status().as_u16(), 408 | 429 | 502 | 503 | 504) {
        return Ok(MiningPoll::Unavailable(mining_retry_after(res.headers())));
    }
    let page = if res.status().is_success() {
        work_page_headers(res.headers())?
    } else {
        None
    };
    let bytes = match response(res).await {
        Ok(bytes) => bytes,
        Err(error)
            if error
                .downcast_ref::<reqwest::Error>()
                .is_some_and(retryable_mining_transport) =>
        {
            return Ok(MiningPoll::Unavailable(None));
        }
        Err(error) => return Err(error),
    };
    let (advertised, config, covers, tasks, pace): (
        Currency,
        Configuration,
        Vec<Cover>,
        Vec<(Grant, Segment)>,
        work::MintPace,
    ) = decode(&bytes, rld_protocol::MAX_CAPSULE)?;
    ensure!(
        advertised == *currency && config.currency == currency.id(),
        "miner currency mismatch"
    );
    ensure!(
        page_request
            .expected_initial_anchor
            .is_none_or(|id| id == config.initial_anchor),
        "miner initial anchor mismatch"
    );
    config.fee_policy.validate_for(currency)?;
    validate_work_page(&tasks, page, page_request)?;
    validate_mining_frontiers(currency, &config, &covers, &tasks)?;
    pace.validate()?;
    Ok(MiningPoll::Snapshot {
        pace,
        tasks,
        page,
        domain: config.domain,
    })
}

async fn wait_mining_work(
    client: &reqwest::Client,
    work_url: &str,
    currency: &Currency,
    refresh: Duration,
    workers: usize,
    pager: &mut MiningPager,
) -> Result<Vec<(Grant, Segment)>> {
    let mut last_notice = None;
    let mut snapped_mode = false;
    let mut delay = refresh;
    loop {
        let request = MiningWorkRequest {
            limit: pager.enabled.then_some(workers),
            after: pager.after,
            expected_initial_anchor: pager.expected_initial_anchor,
        };
        let (notice, retry_after) =
            match poll_mining_work(client, work_url, currency, request).await? {
                MiningPoll::Snapshot {
                    pace,
                    tasks,
                    page,
                    domain,
                } => {
                    ensure!(
                        pager.expected_domain.is_none_or(|id| id == domain),
                        "miner domain mismatch"
                    );
                    pager.pace = pace;
                    let switched_domain = page.is_some()
                        && request.after.is_some()
                        && pager.domain.is_some_and(|old| old != domain);
                    let changed_mode = pager.enabled != page.is_some();
                    pager.enabled = page.is_some();
                    pager.domain = page.map(|_| domain);
                    pager.after = page.flatten();
                    if switched_domain {
                        ensure!(
                            !snapped_mode,
                            "work endpoint switched domains during pagination"
                        );
                        snapped_mode = true;
                        pager.after = None;
                        continue;
                    }
                    if changed_mode && !snapped_mode && !tasks.is_empty() {
                        // Discovery begins with the old request, so proxies that
                        // do not preserve our header do not shrink the legacy view.
                        // Request the first sized page before using its continuation.
                        snapped_mode = true;
                        pager.after = None;
                        continue;
                    }
                    if tasks.is_empty() {
                        // An advancing state can remove everything after the
                        // previous key. Wrap once; only an empty first page waits.
                        if pager.enabled && request.after.is_some() {
                            pager.after = None;
                            continue;
                        }
                        if utc_seconds()? < currency.issuance_start {
                            ("Waiting for scheduled issuance.", None)
                        } else {
                            ("No active issuance frontiers; waiting for work.", None)
                        }
                    } else {
                        if last_notice.is_some() {
                            pager.started = false;
                        }
                        return Ok(tasks);
                    }
                }
                MiningPoll::Unavailable(retry_after) => (
                    "Work endpoint temporarily unavailable; retrying.",
                    retry_after,
                ),
            };
        if last_notice != Some(notice) {
            eprintln!("{notice}");
            last_notice = Some(notice);
            delay = refresh;
        }
        tokio::time::sleep(delay.max(retry_after.unwrap_or_default())).await;
        delay = delay.saturating_mul(2).min(MAX_MINING_BACKOFF);
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct OperationQueueAcknowledgement {
    operation: Id,
    queued: bool,
    settled: bool,
}

async fn post_queue_acknowledgement<T: minicbor::Encode<()>>(
    client: &reqwest::Client,
    submit_url: &str,
    payload: &T,
) -> Result<Vec<u8>> {
    const MAX_ACKNOWLEDGEMENT: usize = 4096;
    let payload = encode(payload);
    ensure!(
        payload.len() <= rld_protocol::MAX_CAPSULE,
        "submission size"
    );
    let mut res = client
        .post(submit_url)
        .header("content-type", "application/cbor")
        .body(payload)
        .send()
        .await
        .context("no submission reply received")?;
    ensure!(
        res.status().is_success(),
        "submission returned HTTP {}",
        res.status()
    );
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.context("submission reply interrupted")? {
        ensure!(
            body.len()
                .checked_add(chunk.len())
                .is_some_and(|size| size <= MAX_ACKNOWLEDGEMENT),
            "submission acknowledgement exceeds size limit"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn submit_operation_for_queue(
    client: &reqwest::Client,
    submit_url: &str,
    operation: &Operation,
) -> Result<OperationQueueAcknowledgement> {
    let body = post_queue_acknowledgement(client, submit_url, operation).await?;
    let ack: OperationQueueAcknowledgement =
        serde_json::from_slice(&body).context("invalid operation queue acknowledgement")?;
    // Node::submit may report the previous canonical ID for four equivalent
    // retained wrappers. This is a node-reported reference, not certification.
    let may_reference_retained_wrapper = matches!(
        &operation.command,
        CommandProtocol::Import(_)
            | CommandProtocol::Reject(_)
            | CommandProtocol::ObserveExport(_)
            | CommandProtocol::RedeemCancel(_)
    );
    ensure!(
        ack.operation != Id::ZERO
            && (ack.operation == operation.id() || may_reference_retained_wrapper)
            && ack.queued
            && !ack.settled,
        "queue acknowledgement does not match operation or pending status"
    );
    Ok(ack)
}

type MiningFrontierKey = (Id, u32);

fn mining_frontier_key((grant, segment): &(Grant, Segment)) -> MiningFrontierKey {
    (grant.id, segment.lo)
}

fn mining_worker_assignments<'a>(
    tasks: &'a mut [(Grant, Segment)],
    workers: usize,
    after: &mut Option<MiningFrontierKey>,
) -> impl Iterator<Item = &'a (Grant, Segment)> {
    // Remember only an ordering key, never a prior frontier or cursor. Its
    // successor in the fresh response still works if that frontier disappeared.
    tasks.sort_unstable_by_key(mining_frontier_key);
    let first = after.map_or(0, |previous| {
        tasks.partition_point(|task| mining_frontier_key(task) <= previous)
    });
    if !tasks.is_empty() && workers != 0 {
        *after = Some(mining_frontier_key(
            &tasks[(first + workers - 1) % tasks.len()],
        ));
    }
    tasks.iter().cycle().skip(first).take(workers)
}

struct MiningWorkers<T> {
    jobs: tokio::task::JoinSet<Result<Option<T>>>,
}

impl<T: Send + 'static> MiningWorkers<T> {
    fn new() -> Self {
        Self {
            jobs: tokio::task::JoinSet::new(),
        }
    }

    fn spawn(&mut self, search: impl FnOnce() -> Result<Option<T>> + Send + 'static) {
        self.jobs.spawn_blocking(search);
    }

    async fn next(&mut self) -> Result<Option<Option<T>>> {
        // Consume by completion, so a found solution can be handled while
        // other workers still search their frontiers until the refresh cutoff.
        match self.jobs.join_next().await {
            Some(result) => Ok(Some(result??)),
            None => Ok(None),
        }
    }
}

fn checked_mining_config(args: &MiningConfig) -> Result<(reqwest::Client, Currency)> {
    ensure!(
        (1..=64).contains(&args.threads),
        "miner --threads must be in 1..=64 (at least 64 MiB per worker plus overhead)"
    );
    ensure!(
        (1..=60).contains(&args.refresh_seconds),
        "miner --refresh-seconds must be in 1..=60"
    );
    ensure!(
        args.expected_domain != Some(Id::ZERO),
        "expected a nonzero mining domain"
    );
    // Validate the endpoint and required pin/certificate before asking for a
    // password or opening a wallet. Constructing a client makes no request.
    let client = client(&args.api).context("invalid miner node endpoint or TLS configuration")?;
    let currency = read_currency(&args.currency)
        .context("cannot use the intended currency descriptor for mining")?;
    match (
        &args.genesis,
        args.expected_genesis,
        args.expected_initial_anchor,
    ) {
        (None, None, None) => {}
        (Some(path), Some(head), Some(anchor)) => {
            ensure!(
                head != Id::ZERO && anchor != Id::ZERO && args.expected_domain.is_some(),
                "nonzero genesis, initial anchor and domain required"
            );
            let g: DomainGenesis = json(path)?;
            ensure!(
                Some(g.configuration.domain) == args.expected_domain
                    && g.configuration.initial_anchor == anchor
                    && rld_protocol::state::genesis_id(currency.id(), &g) == head,
                "unexpected mining genesis"
            );
            // Verify the admission receipt and all authorizations without a node store.
            let initial = rld_protocol::state::State::genesis(&currency, &g)?;
            ensure!(initial.minted == Amount(0), "unexpected initial issuance");
        }
        _ => bail!("supply --genesis, --expected-genesis and --expected-initial-anchor together"),
    }
    Ok((client, currency))
}

fn mine_check(config: &MiningConfig) -> Result<()> {
    let (_, currency) = checked_mining_config(config)?;
    let mut report = serde_json::json!({
        "status": "configuration_checked_offline",
        "currency": currency.id(),
        "network": currency.network,
        "expected_domain": config.expected_domain,
        "threads": config.threads,
        "refresh_seconds": config.refresh_seconds,
        "minimum_worker_memory_mib": 64 * config.threads,
        "node_contacted": false,
        "wallet_opened": false,
        "mining_started": false,
    });
    if config.genesis.is_some() {
        report["verified_genesis"] = serde_json::json!(config.expected_genesis);
        report["expected_initial_anchor"] = serde_json::json!(config.expected_initial_anchor);
        report["initial_allocation_RLD"] = serde_json::json!("0");
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

// The desktop app keeps this pipe alive. Never send the password in
// argv, never persist it, and never keep working after the parent exits.
fn monitored_wallet(key: &KeyFile) -> Result<Vault> {
    use std::io::BufRead;
    let mut bytes = Zeroizing::new(Vec::new());
    {
        let mut input = io::stdin().lock().take(4097);
        input.read_until(b'\n', &mut bytes)?;
        ensure!(bytes.pop() == Some(b'\n'), "expected one password line");
    }
    ensure!(!bytes.is_empty() && !bytes.contains(&13), "password format");
    let vault = Vault::open(&key.key, &key.key_head, &bytes)?;
    drop(bytes);
    std::thread::Builder::new()
        .name("rld-parent-watch".into())
        .spawn(|| {
            let mut stop = [0u8; 1];
            let _ = io::stdin().read_exact(&mut stop);
            // A public-work miner never publishes local signer state.
            std::process::exit(0);
        })?;
    Ok(vault)
}

async fn mine(args: MineArgs) -> Result<()> {
    let (client, currency) = checked_mining_config(&args.config)?;
    let vault = Arc::new(Mutex::new(if args.stop_on_stdin_eof {
        monitored_wallet(&args.key)?
    } else {
        open_key(&args.key)?
    }));
    let public = vault
        .lock()
        .map_err(|_| anyhow::anyhow!("wallet unavailable"))?
        .binding()
        .identity;
    let payout = Owner {
        threshold: 1,
        keys: vec![public],
    };
    let base = args.config.api.node.trim_end_matches('/');
    let work_url = format!("{base}/v1/work");
    let submit_url = format!("{base}/v1/submit");
    let refresh = Duration::from_secs(args.config.refresh_seconds);
    let mut after = None;
    let mut pager = MiningPager {
        expected_domain: args.config.expected_domain,
        expected_initial_anchor: args.config.expected_initial_anchor,
        ..MiningPager::default()
    };
    loop {
        let mut tasks = wait_mining_work(
            &client,
            &work_url,
            &currency,
            refresh,
            args.config.threads,
            &mut pager,
        )
        .await?;
        let now = utc_seconds()?;
        tasks.retain(|(grant, segment)| {
            work::opens_at(currency.issuance_start, grant.root, segment.cursor)
                .is_ok_and(|at| at <= now)
        });
        if tasks.is_empty() || pager.pace.last > now {
            pager.started = false;
            eprintln!("Waiting for scheduled issuance.");
            tokio::time::sleep(refresh).await;
            continue;
        }
        if !pager.started {
            pager.started = true;
            eprintln!("Issuance frontiers available; resuming local search.");
        }
        let mut workers = MiningWorkers::new();
        let count = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let started = Instant::now();
        for assignment in mining_worker_assignments(&mut tasks, args.config.threads, &mut after) {
            let (grant, segment) = assignment.clone();
            let payout = payout.clone();
            let c = currency.id();
            let duration = refresh;
            let pace = pager.pace.clone();
            let count = count.clone();
            workers.spawn(move || -> Result<Option<Work>> {
                let until = Instant::now() + duration;
                let mut work = Work {
                    mint_time: now,
                    challenge: pace.challenge,
                    grant: grant.id,
                    slot: segment.cursor,
                    home: grant.home,
                    anchor: segment.mint_anchor,
                    payout,
                    cover: grant.cover,
                    nonce: random(),
                    signature: Signature {
                        key: Id::ZERO,
                        bytes: Blob(vec![]),
                    },
                };
                while Instant::now() < until {
                    let z = work::mint_bytes(c, &work);
                    let result = work::evaluate(c, &z)?;
                    count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if work::meets(result, pace.effective_weight(work.mint_time)) {
                        return Ok(Some(work));
                    }
                    work.nonce = random();
                }
                Ok(None)
            });
        }
        while let Some(result) = workers.next().await? {
            if let Some(mut solution) = result {
                let z = work::mint_bytes(currency.id(), &solution);
                solution.signature = vault
                    .lock()
                    .map_err(|_| anyhow::anyhow!("wallet unavailable"))?
                    .sign_owner(&payout, &z)?;
                let op = Operation {
                    currency: currency.id(),
                    home: solution.home,
                    nonce: random(),
                    command: CommandProtocol::Mint(solution),
                    covers: vec![],
                    authorizations: vec![],
                };
                let id = op.id();
                if args.stop_after_submit {
                    eprintln!("Submitting Mint: {id}; outcome pending");
                }
                match submit_operation_for_queue(&client, &submit_url, &op).await {
                    Ok(_) => println!(
                        "Node acknowledged mint queueing: {id}; reward requires certified inclusion"
                    ),
                    Err(error) => eprintln!(
                        "Queue acknowledgement not confirmed for {id}: {error}; check the certified outcome"
                    ),
                }
                if args.stop_after_submit {
                    return Ok(());
                }
            }
        }
        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        let rate = count.load(std::sync::atomic::Ordering::Relaxed) as f64 / elapsed;
        eprintln!("Work rate: {rate:.2} attempts/s");
    }
}

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_tls;

#[cfg(test)]
fn test_api(node: &str) -> Api {
    Api {
        node: node.into(),
        tls_certificate: Some(test_tls::CERT.into()),
        tls_pin: Some(test_tls::pin()),
    }
}

#[cfg(test)]
mod mining_api_tests;

#[cfg(test)]
mod node_endpoint_tests {
    use super::*;
    use tokio::{io::AsyncReadExt, io::AsyncWriteExt, net::TcpListener, time::timeout};

    #[test]
    fn v5_requires_pinned_https_including_loopback() {
        for endpoint in [
            "http://127.0.0.1:8777",
            "http://[::1]:8777",
            "http://localhost:8777",
            "http://192.0.2.1:8777",
            "http://[2001:db8::1]:8777",
            "http://[::ffff:127.0.0.1]:8777",
        ] {
            let mut api = test_api(endpoint);
            assert!(client(&api).is_err(), "{endpoint}");
            api.tls_certificate = None;
            api.tls_pin = None;
            assert!(client(&api).is_err(), "{endpoint}");
        }
        let api = test_api("https://127.0.0.1:8777");
        assert!(client(&api).is_ok());
        assert!(
            client(&Api {
                tls_pin: None,
                ..api.clone()
            })
            .is_err()
        );
        assert!(
            client(&Api {
                tls_certificate: None,
                ..api.clone()
            })
            .is_err()
        );
        assert!(
            client(&Api {
                tls_pin: Some("00".repeat(32)),
                ..api
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn ipv6_loopback_node_status_reaches_local_listener() {
        let listener = match TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).await {
            Ok(listener) => listener,
            Err(error)
                if [io::ErrorKind::AddrNotAvailable, io::ErrorKind::Unsupported]
                    .contains(&error.kind()) =>
            {
                // The parsing-only test above still exercises IPv6 on hosts
                // that disable it completely.
                return;
            }
            Err(error) => panic!("cannot bind IPv6 loopback: {error}"),
        };
        let api = test_api(&format!("https://{}", listener.local_addr().unwrap()));
        let peer = tokio::spawn(async move {
            let mut stream = test_tls::accept(&listener).await;
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 4096);
                head.push(stream.read_u8().await.unwrap());
            }
            assert!(head.starts_with(b"GET /v1/status HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
        });
        let outcome = timeout(Duration::from_secs(4), get(&api, "/v1/status"))
            .await
            .expect("local IPv6 status deadline")
            .expect("IPv6 loopback status");
        assert_eq!(outcome, b"{}");
        peer.await.unwrap();
    }
}
