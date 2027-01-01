//! Permissionless public-data transport. TLS binds each exchange to two
//! self-generated keys. Block work, transaction signatures and the local
//! state transition determine acceptance, never the identity or reported tip.
mod book;
mod relay;
mod tls;
mod wire;

use crate::{
    chain::{Chain, MAX_LOCATOR, MAX_POOL, compact},
    now,
    payment::Payment,
    pow::{Block, MAX_BLOCK_BYTES, MAX_TX},
    valid_id,
};
use anyhow::{Context, Result, ensure};
use book::{Book, Cursor, HINTS};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex, MutexGuard, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use tls::Identity;

const BLOCKS: usize = 8;
// At most eight legacy or four expanded non-empty blocks. Only extend a batch
// when its previous chunks were empty blocks, each under 1 KiB on the wire.
const CATCHUP_BLOCKS: usize = 64;
const CONTROL: usize = 96 * 1024;
const HISTORY: usize = BLOCKS * MAX_BLOCK_BYTES;
const PAGE: usize = HISTORY + MAX_TX * 16 * 1024 + 4096 + CATCHUP_BLOCKS * 1024;
const INVENTORY: usize = MAX_TX * 34 * 1024 + 4096;
const INBOUND: usize = 8;
const OUTBOUND: usize = 4;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    network: String,
    command: Command,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Command {
    Sync { port: u16, query: Query },
    Push(Payment),
    Relay { port: u16 },
    Submit { count: u8 },
    Status(Option<String>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    // The active tip can differ from a cursor following a competing fork.
    // The legacy query has no such field and must keep its exact schema.
    #[serde(skip)]
    tip: Option<String>,
    locator: Vec<String>,
    known: Vec<String>,
    offset: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    // Present on the new profiles only. The reported tip never selects a
    // branch. A local check merely tells the miner when it can begin work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tip: Option<String>,
    blocks: Vec<Block>,
    payments: Vec<Payment>,
    hints: Vec<SocketAddr>,
    offset: usize,
}

fn send(stream: &mut impl Write, value: &impl Serialize, limit: usize) -> Result<()> {
    let body = serde_json::to_vec(value)?;
    ensure!(body.len() <= limit, "oversize outbound frame");
    stream.write_all(&u32::try_from(body.len())?.to_be_bytes())?;
    stream.write_all(&body)?;
    stream.flush()?;
    Ok(())
}

fn read<T: DeserializeOwned>(stream: &mut impl Read, limit: usize) -> Result<T> {
    Ok(serde_json::from_slice(&read_bytes(stream, limit)?)?)
}

fn read_bytes(stream: &mut impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    ensure!((1..=limit).contains(&len), "invalid frame size");
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

// V2 retains the JSON inventory and follows it with independent compact
// blocks. Both peers know the encoding from the genesis-bound profile.
// Bound the encoded AND expanded sizes even with a shared-key dictionary.
fn send_page(stream: &mut impl Write, mut page: Page, packed: bool) -> Result<()> {
    if !packed {
        return send(stream, &page, PAGE);
    }
    let blocks = std::mem::take(&mut page.blocks);
    ensure!(blocks.len() <= CATCHUP_BLOCKS, "too many outgoing blocks");
    send(stream, &page, INVENTORY)?;
    stream.write_all(&[blocks.len() as u8])?;
    for block in blocks {
        let bytes = compact::encode(&block)?;
        stream.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
        stream.write_all(&bytes)?;
    }
    stream.flush()?;
    Ok(())
}

fn read_page(stream: &mut impl Read, packed: bool) -> Result<Page> {
    if !packed {
        return read(stream, PAGE);
    }
    let mut page: Page = read(stream, INVENTORY)?;
    let mut count = [0];
    stream.read_exact(&mut count)?;
    ensure!(
        page.blocks.is_empty() && usize::from(count[0]) <= CATCHUP_BLOCKS,
        "bad compact page"
    );
    let mut wire = HISTORY;
    let mut expanded = HISTORY;
    for _ in 0..count[0] {
        let bytes = read_bytes(stream, wire.min(compact::LIMIT))?;
        wire -= bytes.len();
        let block = compact::decode(&bytes)?;
        let length = serde_json::to_vec(&block)?.len();
        ensure!(length <= compact::LIMIT, "oversize expanded block");
        expanded = expanded
            .checked_sub(length)
            .context("oversize expanded page")?;
        page.blocks.push(block);
    }
    Ok(page)
}

struct Shared {
    extended: bool,
    packed: bool,
    identity: Identity,
    network: String,
    chain: Arc<Mutex<Chain>>,
    book: Mutex<Book>,
    port: u16,
    stop: AtomicBool,
    sessions: relay::Slots,
}

impl Shared {
    fn book(&self) -> MutexGuard<'_, Book> {
        self.book.lock().expect("peer book")
    }

    fn chain(&self) -> Result<MutexGuard<'_, Chain>> {
        // A caller dropping the peer may itself hold a local ledger guard.
        loop {
            ensure!(!self.stop.load(Ordering::Relaxed), "peer stopping");
            match self.chain.try_lock() {
                Ok(chain) => return Ok(chain),
                Err(TryLockError::Poisoned(_)) => anyhow::bail!("chain unavailable"),
                Err(TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(3)),
            }
        }
    }

    fn query(&self, addr: SocketAddr) -> Result<Query> {
        let cursor = self.book().cursor(addr);
        let chain = self.chain()?;
        // Preserve progress even when the competing fork still has less
        // cumulative work than our own after several pages.
        // Mining or a concurrent exchange can advance the active chain
        // after the saved cursor. Include the new tip to avoid downloading
        // just-confirmed transactions again after they leave the pool.
        let mut locator = chain.locator();
        if let Some(id) = cursor.block
            && !locator.contains(&id)
            && chain.contains(&id)
        {
            locator = chain.locator_from(&id);
        }
        Ok(Query {
            tip: Some(chain.tip().id.clone()),
            locator,
            known: chain.pool_ids(),
            offset: cursor.offset,
        })
    }

    fn page_chunk(&self) -> usize {
        if self.extended { BLOCKS / 2 } else { BLOCKS }
    }

    fn page(&self, addr: SocketAddr, query: &Query) -> Result<Page> {
        ensure!(
            (1..=MAX_LOCATOR).contains(&query.locator.len())
                && query.locator.last() == Some(&self.network)
                && query.known.len() <= MAX_POOL
                && query.offset <= MAX_POOL
                && query
                    .locator
                    .iter()
                    .chain(&query.known)
                    .all(|id| valid_id(id)),
            "invalid inventory query"
        );
        let hints = self.book().hints(addr);
        let known: HashSet<_> = query.known.iter().collect();
        let chain = self.chain()?;
        let chunk = self.page_chunk();
        let mut blocks = if self.packed {
            chain.after_budget(&query.locator, CATCHUP_BLOCKS, HISTORY)
        } else {
            chain.after(&query.locator, chunk)
        };
        if self.extended && !self.packed {
            while blocks.len() < CATCHUP_BLOCKS
                && !blocks.is_empty()
                && blocks.len().is_multiple_of(chunk)
                && blocks[blocks.len() - chunk..]
                    .iter()
                    .all(|b| b.transactions.is_empty())
            {
                let last = blocks.last().context("empty sync batch")?.id();
                let next = chain.after(&[last], chunk);
                if next.is_empty() {
                    break;
                }
                blocks.extend(next);
            }
        }
        let mut payments = Vec::new();
        let mut offset = 0;
        // A peer on a new tip may already have mined the payments we are
        // about to send back. Learn the block first and recheck next round.
        // Never use this hint to choose a branch or skip block validation.
        if query
            .tip
            .as_ref()
            .is_none_or(|tip| tip == &chain.tip().id || chain.contains(tip))
        {
            for (index, id) in chain.pool_ids().iter().enumerate().skip(query.offset) {
                if !known.contains(id) {
                    payments.push(chain.payment(id).context("missing pending payment")?);
                    if payments.len() == MAX_TX {
                        offset = index + 1;
                        break;
                    }
                }
            }
        }
        Ok(Page {
            tip: self.extended.then(|| chain.tip().id.clone()),
            blocks,
            payments,
            hints,
            offset,
        })
    }

    fn receive(&self, addr: SocketAddr, query: Query, page: Page) -> Result<bool> {
        ensure!(
            page.blocks.len()
                <= (if self.extended {
                    CATCHUP_BLOCKS
                } else {
                    BLOCKS
                })
                && (if self.extended {
                    page.tip.as_deref().is_some_and(valid_id)
                } else {
                    page.tip.is_none()
                })
                && page.payments.len() <= MAX_TX
                && page.hints.len() <= HINTS
                && page.offset <= MAX_POOL,
            "invalid inventory page"
        );
        let more = page.blocks.len() >= self.page_chunk() || page.payments.len() == MAX_TX;
        let mut cursor = Cursor {
            block: None,
            offset: page.offset,
            caught_up: false,
        };
        // Release the ledger lock regularly on full-cost proof checks.
        for batch in page.blocks.chunks(self.page_chunk()) {
            for block in batch {
                ensure!(
                    match &cursor.block {
                        Some(id) => &block.parent == id,
                        None => query.locator.contains(&block.parent),
                    },
                    "discontinuous peer branch"
                );
                cursor.block = Some(block.id());
            }
            self.chain()?.accept_batch(batch, now())?;
        }
        if cursor.block.is_none() {
            cursor.block = query.locator.into_iter().next();
        }
        // Mempools need not agree on nonces while two forks are converging.
        // Rejected entries are never relayed, nor can they veto a valid block.
        for tx in page.payments {
            let _ = self.chain()?.submit(tx);
        }
        if let Some(tip) = page.tip {
            cursor.caught_up = self.chain()?.contains(&tip);
        }
        self.book().learn(addr, page.hints, cursor);
        Ok(more)
    }

    fn sync(&self, addr: SocketAddr) -> Result<bool> {
        let link = self.book().take_link(addr);
        if let Some(link) = link.filter(|link| link.reusable()) {
            return self.exchange(addr, link);
        }
        let mut stream = self.identity.connect(addr)?;
        if stream.conn.alpn_protocol() == Some(tls::RELAY) {
            return self.open_relay(addr, stream);
        }
        let request = Request {
            network: self.network.clone(),
            command: Command::Sync {
                port: self.port,
                query: self.query(addr)?,
            },
        };
        send(&mut stream, &request, CONTROL)?;
        let Command::Sync { query, .. } = request.command else {
            unreachable!()
        };
        let other = read(&mut stream, CONTROL)?;
        let page = self.page(addr, &other)?;
        let more = page.blocks.len() >= self.page_chunk() || page.payments.len() == MAX_TX;
        send_page(&mut stream, page, self.packed)?;
        Ok(self.receive(addr, query, read_page(&mut stream, self.packed)?)? || more)
    }

    fn serve(&self, tcp: TcpStream, from: SocketAddr) -> Result<()> {
        let mut stream = self.identity.accept(tcp)?;
        let request: Request = read(&mut stream, CONTROL)?;
        ensure!(request.network == self.network, "wrong peer network");
        match request.command {
            Command::Sync { port, query: other } => {
                ensure!(port != 0, "missing listening port");
                // A direct contact can specify only a port on its observed IP.
                let addr = SocketAddr::new(from.ip().to_canonical(), port);
                let query = self.query(addr)?;
                let reply = self.page(addr, &other)?;
                send(&mut stream, &query, CONTROL)?;
                let page = read_page(&mut stream, self.packed)?;
                send_page(&mut stream, reply, self.packed)?;
                self.receive(addr, query, page)?;
                Ok(())
            }
            Command::Relay { port } => {
                ensure!(
                    stream.conn.alpn_protocol() == Some(tls::RELAY),
                    "unnegotiated relay"
                );
                ensure!(port != 0, "missing listening port");
                let addr = SocketAddr::new(from.ip().to_canonical(), port);
                self.serve_relay(addr, stream)
            }
            Command::Submit { count } => {
                ensure!(
                    stream.conn.alpn_protocol() == Some(tls::RELAY),
                    "unnegotiated submission"
                );
                self.serve_payments(&mut stream, count)
            }
            Command::Push(tx) => {
                let accepted = self.chain()?.submit(tx).is_ok();
                send(&mut stream, &accepted, CONTROL)
            }
            Command::Status(address) => {
                ensure!(address.as_deref().is_none_or(valid_id), "bad address");
                let report = self.report(from, address.as_deref())?;
                send(&mut stream, &report, CONTROL)
            }
        }
    }

    fn report(&self, from: SocketAddr, address: Option<&str>) -> Result<Value> {
        let peers = if from.ip().is_loopback() {
            self.book().peers()
        } else {
            self.book().hints(from)
        };
        let chain = self.chain()?;
        let mut value = crate::report::node(&chain, address)?;
        value["locator"] = json!(chain.locator());
        value["peers"] = json!(peers);
        // Keep the original peer status fields even when no account was requested.
        if address.is_none() {
            value["address"] = Value::Null;
            value["balance"] = json!("0");
            value["nonce"] = json!(0);
        }
        Ok(value)
    }
}

fn dispatch(listener: TcpListener, shared: Arc<Shared>) {
    let mut incoming: Vec<JoinHandle<()>> = Vec::new();
    let mut outgoing: Vec<JoinHandle<()>> = Vec::new();
    while !shared.stop.load(Ordering::Relaxed) {
        incoming.retain(|h| !h.is_finished());
        outgoing.retain(|h| !h.is_finished());
        while incoming.len() < INBOUND {
            let Ok((tcp, from)) = listener.accept() else {
                break;
            };
            let node = shared.clone();
            if let Ok(h) = thread::Builder::new().spawn(move || {
                let _ = node.serve(tcp, from);
            }) {
                incoming.push(h);
            } else {
                break;
            }
        }
        while outgoing.len() < OUTBOUND {
            let next = shared.book().next();
            let Some(addr) = next else { break };
            let node = shared.clone();
            match thread::Builder::new().spawn(move || {
                let result = node.sync(addr);
                node.book().finish(addr, result);
            }) {
                Ok(h) => outgoing.push(h),
                Err(e) => shared.book().finish(addr, Err(e.into())),
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    drop(listener);
    for worker in incoming.into_iter().chain(outgoing) {
        let _ = worker.join();
    }
}

pub struct Peer {
    shared: Arc<Shared>,
    local: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

impl Peer {
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }
    pub fn peers(&self) -> Vec<SocketAddr> {
        self.shared.book().peers()
    }
    /// At least one reachable peer's current tip has been checked locally.
    /// This is a startup hint, never a condition of block validity.
    pub fn caught_up(&self) -> bool {
        self.shared.book().caught_up()
    }
    pub fn refresh_seeds(&self, seeds: Vec<SocketAddr>) -> Result<()> {
        self.shared.book().set_seeds(seeds)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

/// Start a full node. Explicit seeds bootstrap discovery without authority over the ledger.
/// The announced port may be forwarded. Other nodes observe the actual source IP.
pub fn start(
    chain: Arc<Mutex<Chain>>,
    listen: SocketAddr,
    seeds: Vec<SocketAddr>,
    advertise: Option<SocketAddr>,
) -> Result<Peer> {
    let listener = TcpListener::bind(listen)?;
    listener.set_nonblocking(true)?;
    let local = listener.local_addr()?;
    let advertise = advertise.unwrap_or(local);
    let book = Book::new(local, advertise, seeds)?;
    let (network, extended, packed) = {
        let lock = chain
            .lock()
            .map_err(|_| anyhow::anyhow!("chain unavailable"))?;
        let net = lock.net();
        (
            net.id(),
            net.is_testnet() || net.is_candidate() || net.is_mainnet(),
            net.is_v2(),
        )
    };
    let shared = Arc::new(Shared {
        extended,
        packed,
        identity: Identity::new()?,
        network,
        chain,
        book: Mutex::new(book),
        port: advertise.port(),
        stop: AtomicBool::new(false),
        sessions: relay::Slots::default(),
    });
    let node = shared.clone();
    let thread = thread::Builder::new().spawn(move || dispatch(listener, node))?;
    Ok(Peer {
        shared,
        local,
        thread: Some(thread),
    })
}

fn request<T: DeserializeOwned>(addr: SocketAddr, network: &str, command: Command) -> Result<T> {
    ensure!(valid_id(network), "bad network ID");
    let mut stream = Identity::new()?.connect(addr)?;
    send(
        &mut stream,
        &Request {
            network: network.to_owned(),
            command,
        },
        CONTROL,
    )?;
    read(&mut stream, CONTROL)
}

/// Submit only an already signed payment. The reply is a pool acknowledgment.
pub fn push(addr: SocketAddr, network: &str, tx: Payment) -> Result<()> {
    push_many(addr, network, &[tx])
}

/// Submit up to 64 already signed transactions in order. Each transaction
/// is admitted separately. A later failure cannot undo an earlier relay.
pub fn push_many(addr: SocketAddr, network: &str, txs: &[Payment]) -> Result<()> {
    ensure!(
        valid_id(network) && (1..=64).contains(&txs.len()),
        "invalid payment batch"
    );
    for tx in txs {
        tx.verify(network)?;
    }
    relay::push_many(addr, network, txs)
}

/// One node's untrusted view. Never use these claims to select a chain.
pub fn status(addr: SocketAddr, network: &str, address: Option<&str>) -> Result<Value> {
    ensure!(address.is_none_or(valid_id), "bad address");
    let report: Value = request(addr, network, Command::Status(address.map(str::to_owned)))?;
    ensure!(
        report["network"] == network && report["address"].as_str() == address,
        "incorrect status scope"
    );
    Ok(report)
}

/// Refilter disk hints against the current listener scope on every restart.
pub fn cached_seeds(listen: SocketAddr, candidates: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    candidates
        .into_iter()
        .filter(|&addr| addr != listen && Book::eligible(listen, addr) && seen.insert(addr))
        .take(HINTS)
        .collect()
}

#[cfg(test)]
mod tests;
