//! Optional TLS application protocol. State belongs only to this connection.
//! Every new connection starts with a full inventory. An incomplete exchange
//! drops both baselines; the next query describes the pool as it is then.
use super::{
    BLOCKS, CATCHUP_BLOCKS, CONTROL, Command, HINTS, HISTORY, Identity, MAX_LOCATOR, MAX_POOL,
    MAX_TX, Page, Query, Request, Shared, compact, read, read_bytes, send,
    tls::{RELAY, Socket},
    wire,
};
use crate::{payment::Payment, valid_id};
use anyhow::{Context, Result, ensure};
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashSet},
    io::{BufWriter, Read, Write},
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
};

// Keep at least half the incoming worker budget available for new callers.
// No resumption, change of identity, or extension of the socket's deadline.
const ROUNDS: usize = 24;
#[derive(Default)]
pub(super) struct Slots(AtomicUsize);

struct Permit<'a>(&'a AtomicUsize);
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
impl Slots {
    fn reserve(&self) -> Option<Permit<'_>> {
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < super::INBOUND / 2).then_some(n + 1)
            })
            .ok()
            .map(|_| Permit(&self.0))
    }
}

type Client = StreamOwned<ClientConnection, Socket>;
pub(super) struct Link {
    stream: Client,
    state: Inventory,
}
impl Link {
    pub(super) fn reusable(&self) -> bool {
        self.stream.sock.reusable()
    }
}

// A full snapshot or an exact set difference; no short IDs, bloom filters
// or remote authority over the contents or validity of our local mempool.
#[derive(Default)]
struct Inventory {
    sent: BTreeSet<String>,
    received: BTreeSet<String>,
    sent_locator: Vec<String>,
    received_locator: Vec<String>,
}

fn frame(out: &mut impl Write, bytes: &[u8]) -> Result<()> {
    out.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    out.write_all(bytes)?;
    Ok(())
}

impl Inventory {
    fn write(&mut self, out: &mut impl Write, q: &Query) -> Result<()> {
        ensure!(
            (1..=MAX_LOCATOR).contains(&q.locator.len())
                && q.known.len() <= MAX_POOL
                && q.offset <= MAX_POOL,
            "inventory size"
        );
        let known: BTreeSet<_> = q.known.iter().cloned().collect();
        ensure!(known.len() == q.known.len(), "duplicate local id");
        let removed: Vec<_> = self.sent.difference(&known).collect();
        let added: Vec<_> = known.difference(&self.sent).collect();
        let full = self.sent_locator.is_empty() || removed.len() + added.len() >= known.len();
        let locator = if q.locator == self.sent_locator {
            &[][..]
        } else {
            &q.locator[..]
        };
        let mut bytes = vec![u8::from(full), u8::try_from(locator.len())?];
        bytes.extend_from_slice(&u16::try_from(q.offset)?.to_be_bytes());
        bytes
            .extend_from_slice(&u16::try_from(if full { 0 } else { removed.len() })?.to_be_bytes());
        let mut put = |id: &String| -> Result<()> {
            ensure!(valid_id(id), "local inventory id");
            bytes.extend_from_slice(&hex::decode(id)?);
            Ok(())
        };
        put(q.tip.as_ref().context("missing active tip")?)?;
        for id in locator {
            put(id)?;
        }
        if full {
            for id in &known {
                put(id)?;
            }
        } else {
            for id in removed.into_iter().chain(added) {
                put(id)?;
            }
        }
        frame(out, &bytes)?;
        out.flush()?;
        self.sent = known;
        self.sent_locator.clone_from(&q.locator);
        Ok(())
    }

    fn read(&mut self, input: &mut impl Read) -> Result<Query> {
        let bytes = read_bytes(input, 6 + 32 * (1 + MAX_LOCATOR + MAX_POOL))?;
        let (header, body) = bytes.split_first_chunk::<6>().context("short inventory")?;
        let [mode, n, a, b, c, d] = *header;
        let n = usize::from(n);
        let offset = usize::from(u16::from_be_bytes([a, b]));
        let remove = usize::from(u16::from_be_bytes([c, d]));
        ensure!(
            mode <= 1
                && n <= MAX_LOCATOR
                && (!self.received_locator.is_empty() || (n != 0 && mode == 1))
                && offset <= MAX_POOL
                && body.len().is_multiple_of(32)
                && body.len() / 32 > n + remove
                && body.len() / 32 - n <= MAX_POOL + 1,
            "bad inventory header"
        );
        let mut ids = body.as_chunks::<32>().0.iter().map(hex::encode);
        let tip = ids.next().context("missing active tip")?;
        ensure!(valid_id(&tip), "invalid active tip");
        let locator = if n == 0 {
            self.received_locator.clone()
        } else {
            ids.by_ref().take(n).collect()
        };
        let mut known = if mode == 1 {
            ensure!(remove == 0, "removals in full inventory");
            BTreeSet::new()
        } else {
            self.received.clone()
        };
        for id in ids.by_ref().take(remove) {
            ensure!(known.remove(&id), "unknown removed id");
        }
        ensure!(known.len() + ids.len() <= MAX_POOL, "inventory overflow");
        for id in ids {
            ensure!(
                (mode == 1 || !self.received.contains(&id)) && known.insert(id),
                "duplicate inventory id"
            );
        }
        self.received = known;
        self.received_locator.clone_from(&locator);
        Ok(Query {
            tip: Some(tip),
            locator,
            known: self.received.iter().cloned().collect(),
            offset,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    tip: Option<String>,
    hints: Vec<SocketAddr>,
    offset: usize,
    blocks: u8,
    keep: bool,
}

pub(super) fn write_page(
    out: &mut impl Write,
    network: &str,
    q: &Query,
    page: Page,
    keep: bool,
) -> Result<()> {
    let known: HashSet<&str> = q.known.iter().map(String::as_str).collect();
    let mut out = BufWriter::new(out);
    let header = Header {
        tip: page.tip,
        hints: page.hints,
        offset: page.offset,
        blocks: u8::try_from(page.blocks.len())?,
        keep,
    };
    frame(&mut out, &serde_json::to_vec(&header)?)?;
    frame(&mut out, &wire::encode_payments(network, &page.payments)?)?;
    let mut keys = wire::PageKeys::default();
    for block in page.blocks {
        frame(&mut out, &keys.encode_block(&block, &known)?)?;
    }
    out.flush()?;
    Ok(())
}

impl Shared {
    pub(super) fn read_relay_page(&self, input: &mut impl Read, q: &Query) -> Result<(Page, bool)> {
        let header: Header = read(input, CONTROL)?;
        let count = usize::from(header.blocks);
        ensure!(
            count
                <= if self.extended {
                    CATCHUP_BLOCKS
                } else {
                    BLOCKS
                }
                && header.hints.len() <= HINTS
                && header.offset <= MAX_POOL,
            "bad relay page"
        );
        let payments = wire::decode_payments(&self.network, &read_bytes(input, compact::LIMIT)?)?;
        let advertised: HashSet<&str> = q.known.iter().map(String::as_str).collect();
        let mut blocks = Vec::with_capacity(count);
        let mut remaining = HISTORY;
        let mut expanded = HISTORY;
        let mut keys = wire::PageKeys::default();
        for _ in 0..count {
            let bytes = read_bytes(input, remaining.min(compact::LIMIT))?;
            remaining -= bytes.len();
            // No ledger lock across network I/O. If another thread has
            // evicted a payment, fail the page before applying it. On the
            // next connection the new inventory forces inline delivery.
            let block = keys.decode_block(&bytes, |id| {
                if !advertised.contains(id) {
                    return None;
                }
                self.chain().ok()?.payment(id)
            })?;
            let size = serde_json::to_vec(&block)?.len();
            ensure!(size <= compact::LIMIT, "oversized expanded block");
            expanded = expanded
                .checked_sub(size)
                .context("oversized expanded page")?;
            blocks.push(block);
        }
        Ok((
            Page {
                tip: header.tip,
                hints: header.hints,
                offset: header.offset,
                blocks,
                payments,
            },
            header.keep,
        ))
    }

    fn relay_page(&self, addr: SocketAddr, q: &Query, conn: &rustls::CommonState) -> Result<Page> {
        let mut page = self.page(addr, q)?;
        if !page.payments.is_empty() {
            let key = conn
                .peer_certificates()
                .and_then(|c| c.first())
                .context("missing peer key")?;
            let ids = page.payments.iter().map(Payment::id).collect();
            if self.book().duplicate_batch(addr, key.as_ref(), ids) {
                page.payments.clear();
                page.offset = q.offset;
            }
        }
        Ok(page)
    }

    pub(super) fn open_relay(&self, addr: SocketAddr, mut stream: Client) -> Result<bool> {
        send(
            &mut stream,
            &Request {
                network: self.network.clone(),
                command: Command::Relay { port: self.port },
            },
            CONTROL,
        )?;
        self.exchange(
            addr,
            Link {
                stream,
                state: Inventory::default(),
            },
        )
    }

    pub(super) fn exchange(&self, addr: SocketAddr, mut link: Link) -> Result<bool> {
        let query = self.query(addr)?;
        link.state.write(&mut link.stream, &query)?;
        let other = link.state.read(&mut link.stream)?;
        let page = self.relay_page(addr, &other, &link.stream.conn)?;
        let more = page.blocks.len() >= self.page_chunk() || page.payments.len() == MAX_TX;
        write_page(&mut link.stream, &self.network, &other, page, false)?;
        let (reply, keep) = self.read_relay_page(&mut link.stream, &query)?;
        let received = self.receive(addr, query, reply)?;
        if keep && link.reusable() {
            self.book().park(addr, link);
        }
        Ok(received || more)
    }

    pub(super) fn serve_relay(
        &self,
        addr: SocketAddr,
        mut stream: StreamOwned<ServerConnection, Socket>,
    ) -> Result<()> {
        let permit = self.sessions.reserve();
        let mut state = Inventory::default();
        for round in 1..=ROUNDS {
            let other = state.read(&mut stream)?;
            let query = self.query(addr)?;
            let reply = self.relay_page(addr, &other, &stream.conn)?;
            state.write(&mut stream, &query)?;
            let (page, _) = self.read_relay_page(&mut stream, &query)?;
            let keep = permit.is_some()
                && round < ROUNDS
                && stream.sock.reusable()
                && !self.stop.load(Ordering::Relaxed);
            write_page(&mut stream, &self.network, &other, reply, keep)?;
            self.receive(addr, query, page)?;
            if !keep {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn serve_payments(&self, stream: &mut (impl Read + Write), count: u8) -> Result<()> {
        let count = usize::from(count);
        ensure!((1..=64).contains(&count), "bad submission count");
        let mut txs = Vec::with_capacity(count);
        while txs.len() < count {
            let batch = wire::decode_payments(&self.network, &read_bytes(stream, compact::LIMIT)?)?;
            ensure!(
                batch.len() == (count - txs.len()).min(MAX_TX),
                "bad submission batch"
            );
            txs.extend(batch);
        }
        let mut accepted = 0usize;
        for tx in txs {
            if self.chain()?.submit(tx).is_err() {
                break;
            }
            accepted += 1;
        }
        send(stream, &accepted, CONTROL)
    }
}

pub(super) fn push_many(addr: SocketAddr, network: &str, txs: &[Payment]) -> Result<()> {
    let identity = Identity::new()?;
    let mut stream = identity.connect(addr)?;
    if stream.conn.alpn_protocol() == Some(RELAY) {
        send(
            &mut stream,
            &Request {
                network: network.to_owned(),
                command: Command::Submit {
                    count: txs.len() as u8,
                },
            },
            CONTROL,
        )?;
        for chunk in txs.chunks(MAX_TX) {
            frame(&mut stream, &wire::encode_payments(network, chunk)?)?;
        }
        stream.flush()?;
        if txs.len() > 1 {
            stream.sock.expect_batch_reply();
        }
        let accepted: usize = read(&mut stream, CONTROL)?;
        ensure!(accepted <= txs.len(), "invalid acceptance count");
        ensure!(
            accepted == txs.len(),
            "peer rejected payment {} after {accepted} acknowledgments",
            accepted + 1
        );
    } else {
        for (i, tx) in txs.iter().enumerate() {
            if i > 0 {
                stream = identity.connect(addr)?;
            }
            send(
                &mut stream,
                &Request {
                    network: network.to_owned(),
                    command: Command::Push(tx.clone()),
                },
                CONTROL,
            )?;
            let accepted: bool = read(&mut stream, CONTROL)?;
            ensure!(
                accepted,
                "peer rejected payment {} after {i} acknowledgments",
                i + 1
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(range: std::ops::Range<usize>) -> Query {
        Query {
            tip: Some("af".repeat(32)),
            locator: vec!["cd".repeat(32), "ef".repeat(32)],
            known: range.map(|i| format!("{:064x}", i + 1)).collect(),
            offset: 3,
        }
    }

    #[test]
    fn full_delta_unchanged_and_reconnect() -> Result<()> {
        let (mut tx, mut rx) = (Inventory::default(), Inventory::default());
        let mut q = query(0..MAX_POOL);
        for (removed, added) in [(0, MAX_POOL), (0, 0), (1, 1), (0, 0)] {
            if removed > 0 {
                q = query(1..MAX_POOL + 1);
            }
            let mut buf = vec![];
            tx.write(&mut buf, &q)?;
            let first = added == MAX_POOL;
            assert_eq!(buf[4], u8::from(first));
            assert_eq!(buf[5], if first { 2 } else { 0 });
            assert_eq!(
                buf.len(),
                10 + 32 * (1 + usize::from(buf[5]) + removed + added)
            );
            if !first {
                assert!(Inventory::default().read(&mut &buf[..]).is_err());
            }
            assert!(rx.read(&mut &buf[..buf.len() - 1]).is_err());
            let got = rx.read(&mut &buf[..])?;
            assert_eq!(got.known, q.known);
            assert_eq!(got.locator, q.locator);
            assert_eq!(got.tip, q.tip);
            assert_eq!(got.offset, q.offset);
        }
        let mut buf = vec![];
        tx.write(&mut buf, &query(1..2))?;
        assert_eq!(buf[4], 1);
        assert_eq!(rx.read(&mut &buf[..])?.known.len(), 1);
        let mut buf = vec![];
        Inventory::default().write(&mut buf, &q)?;
        assert_eq!(Inventory::default().read(&mut &buf[..])?.known, q.known);
        Ok(())
    }

    #[test]
    fn malformed_inventory_cannot_change_baseline() -> Result<()> {
        let (mut tx, mut rx) = (Inventory::default(), Inventory::default());
        let mut good = vec![];
        tx.write(&mut good, &query(0..5))?;
        rx.read(&mut &good[..])?;
        let previous = rx.received.clone();
        let mut delta = vec![];
        tx.write(&mut delta, &query(1..6))?;
        for (byte, value) in [
            (4, 2),
            (4, 1),
            (5, 255),
            (6, 255),
            (9, 8),
            (42, 255),
            (105, 2),
        ] {
            let mut bad = delta.clone();
            bad[byte] = value;
            assert!(rx.read(&mut &bad[..]).is_err());
            assert_eq!(rx.received, previous);
        }
        assert_eq!(rx.read(&mut &delta[..])?.known, query(1..6).known);
        assert!(rx.read(&mut &delta[..]).is_err());
        assert!(tx.write(&mut vec![], &query(0..MAX_POOL + 1)).is_err());
        Ok(())
    }

    #[test]
    fn keepalive_reserves_capacity_for_new_clients() {
        let slots = Slots::default();
        let mut taken: Vec<_> = (0..super::super::INBOUND)
            .filter_map(|_| slots.reserve())
            .collect();
        assert_eq!(taken.len(), super::super::INBOUND / 2);
        assert!(slots.reserve().is_none());
        taken.pop();
        assert!(slots.reserve().is_some());
    }
}
