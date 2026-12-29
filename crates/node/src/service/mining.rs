//! An opt-in, loopback-only full node for a miner without validator custody.
//! Follow committed blocks, verify receipts locally and forward signed mints
//! over pinned TLS. The upstream never receives a wallet secret or a vote.
use super::*;
use std::time::Instant;

pub(super) const HOP: &str = "x-rld-mint-hop";
const MAX_AGE: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiningUpstream {
    pub domain: Id,
    pub endpoint: String,
    pub certificate_pem: String,
    pub certificate_sha256: Id,
}

#[derive(Clone)]
pub(super) struct Follower {
    peer: Peer,
    client: reqwest::Client,
    checked: Option<(Id, Instant)>,
}

#[derive(Deserialize)]
struct Tip {
    protocol: String,
    domain: Id,
    currency: Id,
    height: u64,
    checkpoint: Id,
    mining_proposer: bool,
    latest_execution_receipt: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    operation: Id,
    queued: bool,
    settled: bool,
}

fn check_ack(bytes: &[u8], id: Id) -> Result<()> {
    let ack: Ack = serde_json::from_slice(bytes)?;
    ensure!(
        ack.operation == id && ack.queued && !ack.settled,
        "unconfirmed upstream mint acknowledgement"
    );
    Ok(())
}

fn current(checked: Option<(Id, Instant)>, head: Id) -> bool {
    checked.is_some_and(|(id, time)| id == head && time.elapsed() < MAX_AGE)
}

pub(super) fn synced(s: &Shared) -> bool {
    s.node.can_follow_mining()
        && current(s.mining.as_ref().and_then(|m| m.checked), s.node.core.head)
}

impl Follower {
    pub(super) fn from_config(config: &Config, node: &Node) -> Result<Option<Self>> {
        let Some(up) = &config.mining_upstream else {
            return Ok(None);
        };
        ensure!(
            node.can_follow_mining()
                && config.listen.ip().is_loopback()
                && config.peers.is_empty()
                && config.proof_executable.is_none()
                && up.domain == node.core.state.domain
                && reqwest::Url::parse(&up.endpoint)?.path() == "/",
            "mining upstream requires a loopback observer and same-domain HTTPS origin"
        );
        let peer = Peer {
            identity: Id::ZERO,
            domain: up.domain,
            endpoint: up.endpoint.trim_end_matches('/').to_owned(),
            certificate_pem: up.certificate_pem.clone(),
            certificate_sha256: up.certificate_sha256,
        };
        Ok(Some(Self {
            client: peer_client(&peer)?,
            peer,
            checked: None,
        }))
    }

    pub(super) async fn submit(&self, bytes: Bytes, id: Id) -> Result<()> {
        let response = self
            .client
            .post(format!("{}/v1/submit", self.peer.endpoint))
            .header(HOP, "1")
            .header("content-type", "application/cbor")
            .body(bytes)
            .send()
            .await?;
        check_ack(&limited_response(response, 4096).await?, id)
    }

    async fn fetch(&self, path: &str, limit: usize) -> Result<Vec<u8>> {
        let url = format!("{}{path}", self.peer.endpoint);
        limited_response(self.client.get(url).send().await?, limit).await
    }

    async fn refresh(&self, shared: &SharedState) -> Result<Option<Id>> {
        let status = self.fetch("/v1/status", 65536).await?;
        let tip: Tip = serde_json::from_slice(&status)?;
        let available = tip.mining_proposer.then_some(tip.checkpoint);
        let lock = || {
            shared
                .lock()
                .map_err(|_| anyhow::anyhow!("node unavailable"))
        };
        let local = {
            let s = lock()?;
            ensure!(
                tip.protocol == rld_protocol::PROTOCOL
                    && tip.domain == s.node.core.state.domain
                    && tip.currency == s.node.core.state.currency
                    && tip.height >= s.node.core.state.sequence
                    && tip.latest_execution_receipt.is_none_or(|h| h <= tip.height),
                "upstream chain or height mismatch"
            );
            s.node.core.state.sequence
        };
        if local < tip.height {
            sync_blocks(shared.clone(), &self.peer, &self.client).await?;
        }
        {
            let s = lock()?;
            if s.node.core.state.sequence < tip.height {
                return Ok(None);
            }
            ensure!(
                s.node.core.head == tip.checkpoint && s.node.core.state.sequence == tip.height,
                "replayed checkpoint differs from mining upstream"
            );
            if tip.height == 0
                || tip.latest_execution_receipt != Some(tip.height)
                || s.node.core.proofs.last_sequence() == Some(tip.height)
            {
                return Ok(available);
            }
        }
        let bytes = self
            .fetch("/v1/certified", rld_protocol::MAX_CAPSULE)
            .await?;
        let cert: Certified = decode(&bytes, rld_protocol::MAX_CAPSULE)?;
        ensure!(cert.header.id() == tip.checkpoint, "receipt head mismatch");
        let shared = shared.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut s = shared
                .lock()
                .map_err(|_| anyhow::anyhow!("node unavailable"))?;
            if s.node.core.proofs.last_sequence() != Some(tip.height) {
                s.node.certificate(cert)?;
            }
            Ok(())
        })
        .await??;
        Ok(available)
    }

    pub(super) async fn run(self, shared: SharedState) {
        loop {
            let result = self.refresh(&shared).await;
            {
                let Ok(mut s) = shared.lock() else {
                    return;
                };
                let Some(follower) = s.mining.as_mut() else {
                    return;
                };
                let verified = result.as_ref().ok().copied().flatten();
                follower.checked = verified.map(|id| (id, Instant::now()));
                s.last_contact_error = result.err().map(|error| error.to_string());
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_confirmation_is_exact_and_queue_only() {
        let id = Id::digest(b"mint");
        let ack = |operation: Id, queued: bool, settled: bool| {
            let msg =
                serde_json::json!({ "operation": operation, "queued": queued, "settled": settled });
            serde_json::to_vec(&msg).unwrap()
        };
        assert!(check_ack(&ack(id, true, false), id).is_ok());
        assert!(check_ack(&ack(Id::ZERO, true, false), id).is_err());
        assert!(check_ack(&ack(id, false, false), id).is_err());
        assert!(check_ack(&ack(id, true, true), id).is_err());
        assert!(check_ack(b"{}", id).is_err());
    }

    #[test]
    fn stale_or_changed_heads_never_offer_work() {
        let id = Id::digest(b"head");
        let now = Instant::now();
        assert!(!current(None, id));
        assert!(current(Some((id, now)), id));
        assert!(!current(Some((id, now)), Id::ZERO));
        assert!(!current(Some((id, now - MAX_AGE)), id));
    }
}
