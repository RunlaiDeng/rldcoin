//! Public signed-operation API and bounded pinned-TLS neighbor exchanges.
mod mining;
mod state_indexer;
use crate::{
    custody::Vault,
    runtime::{Committed, Node},
    store::read_bounded,
    transport::{self, Acknowledgment, Challenge, Challenges, Exchange, Peer, Spool},
    work_pages::{self, WorkCursor},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, FromRequest, Path as AxumPath, Query, Request, State as AxumState,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
pub use mining::MiningUpstream;
use rld_protocol::{
    codec::{Id, decode, encode},
    model::*,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::Cursor,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub tls_certificate: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub peers: Vec<Peer>,
    #[serde(default)]
    pub mining_upstream: Option<MiningUpstream>,
    pub spool: PathBuf,
    pub spool_bytes: u64,
}
struct Shared {
    mining: Option<mining::Follower>,
    node: Node,
    transport: Vault,
    spool: Spool,
    challenges: Challenges,
    peers: Vec<Peer>,
    processed: BTreeSet<Id>,
    route_hints: Vec<Id>,
    advertisements: Vec<transport::Advertisement>,
    last_contact_error: Option<String>,
}
type SharedState = Arc<Mutex<Shared>>;
struct ServiceTasks(Vec<tokio::task::JoinHandle<()>>);
impl Drop for ServiceTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}
#[derive(Debug)]
enum ApiError {
    Request(anyhow::Error),
    Upload(axum::extract::rejection::BytesRejection),
    PreAdmissionBusy(&'static str),
    PreAdmissionReadTimeout,
}
impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        Self::Request(e.into())
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Request(error) => (StatusCode::BAD_REQUEST, error.to_string()),
            Self::Upload(rejection) => return rejection.into_response(),
            Self::PreAdmissionBusy(message) => (StatusCode::SERVICE_UNAVAILABLE, message.into()),
            Self::PreAdmissionReadTimeout => (
                StatusCode::REQUEST_TIMEOUT,
                "direct upload timed out before admission".into(),
            ),
        };
        (
            status,
            axum::Json(serde_json::json!({"error":message,"settled":false})),
        )
            .into_response()
    }
}
type ApiResult<T> = std::result::Result<T, ApiError>;
fn wire<T: minicbor::Encode<()>>(v: &T) -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "application/cbor")],
        encode(v),
    )
        .into_response()
}
fn origin(headers: &HeaderMap) -> Result<()> {
    ensure!(
        !headers.contains_key("origin"),
        "browser-origin requests are not a wallet signing interface"
    );
    Ok(())
}
const MAX_DIRECT_UPLOADS: usize = 4;
const DIRECT_UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);

fn ingress_capacity() -> &'static Arc<tokio::sync::Semaphore> {
    static LIMIT: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
        std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_DIRECT_UPLOADS)));
    &LIMIT
}

#[derive(Debug)]
struct IngressBody {
    bytes: Bytes,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

async fn read_direct_upload(
    read: impl std::future::Future<
        Output = std::result::Result<Bytes, axum::extract::rejection::BytesRejection>,
    >,
    deadline: Duration,
) -> ApiResult<Bytes> {
    match tokio::time::timeout(deadline, read).await {
        Ok(result) => result.map_err(ApiError::Upload),
        Err(_) => Err(ApiError::PreAdmissionReadTimeout),
    }
}

impl<S: Send + Sync> FromRequest<S> for IngressBody {
    type Rejection = Response;
    async fn from_request(request: Request, state: &S) -> std::result::Result<Self, Response> {
        // Refuse Origin and acquire a slot before consuming any upload. Axum
        // still enforces the existing per-request limit through Bytes.
        origin(request.headers()).map_err(|error| ApiError::from(error).into_response())?;
        let slot = capacity_permit(
            ingress_capacity(),
            "direct upload capacity exhausted before admission",
        )
        .map_err(IntoResponse::into_response)?;
        let bytes = read_direct_upload(Bytes::from_request(request, state), DIRECT_UPLOAD_TIMEOUT)
            .await
            .map_err(IntoResponse::into_response)?;
        Ok(Self { bytes, _slot: slot })
    }
}

fn capacity_permit(
    capacity: &Arc<tokio::sync::Semaphore>,
    reason: &'static str,
) -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
    capacity
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::PreAdmissionBusy(reason))
}
fn public_job_permit() -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
    static PUBLIC_JOBS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
        std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(2)));
    capacity_permit(
        &PUBLIC_JOBS,
        "public request capacity exhausted before admission",
    )
}
async fn job<T: Send + 'static>(
    shared: SharedState,
    f: impl FnOnce(&mut Shared) -> Result<T> + Send + 'static,
) -> ApiResult<T> {
    let permit = public_job_permit()?;
    Ok(tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut guard = shared
            .lock()
            .map_err(|_| anyhow::anyhow!("node state unavailable"))?;
        f(&mut guard)
    })
    .await??)
}

async fn status(AxumState(s): AxumState<SharedState>) -> ApiResult<Response> {
    job(s,|s|Ok(axum::Json(serde_json::json!({"protocol":rld_protocol::PROTOCOL,"currency":s.node.core.state.currency,"domain":s.node.core.state.domain,"height":s.node.core.state.sequence,"checkpoint":s.node.core.head,"configuration":s.node.core.state.configuration.id(),"epoch":s.node.core.state.configuration.epoch,"pool_epoch":s.node.core.state.configuration.pool_epoch,"first_sequence":s.node.core.state.configuration.first_sequence,"remaining_keys":rld_protocol::replay::remaining_keys(&s.node.core.state.configuration,s.node.core.state.sequence)?,"journal_head":s.node.journal_tip(),"mining_proposer":s.node.accepts_mining(),"mining_upstream_configured":s.mining.is_some(),"mining_upstream_synced":mining::synced(s),"queued":s.node.core.pending.len(),"latest_execution_receipt":s.node.core.proofs.last_sequence(),"unresolved_controllers":s.node.core.unresolved_controller_count()?,"last_error":s.node.last_error,"last_contact_error":s.last_contact_error,"state_index_error":s.node.state_index_error(),"mint_correspondence_storage":match s.node.core.mint_certificates.status(){Ok(status)=>serde_json::to_value(status)?,Err(error)=>serde_json::json!({"observation_available":false,"error":error.to_string()})},"mint_storage":match s.node.core.mint_storage.status(){Ok(status)=>serde_json::to_value(status)?,Err(error)=>serde_json::json!({"observation_available":false,"error":error.to_string()})},"utxo_storage":match s.node.core.utxo_storage.status(){Ok(status)=>serde_json::to_value(status)?,Err(error)=>serde_json::json!({"observation_available":false,"error":error.to_string()})},"controller_storage":match s.node.core.controller_storage.status(){Ok(status)=>serde_json::to_value(status)?,Err(error)=>serde_json::json!({"observation_available":false,"error":error.to_string()})},"service_storage":match s.node.core.service_storage.status(){Ok(status)=>serde_json::to_value(status)?,Err(error)=>serde_json::json!({"observation_available":false,"error":error.to_string()})},"definition_storage":match s.node.core.definition_storage.status(){Ok(status)=>serde_json::to_value(status)?,Err(error)=>serde_json::json!({"observation_available":false,"error":error.to_string()})},"permanent_storage":match s.node.core.permanent_storage.status(){Ok(status)=>serde_json::to_value(status)?,Err(error)=>serde_json::json!({"observation_available":false,"error":error.to_string()})},"applied_storage":match s.node.core.applied_storage.status(){Ok(status)=>serde_json::to_value(status)?,Err(error)=>serde_json::json!({"observation_available":false,"error":error.to_string()})},"receipt_storage":match s.node.core.proofs.status(){Ok(status)=>serde_json::to_value(status)?,Err(error)=>serde_json::json!({"observation_available":false,"error":error.to_string()})},"native_history":match s.node.core.history.status(){Ok(status)=>serde_json::to_value(status)?,Err(error)=>serde_json::json!({"observation_available":false,"error":error.to_string()})},"executable_source_digest":crate::executable_source_digest(),"runtime_security_qualified":false,"physical_stellar_route_qualified":false})).into_response())).await
}
async fn routes(AxumState(s): AxumState<SharedState>) -> ApiResult<Response> {
    job(s, |s| Ok(wire(&s.advertisements))).await
}
async fn initial(AxumState(s): AxumState<SharedState>) -> ApiResult<Response> {
    job(s, |s| Ok(wire(&s.node.core.initial))).await
}
#[derive(Deserialize)]
struct Page {
    after: Option<u64>,
    limit: Option<usize>,
}
async fn blocks(
    AxumState(s): AxumState<SharedState>,
    Query(page): Query<Page>,
) -> ApiResult<Response> {
    // Capture only an authenticated immutable history root while holding the
    // live mutex. Disk reads and response encoding run outside it.
    static READERS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
        std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(2)));
    let permit = capacity_permit(&READERS, "history query capacity exhausted")?;
    Ok(tokio::task::spawn_blocking(move || -> Result<Response> {
        let _permit = permit;
        let history = {
            let guard = s
                .lock()
                .map_err(|_| anyhow::anyhow!("node state unavailable"))?;
            guard.node.core.history.clone()
        };
        let after = page.after.unwrap_or(0);
        let limit = page.limit.unwrap_or(16).min(128);
        let mut out: Vec<Committed> = vec![];
        let mut bytes = 1024;
        for block in history.after(after).take(limit) {
            let block = block?;
            let n = encode(block.as_ref()).len();
            if bytes + n > rld_protocol::MAX_CAPSULE {
                break;
            }
            bytes += n;
            out.push(block.as_ref().clone());
        }
        Ok(wire(&out))
    })
    .await??)
}

async fn snapshot(AxumState(s): AxumState<SharedState>) -> ApiResult<Response> {
    static READERS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
        std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(2)));
    let permit = capacity_permit(&READERS, "snapshot query capacity exhausted")?;
    Ok(tokio::task::spawn_blocking(move || -> Result<Response> {
        let _permit = permit;
        let state = {
            let guard = s
                .lock()
                .map_err(|_| anyhow::anyhow!("node state unavailable"))?;
            guard.node.core.state.clone()
        };
        let bytes = rld_protocol::codec::encode_bounded(state.as_ref(), rld_protocol::MAX_CAPSULE)?;
        Ok((
            [(axum::http::header::CONTENT_TYPE, "application/cbor")],
            bytes,
        )
            .into_response())
    })
    .await??)
}

async fn certified(AxumState(s): AxumState<SharedState>) -> ApiResult<Response> {
    let permit = state_read_permit()?;
    let view = job(s, |s| Ok(s.node.core.proof_context())).await?;
    Ok(tokio::task::spawn_blocking(move || -> Result<Response> {
        let _permit = permit;
        let p = view.proofs.get(view.state.sequence)?.context(
            "current execution receipt pending; no independently verified balance response",
        )?;
        Ok(wire(p.as_ref()))
    })
    .await??)
}
#[derive(Deserialize)]
struct StateProofRequest {
    at: Option<u64>,
    collection: String,
    key: String,
}
fn state_read_permit() -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
    static READS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
        std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(2)));
    capacity_permit(&READS, "state proof readers busy")
}
async fn state_proof(
    AxumState(shared): AxumState<SharedState>,
    Query(request): Query<StateProofRequest>,
) -> ApiResult<Response> {
    if request.collection.len() > 32
        || request.key.len() != 64
        || !rld_protocol::state::COLLECTIONS.contains(&request.collection.as_str())
    {
        return Err(anyhow::anyhow!("state proof request bound").into());
    }
    let key = Id::parse(&request.key)?;
    let permit = state_read_permit()?;
    let view = job(shared, |s| Ok(s.node.core.proof_context())).await?;
    let result =
        tokio::task::spawn_blocking(move || -> Result<crate::state_index::CertifiedQuery> {
            let _permit = permit;
            let at = request.at.unwrap_or(view.state.sequence);
            let source = view
                .proofs
                .get(at)?
                .context("exact execution receipt pending")?
                .as_ref()
                .clone();
            let query = view.query_at(source.header.sequence, &request.collection, key)?;
            Ok(crate::state_index::CertifiedQuery { source, query })
        })
        .await??;
    Ok(wire(&result))
}
#[derive(Deserialize)]
struct WorkPage {
    after: Option<String>,
    limit: Option<usize>,
}

async fn work(
    AxumState(s): AxumState<SharedState>,
    Query(page): Query<WorkPage>,
) -> ApiResult<Response> {
    let after = page.after.as_deref().map(WorkCursor::parse).transpose()?;
    let limit = work_pages::validate_limit(page.limit)?;
    job(s, move |s| {
        if !s.node.accepts_mining() && !mining::synced(s) {
            let busy = ApiError::PreAdmissionBusy("no synchronized mining proposer");
            return Ok(busy.into_response());
        }
        let state = &s.node.core.state;
        let currency = &s.node.core.initial.currency;
        let now = crate::runtime::utc_seconds()?;
        let (segments, next) = work_pages::eligible(&state.segments, after, limit, |seg| {
            let grant = state.grants.get(seg.grant).context("missing grant")?;
            Ok(
                rld_protocol::work::opens_at(currency.issuance_start, grant.root, seg.cursor)?
                    <= now,
            )
        })?;
        let tasks: Vec<_> = segments
            .into_iter()
            .map(|segment| {
                let grant = state
                    .grants
                    .get(segment.grant)
                    .context("mining grant missing")?;
                Ok((grant.clone(), segment.clone()))
            })
            .collect::<Result<_>>()?;
        let covers = tasks
            .iter()
            .map(|(g, _)| g.cover)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|id| state.covers.get(id)?.context("mining cover missing"))
            .collect::<Result<Vec<_>>>()?;
        // Return pace and frontiers from the same snapshot.
        let bytes = rld_protocol::codec::encode_bounded(
            &(
                &s.node.core.initial.currency,
                &state.configuration,
                covers,
                tasks,
                &state.pace,
            ),
            rld_protocol::MAX_CAPSULE,
        )?;
        let mut response = (
            [
                (axum::http::header::CONTENT_TYPE, "application/cbor"),
                (axum::http::header::CACHE_CONTROL, "no-store"),
            ],
            bytes,
        )
            .into_response();
        let headers = response.headers_mut();
        headers.insert(
            work_pages::PAGE_HEADER,
            axum::http::HeaderValue::from_static("1"),
        );
        if let Some(next) = next {
            headers.insert(
                work_pages::NEXT_HEADER,
                axum::http::HeaderValue::from_str(&next.to_string())?,
            );
        }
        Ok(response)
    })
    .await
}
async fn submit(
    AxumState(s): AxumState<SharedState>,
    headers: HeaderMap,
    body: IngressBody,
) -> ApiResult<Response> {
    let op: Operation = decode(&body.bytes, rld_protocol::MAX_CAPSULE)?;
    let (id, relay) = job(s, move |s| {
        if let Some(follower) = &s.mining {
            ensure!(!headers.contains_key(mining::HOP), "mint forwarding loop");
            ensure!(mining::synced(s), "mining upstream not synchronized");
            s.node.validate_relay_mint(&op)?;
            Ok((op.id(), Some(follower.clone())))
        } else {
            if headers.contains_key(mining::HOP) {
                ensure!(matches!(&op.command, Command::Mint(_)), "mint relay only");
            }
            if matches!(&op.command, Command::Mint(_)) {
                ensure!(s.node.accepts_mining(), "no current mining proposer");
            }
            Ok((s.node.submit(op)?, None))
        }
    })
    .await?;
    if let Some(follower) = relay {
        follower.submit(body.bytes, id).await?;
    }
    Ok(
        axum::Json(serde_json::json!({"operation":id,"queued":true,"settled":false}))
            .into_response(),
    )
}
async fn candidate(AxumState(s): AxumState<SharedState>, body: IngressBody) -> ApiResult<Response> {
    let payload: rld_protocol::consensus::Payload = decode(&body.bytes, rld_protocol::MAX_CAPSULE)?;
    drop(body);
    job(s, move |s| {
        s.node.queue_candidate(payload)?;
        Ok(axum::Json(serde_json::json!({"queued":true,"settled":false})).into_response())
    })
    .await
}
async fn proof_upload(
    AxumState(s): AxumState<SharedState>,
    body: IngressBody,
) -> ApiResult<Response> {
    let p: Certified = decode(&body.bytes, rld_protocol::MAX_CAPSULE)?;
    drop(body);
    job(s, move |s| {
        s.node.certificate(p)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}
async fn hello(AxumState(s): AxumState<SharedState>) -> ApiResult<Response> {
    job(s, |s| {
        let c = s.challenges.issue(
            s.node.core.state.currency,
            s.node.core.state.domain,
            &s.transport,
        )?;
        Ok(wire(&c))
    })
    .await
}
async fn exchange(AxumState(s): AxumState<SharedState>, body: IngressBody) -> ApiResult<Response> {
    let request: Exchange = decode(&body.bytes, rld_protocol::MAX_CAPSULE)?;
    drop(body);
    job(s, move |s| {
        let peer = s
            .peers
            .iter()
            .find(|p| p.identity == request.sender)
            .context("contact identity is not a configured neighbor")?
            .clone();
        transport::verify_exchange(s.node.core.state.currency, &request, &peer)?;
        s.challenges.consume(request.challenge)?;
        let mut retained = Vec::new();
        for f in &request.items {
            if let Some(id) = s.spool.retain_fragment(f)? {
                retained.push(id)
            }
        }
        // Routing hints are observations only. They never modify configured endpoints,
        // certificate pins, currency descriptors or validator authority.
        s.advertisements
            .retain(|a| a.identity != request.advertisement.identity);
        s.advertisements.push(request.advertisement.clone());
        for hint in request
            .advertisement
            .hints
            .iter()
            .chain(&request.advertisement.domains)
        {
            if s.route_hints.len() < 512 && !s.route_hints.contains(hint) {
                s.route_hints.push(*hint);
            }
        }
        let ack =
            transport::acknowledge(s.node.core.state.currency, &s.transport, &request, retained)?;
        Ok(wire(&ack))
    })
    .await
}
async fn cancel_draft(
    AxumState(s): AxumState<SharedState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let id = Id::parse(&id)?;
    let permit = state_read_permit()?;
    let context = job(s, |s| Ok(s.node.core.proof_context())).await?;
    let draft = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        context.cancel_draft(id)
    })
    .await??;
    Ok(wire(&draft))
}
async fn controller(
    AxumState(s): AxumState<SharedState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let id = Id::parse(&id)?;
    let permit = state_read_permit()?;
    let (controller, births, terminal) = job(s, move |s| {
        let controller = s
            .node
            .core
            .state
            .controllers
            .get(id)?
            .context("controller not found")?
            .clone();
        let terminal = s
            .node
            .core
            .terminals
            .iter()
            .find(|r| match &r.payload {
                rld_protocol::consensus::Payload::Export(r) => r.terminal.controller == id,
                rld_protocol::consensus::Payload::Cancel(r) => r.controller == id,
                _ => false,
            })
            .cloned();
        Ok((controller, s.node.core.state.births.clone(), terminal))
    })
    .await?;
    Ok(tokio::task::spawn_blocking(move || -> Result<Response> {
        let _permit = permit;
        Ok(wire(&(controller, births.get(id)?, terminal)))
    })
    .await??)
}

#[derive(Debug)]
struct Pinned {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    pin: Id,
}
impl rustls::client::danger::ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if Id::digest(end.as_ref()) != self.pin {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        self.inner
            .verify_server_cert(end, intermediates, name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        sig: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, sig)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        sig: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, sig)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
fn certificates(path: &Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let pem = read_bounded(path, 1024 * 1024)?;
    let certs =
        rustls_pemfile::certs(&mut Cursor::new(pem)).collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(
        !certs.is_empty() && certs.len() <= 8,
        "TLS certificate chain bounds"
    );
    Ok(certs)
}
fn hybrid_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs;
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let supported = provider.signature_verification_algorithms.mapping;
    let index = supported
        .iter()
        .position(|entry| entry.0 == rustls::SignatureScheme::ML_DSA_65)
        .expect("AWS-LC ML-DSA-65 verification required");
    provider.signature_verification_algorithms = rustls::crypto::WebPkiSupportedAlgorithms {
        all: supported[index].1,
        mapping: &supported[index..=index],
    };
    provider
}

pub fn peer_client(peer: &Peer) -> Result<reqwest::Client> {
    let endpoint = reqwest::Url::parse(&peer.endpoint)?;
    ensure!(
        endpoint.scheme() == "https"
            && endpoint.username().is_empty()
            && endpoint.password().is_none()
            && endpoint.query().is_none()
            && endpoint.fragment().is_none(),
        "literal configured HTTPS endpoint required"
    );
    let certs = certificates(Path::new(&peer.certificate_pem))?;
    ensure!(
        Id::digest(certs[0].as_ref()) == peer.certificate_sha256,
        "configured certificate bytes do not match pin"
    );
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c)?;
    }
    let provider = Arc::new(hybrid_provider());
    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned {
            inner,
            pin: peer.certificate_sha256,
        }))
        .with_no_client_auth();
    tls.resumption = rustls::client::Resumption::disabled();
    Ok(reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .build()?)
}
async fn bounded_response(response: reqwest::Response) -> Result<Vec<u8>> {
    limited_response(response, rld_protocol::MAX_CAPSULE).await
}
async fn limited_response(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        response.status().is_success(),
        "peer HTTP status {}",
        response.status()
    );
    ensure!(
        response.content_length().is_none_or(|n| n <= limit as u64),
        "peer response size"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        let total = bytes.len().checked_add(chunk.len());
        ensure!(total.is_some_and(|n| n <= limit), "peer response bytes");
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
async fn contact(
    shared: SharedState,
    peer: Peer,
    client: reqwest::Client,
    cursor: usize,
) -> Result<()> {
    let hello = bounded_response(
        client
            .get(format!("{}/v1/hello", peer.endpoint.trim_end_matches('/')))
            .send()
            .await?,
    )
    .await?;
    let challenge: Challenge = decode(&hello, rld_protocol::MAX_CAPSULE)?;
    ensure!(
        challenge.identity == peer.identity && challenge.domain == peer.domain,
        "neighbor challenge binding"
    );
    let request = {
        let mut s = shared
            .lock()
            .map_err(|_| anyhow::anyhow!("node unavailable"))?;
        let items = s.spool.pending(peer.identity, cursor)?;

        let currency = s.node.core.state.currency;
        let domain = s.node.core.state.domain;
        let hints = if s.route_hints.is_empty() {
            vec![]
        } else {
            s.route_hints
                .iter()
                .cycle()
                .skip(cursor % s.route_hints.len())
                .take(32.min(s.route_hints.len()))
                .copied()
                .collect()
        };
        transport::make_exchange(currency, domain, &mut s.transport, &challenge, items, hints)?
    };
    let bytes = bounded_response(
        client
            .post(format!(
                "{}/v1/exchange",
                peer.endpoint.trim_end_matches('/')
            ))
            .header("content-type", "application/cbor")
            .body(encode(&request))
            .send()
            .await?,
    )
    .await?;
    let ack: Acknowledgment = decode(&bytes, rld_protocol::MAX_CAPSULE)?;
    let s = shared
        .lock()
        .map_err(|_| anyhow::anyhow!("node unavailable"))?;
    s.spool.retain_ack(&peer, &request, &ack)?;
    Ok(())
}
async fn sync_blocks(shared: SharedState, peer: &Peer, client: &reqwest::Client) -> Result<()> {
    let (domain, after) = {
        let s = shared
            .lock()
            .map_err(|_| anyhow::anyhow!("node unavailable"))?;
        (s.node.core.state.domain, s.node.core.state.sequence)
    };
    if peer.domain != domain {
        return Ok(());
    }
    let bytes = bounded_response(
        client
            .get(format!(
                "{}/v1/blocks?after={after}&limit=16",
                peer.endpoint.trim_end_matches('/')
            ))
            .send()
            .await?,
    )
    .await?;
    let blocks: Vec<Committed> = decode(&bytes, rld_protocol::MAX_CAPSULE)?;
    ensure!(blocks.len() <= 16, "sync block count");
    if !blocks.is_empty() {
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut s = shared
                .lock()
                .map_err(|_| anyhow::anyhow!("node unavailable"))?;
            for block in blocks {
                s.node.accept_block(block)?;
            }
            Ok(())
        })
        .await??;
    }
    Ok(())
}
fn note_contact_error(shared: &SharedState, error: anyhow::Error) {
    if let Ok(mut s) = shared.lock() {
        s.last_contact_error = Some(error.to_string());
    }
}

fn note_node_error(shared: &SharedState, message: String) {
    if let Ok(mut s) = shared.lock() {
        s.node.last_error = Some(message);
    }
}

async fn peer_worker(shared: SharedState, peer: Peer, client: reqwest::Client) {
    let mut cursor = 0usize;
    loop {
        if let Err(error) = sync_blocks(shared.clone(), &peer, &client).await {
            note_contact_error(&shared, error);
        }
        if let Err(error) = contact(shared.clone(), peer.clone(), client.clone(), cursor).await {
            note_contact_error(&shared, error);
        }
        cursor = cursor.wrapping_add(1);
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
async fn background(shared: SharedState) {
    loop {
        let s = shared.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<()> {
            let mut s = s.lock().map_err(|_| anyhow::anyhow!("node unavailable"))?;
            if let Err(e) = s.node.tick() {
                s.node.last_error = Some(e.to_string());
            }
            for (id, dispatch) in s.node.core.outbox.clone() {
                s.spool.retain(&dispatch)?;
                s.node.acknowledge(id)?;
            }
            for (id, dispatch) in s.spool.packets()? {
                if dispatch.destination == s.node.core.state.domain && !s.processed.contains(&id) {
                    match s.node.ingest(dispatch) {
                        Ok(()) => {
                            s.processed.insert(id);
                        }
                        Err(error) => s.node.last_error = Some(error.to_string()),
                    }
                }
            }
            Ok(())
        })
        .await;
        if let Ok(Err(error)) = result {
            note_node_error(&shared, error.to_string());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub async fn serve(node: Node, transport: Vault, config: Config) -> Result<()> {
    ensure!(
        config.peers.len() <= 64
            && config
                .peers
                .iter()
                .map(|p| p.identity)
                .collect::<BTreeSet<_>>()
                .len()
                == config.peers.len(),
        "neighbor configuration bounds"
    );
    let follower = mining::Follower::from_config(&config, &node)?;
    let mut clients = Vec::new();
    for peer in &config.peers {
        clients.push((peer.clone(), peer_client(peer)?));
    }
    let currency = node.core.state.currency;
    let spool = Spool::open(&config.spool, currency, config.spool_bytes, 4096)?;
    let shared = Arc::new(Mutex::new(Shared {
        mining: follower.clone(),
        node,
        transport,
        spool,
        challenges: Challenges::default(),
        peers: config.peers.clone(),
        processed: BTreeSet::new(),
        route_hints: vec![],
        advertisements: vec![],
        last_contact_error: None,
    }));
    let router = Router::new()
        .route("/v1/status", get(status))
        .route("/v1/initial", get(initial))
        .route("/v1/routes", get(routes))
        .route("/v1/blocks", get(blocks))
        .route("/v1/state", get(snapshot))
        .route("/v1/certified", get(certified))
        .route("/v1/state-proof", get(state_proof))
        .route("/v1/work", get(work))
        .route("/v1/submit", post(submit))
        .route("/v1/candidate", post(candidate))
        .route("/v1/proof", post(proof_upload))
        .route("/v1/hello", get(hello))
        .route("/v1/exchange", post(exchange))
        .route("/v1/controller/{id}", get(controller))
        .route("/v1/cancel/{id}", get(cancel_draft))
        .layer(DefaultBodyLimit::max(rld_protocol::MAX_CAPSULE))
        .with_state(shared.clone());
    serve_with_workers(&config, router, || {
        let mut tasks = ServiceTasks(vec![tokio::spawn(background(shared.clone()))]);
        tasks
            .0
            .push(tokio::spawn(state_indexer::worker(shared.clone())));
        if let Some(follower) = follower {
            tasks.0.push(tokio::spawn(follower.run(shared.clone())));
        }
        for (peer, client) in clients {
            tasks
                .0
                .push(tokio::spawn(peer_worker(shared.clone(), peer, client)));
        }
        tasks
    })
    .await
}

async fn serve_with_workers(
    config: &Config,
    router: Router,
    start_workers: impl FnOnce() -> ServiceTasks,
) -> Result<()> {
    // Validate the listener policy and acquire the socket before the first
    // worker can process a queue entry, sign, or contact a neighbor. Aborting
    // a spawned worker is not enough once its blocking job has started.
    if let (Some(certificate), Some(key)) = (&config.tls_certificate, &config.tls_key) {
        let certs = certificates(certificate)?;
        let key = rustls_pemfile::private_key(&mut Cursor::new(read_bounded(key, 1024 * 1024)?))?
            .context("TLS private key absent")?;
        return serve_tls(config.listen, certs, key, router, start_workers).await;
    }
    anyhow::bail!("V5 listeners require TLS 1.3 certificate and key")
}

async fn serve_tls(
    listen: SocketAddr,
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    router: Router,
    start_workers: impl FnOnce() -> ServiceTasks,
) -> Result<()> {
    let provider = Arc::new(hybrid_provider());
    let signing = provider.key_provider.load_private_key(key.clone_key())?;
    ensure!(
        signing
            .choose_scheme(&[rustls::SignatureScheme::ML_DSA_65])
            .is_some(),
        "V5 requires an ML-DSA-65 server identity"
    );
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls.send_tls13_tickets = 0;
    let listener = tokio::net::TcpListener::bind(listen).await?.into_std()?;
    let _tasks = start_workers();
    axum_server::from_tcp_rustls(
        listener,
        axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tls)),
    )
    .serve(router.into_make_service())
    .await
    .map_err(anyhow::Error::from)
}

#[cfg(test)]
mod startup_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn plain_config(listen: SocketAddr) -> Config {
        Config {
            listen,
            tls_certificate: None,
            tls_key: None,
            peers: vec![],
            mining_upstream: None,
            spool: PathBuf::new(),
            spool_bytes: 0,
        }
    }

    // Shared public loopback vector only. This zero seed has no ledger authority.
    const PEM: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../cli/tests/support/loopback.crt"
    );
    fn test_key() -> rustls::pki_types::PrivateKeyDer<'static> {
        let mut key = hex::decode("3034020100300b060960864801650304031204228020").unwrap();
        key.extend_from_slice(&[0; 32]);
        rustls::pki_types::PrivatePkcs8KeyDer::from(key).into()
    }

    #[test]
    fn rejects_removed_worker_options_and_pins_the_pq_suite() {
        let config = plain_config("127.0.0.1:0".parse().unwrap());
        for name in [
            "proof_executable",
            "proof_work",
            "proof_concurrency",
            "proof_timeout_seconds",
            "proof_bytes",
        ] {
            let mut input = serde_json::to_value(&config).unwrap();
            input[name] = serde_json::Value::Null;
            assert!(serde_json::from_value::<Config>(input).is_err());
        }
        let provider = hybrid_provider();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            provider
                .signature_verification_algorithms
                .supported_schemes(),
            [rustls::SignatureScheme::ML_DSA_65]
        );
    }

    #[tokio::test]
    async fn busy_or_plain_listeners_never_start_node_workers() {
        let reserved = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let started = AtomicUsize::new(0);
        let record_start = || {
            started.fetch_add(1, Ordering::Relaxed);
            ServiceTasks(vec![])
        };
        let busy = serve_tls(
            reserved.local_addr().unwrap(),
            certificates(Path::new(PEM)).unwrap(),
            test_key(),
            Router::new(),
            record_start,
        )
        .await
        .unwrap_err();
        assert_eq!(
            busy.downcast_ref::<std::io::Error>().map(|e| e.kind()),
            Some(std::io::ErrorKind::AddrInUse)
        );
        for addr in ["127.0.0.1:0", "0.0.0.0:0"] {
            let error = serve_with_workers(
                &plain_config(addr.parse().unwrap()),
                Router::new(),
                record_start,
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains("require TLS 1.3"));
        }
        assert_eq!(started.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn pinned_loopback_binds_before_starting_workers_and_serves_https() {
        let reserved = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = reserved.local_addr().unwrap();
        drop(reserved);
        let (started, observing) = tokio::sync::oneshot::channel();
        let certs = certificates(Path::new(PEM)).unwrap();
        let mut peer = Peer {
            identity: Id::ZERO,
            domain: Id::ZERO,
            endpoint: format!("https://{addr}"),
            certificate_pem: PEM.to_owned(),
            certificate_sha256: Id::ZERO,
        };
        assert!(peer_client(&peer).is_err());
        peer.certificate_sha256 = Id::digest(certs[0].as_ref());
        let server = tokio::spawn(async move {
            let router = Router::new().route("/v1/status", get(|| async { "ready" }));
            serve_tls(addr, certs, test_key(), router, || {
                let second_bind = std::net::TcpListener::bind(addr).unwrap_err();
                assert_eq!(second_bind.kind(), std::io::ErrorKind::AddrInUse);
                started.send(()).unwrap();
                ServiceTasks(vec![])
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), observing)
            .await
            .unwrap()
            .unwrap();
        let response = peer_client(&peer)
            .unwrap()
            .get(format!("https://{addr}/v1/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "ready");
        peer.endpoint = format!("http://{addr}");
        assert!(peer_client(&peer).is_err());
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    #[tokio::test]
    async fn exhausted_proof_reader_is_temporary_and_recovers_after_release() {
        let first = state_read_permit().unwrap();
        let _second = state_read_permit().unwrap();
        let denied = state_read_permit().expect_err("both reader slots are occupied");
        let response = denied.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["settled"], false);
        assert!(body.get("operation").is_none());
        drop(first);
        assert!(state_read_permit().is_ok());
    }

    #[tokio::test]
    async fn node_job_saturation_is_not_an_acknowledgement_or_invalid_request() {
        let first = public_job_permit().unwrap();
        let _second = public_job_permit().unwrap();
        let denied = public_job_permit().expect_err("both job slots are occupied");
        let response = denied.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["settled"], false);
        assert!(body.get("queued").is_none());
        assert!(body.get("operation").is_none());
        assert_eq!(
            ApiError::from(anyhow::anyhow!("invalid operation"))
                .into_response()
                .status(),
            StatusCode::BAD_REQUEST
        );
        drop(first);
        assert!(public_job_permit().is_ok());
    }
}

#[cfg(test)]
mod ingress_tests {
    use super::*;

    // Both tests exercising the real global ingress gate share these slots.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn saturated_ingress_rejects_an_ordinary_body_before_business_admission() {
        let _serial = SERIAL.lock().await;
        let slots = ingress_capacity()
            .clone()
            .acquire_many_owned(MAX_DIRECT_UPLOADS as u32)
            .await
            .unwrap();
        let request = Request::new(axum::body::Body::from("ordinary test body"));
        let result = IngressBody::from_request(request, &()).await;
        assert_eq!(
            result.err().map(|r| r.status()),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        // Earlier Origin rejection must not try and acquire a slot.
        let request = Request::builder()
            .header("origin", "https://example.invalid")
            .body(axum::body::Body::from("ordinary test body"))
            .unwrap();
        let origin = IngressBody::from_request(request, &()).await.unwrap_err();
        assert_eq!(origin.status(), StatusCode::BAD_REQUEST);
        drop(slots);

        let request = Request::new(axum::body::Body::from("ordinary test body"));
        let admitted = IngressBody::from_request(request, &()).await.unwrap();
        assert_eq!(admitted.bytes, "ordinary test body");
        assert_eq!(
            ingress_capacity().available_permits(),
            MAX_DIRECT_UPLOADS - 1
        );
        drop(admitted);
        assert_eq!(ingress_capacity().available_permits(), MAX_DIRECT_UPLOADS);
    }

    #[tokio::test]
    async fn read_deadline_expires_before_admission_not_during_job() {
        let never = std::future::pending::<
            std::result::Result<Bytes, axum::extract::rejection::BytesRejection>,
        >();
        let refused = read_direct_upload(never, Duration::from_millis(10))
            .await
            .unwrap_err()
            .into_response();
        assert_eq!(refused.status(), StatusCode::REQUEST_TIMEOUT);
        let bytes = axum::body::to_bytes(refused.into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["settled"], false);
        assert!(body.get("queued").is_none());
    }

    #[tokio::test]
    async fn ordinary_axum_body_limit_is_preserved_by_the_ingress_extractor() {
        let _serial = SERIAL.lock().await;
        let router = Router::new()
            .route(
                "/fixture",
                post(|body: IngressBody| async move {
                    assert_eq!(body.bytes, "test");
                    StatusCode::NO_CONTENT
                }),
            )
            .layer(DefaultBodyLimit::max(4));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let url = format!("http://{}/fixture", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let over = client.post(&url).body("tests").send().await.unwrap();
        assert_eq!(over.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(ingress_capacity().available_permits(), MAX_DIRECT_UPLOADS);
        let ordinary = client.post(&url).body("test").send().await.unwrap();
        assert_eq!(ordinary.status(), StatusCode::NO_CONTENT);
        server.abort();
    }
}
