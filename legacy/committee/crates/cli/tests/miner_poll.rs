mod support;
use rld_node::custody::Vault;
use rld_protocol::{
    codec::{Amount, Id, encode},
    model::{Configuration, Cover, Currency, FeePolicy, Grant, Limits, Owner, Segment},
    work,
};
use std::{
    path::PathBuf,
    process::{Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    process::Command,
    time::timeout,
};

struct Fixture {
    directory: PathBuf,
    currency: Currency,
    configuration: Configuration,
}

impl Fixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "rld-miner-poll-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&directory).unwrap();
        let public = Vault::create_wallet(
            &directory.join("wallet"),
            &directory.join("wallet.head"),
            b"isolated CLI regression only",
        )
        .unwrap();
        let owner = Owner {
            threshold: 1,
            keys: vec![public],
        };
        let currency = Currency {
            bootstrap: Id([1; 32]),
            roots: rld_protocol::ROOTS,
            slots: rld_protocol::SLOTS,
            reward: Amount(rld_protocol::REWARD),
            atoms: Amount(rld_protocol::ATOMS),
            cap: Amount(rld_protocol::CAP),
            proof: rld_node::executable_profile().unwrap(),
            limits: Limits::default(),
            succession: Id::digest(b"RLD-HANDOFF-1"),
            work_profile: work::profile_id(),
            encoding: rld_protocol::ENCODING.into(),
            bootstrap_validators: vec![public],
            network: "research".into(),
            issuance_start: 1_767_225_600,
        };
        currency.validate().unwrap();
        std::fs::write(
            directory.join("currency.json"),
            serde_json::to_vec(&currency).unwrap(),
        )
        .unwrap();
        let configuration = Configuration {
            currency: currency.id(),
            domain: currency.bootstrap,
            epoch: 0,
            first_sequence: 0,
            pool_epoch: 0,
            validators: vec![rld_protocol::model::Validator {
                identity: public,
                native_root: Id([2; 32]),
                controller_root: Id([3; 32]),
            }],
            initial_anchor: Id([4; 32]),
            succession: currency.succession,
            signature_profile: Id::digest(b"RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"),
            custody_profile: Id([5; 32]),
            limits: Limits::default(),
            fee_policy: FeePolicy {
                service_owner: owner.clone(),
                archive_owner: owner.clone(),
                archive_custodians: owner,
                minimum_service: Amount(1),
                minimum_archive: Amount(1),
                minimum_work_author: Amount(1),
            },
        };
        configuration.validate().unwrap();
        Self {
            directory,
            currency,
            configuration,
        }
    }

    fn work_response(&self, config: &Configuration) -> Vec<u8> {
        encode(&(
            &self.currency,
            config,
            Vec::<Cover>::new(),
            Vec::<(Grant, Segment)>::new(),
            work::MintPace::default(),
        ))
    }

    async fn run(&self, replies: Vec<(&'static str, Vec<u8>)>) -> (Output, usize) {
        self.run_with_retry_after(replies, None).await
    }

    async fn run_with_retry_after(
        &self,
        replies: Vec<(&'static str, Vec<u8>)>,
        first_retry_after: Option<u64>,
    ) -> (Output, usize) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let endpoint = format!("https://{}", listener.local_addr().unwrap());
        let seen = Arc::new(AtomicUsize::new(0));
        let server_seen = seen.clone();
        let server = tokio::spawn(async move {
            let mut advertised_at: Option<Instant> = None;
            for (index, (status, body)) in replies.into_iter().enumerate() {
                let mut stream = support::accept(&listener).await;
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(request.len() < 4096, "bounded test request");
                    request.push(stream.read_u8().await.unwrap());
                }
                assert!(request.starts_with(b"GET /v1/work HTTP/1.1\r\n"));
                server_seen.fetch_add(1, Ordering::SeqCst);
                if let (1, Some(at), Some(secs)) = (index, advertised_at, first_retry_after) {
                    assert!(
                        at.elapsed() >= Duration::from_secs(secs),
                        "requested fresh work before the Retry-After delay elapsed"
                    );
                }
                let retry_after = if let (0, Some(secs)) = (index, first_retry_after) {
                    advertised_at = Some(Instant::now());
                    format!("Retry-After: {secs}\r\n")
                } else {
                    String::new()
                };
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n{retry_after}\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                stream.write_all(&body).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rld"));
        cmd.kill_on_drop(true)
            .current_dir(&self.directory)
            .args([
                "mine",
                "--node",
                &endpoint,
                "--tls-certificate",
                support::CERT,
                "--tls-pin",
                &support::pin(),
                "--key",
                "wallet",
                "--key-head",
                "wallet.head",
                "--password-stdin",
                "--currency",
                "currency.json",
                "--expected-domain",
                &self.configuration.domain.to_string(),
                "--refresh-seconds",
                "1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for name in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            cmd.env_remove(name);
        }
        let mut child = cmd.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(b"isolated CLI regression only\n")
            .await
            .unwrap();
        drop(stdin);
        let output = timeout(Duration::from_secs(20), child.wait_with_output())
            .await
            .expect("miner should terminate on the scripted fatal response")
            .unwrap();
        let count = seen.load(Ordering::SeqCst);
        server.abort();
        // Preserve panics (e.g. unexpected HTTP methods) if the server finished.
        if let Err(error) = server.await {
            assert!(error.is_cancelled(), "loopback server failed: {error}");
        }
        (output, count)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[tokio::test]
async fn miner_stays_alive_during_temporary_unavailability_and_empty_frontiers() {
    let fixture = Fixture::new();
    let wrong = Configuration {
        currency: Id::ZERO,
        ..fixture.configuration.clone()
    };
    let (output, requests) = fixture
        .run(vec![
            ("503 Service Unavailable", Vec::new()),
            ("200 OK", fixture.work_response(&fixture.configuration)),
            ("200 OK", fixture.work_response(&wrong)),
        ])
        .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(requests, 3, "{stderr}");
    assert!(!output.status.success());
    assert!(stderr.contains("temporarily unavailable"), "{stderr}");
    assert!(stderr.contains("No active issuance frontiers"), "{stderr}");
    assert!(stderr.contains("miner currency mismatch"), "{stderr}");
    assert!(output.stdout.is_empty(), "no work or reward was reported");
}

#[tokio::test]
async fn miner_keeps_polling_a_valid_empty_frontier_until_work_state_changes() {
    let fixture = Fixture::new();
    let wrong = Configuration {
        currency: Id::ZERO,
        ..fixture.configuration.clone()
    };
    let (output, requests) = fixture
        .run(vec![
            ("200 OK", fixture.work_response(&fixture.configuration)),
            ("200 OK", fixture.work_response(&fixture.configuration)),
            ("200 OK", fixture.work_response(&wrong)),
        ])
        .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(requests, 3, "{stderr}");
    assert!(!output.status.success());
    assert_eq!(
        stderr.matches("No active issuance frontiers").count(),
        1,
        "{stderr}"
    );
    assert!(stderr.contains("miner currency mismatch"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[tokio::test]
async fn non_retryable_http_status_stops_immediately() {
    let fixture = Fixture::new();
    let (output, requests) = fixture
        .run(vec![("403 Forbidden", b"forbidden".to_vec())])
        .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(requests, 1, "{stderr}");
    assert!(!output.status.success());
    assert!(
        stderr.contains("node rejected request: forbidden"),
        "{stderr}"
    );
    assert!(!stderr.contains("retrying"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[tokio::test]
async fn malformed_work_stops_instead_of_entering_a_retry_loop() {
    let fixture = Fixture::new();
    let (output, requests) = fixture.run(vec![("200 OK", vec![0xff])]).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(requests, 1, "{stderr}");
    assert!(!output.status.success());
    assert!(!stderr.trim().is_empty(), "expected a decode error");
    assert!(!stderr.contains("retrying"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[tokio::test]
async fn rld_miner_honors_http_429_retry_after_then_checks_fresh_work() {
    let fixture = Fixture::new();
    let wrong = Configuration {
        currency: Id::ZERO,
        ..fixture.configuration.clone()
    };
    let (output, requests) = fixture
        .run_with_retry_after(
            vec![
                ("429 Too Many Requests", b"slow down".to_vec()),
                ("200 OK", fixture.work_response(&wrong)),
            ],
            Some(3),
        )
        .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(requests, 2, "{stderr}");
    assert!(!output.status.success());
    assert!(stderr.contains("temporarily unavailable"), "{stderr}");
    assert!(stderr.contains("miner currency mismatch"), "{stderr}");
    assert!(output.stdout.is_empty());
}

#[tokio::test]
async fn desktop_rejects_another_domain_even_on_an_empty_work_page() {
    let fixture = Fixture::new();
    let other = Configuration {
        domain: Id([9; 32]),
        ..fixture.configuration.clone()
    };
    let (output, requests) = fixture
        .run(vec![("200 OK", fixture.work_response(&other))])
        .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(requests, 1, "{stderr}");
    assert!(!output.status.success());
    assert!(stderr.contains("miner domain mismatch"), "{stderr}");
    assert!(output.stdout.is_empty());
}
