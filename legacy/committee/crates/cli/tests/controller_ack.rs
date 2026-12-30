mod support;
use rld_protocol::{
    codec::{Id, encode},
    consensus::Payload,
    merkle::{Entry, Membership, Path},
    model::{Authorization, Cancellation, Checkpoint, Owner, Quorum, StateWitness, Terminal},
};
use std::{
    path::PathBuf,
    process::{Output, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::Command,
    time::timeout,
};

struct LocalDraft(PathBuf);
impl Drop for LocalDraft {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn unsigned_cancellation() -> Cancellation {
    // Structurally serializable public fields only. This fixture cannot
    // authorize cancellation and is never accepted by a real node.
    let currency = Id([1; 32]);
    let controller = Id([2; 32]);
    let public = rld_protocol::pq::public(&[21; 32]);
    let header = Checkpoint {
        profile: rld_protocol::PROTOCOL.into(),
        currency,
        domain: Id([3; 32]),
        sequence: 1,
        predecessor: Id([4; 32]),
        old_root: Id([5; 32]),
        new_root: Id([6; 32]),
        batch: Id([7; 32]),
        configuration: Id([8; 32]),
        material_root: Id([9; 32]),
    };
    let witness = |collection: &str| {
        let sample = Membership {
            entry: Entry {
                key: controller,
                value: Id([10; 32]),
            },
            path: Path {
                index: 0,
                count: 1,
                siblings: vec![],
                depths: vec![],
                counts: vec![],
            },
        };
        StateWitness {
            collection: collection.into(),
            entry: sample.clone(),
            top: sample,
        }
    };
    Cancellation {
        controller,
        terminal: Terminal {
            currency,
            controller,
            initial: Id([11; 32]),
            source_checkpoint: header.id(),
            decision: 2,
            ticket_or_return: Id([12; 32]),
            material_root: Id([13; 32]),
        },
        qc: Quorum { votes: vec![] },
        authorization: Authorization {
            owner: Owner {
                threshold: 1,
                keys: vec![public],
            },
            signatures: vec![],
        },
        source_header: header,
        source_qc: Quorum { votes: vec![] },
        delegation: witness("controllers"),
        coupon_use: witness("coupon_uses"),
    }
}

async fn cli_with_response(status: &'static str, reply: Vec<u8>) -> Output {
    let draft = unsigned_cancellation();
    let directory = LocalDraft(std::env::temp_dir().join(format!(
        "rld-controller-ack-fixture-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let file = directory.0.join("unsigned.json");
    std::fs::write(&file, serde_json::to_vec(&draft).unwrap()).unwrap();
    let expected = encode(&Payload::Cancel(Box::new(draft)));

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let endpoint = format!("https://{}", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        let stream = support::accept(&listener).await;
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, "POST /v1/candidate HTTP/1.1\r\n");
        let mut length = None;
        loop {
            line.clear();
            let count = stream.read_line(&mut line).await.unwrap();
            assert!((1..4096).contains(&count));
            if line == "\r\n" {
                break;
            }
            if let Some((_, value)) = line
                .split_once(':')
                .filter(|(key, _)| key.eq_ignore_ascii_case("content-length"))
            {
                length = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        assert_eq!(length, Some(expected.len()));
        let mut data = vec![0; expected.len()];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(data, expected);
        stream
            .write_all(
                format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.write_all(&reply).await.unwrap();
        stream.shutdown().await.unwrap();
        assert!(
            timeout(Duration::from_millis(180), listener.accept())
                .await
                .is_err(),
            "do not resend a candidate POST"
        );
    });
    let mut cli = Command::new(env!("CARGO_BIN_EXE_rld"));
    cli.kill_on_drop(true)
        .args([
            "controller",
            "cancel-submit",
            "--node",
            &endpoint,
            "--tls-certificate",
            support::CERT,
            "--tls-pin",
            &support::pin(),
            "--input",
        ])
        .arg(file)
        .stdin(Stdio::null())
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
        cli.env_remove(name);
    }
    let child = cli.spawn().unwrap();
    let result = timeout(Duration::from_secs(8), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), peer)
        .await
        .unwrap()
        .unwrap();
    result
}

#[tokio::test]
async fn controller_cancellation_does_not_accept_http_200_maintenance_as_queueing() {
    let response = cli_with_response("200 OK", b"<html>maintenance</html>".to_vec()).await;
    assert!(
        !response.status.success(),
        "a maintenance page is not a queue acknowledgement: {}",
        String::from_utf8_lossy(&response.stdout)
    );
    assert!(response.stdout.is_empty());
    assert!(String::from_utf8_lossy(&response.stderr).contains("not confirmed"));
}

#[tokio::test]
async fn valid_pending_controller_receipt_has_only_queue_status() {
    let output = cli_with_response("200 OK", br#"{"queued":true,"settled":false}"#.to_vec()).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body, serde_json::json!({"queued":true,"settled":false}));
}

#[tokio::test]
async fn contradictory_oversized_and_unavailable_receipts_are_not_confirmed() {
    let pending = br#"{"queued":true,"settled":false}"#.to_vec();
    let mut too_big = pending.clone();
    too_big.resize(4097, b' ');
    for (status, body) in [
        ("200 OK", br#"{"queued":false,"settled":false}"#.to_vec()),
        ("200 OK", br#"{"queued":true,"settled":true}"#.to_vec()),
        (
            "200 OK",
            br#"{"queued":true,"settled":false,"certified":true}"#.to_vec(),
        ),
        ("200 OK", too_big),
        ("503 Service Unavailable", pending),
    ] {
        let output = cli_with_response(status, body).await;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("not confirmed"));
    }
}
