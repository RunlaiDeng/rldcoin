use super::*;

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

fn fixture_operation() -> Operation {
    let home = Id([3; 32]);
    Operation {
        currency: Id([2; 32]),
        home,
        nonce: Id([4; 32]),
        command: CommandProtocol::Mint(Work {
            grant: Id([5; 32]),
            slot: 1,
            home,
            anchor: Id([6; 32]),
            payout: Owner {
                threshold: 1,
                keys: vec![Id([7; 32])],
            },
            cover: Id([8; 32]),
            nonce: Id([9; 32]),
            signature: Signature {
                key: Id::ZERO,
                bytes: Blob(vec![]),
            },
        }),
        authorizations: vec![],
        covers: vec![],
    }
}

async fn fake_reply(
    operation: &Operation,
    reply: Option<(&'static str, Vec<u8>)>,
) -> Result<OperationQueueAcknowledgement> {
    let server = TcpListener::bind(("127.0.0.1", 0)).await?;
    let endpoint = format!("http://{}", server.local_addr()?);
    let expected = encode(operation);
    let server = tokio::spawn(async move {
        let (stream, _) = server.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, "POST /v1/submit HTTP/1.1\r\n");
        let mut length = None;
        loop {
            line.clear();
            let count = stream.read_line(&mut line).await.unwrap();
            assert!((1..4096).contains(&count));
            if line == "\r\n" {
                break;
            }
            if let Some((key, value)) = line.split_once(':') {
                if key.eq_ignore_ascii_case("content-length") {
                    length = Some(value.trim().parse::<usize>().unwrap());
                }
            }
        }
        assert_eq!(length, Some(expected.len()));
        let mut request = vec![0; expected.len()];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected);
        if let Some((status, body)) = reply {
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len(),
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            stream.write_all(&body).await.unwrap();
        }
        stream.shutdown().await.unwrap();
    });
    let api = Api {
        node: endpoint,
        tls_certificate: None,
        tls_pin: None,
    };
    let client = client(&api)?;
    let submit_url = format!("{}/v1/submit", api.node);
    let result = tokio::time::timeout(
        Duration::from_secs(8),
        submit_operation_for_queue(&client, &submit_url, operation),
    )
    .await
    .expect("the miner's request must terminate");
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    result
}

fn receipt(id: Id, queued: bool, settled: bool) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"operation":id,"queued":queued,"settled":settled}))
        .unwrap()
}

#[tokio::test]
async fn exact_unsettled_queue_receipt_is_accepted() {
    let op = fixture_operation();
    let yes = receipt(op.id(), true, false);
    assert!(fake_reply(&op, Some(("200 OK", yes))).await.is_ok());
}

#[tokio::test]
async fn http_success_without_a_queue_receipt_is_not_acknowledgement() {
    let op = fixture_operation();
    let placeholder = b"<html>This node is undergoing scheduled maintenance</html>".to_vec();
    assert!(
        fake_reply(&op, Some(("200 OK", placeholder)))
            .await
            .is_err(),
        "a generic successful HTTP response must not be treated as queue acknowledgement"
    );
}

#[tokio::test]
async fn queue_receipt_must_match_operation_and_status() {
    let op = fixture_operation();
    for report in [
        receipt(Id::ZERO, true, false),
        receipt(op.id(), false, false),
        receipt(op.id(), true, true),
    ] {
        assert!(fake_reply(&op, Some(("200 OK", report))).await.is_err());
    }
}

#[tokio::test]
async fn canonical_retained_wrapper_id_is_reported_without_implying_settlement() {
    use rld_protocol::merkle::{Entry, Membership, Path};
    let mut op = fixture_operation();
    let blank = Id::ZERO;
    let membership = Membership {
        entry: Entry {
            key: blank,
            value: blank,
        },
        path: Path {
            index: 0,
            count: 1,
            siblings: vec![],
            depths: vec![],
            counts: vec![],
        },
    };
    let witness = StateWitness {
        collection: "fixture only".into(),
        entry: membership.clone(),
        top: membership,
    };
    let quorum = Quorum { votes: vec![] };
    op.command = CommandProtocol::RedeemCancel(Cancellation {
        controller: blank,
        terminal: Terminal {
            currency: op.currency,
            controller: blank,
            initial: blank,
            source_checkpoint: blank,
            decision: 0,
            ticket_or_return: blank,
            material_root: blank,
        },
        qc: quorum.clone(),
        authorization: Authorization {
            owner: Owner {
                threshold: 1,
                keys: vec![Id([7; 32])],
            },
            signatures: vec![],
        },
        source_header: Checkpoint {
            profile: "fixture only".into(),
            currency: op.currency,
            domain: op.home,
            sequence: 0,
            predecessor: blank,
            old_root: blank,
            new_root: blank,
            batch: blank,
            configuration: blank,
            material_root: blank,
        },
        source_qc: quorum,
        delegation: witness.clone(),
        coupon_use: witness,
    });
    let retained = Id([0x33; 32]);
    assert_ne!(op.id(), retained);
    let reply = receipt(retained, true, false);
    let outcome = fake_reply(&op, Some(("200 OK", reply))).await.unwrap();
    assert_eq!(outcome.operation, retained);
    assert!(outcome.queued && !outcome.settled);
    for bad in [receipt(blank, true, false), receipt(retained, true, true)] {
        assert!(fake_reply(&op, Some(("200 OK", bad))).await.is_err());
    }
}

#[tokio::test]
async fn missing_reply_does_not_establish_a_queue_result() {
    assert!(fake_reply(&fixture_operation(), None).await.is_err());
}

#[tokio::test]
async fn oversize_queue_reply_is_not_accepted_even_with_valid_fields() {
    let op = fixture_operation();
    let mut report = receipt(op.id(), true, false);
    report.resize(4097, b' ');
    let error = match fake_reply(&op, Some(("200 OK", report))).await {
        Ok(_) => panic!("oversize acknowledgement must not pass"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("exceeds size limit"));
}

#[tokio::test]
async fn non_success_status_is_not_a_queue_receipt_even_with_valid_fields() {
    let op = fixture_operation();
    let report = receipt(op.id(), true, false);
    assert!(
        fake_reply(&op, Some(("503 Service Unavailable", report)))
            .await
            .is_err(),
        "only the work GET can retry temporary unavailability"
    );
}

fn fixture_frontier() -> (Currency, Configuration, Grant, Segment) {
    // Published RFC 8032 test-vector public key, not a test secret.
    let public =
        Id::parse("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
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
    };
    currency.validate().unwrap();
    let owner = Owner {
        threshold: 1,
        keys: vec![public],
    };
    let config = Configuration {
        currency: currency.id(),
        domain: currency.bootstrap,
        epoch: 0,
        pool_epoch: 0,
        first_sequence: 1,
        validators: vec![Validator {
            identity: public,
            native_root: Id([2; 32]),
            controller_root: Id([3; 32]),
        }],
        initial_anchor: Id([4; 32]),
        succession: currency.succession,
        signature_profile: Id::digest(b"RLD-ED25519-HEIGHT-POOL-PBFT-SUMMARY-2"),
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
    config.validate().unwrap();
    let grant = Grant {
        id: Id([10; 32]),
        root: 0,
        lo: 1,
        hi: 12,
        home: config.domain,
        creation: Id([12; 32]),
        cover: Id([13; 32]),
    };
    let segment = Segment {
        grant: grant.id,
        lo: 2,
        hi: 10,
        cursor: 3,
        mint_anchor: Id([14; 32]),
    };
    (currency, config, grant, segment)
}

async fn poll_with_frontier(
    currency: &Currency,
    config: &Configuration,
    grant: &Grant,
    segment: &Segment,
) -> Result<MiningPoll> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let api = Api {
        node: format!("http://{}", listener.local_addr()?),
        tls_certificate: None,
        tls_pin: None,
    };
    let payload = encode(&(
        currency,
        config,
        Vec::<Cover>::new(),
        vec![(grant, segment)],
    ));
    let mock = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, "GET /v1/work HTTP/1.1\r\n");
        loop {
            line.clear();
            let count = stream.read_line(&mut line).await.unwrap();
            assert!((1..4096).contains(&count));
            if line == "\r\n" {
                break;
            }
        }
        stream.write_all(
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len()).as_bytes()
        ).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let reqwest = client(&api)?;
    let endpoint = format!("{}/v1/work", api.node);
    let result = tokio::time::timeout(
        Duration::from_secs(8),
        poll_mining_work(&reqwest, &endpoint, currency),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), mock)
        .await
        .unwrap()
        .unwrap();
    result
}

#[tokio::test]
async fn an_ordinary_split_issuance_frontier_is_ready() {
    let (currency, config, grant, segment) = fixture_frontier();
    let polled = poll_with_frontier(&currency, &config, &grant, &segment)
        .await
        .unwrap();
    assert!(matches!(polled, MiningPoll::Ready(tasks) if tasks == vec![(grant, segment)]));
}

#[tokio::test]
async fn inconsistent_frontier_never_becomes_a_worker_assignment() {
    let (currency, config, grant, segment) = fixture_frontier();
    let cases = [
        (
            Grant {
                root: currency.roots,
                ..grant.clone()
            },
            segment.clone(),
        ),
        (
            Grant {
                home: Id::ZERO,
                ..grant.clone()
            },
            segment.clone(),
        ),
        (
            grant.clone(),
            Segment {
                grant: Id::ZERO,
                ..segment.clone()
            },
        ),
        (
            grant.clone(),
            Segment {
                cursor: segment.hi,
                ..segment.clone()
            },
        ),
        (
            grant.clone(),
            Segment {
                lo: 0,
                ..segment.clone()
            },
        ),
        (
            grant.clone(),
            Segment {
                hi: currency.slots + 1,
                ..segment.clone()
            },
        ),
    ];
    for (one, two) in &cases {
        assert!(
            poll_with_frontier(&currency, &config, one, two)
                .await
                .is_err(),
            "an out-of-range or different-home frontier is not a runnable assignment"
        );
    }
}

#[test]
fn mining_retry_after_is_bounded_and_unknown_values_are_conservative() {
    use reqwest::header::{HeaderMap, HeaderValue, RETRY_AFTER};

    let mut headers = HeaderMap::new();
    assert_eq!(mining_retry_after(&headers), None);
    for (value, expected) in [
        ("0", 0),
        ("3", 3),
        ("3600", 3600),
        ("3601", 3600),
        ("999999999999999999999999999999", 3600),
        ("Wed, 21 Oct 2015 07:28:00 GMT", 60),
        ("-1", 60),
        ("", 60),
    ] {
        headers.insert(RETRY_AFTER, HeaderValue::from_static(value));
        assert_eq!(
            mining_retry_after(&headers),
            Some(Duration::from_secs(expected))
        );
    }
    headers.insert(RETRY_AFTER, HeaderValue::from_static("2"));
    headers.append(RETRY_AFTER, HeaderValue::from_static("3"));
    assert_eq!(mining_retry_after(&headers), Some(Duration::from_secs(60)));
}
