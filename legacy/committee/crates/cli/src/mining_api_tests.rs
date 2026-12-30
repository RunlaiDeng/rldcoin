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
            mint_time: 1_800_000_000,
            challenge: Id::ZERO,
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
    let endpoint = format!("https://{}", server.local_addr()?);
    let expected = encode(operation);
    let server = tokio::spawn(async move {
        let stream = test_tls::accept(&server).await;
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
            if let Some((_, value)) = line
                .split_once(':')
                .filter(|(key, _)| key.eq_ignore_ascii_case("content-length"))
            {
                length = Some(value.trim().parse::<usize>().unwrap());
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
    let api = test_api(&endpoint);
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

fn fixture_cover(config: &Configuration) -> Cover {
    Cover {
        families: vec![FamilyRule {
            family: config.domain,
            anchor: config.initial_anchor,
            succession: vec![config.succession],
            signatures: vec![config.signature_profile],
            custody: config.custody_profile,
        }],
        proof_suites: vec![Id([15; 32])],
        custody_rules: vec![config.custody_profile],
        incident_rule: Id::digest(b"RLD-CONSERVATIVE-FAMILY-INCIDENT-1"),
    }
}

fn fixture_grant(config: &Configuration, root: u32, creation: Id) -> Grant {
    let cover = fixture_cover(config).id(config.currency);
    let home = config.domain;
    let terms = (root, 1u32, 12u32, home, creation, cover);
    Grant {
        id: hash("RLD-GRANT-ID", config.currency, &terms),
        root,
        lo: 1,
        hi: 12,
        home,
        creation,
        cover,
    }
}

fn fixture_frontier() -> (Currency, Configuration, Grant, Segment) {
    let public = rld_protocol::pq::public(&[21; 32]);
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
    config.validate().unwrap();
    let grant = fixture_grant(&config, 0, Id([12; 32]));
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
    poll_with_frontiers(currency, config, &[(grant.clone(), segment.clone())]).await
}

async fn poll_with_frontiers(
    currency: &Currency,
    config: &Configuration,
    tasks: &[(Grant, Segment)],
) -> Result<MiningPoll> {
    poll_pinned(currency, config, tasks, None).await
}

async fn poll_pinned(
    currency: &Currency,
    config: &Configuration,
    tasks: &[(Grant, Segment)],
    expected_initial_anchor: Option<Id>,
) -> Result<MiningPoll> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let api = test_api(&format!("https://{}", listener.local_addr()?));
    let covers = vec![fixture_cover(config)];
    let payload = encode(&(
        currency,
        config,
        covers,
        tasks.to_vec(),
        work::MintPace::default(),
    ));
    let mock = tokio::spawn(async move {
        let stream = test_tls::accept(&listener).await;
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
    let request = MiningWorkRequest {
        expected_initial_anchor,
        ..MiningWorkRequest::default()
    };
    let result = tokio::time::timeout(
        Duration::from_secs(8),
        poll_mining_work(&reqwest, &endpoint, currency, request),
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
async fn pinned_work_checks_the_anchor_even_if_the_page_is_empty() {
    let (currency, config, grant, segment) = fixture_frontier();
    let anchor = Some(config.initial_anchor);
    let tasks = [(grant, segment)];
    poll_pinned(&currency, &config, &tasks, anchor)
        .await
        .unwrap();
    for page in [&tasks[..], &[]] {
        let wrong = Some(Id([91; 32]));
        let result = poll_pinned(&currency, &config, page, wrong).await;
        assert!(matches!(result, Err(e) if e.to_string().contains("initial anchor mismatch")));
    }
}

#[tokio::test]
async fn an_ordinary_split_issuance_frontier_is_ready() {
    let (currency, config, grant, segment) = fixture_frontier();
    let polled = poll_with_frontier(&currency, &config, &grant, &segment)
        .await
        .unwrap();
    assert!(
        matches!(polled, MiningPoll::Snapshot { tasks, page: None, .. } if tasks == vec![(grant, segment)])
    );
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

#[tokio::test]
async fn work_poll_checks_grant_binding_and_disjoint_live_slots_across_grants() {
    let (currency, config, grant, segment) = fixture_frontier();
    let mut changed = grant.clone();
    changed.creation = Id([16; 32]);
    assert!(
        poll_with_frontier(&currency, &config, &changed, &segment)
            .await
            .is_err()
    );

    let first = (grant.clone(), segment.clone());
    let other = |root, cursor| {
        let grant = fixture_grant(&config, root, Id([16; 32]));
        let segment = Segment {
            grant: grant.id,
            lo: 8,
            cursor,
            hi: 12,
            ..segment.clone()
        };
        (grant, segment)
    };
    for conflict in [first.clone(), other(0, 9)] {
        let tasks = [first.clone(), conflict];
        assert!(
            poll_with_frontiers(&currency, &config, &tasks)
                .await
                .is_err()
        );
    }
    // A different root is independent. Equality at the exclusive end is
    // also valid, even when the other grant's consumed prefix overlaps.
    for adjacent in [other(1, 9), other(0, 10)] {
        let tasks = [first.clone(), adjacent];
        assert!(
            poll_with_frontiers(&currency, &config, &tasks)
                .await
                .is_ok()
        );
    }
}

#[test]
fn mining_requires_an_applicable_cover_and_valid_configuration() {
    let (currency, mut config, grant, segment) = fixture_frontier();
    let tasks = [(grant, segment)];
    let cover = fixture_cover(&config);
    assert!(validate_mining_frontiers(&currency, &config, &[], &tasks).is_err());
    let mut unrelated = cover.clone();
    unrelated.incident_rule = Id::ZERO;
    assert!(validate_mining_frontiers(&currency, &config, &[unrelated], &tasks).is_err());

    let covers = [cover];
    let anchor = config.initial_anchor;
    config.initial_anchor = Id([33; 32]);
    assert!(validate_mining_frontiers(&currency, &config, &covers, &tasks).is_err());
    config.initial_anchor = anchor;
    config.validators.clear();
    assert!(validate_mining_frontiers(&currency, &config, &covers, &tasks).is_err());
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

#[tokio::test]
async fn repeated_work_polls_rotate_single_worker_without_using_stale_frontiers() {
    let (currency, config, grant, template) = fixture_frontier();
    let first = (
        grant.clone(),
        Segment {
            lo: 1,
            hi: 4,
            cursor: 1,
            ..template.clone()
        },
    );
    let second = (
        grant.clone(),
        Segment {
            lo: 4,
            hi: 8,
            cursor: 4,
            ..template.clone()
        },
    );
    let third = (
        grant,
        Segment {
            lo: 8,
            hi: 12,
            cursor: 8,
            ..template
        },
    );
    let updated_second = (
        second.0.clone(),
        Segment {
            cursor: 5,
            ..second.1.clone()
        },
    );
    let mut after = None;
    for (advertisement, expected) in [
        (vec![first.clone(), second, third.clone()], (1, 1)),
        (vec![first.clone(), third.clone(), updated_second], (4, 5)),
        (vec![first.clone(), third.clone()], (8, 8)),
        (vec![third, first], (1, 1)),
    ] {
        let poll = poll_with_frontiers(&currency, &config, &advertisement)
            .await
            .unwrap();
        let MiningPoll::Snapshot {
            tasks: mut fresh,
            page: None,
            ..
        } = poll
        else {
            panic!("expected freshly polled runnable frontiers")
        };
        let assignment: Vec<_> = mining_worker_assignments(&mut fresh, 1, &mut after)
            .map(|(_, segment)| (segment.lo, segment.cursor))
            .collect();
        assert_eq!(assignment, vec![expected]);
    }
}

#[test]
fn multiple_workers_cycle_through_available_frontiers_and_wrap() {
    let (_, _, grant, template) = fixture_frontier();
    let mut fresh = [
        (
            grant.clone(),
            Segment {
                lo: 8,
                hi: 12,
                cursor: 8,
                ..template.clone()
            },
        ),
        (
            grant.clone(),
            Segment {
                lo: 1,
                hi: 4,
                cursor: 1,
                ..template.clone()
            },
        ),
        (
            grant,
            Segment {
                lo: 4,
                hi: 8,
                cursor: 4,
                ..template
            },
        ),
    ];
    let mut after = None;
    for expected in [[1, 4], [8, 1], [4, 8]] {
        let order: Vec<_> = mining_worker_assignments(&mut fresh, 2, &mut after)
            .map(|(_, segment)| segment.lo)
            .collect();
        assert_eq!(order, expected);
    }
}

#[test]
fn mining_pagination_rejects_wrong_or_repeated_continuations() {
    let (_, _, grant, segment) = fixture_frontier();
    let first = (grant.clone(), segment.clone());
    let second = (
        grant,
        Segment {
            lo: 10,
            hi: 12,
            cursor: 10,
            ..segment
        },
    );
    let later = WorkCursor::from_segment(&second.1);
    let earlier = WorkCursor::from_segment(&first.1);
    let request = MiningWorkRequest {
        limit: Some(1),
        after: Some(earlier),
        expected_initial_anchor: None,
    };
    assert!(validate_work_page(std::slice::from_ref(&second), Some(Some(later)), request).is_ok());
    assert!(validate_work_page(std::slice::from_ref(&first), Some(None), request).is_err());
    assert!(
        validate_work_page(std::slice::from_ref(&second), Some(Some(earlier)), request).is_err()
    );
    assert!(validate_work_page(&[first.clone(), second.clone()], Some(None), request).is_err());
    assert!(
        validate_work_page(&[first, second], None, request).is_ok(),
        "a legacy response is not a paged assertion"
    );
}

#[tokio::test]
async fn fresh_work_discovery_pages_and_wraps_after_a_disappearing_tail() {
    let (currency, config, grant, segment) = fixture_frontier();
    let first = (grant.clone(), segment.clone());
    let second = (
        grant,
        Segment {
            lo: 10,
            hi: 12,
            cursor: 10,
            ..segment
        },
    );
    let cursor = WorkCursor::from_segment(&first.1);
    let bytes = |tasks: Vec<(Grant, Segment)>| {
        let covers = if tasks.is_empty() {
            vec![]
        } else {
            vec![fixture_cover(&config)]
        };
        encode(&(&currency, &config, covers, tasks, work::MintPace::default()))
    };
    let cases = vec![
        (None, None, bytes(vec![first.clone(), second.clone()]), None),
        (Some("1"), None, bytes(vec![first.clone()]), Some(cursor)),
        (Some("1"), Some(cursor), bytes(vec![]), None),
        (Some("1"), None, bytes(vec![second.clone()]), None),
    ];
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let api = test_api(&format!("https://{}", listener.local_addr().unwrap()));
    let peer = tokio::spawn(async move {
        for (limit, after, payload, next) in cases {
            let stream = test_tls::accept(&listener).await;
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            let mut words = line.split_whitespace();
            assert_eq!(words.next(), Some("GET"));
            let url =
                reqwest::Url::parse(&format!("http://fixture{}", words.next().unwrap())).unwrap();
            assert_eq!(url.path(), "/v1/work");
            let expected_after = after.map(|value| value.to_string());
            let params: std::collections::BTreeMap<_, _> = url.query_pairs().into_owned().collect();
            assert_eq!(params.get("limit").map(String::as_str), limit);
            assert_eq!(params.get("after"), expected_after.as_ref());
            loop {
                line.clear();
                let count = stream.read_line(&mut line).await.unwrap();
                assert!((1..4096).contains(&count));
                if line == "\r\n" {
                    break;
                }
            }
            let continuation = next
                .map(|next| format!("rld-work-next: {next}\r\n"))
                .unwrap_or_default();
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\nrld-work-page: 1\r\n{continuation}\r\n", payload.len()).as_bytes()).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    let client = client(&api).unwrap();
    let url = format!("{}/v1/work", api.node);
    let mut pager = MiningPager::default();
    for expected in [first, second] {
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            wait_mining_work(
                &client,
                &url,
                &currency,
                Duration::from_secs(1),
                1,
                &mut pager,
            ),
        )
        .await
        .expect("a vanished tail may wrap once without spinning or waiting")
        .unwrap();
        assert_eq!(result, vec![expected]);
    }
    assert!(pager.enabled && pager.after.is_none());
    tokio::time::timeout(Duration::from_secs(2), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn bounded_node_reads_retry_overload_without_hiding_unavailability() {
    for (replies, expected) in [
        (vec![("503 Service Unavailable", "0"), ("200 OK", "")], true),
        (
            vec![
                ("503 Service Unavailable", "0"),
                ("503 Service Unavailable", "0"),
            ],
            false,
        ),
        (vec![("503 Service Unavailable", "90")], false),
    ] {
        let server = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let api = test_api(&format!("https://{}", server.local_addr().unwrap()));
        let task = tokio::spawn(async move {
            for (status, retry_after) in replies {
                let stream = test_tls::accept(&server).await;
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(line, "GET /v1/state HTTP/1.1\r\n");
                loop {
                    line.clear();
                    let count = stream.read_line(&mut line).await.unwrap();
                    assert!((1..4096).contains(&count));
                    if line == "\r\n" {
                        break;
                    }
                }
                let body = b"fixture";
                let delay = if retry_after.is_empty() {
                    String::new()
                } else {
                    format!("Retry-After: {retry_after}\r\n")
                };
                stream.write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{delay}\r\n", body.len()).as_bytes()
                ).await.unwrap();
                stream.write_all(body).await.unwrap();
                stream.shutdown().await.unwrap();
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(150), server.accept())
                    .await
                    .is_err(),
                "no further retry or shortened server delay"
            );
        });
        let read = tokio::time::timeout(Duration::from_secs(2), get(&api, "/v1/state"))
            .await
            .expect("a series of busy responses must be bounded");
        if expected {
            assert_eq!(read.unwrap(), b"fixture");
        } else {
            assert!(read.unwrap_err().to_string().contains("no verified result"));
        }
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn outstanding_slow_worker_does_not_hold_up_an_already_finished_worker() {
    // The real blocking worker scheduler, with public markers instead of
    // PoW, keys, funds, or submission. First job cannot finish until released.
    let mut workers = MiningWorkers::new();
    let (release, slow) = std::sync::mpsc::channel();
    workers.spawn(move || {
        slow.recv()?;
        Ok(None)
    });
    let (done, finished) = tokio::sync::oneshot::channel();
    let outcome = Id([113; 32]);
    workers.spawn(move || {
        done.send(())
            .map_err(|_| anyhow::anyhow!("test receiver closed"))?;
        Ok(Some(outcome))
    });
    tokio::time::timeout(Duration::from_secs(2), finished)
        .await
        .unwrap()
        .unwrap();
    let ready = tokio::time::timeout(Duration::from_millis(250), workers.next()).await;
    // Always release the first job, including on the red path.
    release.send(()).unwrap();
    assert_eq!(
        ready
            .expect("finished second worker must not wait for the first")
            .unwrap(),
        Some(Some(outcome))
    );
    assert_eq!(workers.next().await.unwrap(), Some(None));
    assert_eq!(workers.next().await.unwrap(), None);
}

#[test]
fn monetary_policy_bounds_the_combined_minima_and_rejects_research_defaults() {
    let (mut c, cfg, _, _) = fixture_frontier();
    let mut fees = cfg.fee_policy;
    fees.validate_for(&c).unwrap();
    c.network = "monetary".into();
    assert!(fees.validate_for(&c).is_err());
    fees.minimum_service = Amount(2);
    fees.validate_for(&c).unwrap();
    assert_eq!(rld_protocol::MAX_MONETARY_FEE * 1_000, c.reward.0);
    fees.minimum_service = Amount(rld_protocol::MAX_MONETARY_FEE - 2);
    fees.validate_for(&c).unwrap();
    fees.minimum_service.0 += 1;
    assert!(fees.validate_for(&c).is_err());
    fees.minimum_service = Amount(rld_protocol::CAP);
    assert!(fees.validate_for(&c).is_err());
}

#[test]
fn handoff_drafts_reject_downgrades_before_signing() {
    let (currency, previous, _, _) = fixture_frontier();
    let mut next = previous.clone();
    next.epoch = 1;
    next.pool_epoch = 1;
    next.first_sequence = 2;
    let mut draft = HandoffDraft {
        currency,
        previous,
        prestate: Id([7; 32]),
        next,
    };
    draft.validate().unwrap();
    let profile = draft.previous.signature_profile;
    draft.previous.signature_profile = Id([3; 32]);
    assert!(draft.validate().is_err());
    draft.previous.signature_profile = profile;
    draft.next.signature_profile = Id([4; 32]);
    assert!(draft.validate().is_err());
    draft.next.signature_profile = profile;
    draft.next.domain = Id([8; 32]);
    assert!(draft.validate().is_err());
    draft.next.domain = draft.previous.domain;
    draft.currency.network = "monetary".into();
    assert!(draft.validate().is_err());
}

#[test]
fn handoff_positions_use_the_current_epoch_window() {
    let (currency, mut previous, _, _) = fixture_frontier();
    previous.epoch = 1;
    previous.pool_epoch = 1;
    previous.first_sequence = 65_537;
    let mut next = previous.clone();
    next.epoch = 2;
    next.pool_epoch = 2;
    next.first_sequence = 65_538;
    let mut draft = HandoffDraft {
        currency,
        previous,
        prestate: Id([7; 32]),
        next,
    };
    draft.validate().unwrap();
    draft.next.first_sequence = 65_537;
    assert!(draft.validate().is_err());
    draft.next.first_sequence = 131_073;
    draft.validate().unwrap();
    draft.next.first_sequence = 131_074;
    assert!(draft.validate().is_err());
    draft.next.first_sequence = 65_538;
    draft.next.pool_epoch = 1;
    assert!(draft.validate().is_err());
    draft.next.pool_epoch = 2;
    draft.next.epoch = 3;
    assert!(draft.validate().is_err());
    draft.next.epoch = 2;
    draft.next.initial_anchor = Id([11; 32]);
    assert!(draft.validate().is_err());
}

#[test]
fn handoff_both_committees_authenticate_the_same_prestate() -> Result<()> {
    let (currency, previous, _, _) = fixture_frontier();
    let mut next = previous.clone();
    next.epoch = 1;
    next.pool_epoch = 1;
    next.first_sequence = 2;
    next.validators = (31..=34)
        .map(|i| Validator {
            identity: rld_protocol::pq::public(&[i; 32]),
            native_root: Id([i + 10; 32]),
            controller_root: Id([i + 20; 32]),
        })
        .collect();
    next.validators.sort_by_key(|v| v.identity);
    let mut draft = HandoffDraft {
        currency,
        previous,
        prestate: Id([7; 32]),
        next,
    };
    draft.validate()?;
    let attest = |i: u8, tag: &str| {
        let message = rld_protocol::codec::tagged(
            tag,
            draft.currency.id(),
            &(draft.previous.id(), &draft.next, draft.prestate),
        );
        rld_protocol::pq::sign(&[i; 32], &message, [i; 32])
    };
    let old = vec![attest(21, "RLD-HANDOFF-AUTHORIZATION")?];
    let new = (31..=34)
        .map(|i| attest(i, "RLD-HANDOFF-ACK"))
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(draft.quorum(old.clone(), false)?.len(), 1);
    assert!(draft.quorum(old.clone(), true).is_err());
    assert!(draft.quorum(new[..2].to_vec(), true).is_err());
    let compact = draft.quorum(new.clone(), true)?;
    assert_eq!(compact.len(), 3);
    assert!(
        compact
            .iter()
            .zip(&draft.next.validators)
            .all(|(s, v)| s.key == v.identity)
    );
    let mut invalid = new.clone();
    invalid.sort_by_key(|s| s.key);
    invalid[3].bytes.0[8] ^= 1;
    assert!(draft.quorum(invalid, true).is_err());
    draft.prestate = Id([12; 32]);
    assert!(draft.quorum(old, false).is_err());
    assert!(draft.quorum(new, true).is_err());
    Ok(())
}

#[test]
fn handoff_rejects_inventory_for_another_epoch_before_install() {
    let (currency, previous, _, _) = fixture_frontier();
    let mut next = previous.clone();
    next.epoch = 1;
    next.pool_epoch = 1;
    next.first_sequence = 2;
    let bytes = encode(&NativeInput::Admission(Box::new(AdmissionWitness {
        currency: currency.clone(),
        configuration: previous.clone(),
        inventories: Vec::new(),
    })));
    let draft = HandoffDraft {
        currency,
        previous,
        prestate: Id([7; 32]),
        next,
    };
    assert!(
        draft
            .install(&bytes)
            .unwrap_err()
            .to_string()
            .contains("differs from handoff")
    );
    assert!(draft.admission_input(&[]).is_err());
}

#[test]
fn full_transcripts_are_a_distinct_research_currency() {
    let (mut currency, _, _, _) = fixture_frontier();
    assert_eq!(currency.proof.backend, rld_protocol::replay::BACKEND);
    let mut old = currency.clone();
    old.proof.backend = "rld-research-full-replay-1".into();
    assert_ne!(old.id(), currency.id());
    assert!(old.validate().is_err());
    assert!(!rld_node::matches_executable(&old).unwrap());
    assert!(currency.validate().is_ok());
    assert!(rld_node::matches_executable(&currency).unwrap());
    let image = currency.proof.native_image;
    currency.proof.native_image = Id([55; 32]);
    assert!(!rld_node::matches_executable(&currency).unwrap());
    currency.proof.native_image = image;
    currency.network = "monetary".into();
    assert!(!currency.full_replay());
    assert!(currency.validate().is_err());
    assert!(!rld_node::matches_executable(&currency).unwrap());
}

#[test]
fn replay_admission_rejects_empty_inventories_and_nonresearch_currency() {
    let (mut currency, mut configuration, _, _) = fixture_frontier();
    currency.proof.backend = rld_protocol::replay::BACKEND.into();
    for network in ["research", "monetary"] {
        currency.network = network.into();
        configuration.currency = currency.id();
        let witness = NativeInput::Admission(Box::new(AdmissionWitness {
            currency: currency.clone(),
            configuration: configuration.clone(),
            inventories: vec![],
        }));
        assert!(rld_protocol::replay::admit(&encode(&witness)).is_err());
    }
}
