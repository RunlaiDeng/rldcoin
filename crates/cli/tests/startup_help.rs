//! Process-level regressions for wallet-free offline CLI startup.
//! These tests never create/open a wallet, perform work, or contact a node.
use rld_protocol::{
    codec::{Amount, Id},
    model::{Currency, Limits},
    work,
};
use serde_json::{Value, json};
use std::{
    fs, io,
    net::TcpListener,
    path::PathBuf,
    process::{Command, Output, Stdio},
    time::Duration,
};

const PROFILE: &str = include_str!("../../../spec/EXECUTABLE_PROFILE.json");

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rld"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("start CLI")
}

fn check_invalid(endpoint: &str, extra: &[&str], expected: &str) {
    let mut args = vec![
        "mine",
        "--node",
        endpoint,
        "--key",
        "never-open-test.wallet",
        "--key-head",
        "never-open-test.cbor",
        "--currency",
        "never-read-test-currency.json",
        "--password-stdin",
    ];
    args.extend_from_slice(extra);
    let o = run(&args);
    assert!(!o.status.success(), "unexpected success: {args:?}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains(expected), "{args:?}: {err}");
    assert!(!err.contains("Password for"), "{err}");
    assert!(!err.contains("never-open-test.wallet"), "{err}");
    assert!(!err.contains("never-read-test-currency.json"), "{err}");
}

#[test]
fn version_and_help_are_available_without_files_or_network() {
    let v = run(&["--version"]);
    assert!(v.status.success());
    assert_eq!(
        String::from_utf8_lossy(&v.stdout).trim(),
        concat!("rld ", env!("CARGO_PKG_VERSION"))
    );
    let top = run(&["--help"]);
    assert!(top.status.success());
    let top = String::from_utf8_lossy(&top.stdout);
    assert!(top.contains("Experimental software"));
    assert!(top.contains("rld profile"));
    assert!(top.contains("mine-check"));
    let check_help = run(&["mine-check", "--help"]);
    assert!(check_help.status.success());
    let check_help = String::from_utf8_lossy(&check_help.stdout);
    assert!(check_help.contains("--currency"));
    assert!(check_help.contains("--expected-genesis"));
    assert!(check_help.contains("--expected-initial-anchor"));
    assert!(check_help.contains("Does not contact a node"));
    assert!(!check_help.contains("--key"));
    assert!(!check_help.contains("--password-stdin"));
    let help = run(&["mine", "--help"]);
    assert!(help.status.success());
    let help = String::from_utf8_lossy(&help.stdout);
    for phrase in [
        "64 MiB",
        "1-64",
        "1-60",
        "encrypted local",
        "Separately retained",
        "certificate and pin",
        "certified inclusion is required",
        "authenticated currency descriptor",
    ] {
        assert!(
            help.to_lowercase().contains(&phrase.to_lowercase()),
            "missing {phrase:?}: {help}"
        );
    }
}

#[test]
fn resource_bounds_fail_with_specific_messages_before_file_access() {
    for threads in ["0", "65"] {
        check_invalid(
            "http://127.0.0.1:18443",
            &["--threads", threads],
            "--threads must be in 1..=64",
        );
    }
    for interval in ["0", "61"] {
        check_invalid(
            "http://127.0.0.1:18443",
            &["--refresh-seconds", interval],
            "--refresh-seconds must be in 1..=60",
        );
    }
}

#[test]
fn bad_endpoint_and_incomplete_tls_configuration_fail_before_file_access() {
    check_invalid("ftp://invalid.example", &[], "HTTPS required");
    check_invalid("http://invalid.example", &[], "literal loopback");
    check_invalid(
        "https://invalid.example/?x=1",
        &[],
        "plain node endpoint required",
    );
    check_invalid(
        "https://invalid.example",
        &["--tls-certificate", "never-read-test.pem"],
        "certificate and pin must be supplied together",
    );
}

#[test]
fn profile_reports_the_exact_pinned_host_values() {
    let output = run(&["profile"]);
    assert!(output.status.success());
    let actual: Value = serde_json::from_slice(&output.stdout).unwrap();
    let pin: Value = serde_json::from_str(PROFILE).unwrap();
    assert_eq!(
        actual,
        json!({
            "source_digest": pin["source_digest"],
            "proof_profile": pin["proof_profile"],
        })
    );
}

struct PublicDescriptor {
    path: PathBuf,
    currency: Currency,
}

impl PublicDescriptor {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rld-public-descriptor-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&path).unwrap();
        let pin: Value = serde_json::from_str(PROFILE).unwrap();
        let currency = Currency {
            bootstrap: Id([1; 32]),
            roots: rld_protocol::ROOTS,
            slots: rld_protocol::SLOTS,
            reward: Amount(rld_protocol::REWARD),
            atoms: Amount(rld_protocol::ATOMS),
            cap: Amount(rld_protocol::CAP),
            proof: serde_json::from_value(pin["proof_profile"].clone()).unwrap(),
            limits: Limits::default(),
            succession: Id::digest(b"RLD-HANDOFF-1"),
            work_profile: work::profile_id(),
            encoding: rld_protocol::ENCODING.into(),
            bootstrap_validators: vec![Id([2; 32])],
            network: "research".into(),
            issuance_start: 1_767_225_600,
        };
        let fixture = Self { path, currency };
        fixture.write();
        fixture
    }

    fn write(&self) {
        fs::write(
            self.path.join("currency.json"),
            serde_json::to_vec(&self.currency).unwrap(),
        )
        .unwrap();
    }

    fn command(&self, endpoint: &str, extra: &[&str]) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_rld"));
        cmd.current_dir(&self.path)
            .args([
                "mine-check",
                "--node",
                endpoint,
                "--currency",
                "currency.json",
            ])
            .args(extra)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    async fn check(&self, endpoint: &str, extra: &[&str]) -> Output {
        tokio::time::timeout(
            Duration::from_secs(10),
            self.command(endpoint, extra).output(),
        )
        .await
        .expect("offline preflight should exit promptly")
        .expect("start CLI")
    }
}

impl Drop for PublicDescriptor {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn currency_inspection_rejects_legacy_units_even_with_current_images() {
    let mut fixture = PublicDescriptor::new();
    let path = fixture.path.join("currency.json");
    let inspect = || run(&["currency", "inspect", "--input", path.to_str().unwrap()]);
    let result = inspect();
    assert!(result.status.success());
    let info: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(info["cap_RLD"], "4096000000");
    assert_eq!(info["reward_RLD"], "1");
    assert_eq!(info["unique_slots"], 4_096_000_000u64);
    assert_eq!(info["initial_allocation_RLD"], "0");
    let original = fixture.currency.clone();
    for (cap, reward) in [(true, false), (false, true), (true, true)] {
        fixture.currency = original.clone();
        if cap {
            fixture.currency.cap = Amount(21_000_000 * rld_protocol::ATOMS);
        }
        if reward {
            fixture.currency.reward = Amount(5_126_953_125_000_000_000_000);
        }
        fixture.write();
        let result = inspect();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("monetary constants"));
    }
}

#[tokio::test]
async fn monetary_mining_requires_signed_genesis_before_wallet_or_work() {
    let mut fixture = PublicDescriptor::new();
    fixture.currency.network = "monetary".into();
    fixture.write();
    let output = fixture.check("http://127.0.0.1:18443", &[]).await;
    assert!(!output.status.success() && output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("monetary mining requires signed"));
}

#[tokio::test]
async fn historic_programs_are_rejected_without_touching_the_descriptor() {
    let mut fixture = PublicDescriptor::new();
    let active = fixture.currency.id();
    let archived: Value = serde_json::from_str(include_str!(
        "../../../spec/history/EXECUTABLE_PROFILE_2026-10-20.json"
    ))
    .unwrap();
    fixture.currency.proof = serde_json::from_value(archived["proof_profile"].clone()).unwrap();
    fixture.write();
    assert_ne!(active, fixture.currency.id());
    let path = fixture.path.join("currency.json");
    let before = fs::read(&path).unwrap();
    let output = fixture.check("http://127.0.0.1:18443", &[]).await;
    assert!(!output.status.success() && output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("currency program binding differs"));
    assert_eq!(fs::read(path).unwrap(), before);
}

#[tokio::test]
async fn mine_check_needs_no_wallet_and_makes_no_connection() {
    let fixture = PublicDescriptor::new();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    for (extra, workers, refresh) in [
        (&[][..], 1, 2),
        (&["--threads", "3", "--refresh-seconds", "5"][..], 3, 5),
    ] {
        let output = fixture.check(&endpoint, extra).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let actual: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            actual,
            json!({
                "status": "configuration_checked_offline",
                "expected_domain": null,
                "currency": fixture.currency.id(),
                "network": "research",
                "threads": workers,
                "refresh_seconds": refresh,
                "minimum_worker_memory_mib": 64 * workers,
                "node_contacted": false,
                "wallet_opened": false,
                "mining_started": false,
            })
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(fs::read_dir(&fixture.path).unwrap().count(), 1);
    }
}

#[tokio::test]
async fn mine_check_rejects_bad_config_without_a_success_report() {
    let mut fixture = PublicDescriptor::new();
    let loopback = "http://127.0.0.1:18443";
    for (endpoint, extra, expected) in [
        (
            loopback,
            &["--genesis", "never-read-genesis.json"][..],
            "supply --genesis",
        ),
        (
            loopback,
            &["--threads", "65"][..],
            "--threads must be in 1..=64",
        ),
        (
            loopback,
            &["--refresh-seconds", "0"][..],
            "--refresh-seconds must be in 1..=60",
        ),
        ("http://invalid.example", &[][..], "literal loopback"),
        (
            "https://invalid.example",
            &["--tls-certificate", "missing.pem"][..],
            "certificate and pin must be supplied together",
        ),
    ] {
        let output = fixture.check(endpoint, extra).await;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(expected), "{error}");
    }
    fixture.currency.proof.native_image = Id([9; 32]);
    fixture.write();
    let output = fixture.check(loopback, &[]).await;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("currency program binding differs"),
        "{error}"
    );
}

async fn status_response(body: Vec<u8>) -> Output {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 4096);
            head.push(stream.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"GET /v1/status HTTP/1.1\r\n"));
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.write_all(&body).await.unwrap();
    });
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_rld"))
            .args(["node", "status", "--node", &endpoint])
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .expect("status command should exit promptly")
    .expect("start CLI");
    tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .expect("status GET should reach the loopback listener")
        .expect("loopback server");
    output
}

fn public_status() -> Value {
    json!({
        "protocol": rld_protocol::PROTOCOL,
        "currency": Id([11; 32]),
        "domain": Id([12; 32]),
        "height": 42,
        "checkpoint": Id([13; 32]),
        "runtime_security_qualified": false,
        "future_diagnostic": {"observation_available": true},
    })
}

#[tokio::test]
async fn status_cli_passes_through_a_node_observation_with_diagnostics() {
    let body = serde_json::to_vec_pretty(&public_status()).unwrap();
    let output = status_response(body.clone()).await;
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, [body, b"\n".to_vec()].concat());
}

#[tokio::test]
async fn status_cli_rejects_successful_responses_that_are_not_node_observations() {
    let mut wrong_protocol = public_status();
    wrong_protocol["protocol"] = json!("unrelated-service");
    let mut missing_identity = public_status();
    missing_identity.as_object_mut().unwrap().remove("domain");
    let mut invalid_checkpoint = public_status();
    invalid_checkpoint["checkpoint"] = json!("not-an-id");
    let mut invalid_height = public_status();
    invalid_height["height"] = json!(-1);
    for (body, expected) in [
        (
            b"<html><title>Service landing page</title></html>".to_vec(),
            "expected an RLD node status JSON object",
        ),
        (
            serde_json::to_vec(&wrong_protocol).unwrap(),
            "unexpected protocol in node status response",
        ),
        (
            serde_json::to_vec(&missing_identity).unwrap(),
            "invalid RLD node status response",
        ),
        (
            serde_json::to_vec(&invalid_checkpoint).unwrap(),
            "invalid RLD node status response",
        ),
        (
            serde_json::to_vec(&invalid_height).unwrap(),
            "invalid RLD node status response",
        ),
        (
            serde_json::to_vec(&json!([
                rld_protocol::PROTOCOL,
                Id([11; 32]),
                Id([12; 32]),
                42,
                Id([13; 32]),
            ]))
            .unwrap(),
            "expected an RLD node status JSON object",
        ),
    ] {
        let output = status_response(body.clone()).await;
        assert!(
            !output.status.success(),
            "unexpected success for {:?}",
            String::from_utf8_lossy(&body)
        );
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(expected), "{error}");
    }
}

#[cfg(unix)]
#[test]
fn profile_requires_exact_prover_output_and_a_successful_exit() {
    use std::os::unix::fs::PermissionsExt;
    let directory = std::env::temp_dir().join(format!(
        "rld-profile-test-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir(&directory).unwrap();
    let program = directory.join("profile-fixture");
    // A local process fixture for the JSON interface only. No proofs or keys.
    let invoke = |body: &str, exit: i32| {
        fs::write(&program, format!(
            "#!/bin/sh\n[ \"$#\" = 1 ] && [ \"$1\" = profile ] || exit 2\nprintf '%s' '{body}'\nexit {exit}\n"
        )).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        run(&["profile", "--prover", program.to_str().unwrap()])
    };
    let binding: Value = serde_json::from_str(PROFILE).unwrap();
    let expected = &binding["proof_profile"];
    let checked = invoke(&expected.to_string(), 0);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    assert_eq!(checked.stdout, run(&["profile"]).stdout);
    for field in expected.as_object().unwrap().keys() {
        let mut changed = expected.clone();
        changed[field] = json!("00".repeat(32));
        let result = invoke(&changed.to_string(), 0);
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains(field));
    }
    let positional = json!([
        expected["native_image"],
        expected["controller_image"],
        expected["control_root"],
        expected["verifier_parameters"],
        expected["backend"]
    ]);
    for (text, status) in [
        (positional.to_string(), 0),
        (expected.to_string(), 1),
        ("{}".to_string(), 0),
        (format!("{expected} {expected}"), 0),
        (format!("{expected}{}", " ".repeat(16384)), 0),
    ] {
        let result = invoke(&text, status);
        assert!(!result.status.success() && result.stdout.is_empty());
    }
    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn remote_drafts_require_explicit_research_checkpoint_and_local_payment() {
    let mut fixture = PublicDescriptor::new();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let valid = Id([3; 32]).to_string();
    let zero = Id::ZERO.to_string();
    fs::write(
        fixture.path.join("request.json"),
        json!({"kind": "settle_archive", "service": valid}).to_string(),
    )
    .unwrap();
    for (purpose, domain, height, head, reason) in [
        ("research", &zero, "1", &valid, "explicit domain"),
        ("research", &valid, "0", &valid, "explicit domain"),
        ("research", &valid, "1", &zero, "explicit domain"),
        ("research", &valid, "1", &valid, "only local payments"),
        ("monetary", &valid, "1", &valid, "research currency"),
    ] {
        fixture.currency.network = purpose.into();
        fixture.write();
        let result = Command::new(env!("CARGO_BIN_EXE_rld"))
            .current_dir(&fixture.path)
            .args([
                "wallet",
                "remote-draft",
                "--node",
                &endpoint,
                "--currency",
                "currency.json",
                "--domain",
                domain,
                "--height",
                height,
                "--checkpoint",
                head,
                "--request",
                "request.json",
                "--output",
                "unsigned.json",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!result.status.success());
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains(reason), "{error}");
        assert!(result.stdout.is_empty());
        assert!(!fixture.path.join("unsigned.json").exists());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
