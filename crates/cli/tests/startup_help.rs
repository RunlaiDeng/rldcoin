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
