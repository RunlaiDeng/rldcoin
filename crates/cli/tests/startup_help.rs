//! Process-level regressions for CLI help and invalid configuration only.
//! These tests never create/open a wallet, perform work, or contact a node.
use std::process::{Command, Output, Stdio};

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
