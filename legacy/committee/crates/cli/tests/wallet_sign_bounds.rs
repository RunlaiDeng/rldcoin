use rld_node::custody::Vault;
use rld_protocol::{
    codec::{Amount, Id},
    model::{Allocation, Authorization, Command, Component, Operation, Owner},
};
use std::{
    path::PathBuf,
    process::{Output, Stdio},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, process::Command as Process, time::timeout};

const PASSWORD: &[u8] = b"ephemeral no-value wallet signer test";

struct SigningFixture {
    directory: PathBuf,
    public: Id,
}
impl SigningFixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "rld-wallet-sign-fixture-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>(),
        ));
        std::fs::create_dir(&directory).unwrap();
        let public = Vault::create_wallet(
            &directory.join("wallet"),
            &directory.join("wallet.head"),
            PASSWORD,
        )
        .unwrap();
        Self { directory, public }
    }

    fn operation(&self, at_limit_existing_policy: bool) -> Operation {
        // Deliberately isolated draft identifiers; this operation has no
        // real inputs, authorities, receipts, or destination network.
        let sink = Owner {
            threshold: 1,
            keys: vec![self.public],
        };
        let mut authorizations: Vec<_> = (1..=64u8)
            .map(|n| {
                let mut bytes = [42; 32];
                bytes[31] = n;
                assert_ne!(Id(bytes), self.public);
                Authorization {
                    owner: Owner {
                        threshold: 1,
                        keys: vec![Id(bytes)],
                    },
                    signatures: vec![],
                }
            })
            .collect();
        if at_limit_existing_policy {
            authorizations[0].owner = sink.clone();
        }
        Operation {
            currency: Id([31; 32]),
            home: Id([32; 32]),
            nonce: Id([33; 32]),
            command: Command::LocalTransfer {
                inputs: vec![Id([34; 32])],
                outputs: vec![Allocation {
                    owner: sink,
                    components: vec![Component {
                        cover: Id([35; 32]),
                        amount: Amount(1),
                    }],
                }],
                fees: vec![],
                lifts: vec![],
            },
            covers: vec![],
            authorizations,
        }
    }

    async fn sign(&self, operation: &Operation) -> Output {
        let draft = self.directory.join("draft.json");
        std::fs::write(&draft, serde_json::to_vec(operation).unwrap()).unwrap();
        wallet_command(
            &self.directory,
            &[
                "wallet",
                "sign",
                "--key",
                "wallet",
                "--key-head",
                "wallet.head",
                "--password-stdin",
                "--operation",
                "draft.json",
                "--output",
                "signed.json",
            ],
        )
        .await
    }
}
impl Drop for SigningFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

async fn wallet_command(directory: &std::path::Path, args: &[&str]) -> Output {
    let mut child = Process::new(env!("CARGO_BIN_EXE_rld"))
        .current_dir(directory)
        .args(args)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(PASSWORD).await.unwrap();
    stdin.write_all(b"\n").await.unwrap();
    drop(stdin);
    timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn wallet_can_create_and_reopen_with_bare_relative_filenames() {
    let fixture = SigningFixture::new();
    let common = [
        "--key",
        "new-wallet.rld",
        "--key-head",
        "new-wallet-head.cbor",
        "--password-stdin",
    ];
    let args = |subcommand| {
        ["key", subcommand]
            .into_iter()
            .chain(common)
            .collect::<Vec<_>>()
    };
    let created = wallet_command(&fixture.directory, &args("create")).await;
    assert!(
        created.status.success(),
        "relative filenames did not finish creating custody: {}",
        String::from_utf8_lossy(&created.stderr)
    );
    let public: serde_json::Value = serde_json::from_slice(&created.stdout).unwrap();
    let public = public["public_key"].as_str().unwrap();
    assert!(fixture.directory.join("new-wallet-head.cbor").is_file());
    let readback = wallet_command(&fixture.directory, &args("public")).await;
    assert!(readback.status.success());
    assert_eq!(String::from_utf8(readback.stdout).unwrap().trim(), public);
}

#[tokio::test]
async fn wallet_does_not_create_an_unadmittable_65th_authorization_group() {
    let fixture = SigningFixture::new();
    let output = fixture.sign(&fixture.operation(false)).await;
    let published = fixture.directory.join("signed.json");
    let observed = std::fs::read(&published)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Operation>(&bytes).ok())
        .map(|op| op.authorizations.len());
    assert!(
        !output.status.success(),
        "wallet wrote {:?} authorization groups despite the protocol maximum of 64",
        observed
    );
    assert!(!published.exists());
    assert!(String::from_utf8_lossy(&output.stderr).contains("authorization group limit"));
}

#[tokio::test]
async fn wallet_can_sign_an_existing_group_at_the_native_limit() {
    let fixture = SigningFixture::new();
    let draft = fixture.operation(true);
    let output = fixture.sign(&draft).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let signed: Operation =
        serde_json::from_slice(&std::fs::read(fixture.directory.join("signed.json")).unwrap())
            .unwrap();
    assert_eq!(signed.authorizations.len(), 64);
    assert_eq!(signed.id(), draft.id());
    let group = signed
        .authorizations
        .iter()
        .find(|a| a.owner.keys == [fixture.public])
        .unwrap();
    assert_eq!(group.signatures.len(), 1);
    rld_protocol::crypto::verify_signature(&group.signatures[0], &signed.signing_bytes()).unwrap();
}

fn wide_draft(fixture: &SigningFixture) -> Operation {
    use rld_protocol::model::{Cover, FamilyRule};

    let mut draft = fixture.operation(true);
    // Synthetic public identifiers only; no funds, network or proof material.
    let suites = (0..(rld_protocol::MAX_CAPSULE / 33 + 1) as u32)
        .map(|n| {
            let mut key = [91; 32];
            key[..4].copy_from_slice(&n.to_be_bytes());
            Id(key)
        })
        .collect();
    let cover = Cover {
        families: vec![FamilyRule {
            family: Id([81; 32]),
            anchor: Id([82; 32]),
            succession: vec![Id([83; 32])],
            signatures: vec![Id([84; 32])],
            custody: Id([85; 32]),
        }],
        proof_suites: suites,
        custody_rules: vec![Id([85; 32])],
        incident_rule: Id([86; 32]),
    };
    cover.validate().unwrap();
    draft.covers.push(cover);
    draft
}

#[tokio::test]
async fn wallet_refuses_to_write_a_draft_larger_than_the_node_transport_limit() {
    let fixture = SigningFixture::new();
    let draft = wide_draft(&fixture);
    assert!(rld_protocol::codec::encode_bounded(&draft, rld_protocol::MAX_CAPSULE).is_err());

    let output = fixture.sign(&draft).await;
    let file = fixture.directory.join("signed.json");
    assert!(
        !output.status.success(),
        "wallet published an operation beyond the canonical wire limit"
    );
    assert!(!file.exists());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("operation exceeds the node transport limit"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn wallet_does_not_publish_when_the_new_signature_crosses_the_transport_limit() {
    let fixture = SigningFixture::new();
    let mut draft = wide_draft(&fixture);
    let max = rld_protocol::MAX_CAPSULE;
    let before_trimming = rld_protocol::codec::encode(&draft).len();
    // A 32-byte identifier takes two header bytes in this CBOR array.
    // The length header stays at the same width while trimming these suites.
    let keep = draft.covers[0].proof_suites.len() - (before_trimming - max).div_ceil(34);
    draft.covers[0].proof_suites.truncate(keep);
    let unsigned = rld_protocol::codec::encode_bounded(&draft, max).unwrap();
    assert!((max - 33..=max).contains(&unsigned.len()));
    drop(unsigned);

    let output = fixture.sign(&draft).await;
    assert!(!output.status.success());
    assert!(!fixture.directory.join("signed.json").exists());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("signed operation exceeds the node transport limit"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn signing_rejects_ambiguous_groups_and_repeated_valid_signatures() {
    let fixture = SigningFixture::new();
    let mut draft = fixture.operation(true);
    draft.authorizations.truncate(1);
    let group = draft.authorizations[0].clone();
    draft.authorizations.push(group.clone());
    let output = fixture.sign(&draft).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("duplicate owner authorization"));
    let path = fixture.directory.join("signed.json");
    assert!(!path.exists());

    draft.authorizations.pop();
    let wallet = Vault::open(
        &fixture.directory.join("wallet"),
        &fixture.directory.join("wallet.head"),
        PASSWORD,
    )
    .unwrap();
    let signature = wallet
        .sign_owner(&group.owner, &draft.signing_bytes())
        .unwrap();
    drop(wallet);
    draft.authorizations[0].signatures = vec![signature.clone(), signature];
    let output = fixture.sign(&draft).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("duplicate or unsorted prior"));
    assert!(!path.exists());
}
