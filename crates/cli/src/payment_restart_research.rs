//! Synthetic restart experiment. Only production storage, custody and the
//! native executor are exercised; no domain admission or certificates exist.
use super::*;
use anyhow::bail;
use rld_node::store::{Store, Tip, private_create, read_bounded};
use std::{
    fs,
    io::Read,
    path::Path,
    process::{Child, Command as Process, ExitStatus, Stdio},
    time::{Duration, Instant},
};

type SeedRecord = (Currency, State, Id);
type PaymentRecord = (Operation, Checkpoint);

const FIXTURE_ENV: &str = "RLD_TEST_SYNTHETIC_PAYMENT_DIRECTORY";
const PHASE_ENV: &str = "RLD_TEST_SYNTHETIC_PAYMENT_PHASE";
const INITIAL_PREDECESSOR: Id = Id([240; 32]);
const FIRST_NONCE: Id = Id([241; 32]);
const SECOND_NONCE: Id = Id([242; 32]);
const SEED_NAME: &str = "publication-ready";
const TIME_LIMIT: Duration = Duration::from_secs(90);

const TEST_PASSWORD: &[u8] = b"isolated one-use research fixture";

fn wallet_paths(root: &Path, role: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    (
        root.join(format!("{role}.wallet")),
        root.join(format!("{role}.wallet.anchor")),
    )
}

fn owner(key: Id) -> Owner {
    Owner {
        threshold: 1,
        keys: vec![key],
    }
}

fn create_wallet(root: &Path, role: &str) -> Result<Owner> {
    let (path, head) = wallet_paths(root, role);
    Ok(owner(Vault::create_wallet(&path, &head, TEST_PASSWORD)?))
}

fn open_wallet(root: &Path, role: &str) -> Result<(Vault, Owner)> {
    let (path, head) = wallet_paths(root, role);
    let vault = Vault::open(&path, &head, TEST_PASSWORD)?;
    let owner = owner(vault.binding().identity);
    Ok((vault, owner))
}

fn final_recipient() -> Result<Owner> {
    // Only observe the final owner's UTXO; a third signing wallet is not needed.
    Ok(owner(Id::parse(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    )?))
}

fn execute(
    currency: &Currency,
    state: &State,
    predecessor: Id,
    operation: Operation,
) -> Result<(State, Checkpoint)> {
    state.execute_batch(
        currency,
        predecessor,
        &Batch {
            operations: vec![operation],
        },
    )
}

fn load(store: &mut Store) -> Result<(Currency, State, Vec<PaymentRecord>)> {
    let mut seed: Option<SeedRecord> = None;
    let mut payments = Vec::new();
    store.walk(|index, bytes| {
        if index == 1 {
            let (c, s, initial): SeedRecord = decode(bytes, rld_protocol::MAX_CAPSULE)?;
            c.validate()?;
            s.invariants()?;
            ensure!(
                s.currency == c.id() && initial == INITIAL_PREDECESSOR,
                "synthetic seed"
            );
            seed = Some((c, s, initial));
        } else {
            let (op, recorded): PaymentRecord = decode(bytes, rld_protocol::MAX_CAPSULE)?;
            let (c, s, predecessor) = seed.as_mut().context("missing fixture seed")?;
            let (next, actual) = execute(c, s, *predecessor, op.clone())?;
            ensure!(
                actual == recorded,
                "recorded transition does not match native replay"
            );
            ensure!(actual.new_root == next.root()?, "checkpoint root");
            *s = next;
            *predecessor = actual.id();
            payments.push((op, recorded));
        }
        Ok(())
    })?;
    let (currency, state, _) = seed.context("empty fixture store")?;
    Ok((currency, state, payments))
}

struct DraftPayment {
    input: Id,
    cover: Id,
    mint: Id,
    nonce: Id,
    atoms: u128,
}

fn signed(
    state: &State,
    pay: DraftPayment,
    recipient: &Owner,
    sender: &Owner,
    vault: &Vault,
) -> Result<Operation> {
    let mut op = build(
        state,
        pay.nonce,
        Request::LocalPayment {
            inputs: vec![pay.input],
            cover: pay.cover,
            recipient: recipient.clone(),
            amount: Amount(pay.atoms),
            change: sender.clone(),
            fees: Fees {
                mint_event: pay.mint,
                service: Amount(1),
                work_author: Amount(1),
                archive: Amount(1),
                archive_horizon: 1,
            },
        },
    )?;
    add_signature(&mut op, sender.clone(), vault)?;
    Ok(op)
}

fn output_id(c: Id, op: &Operation) -> Id {
    hash("RLD-OUTPUT-ID", c, &(op.id(), 0u32))
}

fn anchor(dir: &Path) -> std::path::PathBuf {
    dir.join("retained.head")
}

fn journal(dir: &Path) -> std::path::PathBuf {
    dir.join("store")
}

fn persist_first(dir: &Path) -> Result<()> {
    let alice = create_wallet(dir, "alice")?;
    let (alice_key, reopened) = open_wallet(dir, "alice")?;
    assert_eq!(alice, reopened);
    let bob = create_wallet(dir, "bob")?;
    let (currency, initial, _, cover, mint, input) = synthetic_state(&alice)?;
    let seed = (currency, initial, INITIAL_PREDECESSOR);
    let mut store = Store::create(&journal(dir), &anchor(dir), &encode(&seed))?;
    let before = read_bounded(&anchor(dir), 128)?;
    private_create(&dir.join("stale.head"), &before)?;
    let (currency, initial, predecessor) = seed;
    let op = signed(
        &initial,
        DraftPayment {
            input,
            cover,
            mint,
            nonce: FIRST_NONCE,
            atoms: 60,
        },
        &bob,
        &alice,
        &alice_key,
    )?;
    let (after, header) = execute(&currency, &initial, predecessor, op.clone())?;
    assert_eq!(
        balance_report(&after, bob.keys[0])?["spendable_atomic"],
        "60"
    );
    assert!(after.outputs.get(input)?.is_none());
    store.append(&encode(&(op, header)))?;
    assert_eq!(store.tip.generation, 2);
    // Signal only after the real journal append, separate anchor publication,
    // and syncs return. Keep the exclusive store lock held until killed.
    private_create(&dir.join(SEED_NAME), b"first appended; waiting for parent")?;
    let _ = std::io::stdin().read(&mut [0u8; 1])?;
    drop(store);
    bail!("fixture parent should kill the first writer instead of closing stdin");
}

fn cold_respend(dir: &Path) -> Result<()> {
    let stale = Store::open(&journal(dir), &dir.join("stale.head"), false)
        .err()
        .context("stale separately retained anchor was accepted")?;
    assert!(stale.to_string().contains("stale/unfinished latest head"));
    let (bob_key, bob) = open_wallet(dir, "bob")?;
    let carol = final_recipient()?;
    let mut store = Store::open(&journal(dir), &anchor(dir), false)?;
    assert_eq!(store.tip.generation, 2);
    let (currency, after_first, records) = load(&mut store)?;
    assert_eq!(records.len(), 1);
    let (first, header) = &records[0];
    assert_eq!(first.nonce, FIRST_NONCE);
    assert_eq!(
        balance_report(&after_first, bob.keys[0])?["spendable_atomic"],
        "60"
    );
    let input = output_id(currency.id(), first);
    let first_output = after_first
        .outputs
        .get(input)?
        .context("exact first output absent")?;
    assert_eq!(first_output.owner, bob);
    assert_eq!(first_output.components.len(), 1);
    let cover = first_output.components[0].cover;
    let mint = Id::digest(b"synthetic-retained-mint-event-not-admitted");
    let second = signed(
        &after_first,
        DraftPayment {
            input,
            cover,
            mint,
            nonce: SECOND_NONCE,
            atoms: 20,
        },
        &carol,
        &bob,
        &bob_key,
    )?;
    let (after, checkpoint) = execute(&currency, &after_first, header.id(), second.clone())?;
    assert!(after.outputs.get(input)?.is_none());
    assert_eq!(
        balance_report(&after, carol.keys[0])?["spendable_atomic"],
        "20"
    );
    store.append(&encode(&(second, checkpoint)))?;
    assert_eq!(store.tip.generation, 3);
    Ok(())
}

fn cold_verify(dir: &Path) -> Result<()> {
    let mut store = Store::open(&journal(dir), &anchor(dir), false)?;
    let before = read_bounded(&anchor(dir), 128)?;
    let payment_frame_before = read_bounded(
        &journal(dir).join("events/00000000000000000003.cbor"),
        rld_protocol::MAX_CAPSULE,
    )?;
    let (currency, state, payments) = load(&mut store)?;
    let c = currency.id();
    let d = state.domain;
    let [(first, first_head), (second, second_head)] = payments.as_slice() else {
        bail!("expected exactly two native transitions");
    };
    assert_eq!(second_head.predecessor, first_head.id());
    assert_eq!(second_head.sequence, first_head.sequence + 1);
    assert_eq!(second_head.old_root, first_head.new_root);
    assert_eq!(second_head.new_root, state.root()?);
    assert!(state.outputs.get(output_id(c, first))?.is_none());
    assert_eq!(
        state
            .outputs
            .get(output_id(c, second))?
            .context("final output missing")?
            .components[0]
            .amount,
        Amount(20)
    );

    let alice = owner(state.configuration.validators[0].identity);
    let (bob_vault, bob) = open_wallet(dir, "bob")?;
    let carol = final_recipient()?;
    let (_, _, sink, _, _, initial_input) = synthetic_state(&alice)?;
    assert!(state.outputs.get(initial_input)?.is_none());
    assert_eq!(
        balance_report(&state, alice.keys[0])?["spendable_atomic"],
        (currency.reward.0 - 63).to_string()
    );
    assert_eq!(
        balance_report(&state, bob.keys[0])?["spendable_atomic"],
        "37"
    );
    assert_eq!(
        balance_report(&state, carol.keys[0])?["spendable_atomic"],
        "20"
    );
    assert_eq!(
        balance_report(&state, sink.keys[0])?["spendable_atomic"],
        "4"
    );
    for (op, _) in &payments {
        assert_eq!(
            state
                .applied
                .get(op.id())?
                .context("missing applied digest")?
                .digest,
            Id::digest(&encode(op))
        );
        let reserve = hash("RLD-ARCHIVE-RESERVE", c, &(d, op.nonce));
        assert_eq!(
            sum(&state
                .services
                .get(reserve)?
                .context("missing archive reserve")?
                .balance)?,
            Amount(1)
        );
    }
    assert_eq!(state.minted, currency.reward);
    state.invariants()?;

    let out = output_id(c, second);
    let retained = state.outputs.get(out)?.context("retained final output")?;
    assert_eq!(retained.owner, carol);
    Verifier {
        currency: &currency,
    }
    .witness(
        second_head,
        "outputs",
        out,
        hash("RLD-OUTPUT", c, &retained),
        &state.witness("outputs", out)?,
    )?;

    let (same, _) = execute(&currency, &state, second_head.id(), second.clone())?;
    for collection in ["outputs", "services", "applied"] {
        assert_eq!(same.collection(collection)?, state.collection(collection)?);
    }
    let mut conflict = second.clone();
    conflict.nonce = Id([243; 32]);
    conflict.authorizations.clear();
    add_signature(&mut conflict, bob, &bob_vault)?;
    let spent = execute(&currency, &state, second_head.id(), conflict).unwrap_err();
    assert!(spent.to_string().contains("input missing/spent"), "{spent}");

    // The two negative/replay probes touched neither disk nor the published tip.
    assert_eq!(store.tip.generation, 3);
    let retained_tip: Tip = decode(&before, 128)?;
    assert_eq!(retained_tip, store.tip);
    assert_eq!(read_bounded(&anchor(dir), 128)?, before);
    assert_eq!(
        read_bounded(
            &journal(dir).join("events/00000000000000000003.cbor"),
            rld_protocol::MAX_CAPSULE
        )?,
        payment_frame_before,
    );
    println!(
        "cold roots/parents/UTXOs/fees/application digests conserved; separate anchor at generation 3"
    );
    Ok(())
}

#[test]
#[ignore = "subprocess, invoked by the synthetic restart experiment"]
fn restart_payment_child() -> Result<()> {
    let dir = std::path::PathBuf::from(std::env::var_os(FIXTURE_ENV).context("fixture directory")?);
    match std::env::var(PHASE_ENV)?.as_str() {
        "first" => persist_first(&dir),
        "respend" => cold_respend(&dir),
        "verify" => cold_verify(&dir),
        _ => bail!("unknown synthetic test phase"),
    }
}

struct Phase(Child);
impl Phase {
    fn start(dir: &Path, phase: &str) -> Result<Self> {
        let test = concat!(module_path!(), "::restart_payment_child");
        // libtest names do not contain the executable crate's prefix.
        let test = test.split_once("::").context("module path")?.1;
        Ok(Self(
            Process::new(std::env::current_exe()?)
                .args(["--ignored", "--exact", test, "--nocapture"])
                .env(FIXTURE_ENV, dir)
                .env(PHASE_ENV, phase)
                .stdin(Stdio::piped())
                .spawn()?,
        ))
    }
    fn wait(&mut self) -> Result<ExitStatus> {
        let deadline = Instant::now() + TIME_LIMIT;
        loop {
            if let Some(status) = self.0.try_wait()? {
                return Ok(status);
            }
            ensure!(Instant::now() < deadline, "fixture subprocess deadline");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for Phase {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn durable_native_payments_survive_process_death_and_cold_replay() -> Result<()> {
    let dir = TemporaryWallets(std::env::temp_dir().join(format!(
        "rld-synthetic-payment-restart-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    )));
    let mut options = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut options, 0o700);
    options.create(&dir.0)?;
    let mut first = Phase::start(&dir.0, "first")?;
    let deadline = Instant::now() + TIME_LIMIT;
    while !dir.0.join(SEED_NAME).exists() {
        ensure!(
            first.0.try_wait()?.is_none(),
            "first writer exited before publication"
        );
        ensure!(
            Instant::now() < deadline,
            "first writer publication deadline"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let locked = Store::open(&journal(&dir.0), &anchor(&dir.0), false)
        .err()
        .context("concurrent process acquired the journal lock")?;
    assert_eq!(
        locked.downcast_ref::<std::io::Error>().map(|e| e.kind()),
        Some(std::io::ErrorKind::WouldBlock)
    );
    first.0.kill()?;
    assert!(!first.wait()?.success());
    let mut second = Phase::start(&dir.0, "respend")?;
    assert!(second.wait()?.success());
    let mut reader = Phase::start(&dir.0, "verify")?;
    assert!(reader.wait()?.success());
    let pids = [
        first.0.id(),
        second.0.id(),
        reader.0.id(),
        std::process::id(),
    ];
    for (i, pid) in pids.iter().enumerate() {
        assert!(!pids[..i].contains(pid));
    }
    Ok(())
}
