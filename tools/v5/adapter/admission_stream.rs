//! Host-only input for an isolated ordering circuit. No receipts or authorization.
//! Copy into crates/protocol/examples in a staged, pinned V5 research build.
use anyhow::{Result, bail, ensure};
use rld_protocol::{
    self as rld, KEY_COUNT,
    codec::{Amount, Id, decode, encode, hash, sorted_unique, tagged},
    crypto,
    model::*,
    proof::{NativeInput, execute_admission},
    replay::INVENTORY_LIMIT,
};
use std::{
    env,
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

const PER_VALIDATOR: usize = 1 + 2 * KEY_COUNT as usize;

fn profile() -> Result<ProofProfile> {
    let pin: serde_json::Value = serde_json::from_str(include_str!("../../../spec/EXECUTABLE_PROFILE.json"))?;
    Ok(serde_json::from_value(pin["proof_profile"].clone())?)
}

fn read(path: &str, bound: usize) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let info = file.metadata()?;
    ensure!(info.is_file() && info.len() <= bound as u64, "file bounds");
    let mut bytes = Vec::new();
    file.take(bound as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= bound, "oversized file");
    Ok(bytes)
}

// The three expected IDs come from a trusted descriptor, never the proof worker.
fn stream(input: &[u8], [currency, domain, config]: [Id; 3]) -> Result<Vec<u8>> {
    let NativeInput::Admission(w) = decode(input, INVENTORY_LIMIT)? else {
        bail!("expected a V5 admission witness")
    };
    let c = &w.currency;
    let cfg = &w.configuration;
    let n = cfg.validators.len();
    ensure!(
        rld::PROTOCOL == "RLD-PAYMENT-CTRL-5"
            && c.encoding == "RLD-CBOR-5" && c.network == "research"
            && c.proof == profile()? && matches!(n, 1 | 4)
            && c.id() == currency && cfg.currency == currency
            && cfg.domain == domain && cfg.id() == config
            && ![currency, domain, config].contains(&Id::ZERO),
        "untrusted profile, roster or descriptor"
    );
    let journal = execute_admission(&w)?;
    ensure!(
        journal == tagged("RLD-PUBLIC-INVENTORY-ADMISSION", currency, &(domain, config)),
        "journal mismatch"
    );

    let mut ids = Vec::with_capacity(n * PER_VALIDATOR);
    for (v, inv) in cfg.validators.iter().zip(&w.inventories) {
        ensure!(v.identity == inv.validator, "roster order");
        ids.push(v.identity);
        ids.extend_from_slice(&inv.native);
        ids.extend_from_slice(&inv.controller);
    }
    ids.sort_unstable();
    ensure!(
        ids.len() == n * PER_VALIDATOR && ids[0] != Id::ZERO && sorted_unique(&ids),
        "incomplete or repeated commitments"
    );
    let mut bytes = Vec::with_capacity(32 * (1 + ids.len()));
    bytes.extend_from_slice(&Id::digest(&journal).0);
    for id in ids {
        bytes.extend_from_slice(&id.0);
    }
    Ok(bytes)
}

// Public test seeds only. Recreate real ML-DSA-65 commitments without wallets,
// attestations, private files, mining or a genesis transaction.
fn fixture(n: usize) -> Result<AdmissionWitness> {
    ensure!(matches!(n, 1 | 4), "expected 1 or 4 validators");
    let key = |index: u32| {
        let seed = Id::digest(format!("RLD-V5-ADAPTER-TEST-ONLY/{index}").as_bytes());
        rld::pq::public(&seed.0)
    };
    let domain = DomainIdentity { key: key(0), nonce: Id::digest(b"RLD-V5-ADAPTER-TEST-ONLY") };
    let mut roster: Vec<_> = (1..=n as u32).map(key).collect();
    roster.sort_unstable();
    let currency = Currency {
        bootstrap: domain.id(), roots: rld::ROOTS, slots: rld::SLOTS, reward: Amount(rld::REWARD),
        atoms: Amount(rld::ATOMS), cap: Amount(rld::CAP), proof: profile()?, limits: Limits::default(),
        succession: Id::digest(b"RLD-HANDOFF-1"), work_profile: rld::work::profile_id(),
        encoding: rld::ENCODING.into(), bootstrap_validators: roster.clone(),
        network: "research".into(), issuance_start: 1_800_000_000,
    };
    let scheme = if currency.full_replay() {
        "RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"
    } else {
        "RLD-V5-MLDSA65-SUCCINCT-HEIGHT-POOL-PBFT-1"
    };
    let owner = Owner { threshold: 1, keys: vec![domain.key] };
    let mut cfg = Configuration {
        currency: currency.id(), domain: domain.id(), epoch: 0, first_sequence: 1, pool_epoch: 0,
        validators: vec![], initial_anchor: Id::ZERO, succession: currency.succession,
        signature_profile: Id::digest(scheme.as_bytes()),
        custody_profile: Id::digest(b"RLD-SOFTWARE-CUSTODY-UNQUALIFIED-1"),
        limits: Limits::default(),
        fee_policy: FeePolicy {
            service_owner: owner.clone(), archive_owner: owner.clone(), archive_custodians: owner,
            minimum_service: Amount(1), minimum_archive: Amount(1), minimum_work_author: Amount(1),
        },
    };
    let mut jobs = vec![];
    for (i, validator) in roster.into_iter().enumerate() {
        jobs.push(std::thread::spawn(move || {
            let start = 5 + i as u32 * 2 * KEY_COUNT;
            let pool = |a| (a..a + KEY_COUNT).map(key).collect();
            PublicInventory { validator, native: pool(start), controller: pool(start + KEY_COUNT) }
        }));
    }
    let mut inventories = vec![];
    for job in jobs {
        let inv = job.join().map_err(|_| anyhow::anyhow!("fixture generation failed"))?;
        let identity = inv.validator;
        let native_root = crypto::validate_inventory(&cfg, identity, false, &inv.native)?;
        let controller_root = crypto::validate_inventory(&cfg, identity, true, &inv.controller)?;
        cfg.validators.push(Validator { identity, native_root, controller_root });
        inventories.push(inv);
    }
    cfg.initial_anchor = hash("RLD-INITIAL-DESCRIPTOR", cfg.currency, &(&domain, &cfg));
    Ok(AdmissionWitness { currency, configuration: cfg, inventories })
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [mode, n, dir] if mode == "fixture" => {
            let w = fixture(n.parse()?)?;
            execute_admission(&w)?;
            let cfg = &w.configuration;
            let pins = format!("{} {} {}\n", w.currency.id(), cfg.domain, cfg.id());
            let dir = Path::new(dir);
            fs::create_dir(dir)?;
            File::create_new(dir.join("admission.cbor"))?
                .write_all(&encode(&NativeInput::Admission(Box::new(w))))?;
            File::create_new(dir.join("pins"))?.write_all(pins.as_bytes())?;
        }
        [mode, input, c, d, cfg, output] if mode == "export" || mode == "check" => {
            let ids = [Id::parse(c)?, Id::parse(d)?, Id::parse(cfg)?];
            let expected = stream(&read(input, INVENTORY_LIMIT)?, ids)?;
            if mode == "export" {
                File::create_new(output)?.write_all(&expected)?;
            } else {
                ensure!(read(output, expected.len())? == expected, "stream mismatch");
            }
            println!("{}", serde_json::json!({
                "mode": mode, "context": hex::encode(&expected[..32]),
                "count": expected.len() / 32 - 1, "stream_sha256": Id::digest(&expected),
                "ledger_authority": false
            }));
        }
        _ => bail!("fixture 1|4 DIR  or  export|check ADMISSION_CBOR CURRENCY DOMAIN CONFIG STREAM"),
    }
    Ok(())
}
