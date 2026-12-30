//! Verify raw inventories with a fixed-size untrusted permutation and a streaming frontier.
#![forbid(unsafe_code)]
//! Copy into crates/protocol/examples in a staged, pinned V5 research build.
use anyhow::{Result, bail, ensure};
use rld_protocol::{
    self as rld, KEY_COUNT,
    codec::{Id, decode, sorted_unique, tagged},
    crypto,
    model::*,
    proof::{NativeInput, admission_journal},
    replay::INVENTORY_LIMIT,
};
use std::{
    env,
    fs::File,
    io::{Read, Write},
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
fn inventory(input: &[u8], [currency, domain, config]: [Id; 3]) -> Result<(Id, Vec<Id>)> {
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
    c.validate()?;
    cfg.validate()?;
    cfg.fee_policy.validate_for(c)?;
    ensure!(w.inventories.len() == n && w.inventories.windows(2).all(|v| v[0].validator < v[1].validator), "inventory roster");
    let journal = admission_journal(cfg);
    ensure!(
        journal == tagged("RLD-PUBLIC-INVENTORY-ADMISSION", currency, &(domain, config)),
        "journal mismatch"
    );

    let mut ids = Vec::with_capacity(n * PER_VALIDATOR);
    for (v, inv) in cfg.validators.iter().zip(&w.inventories) {
        ensure!(v.identity == inv.validator, "roster order");
        ids.push(v.identity);
        for (pool, keys, expected) in [
            (false, &inv.native, v.native_root), (true, &inv.controller, v.controller_root),
        ] {
            ensure!(root(cfg, v.identity, pool, keys)? == expected, "pool root");
            ids.extend_from_slice(keys);
        }
    }
    Ok((Id::digest(&journal), ids))
}

fn root(c: &Configuration, v: Id, pool: bool, ids: &[Id]) -> Result<Id> {
    ensure!(KEY_COUNT == 65536 && ids.len() == KEY_COUNT as usize, "pool length");
    crypto::validate_public_key(v)?;
    let mut levels = [None; 17];
    for (i, id) in ids.iter().enumerate() {
        crypto::validate_public_key(*id)?;
        let mut h = crypto::key_leaf(c, v, pool, i as u32, *id);
        let height = i.trailing_ones() as usize;
        for left in &mut levels[..height] {
            h = crypto::key_node(c.currency, left.take().ok_or_else(|| anyhow::anyhow!("missing subtree"))?, h);
        }
        ensure!(levels[height].replace(h).is_none(), "unpaired subtree");
    }
    ensure!(levels[..16].iter().all(Option::is_none), "incomplete tree");
    levels[16].ok_or_else(|| anyhow::anyhow!("empty tree"))
}

fn width(n: usize) -> usize { (usize::BITS - (n - 1).leading_zeros()) as usize }

fn pack(ids: &[Id]) -> Result<Vec<u8>> {
    let mut order: Vec<_> = (0..ids.len()).collect();
    order.sort_unstable_by_key(|&i| ids[i]);
    ensure!(order.windows(2).all(|w| ids[w[0]] < ids[w[1]]), "repeated key");
    let bits = width(ids.len());
    let mut buf = Vec::with_capacity((ids.len() * bits).div_ceil(8));
    let (mut word, mut held) = (0u64, 0usize);
    for i in order {
        word |= (i as u64) << held;
        held += bits;
        while held >= 8 {
            buf.push(word as u8);
            word >>= 8;
            held -= 8;
        }
    }
    if held > 0 { buf.push(word as u8); }
    Ok(buf)
}

fn restore(ids: &[Id], buf: &[u8]) -> Result<Vec<Id>> {
    let n = ids.len();
    let bits = width(n);
    ensure!(buf.len() == (n * bits).div_ceil(8), "permutation length");
    let mut marked = vec![0u64; n.div_ceil(64)];
    let mut out = Vec::with_capacity(n);
    let (mut word, mut held, mut cursor) = (0u64, 0usize, 0usize);
    for _ in 0..n {
        while held < bits {
            word |= (buf[cursor] as u64) << held;
            held += 8;
            cursor += 1;
        }
        let i = word as usize & ((1 << bits) - 1);
        word >>= bits;
        held -= bits;
        ensure!(i < n, "index outside roster");
        let flag = 1u64 << (i % 64);
        ensure!(marked[i / 64] & flag == 0, "repeated position");
        marked[i / 64] |= flag;
        out.push(ids[i]);
    }
    ensure!(cursor == buf.len() && word == 0, "noncanonical padding");
    // Enforce uniqueness locally as well. An unavailable prover never relaxes admission.
    ensure!(out[0] != Id::ZERO && sorted_unique(&out), "repeated or unordered key");
    Ok(out)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [mode, input, c, d, cfg, hint, stream] = args.as_slice() else {
        bail!("pack|restore ADMISSION CURRENCY DOMAIN CONFIG POSITIONS STREAM")
    };
    let pins = [Id::parse(c)?, Id::parse(d)?, Id::parse(cfg)?];
    let (ctx, ids) = inventory(&read(input, INVENTORY_LIMIT)?, pins)?;
    let n = ids.len();
    let perm = match mode.as_str() {
        "pack" => pack(&ids)?,
        "restore" => read(hint, (n * width(n)).div_ceil(8))?,
        _ => bail!("unknown operation"),
    };
    let sorted = restore(&ids, &perm)?;
    let mut raw = Vec::with_capacity(32*(n+1));
    raw.extend_from_slice(&ctx.0);
    for id in sorted { raw.extend_from_slice(&id.0); }
    if mode == "pack" { File::create_new(hint)?.write_all(&perm)?; }
    File::create_new(stream)?.write_all(&raw)?;
    println!("{}", serde_json::json!({
        "count": n, "context": ctx, "stream_sha256": Id::digest(&raw),
        "positions_bytes": perm.len(), "roots_recomputed": 2 * (n / PER_VALIDATOR),
        "linear_unique": true, "ledger_authority": false
    }));
    Ok(())
}

#[test]
fn strict_permutation() {
    let mut ids: Vec<_> = (1..=5).rev().map(|i| Id([i; 32])).collect();
    let hint = pack(&ids).unwrap();
    let ordered = restore(&ids, &hint).unwrap();
    assert!(sorted_unique(&ordered));
    assert_eq!(hint.len(), 2);
    for p in [vec![0, 0], vec![7, 0], vec![hint[0], hint[1] | 128], vec![0], vec![0; 3]] {
        assert!(restore(&ids, &p).is_err());
    }
    ids.swap(0, 1);
    assert!(restore(&ids, &hint).is_err());
    ids[0] = ids[1];
    assert!(pack(&ids).is_err());
    assert!(restore(&ids, &hint).is_err());
}
