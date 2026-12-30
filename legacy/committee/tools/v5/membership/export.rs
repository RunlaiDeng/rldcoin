//! Export an epoch-zero authentication path only after full native admission.
//! The verifier must obtain the descriptor and selected root independently.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail, ensure};
use rld_protocol::{
    self as rld, KEY_COUNT,
    codec::{Id, decode, tagged},
    crypto, model::{KeyLeaf, ProofProfile},
    proof::{NativeInput, execute_admission},
    replay::INVENTORY_LIMIT,
};
use sha2::{Digest, Sha256};
use std::{env, fs::File, io::{Read, Write}, path::Path};

const DEPTH: usize = 16;
const _: () = assert!(KEY_COUNT == 1 << DEPTH);
const SOURCE: &str = "2582d89057bcce8a816878389bafc5ff9efb4267a99c110f48056cc5989ac82e";

fn profile() -> Result<ProofProfile> {
    let spec: serde_json::Value = serde_json::from_str(include_str!("../../../spec/EXECUTABLE_PROFILE.json"))?;
    ensure!(spec["source_digest"] == SOURCE && spec["succinct"] == false
            && spec["proof_profile"]["backend"] == "rld-v5-ml-dsa-65-segmented-replay-1",
            "wrong local research profile");
    Ok(serde_json::from_value(spec["proof_profile"].clone())?)
}

// Separate fixed-shape CBOR encoder, compared with the protocol implementation
// for every selected-pool leaf and node. Epoch is fixed to canonical integer 0.
fn id(h: &mut Sha256, key: Id) {
    h.update([0x58, 0x20]);
    h.update(key.0);
}

fn leaf(c: Id, domain: Id, validator: Id, pool: bool, slot: u16, key: Id) -> Id {
    let mut h = Sha256::new();
    h.update([0x88]);
    if pool {
        h.update(b"\x72RLD-CONTROLLER-KEY");
    } else {
        h.update(b"\x6eRLD-NATIVE-KEY");
    }
    h.update(b"\x72RLD-PAYMENT-CTRL-5");
    for x in [c, domain, validator] { id(&mut h, x); }
    h.update([0u8]);
    match slot {
        0..=23 => h.update([slot as u8]),
        24..=255 => h.update([0x18, slot as u8]),
        _ => {
            h.update([0x19]);
            h.update(slot.to_be_bytes());
        }
    }
    id(&mut h, key);
    Id(h.finalize().into())
}

fn node(c: Id, left: Id, right: Id) -> Id {
    let mut h = Sha256::new();
    h.update(b"\x85\x6cRLD-KEY-NODE\x72RLD-PAYMENT-CTRL-5");
    for x in [c, left, right] { id(&mut h, x); }
    Id(h.finalize().into())
}

fn export(raw: &[u8], [currency, domain, config]: [Id; 3], index: usize, pool: u32, slot: u32)
    -> Result<Vec<u8>>
{
    ensure!(pool <= 1 && slot < KEY_COUNT, "pool or slot out of range");
    let NativeInput::Admission(w) = decode(raw, INVENTORY_LIMIT)? else { bail!("expected admission") };
    let c = &w.currency;
    let cfg = &w.configuration;
    ensure!(rld::PROTOCOL == "RLD-PAYMENT-CTRL-5" && c.encoding == "RLD-CBOR-5"
        && c.network == "research" && c.proof == profile()? && c.full_replay()
        && c.id() == currency && cfg.currency == currency && cfg.domain == domain
        && cfg.id() == config && ![currency, domain, config].contains(&Id::ZERO)
        && cfg.epoch == 0 && cfg.pool_epoch == 0 && matches!(cfg.validators.len(), 1 | 4),
        "untrusted descriptor, epoch or profile");
    let v = cfg.validators.get(index).context("validator index")?;
    let journal = execute_admission(&w)?;
    ensure!(journal == tagged("RLD-PUBLIC-INVENTORY-ADMISSION", currency, &(domain, config))
        && cfg.validators.iter().zip(&w.inventories).all(|(v,i)| v.identity == i.validator),
        "journal or roster mismatch");
    let inv = w.inventories.get(index).context("missing validator")?;
    let ctl = pool == 1;
    let (keys, root) = if ctl {
        (&inv.controller, v.controller_root)
    } else {
        (&inv.native, v.native_root)
    };
    ensure!(keys.len() == KEY_COUNT as usize && root != Id::ZERO, "incomplete pool");
    let mut layer = Vec::with_capacity(keys.len());
    for (i, &key) in keys.iter().enumerate() {
        let digest = leaf(currency, domain, v.identity, ctl, i as u16, key);
        ensure!(digest == crypto::key_leaf(cfg, v.identity, ctl, i as u32, key), "leaf encoding");
        layer.push(digest);
    }
    let mut pos = slot as usize;
    let mut path = Vec::with_capacity(DEPTH);
    for _ in 0..DEPTH {
        path.push(layer[pos ^ 1]);
        let half = layer.len() / 2;
        for k in 0..half {
            let (a, b) = (layer[2*k], layer[2*k+1]);
            let digest = node(currency, a, b);
            ensure!(digest == crypto::key_node(currency, a, b), "node encoding");
            layer[k] = digest;
        }
        pos >>= 1;
        layer.truncate(half);
    }
    ensure!(layer.as_slice() == [root] && pos == 0, "selected root mismatch");
    let leaf = KeyLeaf { validator: v.identity, key: keys[slot as usize], path };
    crypto::verify_leaf(cfg, &leaf, ctl, slot)?;
    let mut output = Vec::with_capacity(712);
    for key in [currency, domain, config, v.identity] { output.extend_from_slice(&key.0); }
    output.extend_from_slice(&pool.to_be_bytes());
    output.extend_from_slice(&slot.to_be_bytes());
    for key in [leaf.key, root].into_iter().chain(leaf.path) { output.extend_from_slice(&key.0); }
    ensure!(output.len() == 712, "path size");
    Ok(output)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [witness, c, d, cfg, index, pool, slot, out] = args.as_slice() else {
        bail!("inventory_path WITNESS CURRENCY DOMAIN CONFIG VALIDATOR_INDEX POOL_INDEX SLOT OUT")
    };
    let pins = [Id::parse(c)?, Id::parse(d)?, Id::parse(cfg)?];
    ensure!(Path::new(witness).symlink_metadata()?.is_file(), "expected regular input");
    let file = File::open(witness)?;
    let info = file.metadata()?;
    ensure!(info.is_file() && info.len() <= INVENTORY_LIMIT as u64, "input size");
    let mut raw = Vec::new();
    file.take(INVENTORY_LIMIT as u64 + 1).read_to_end(&mut raw)?;
    ensure!(raw.len() as u64 == info.len(), "input size changed");
    let bytes = export(&raw, pins, index.parse()?, pool.parse()?, slot.parse()?)?;
    File::create_new(out)?.write_all(&bytes)?;
    Ok(())
}
