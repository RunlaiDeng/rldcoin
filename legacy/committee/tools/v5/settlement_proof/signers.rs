// Fixed one-validator profile only. Extract every native vote and the release
// vote after full replay. The fixture mode computes public paths before a vote,
// with no assertion that any payment has happened.
use rld_protocol::model::{Configuration, KeyLeaf, Quorum};
use std::io::Write;

fn append(buf: &mut Vec<u8>, cfg: &Configuration, ctl: bool, i: u32, leaf: &KeyLeaf) -> Result<()> {
    let [v] = cfg.validators.as_slice() else { bail!("single research validator required") };
    ensure!(leaf.validator == v.identity && leaf.path.len() == 16, "unexpected validator or path");
    crypto::verify_leaf(cfg, leaf, ctl, i)?;
    let root = if ctl { v.controller_root } else { v.native_root };
    for id in [cfg.currency, cfg.domain, cfg.id(), v.identity] { buf.extend(id.0); }
    buf.extend(u32::from(ctl).to_be_bytes());
    buf.extend(i.to_be_bytes());
    buf.extend(leaf.key.0);
    buf.extend(root.0);
    for id in &leaf.path { buf.extend(id.0); }
    Ok(())
}

fn voted(buf: &mut Vec<u8>, cfg: &Configuration, ctl: bool, i: u32, qc: &Quorum) -> Result<()> {
    let [v] = qc.votes.as_slice() else { bail!("unexpected quorum size") };
    let seq = if ctl { 0 } else { u64::from(i) + 1 };
    ensure!(v.sequence == seq && v.signature.key == v.key.key && v.validator == v.key.validator
        && v.currency == cfg.currency && v.configuration == cfg.id(), "wrong signing position");
    append(buf, cfg, ctl, i, &v.key)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let mut buf = vec![];
    let out = match args.as_slice() {
        [mode, out] if mode == "fixture-paths" => {
            trial::fixture_paths(&mut buf)?;
            out
        }
        [pins, currency, source, destination, out] => {
            let p: Policy = serde_json::from_slice(&read(pins, 16384)?)?;
            let c: Currency = decode(&read(currency, 65536)?, 65536)?;
            let s: Certified = decode(&read(source, MAX_CAPSULE)?, MAX_CAPSULE)?;
            let d: Certified = decode(&read(destination, MAX_CAPSULE)?, MAX_CAPSULE)?;
            // Independently recheck signatures, work, prefix history and balances.
            let verified = check(&p, &c, &s, &d)?;
            for (packet, length) in [(&s, 5), (&d, 2)] {
                let cfg = &packet.configuration;
                let t: Transcript = decode(&packet.receipt.0, MAX_RECEIPT)?;
                ensure!(t.steps.len() == length, "length");
                for (index, step) in t.steps.iter().enumerate() {
                    voted(&mut buf, cfg, false, index as u32, &step.qc)?;
                }
                if length == 5 {
                    let Command::ObserveExport(r) = &operation(&t.steps[4])?.command
                        else { bail!("expected signed export") };
                    crypto::verify_quorum(cfg, p.controller, Some(0), &r.qc, 3, r.terminal.id())?;
                    voted(&mut buf, cfg, true, 0, &r.qc)?;
                }
            }
            println!("{}", verified);
            out
        }
        _ => bail!("settlement_signers fixture-paths OUT | POLICY CURRENCY S5 D2 OUT"),
    };
    ensure!(buf.len() == 8*712, "unexpected signer count");
    File::create_new(out)?.write_all(&buf)?;
    Ok(())
}
