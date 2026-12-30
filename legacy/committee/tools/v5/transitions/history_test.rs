// Extend the existing long-run fixture. All 33 authorizations and commits are
// signed. Only the opening state is synthetic, so full genesis must reject it.
fn check_flow_history(currency: &Currency, initial: &State, receipts: &[Blob]) -> Result<()> {
    use rld_protocol::{MAX_RECEIPT, codec::decode, proof::Verifier, replay::Transcript};
    use std::{fs, time::{SystemTime, UNIX_EPOCH}};
    let dir = std::env::temp_dir().join(format!(
        "v5-flow-test-{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::create_dir(&dir)?;
    let (receipt, prior) = receipts.split_last().context("missing fixture")?;
    let path = |blob: &Blob| dir.join(format!("{}.cbor", Id::digest(&blob.0)));
    for segment in prior {
        fs::write(path(segment), &segment.0)?;
    }
    let latest: Transcript = decode(&receipt.0, MAX_RECEIPT)?;
    let step = latest.steps.last().context("fixture tip")?;
    let p = Certified {
        configuration: initial.configuration.clone(), header: step.header.clone(),
        qc: step.qc.clone(), receipt: receipt.clone(),
    };
    let pins = [currency.id(), initial.domain, p.configuration.id(), p.header.id()];
    let raw = encode(&p);
    let (parsed, last) = v5_history::parse(&raw, currency, pins)?;
    assert_eq!(parsed, p);
    assert!(Verifier { currency }.native(&p).is_err(), "synthetic genesis must never qualify");

    let replay = |segment| v5_history::replay_suffix(
        currency, initial.clone(), Id([1; 32]), segment, &dir, 16,
    );
    let trace = replay(last)?;
    let rows = trace.strip_prefix(b"RLD-V5-FLOW-1").context("trace type")?;
    assert_eq!(rows.len(), 564 * 16);
    for (i, row) in rows.chunks_exact(564).enumerate() {
        let height = 18 + i as u32;
        assert_eq!(u32::from_be_bytes(row[352..356].try_into()?), height);
        assert_eq!(u128::from_be_bytes(row[420..436].try_into()?), 100 - 3 * u128::from(height));
    }
    for i in 0..4 {
        let mut wrong = pins;
        wrong[i].0[0] ^= 1;
        assert!(v5_history::parse(&raw, currency, wrong).is_err());
    }
    assert!(v5_history::parse(&raw[..raw.len()-1], currency, pins).is_err());
    let mut extra = raw;
    extra.push(0);
    assert!(v5_history::parse(&extra, currency, pins).is_err());
    let mut broken = latest.clone();
    broken.steps[0].qc.votes[0].signature.bytes.0[0] ^= 1;
    let mut changed = p;
    changed.receipt = Blob(encode(&broken));
    assert!(v5_history::parse(&encode(&changed), currency, pins).is_err());
    changed.qc = broken.steps[0].qc.clone();
    let (_, mismatched) = v5_history::parse(&encode(&changed), currency, pins)?;
    assert!(replay(mismatched).is_err());
    fs::write(path(&prior[0]), &prior[1].0)?;
    assert!(replay(latest.clone()).is_err());
    fs::remove_file(path(&prior[0]))?;
    assert!(replay(latest).is_err());
    fs::remove_dir_all(dir)?;
    if let Some(out) = std::env::var_os("RLD_V5_HISTORY_OUT") {
        use std::io::Write;
        std::fs::File::create_new(out)?.write_all(&trace)?;
    }
    Ok(())
}
