fn save(dir: &std::path::Path, name: &str, bytes: &[u8]) -> Result<()> {
    File::create_new(dir.join(name))?.write_all(bytes)?;
    Ok(())
}

// Only accepts one supplied public test witness. The normal state machine
// enforces the original work profile, reward and dual-domain policy.
pub(super) fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "legs") {
        return leg(&args);
    }
    if args == ["inventories"] {
        let c = currency()?;
        Domain::new(&c, 1, "RLD_PUBLIC_INVENTORY")?;
        Domain::new(&c, 21, "RLD_DESTINATION_INVENTORY")?;
        return Ok(());
    }
    if args == ["sample"] {
        return sample();
    }
    let [mode, input, out] = args.as_slice() else {
        bail!("sample | replay PUBLIC_S1_NONCE NEW_DIRECTORY")
    };
    let dir = std::path::Path::new(out);
    ensure!(mode == "replay" && !dir.exists(), "fresh research output directory required");
    let nonce: u64 = input.parse()?;
    let c = currency()?;
    let src = Domain::new(&c, 1, "RLD_PUBLIC_INVENTORY")?;
    let dst = Domain::new(&c, 21, "RLD_DESTINATION_INVENTORY")?;
    let op = mint(&c, &src, nonce)?;
    let (policy, s5, d2) = settle(&c, &src, &dst, op)?;
    let mut wrong = serde_json::from_slice::<Policy>(&serde_json::to_vec(&policy)?)?;
    wrong.d1 = policy.d2;
    ensure!(super::check(&wrong, &c, &s5, &d2).is_err(), "accepted mismatched reservation");
    ensure!(super::check(&policy, &c, &d2, &s5).is_err(), "accepted reversed domains");
    fs::create_dir(dir)?;
    save(dir, "policy.json", &serde_json::to_vec_pretty(&policy)?)?;
    save(dir, "currency.cbor", &encode(&c))?;
    save(dir, "s5.cbor", &encode(&s5))?;
    save(dir, "d2.cbor", &encode(&d2))?;
    println!("{}", serde_json::json!({
        "source": s5.header.id(), "destination": d2.header.id(), "research_only": true,
        "settlement_replayed": true, "ledger_authority": false, "succinct": false,
    }));
    Ok(())
}
