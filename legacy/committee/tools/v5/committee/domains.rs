// Public research seeds. A block uses +1 for identity, +2..+6 for native
// heights 1..5 and +8 for controller zero. +7 and +9 are diagnostic slots.
fn bases(base: u8) -> Vec<u8> {
    let mut voters = match base {
        1 if SOURCE_COUNT == 1 => vec![1],
        1 => vec![1, 80, 90, 100],
        21 => vec![21, 120, 130, 140],
        _ => unreachable!("fixed research domain"),
    };
    voters.sort_by_key(|b| key(*b + 1));
    voters
}

struct Domain {
    genesis: DomainGenesis,
    members: Vec<(u8, PublicInventory)>,
}

impl Domain {
    fn new(c: &Currency, base: u8, var: &str) -> Result<Self> {
        let domain = identity(base);
        let mut cfg = Configuration {
            currency: c.id(), domain: domain.id(), epoch: 0, first_sequence: 1, pool_epoch: 0,
            validators: vec![], initial_anchor: Id::ZERO, succession: c.succession,
            signature_profile: Id::digest(b"RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"),
            custody_profile: Id::digest(b"RLD-SOFTWARE-CUSTODY-UNQUALIFIED-1"),
            limits: Limits::default(),
            fee_policy: FeePolicy {
                service_owner: owner(51), archive_owner: owner(52), archive_custodians: owner(53),
                minimum_service: Amount(1), minimum_archive: Amount(1), minimum_work_author: Amount(1),
            },
        };
        let mut members = Vec::new();
        let roster = bases(base);
        let four = roster.len() == 4;
        for b in roster {
            let validator = key(b + 1);
            // Unused entries are unique public commitments only. Every key
            // that signs has a complete opening and a distinct public seed.
            let pool = |ctl: bool| -> Vec<Id> {
                (0..rld_protocol::KEY_COUNT).map(|i| match (ctl, i) {
                    (true, 0) => key(b + 8),
                    (false, 0..=4) => key(b + 2 + i as u8),
                    (false, 5) if four => key(b + 7),
                    (true, 1) if four => key(b + 9),
                    _ => Id::digest(&encode(&(validator, ctl, i))),
                }).collect()
            };
            let inv = PublicInventory { validator, native: pool(false), controller: pool(true) };
            let native_root = crypto::validate_inventory(&cfg, validator, false, &inv.native)?;
            let controller_root = crypto::validate_inventory(&cfg, validator, true, &inv.controller)?;
            cfg.validators.push(Validator { identity: validator, native_root, controller_root });
            members.push((b, inv));
        }
        let mut g = DomainGenesis {
            identity: domain, configuration: cfg, attestations: vec![],
            admission: InventoryAdmission { configuration: Id::ZERO, receipt: Blob::default() },
            identity_signature: Signature { key: Id::ZERO, bytes: Blob::default() },
        };
        g.configuration.initial_anchor = initial_anchor(c.id(), &g);
        let msg = tagged("RLD-DOMAIN-ADMISSION", c.id(), &(&g.identity, &g.configuration));
        g.identity_signature = sign(base, &msg)?;
        let q = g.configuration.quorum()?;
        ensure!(q == if four { 3 } else { 1 }, "unexpected committee threshold");
        for (b, _) in members.iter().take(q) {
            g.attestations.push(sign(*b + 1, &msg)?);
        }
        crypto::identity_attestations(&g.configuration, &g.attestations, &msg)?;
        let w = AdmissionWitness {
            currency: c.clone(), configuration: g.configuration.clone(),
            inventories: members.iter().map(|(_, inv)| inv.clone()).collect(),
        };
        let raw = encode(&NativeInput::Admission(Box::new(w)));
        let (cur, config, receipt) = replay::admit(&raw)?;
        ensure!(cur == *c && config == g.configuration, "inventory mismatch");
        g.admission = InventoryAdmission { configuration: config.id(), receipt };
        let path = env::var_os(var).context("set both inventory paths")?;
        if std::path::Path::new(&path).exists() {
            ensure!(fs::read(&path)? == raw, "refusing to overwrite an inventory");
        } else {
            File::create_new(&path)?.write_all(&raw)?;
        }
        Ok(Self { genesis: g, members })
    }

    fn leaves(&self, pool: bool, i: u32) -> Result<Vec<KeyLeaf>> {
        let cfg = &self.genesis.configuration;
        ensure!(i < rld_protocol::KEY_COUNT, "pool position");
        let mut leaves = vec![];
        for (_, inv) in &self.members {
            let validator = inv.validator;
            let keys = if pool { &inv.controller } else { &inv.native };
            let mut level: Vec<Id> = keys.iter().enumerate()
                .map(|(n, k)| crypto::key_leaf(cfg, validator, pool, n as u32, *k)).collect();
            let mut path = Vec::new();
            let mut pos = i as usize;
            while level.len() > 1 {
                path.push(level[pos ^ 1]);
                pos >>= 1;
                level = level.chunks_exact(2).map(|p| crypto::key_node(cfg.currency, p[0], p[1])).collect();
            }
            let leaf = KeyLeaf { validator, key: keys[i as usize], path };
            crypto::verify_leaf(cfg, &leaf, pool, i)?;
            leaves.push(leaf);
        }
        Ok(leaves)
    }

    fn qc(&self, ns: Id, seq: u64, statement: Id) -> Result<Quorum> {
        self.votes(ns, seq, (seq == 0).then_some(0), statement)
    }

    fn votes(&self, ns: Id, seq: u64, pool: Option<u32>, statement: Id) -> Result<Quorum> {
        let cfg = &self.genesis.configuration;
        let (slot, offset) = match (seq, pool) {
            (0, Some(p @ 0..=1)) => (p, 8 + p as u8),
            (1..=6, None) => (seq as u32 - 1, 1 + seq as u8),
            _ => bail!("no fixture signing key for position"),
        };
        let keys = self.leaves(pool.is_some(), slot)?;
        let mut votes = vec![];
        for (i, ((b, _), key)) in self.members.iter().zip(keys).enumerate() {
            // Rotate one unavailable voter. The remaining votes stay sorted.
            if self.members.len() == 4 && i == seq as usize % 4 { continue; }
            let mut vote = Vote {
                currency: cfg.currency, namespace: ns, configuration: cfg.id(), sequence: seq,
                view: 3, phase: 3, statement, validator: key.validator,
                signature: Signature { key: key.key, bytes: Blob::default() }, key,
            };
            vote.signature = sign(*b + offset, &crypto::vote_bytes(&vote))?;
            votes.push(vote);
        }
        let qc = Quorum { votes };
        ensure!(qc.votes.len() == cfg.quorum()?, "incorrect participation");
        crypto::verify_quorum(cfg, ns, pool, &qc, 3, statement)?;
        Ok(qc)
    }

    fn diagnostics(&self, c: &Currency) -> Result<usize> {
        let cfg = &self.genesis.configuration;
        let state = State::genesis(c, &self.genesis)?;
        ensure!(state.minted == Amount(0) && state.outputs.len() == 0, "funded genesis");
        if self.members.len() != 4 { return Ok(0); }
        let msg = tagged("RLD-DOMAIN-ADMISSION", c.id(), &(&self.genesis.identity, cfg));
        ensure!(crypto::identity_attestations(cfg, &self.genesis.attestations[..2], &msg).is_err(),
                "accepted two genesis signatures");
        let controller = hash("RLD-TRIAL-CONTROLLER-CHECK", c.id(), &cfg.id());
        let mut rejected = 1;
        for (ns, seq, pool) in [(cfg.domain, 6, None), (controller, 0, Some(1))] {
            let statement = hash("RLD-TRIAL-VOTE-CHECK", c.id(), &(cfg.id(), ns, seq));
            let qc = self.votes(ns, seq, pool, statement)?;
            for idx in 0..5 {
                let mut bad = qc.clone();
                match idx {
                    0 => bad.votes.truncate(2),
                    1 => bad.votes[2] = bad.votes[1].clone(),
                    2 => bad.votes[1].signature.bytes.0[2000] ^= 1,
                    3 => bad.votes[2].key.path[0].0[0] ^= 1,
                    _ => bad.votes[0].statement = Id::ZERO,
                }
                ensure!(crypto::verify_quorum(cfg, ns, pool, &bad, 3, statement).is_err(),
                        "invalid vote set accepted");
                rejected += 1;
            }
        }
        Ok(rejected)
    }
}

fn committee_trial() -> Result<()> {
    let c = currency()?;
    let src = Domain::new(&c, 1, "RLD_PUBLIC_INVENTORY")?;
    let dst = Domain::new(&c, 21, "RLD_DESTINATION_INVENTORY")?;
    let rejected = src.diagnostics(&c)? + dst.diagnostics(&c)?;
    let s = src.genesis.configuration.quorum()?;
    let d = dst.genesis.configuration.quorum()?;
    // Count mandatory signature bodies alone. A certificate additionally
    // repeats its tip quorum outside its transcript.
    let s3 = 1 + s + 3 + 3*s;
    let d1 = 1 + d + 1 + 2*(s3+s) + d;
    let s4 = s3 + (d1+d) + 1 + s;
    let s5 = s4 + 2*(s4+s) + 2*s;
    let d2 = d1 + (s4+s) + 2*s + d;
    let width = src.genesis.identity_signature.bytes.0.len();
    println!("{}", serde_json::json!({
        "currency": c.id(), "source": src.genesis.configuration.id(),
        "destination": dst.genesis.configuration.id(), "source_validators": src.members.len(),
        "destination_validators": dst.members.len(), "source_threshold": s, "destination_threshold": d,
        "negative_checks": rejected, "signature_body_bytes": width,
        "receipt_cap": rld_protocol::MAX_RECEIPT,
        "mandatory_signature_bytes": [s3*width, d1*width, s4*width, s5*width, d2*width],
        "s5_exceeds_cap_from_signatures_alone": s5*width > rld_protocol::MAX_RECEIPT,
        "settlement_replayed": false, "ledger_authority": false,
    }));
    Ok(())
}
