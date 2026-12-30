// Four separate offline invocations. Inputs are canonical signed records, never
// a serialized State. Each invocation derives its own immutable fixture terms.
struct LegTerms {
    grant: Id,
    original: Id,
    cover: Cover,
    work_nonce: Id,
    family: Family,
    coupon: Coupon,
    controller: Id,
}

impl LegTerms {
    fn new(c: &Currency, s: &State, d: &State, nonce: u64) -> Result<Self> {
        let currency = c.id();
        let source = s.domain;
        let destination = d.domain;
        ensure!(source == c.bootstrap && source != destination && c.network == "research",
                "expected two research domains");
        let grant = s.grants.iter().find(|g| g.root == 0).context("initial grant")?;
        let mut cover = s.covers.get(grant.cover)?.context("genesis cover")?;
        let source_family = cover.families.iter().find(|f| f.family == source)
            .context("source family")?.clone();
        let cfg = &d.configuration;
        cover.families.push(FamilyRule {
            family: destination, anchor: cfg.initial_anchor, succession: vec![cfg.succession],
            signatures: vec![cfg.signature_profile], custody: cfg.custody_profile,
        });
        cover.families.sort_by_key(|f| f.family);
        let mut work_nonce = Id::ZERO;
        work_nonce.0[24..].copy_from_slice(&nonce.to_be_bytes());
        let nonce = Id([64; 32]);
        let issuer = owner(ISSUER);
        let id = hash("RLD-COUPON-FAMILY-ID", currency, &(source, destination, nonce, &issuer));
        let service = |n| hash("RLD-SERVICE-ID", currency, &(source, Id([n; 32]), owner(PAYER)));
        let policy = &s.configuration.fee_policy;
        let coupon = Coupon {
            family: id, index: 0, source, destination, recipient: owner(55), kind: 0,
            max_amount: PRINCIPAL, max_slots: 0, roots: vec![], covers: vec![cover.id(currency)],
            use_policy: owner(PAYER), source_family,
            fees: FeeSchedule {
                minimum_service: policy.minimum_service, minimum_archive: policy.minimum_archive,
                minimum_work_author: policy.minimum_work_author, cancel_max: Amount(1),
                recovery_max: Amount(1),
            },
            cancel_policy: owner(57), recovery_policy: owner(58), close_policy: owner(59),
            proof: c.proof.clone(), limits: c.limits.clone(), source_fee_policy: policy.clone(),
            source_sponsor: service(65), destination_fee_policy: cfg.fee_policy.clone(),
        };
        let leaf = merkle::Entry {
            key: hash("RLD-COUPON-INDEX", currency, &coupon.index), value: coupon.digest(currency),
        };
        let family = Family {
            source, destination, id, nonce, issuer, count: 1, units: 1,
            leaf_root: merkle::root(currency, &format!("{id}/coupons"), &[leaf])?,
            source_funding: service(65), funding: service(66),
        };
        let controller = hash("RLD-CONTROLLER-ID", currency, &(source, owner(PAYER), Id([69; 32])));
        Ok(Self { grant: grant.id, original: grant.cover, cover, work_nonce, family, coupon, controller })
    }

    fn funding(&self, c: &Currency, src: &Domain, s3: &Certified) -> Result<Transcript> {
        let t = signed_leg(c, src, s3, 3)?;
        let first = super::operation(&t.steps[0])?;
        let Command::Mint(w) = &first.command else { bail!("missing S1 Mint") };
        ensure!(first.nonce == Id([61; 32]) && w.nonce == self.work_nonce && w.grant == self.grant
            && w.slot == 0 && w.payout == owner(PAYER) && w.cover == self.original
            && w.mint_time == c.issuance_start, "unexpected issuance");
        let mut previous = first.id();
        let mut remaining = c.reward;
        for (step, nonce, id, home) in [
            (&t.steps[1], 65, self.family.source_funding, self.family.source),
            (&t.steps[2], 66, self.family.funding, self.family.destination),
        ] {
            let op = super::operation(step)?;
            let Command::FundService { inputs, change, service } = &op.command
                else { bail!("missing service funding") };
            let input = hash("RLD-OUTPUT-ID", c.id(), &(previous, 0u32));
            remaining = remaining.try_sub(SPONSORSHIP)?;
            ensure!(op.nonce == Id([nonce; 32]) && inputs.as_slice() == [input]
                && change.as_slice() == [allocation(owner(PAYER), self.original, remaining)]
                && service.id == id && service.family == self.family.id && service.beneficiary == home
                && service.owner == owner(PAYER) && service.renewal_payer == owner(PAYER)
                && service.custodians == owner(52) && service.horizon == 50
                && service.fee_policy == src.genesis.configuration.fee_policy.id(c.id())
                && service.capacity == 1 && service.reserved == 1
                && service.balance == vec![Component { cover: self.original, amount: SPONSORSHIP }],
                "incorrect service funding or change");
            previous = op.id();
        }
        Verifier { currency: c }.native(s3)?;
        Ok(t)
    }

    fn reservation(&self, c: &Currency, dst: &Domain, e: &CouponEvidence)
        -> Result<(Transcript, Certified)>
    {
        let t = signed_leg(c, dst, &e.certified, 1)?;
        let op = super::operation(&t.steps[0])?;
        let Command::CreateFamily(f) = &op.command else { bail!("missing D1 reservation") };
        ensure!(op.nonce == Id([67; 32]) && e.family == self.family && e.coupon == self.coupon
            && f.family == e.family && f.coupons.as_slice() == std::slice::from_ref(&e.coupon)
            && f.covers.as_slice() == std::slice::from_ref(&self.cover)
            && f.source_funding.source == f.funding.source, "wrong D1 terms or funding prefix");
        Verifier { currency: c }.coupon(e)?;
        let s3 = f.source_funding.source.clone();
        Ok((t, s3))
    }

    fn release(&self, c: &Currency, src: &Domain, s3: &Certified, e: &CouponEvidence,
               s5: &Certified) -> Result<Release> {
        let t = signed_leg(c, src, s5, 5)?;
        super::prefix(s3, &t, 3)?;
        let op = super::operation(&t.steps[3])?;
        let Command::PreparePayment { ticket, coupon, .. } = &op.command
            else { bail!("missing S4 preparation") };
        let expanded = self.cover.id(c.id());
        let policy = &self.coupon.destination_fee_policy;
        let previous = super::operation(&t.steps[2])?.id();
        let input = hash("RLD-OUTPUT-ID", c.id(), &(previous, 0u32));
        let credit = PRINCIPAL.try_add(DESTINATION_FEE)?;
        let change = c.reward.try_sub(SPONSORSHIP)?.try_sub(SPONSORSHIP)?
            .try_sub(credit)?.try_sub(Amount(3))?;
        ensure!(op.nonce == Id([70; 32]) && coupon == e && ticket.id == self.controller
            && ticket.creator == owner(PAYER) && ticket.nonce == Id([69; 32])
            && ticket.coupon == self.coupon.id(c.id())
            && ticket.inputs == vec![input] && ticket.change == vec![allocation(owner(PAYER), self.original, change)]
            && ticket.lifts == vec![Lift { from: self.original, to: expanded, amount: credit }]
            && ticket.cancel_fee == Amount(1) && ticket.recovery_fee == Amount(1)
            && ticket.cancel_fee_payout == owner(51) && ticket.recovery_fee_payout == owner(51)
            && ticket.recipient == allocation(owner(55), expanded, PRINCIPAL)
            && ticket.destination_fee == allocation(policy.service_owner.clone(), expanded, DESTINATION_FEE)
            && super::operation(&t.steps[4])?.nonce == Id([72; 32]), "unexpected S4 or S5 terms");
        let [service, author, archive] = ticket.fees.as_slice() else { bail!("expected three fees") };
        let work = author.mint.as_ref().context("missing work-author fee")?;
        let reserve = archive.reserve.as_ref().context("missing archive sponsorship")?;
        ensure!(service.kind == 0 && service.payout == allocation(owner(51), self.original, Amount(1))
            && author.kind == 1 && author.payout == allocation(owner(PAYER), self.original, Amount(1))
            && work.record.event == super::operation(&t.steps[0])?.id()
            && archive.kind == 2 && archive.payout == allocation(owner(52), self.original, Amount(1))
            && reserve.id == hash("RLD-TRIAL-ARCHIVE", c.id(), &previous)
            && reserve.capacity == 1 && reserve.renewal_payer == owner(PAYER) && reserve.horizon == 100,
            "unexpected source fees");
        // Replays S5, checks the controller release and reconstructs the exact
        // signed observation from its transport suffix before allowing D2.
        let r = replay::package_import(c, s5)?;
        super::prefix(&r.creation.source, &t, 4)?;
        ensure!(&r.creation.controller.ticket == ticket && r.creation.controller.coupon == e.coupon
            && r.terminal.ticket_or_return == ticket.digest(c.id()), "release differs from reservation");
        Ok(r)
    }
}

// Tips are learned from signed messages. Local genesis, full configuration,
// sequence, transaction terms and each prior message are independently pinned.
fn signed_leg(c: &Currency, domain: &Domain, p: &Certified, length: usize) -> Result<Transcript> {
    let cfg = &domain.genesis.configuration;
    let t = super::history(p, c.id(), cfg.domain, cfg.id(), genesis_id(c.id(), &domain.genesis),
                           p.header.id(), length)?;
    ensure!(t.genesis == domain.genesis, "foreign genesis");
    Ok(t)
}

fn resume_leg<'a>(c: &'a Currency, domain: &'a Domain, t: Transcript) -> Result<History<'a>> {
    let state = super::replay_state(c, &t)?;
    Ok(History { currency: c, domain, state, steps: t.steps })
}

fn leg(args: &[String]) -> Result<()> {
    let [command, mode, nonce, out, inputs @ ..] = args else {
        bail!("legs MODE PUBLIC_S1_NONCE NEW_FILE [INPUTS...]")
    };
    ensure!(command == "legs" && matches!((mode.as_str(), inputs.len()),
        ("s3", 0) | ("d1", 1) | ("s5" | "d2", 2)), "unexpected leg or input count");
    ensure!(!std::path::Path::new(out).try_exists()?, "fresh output file required");
    let nonce: u64 = nonce.parse()?;
    let c = currency()?;
    let src = Domain::new(&c, 1, "RLD_PUBLIC_INVENTORY")?;
    let dst = Domain::new(&c, 21, "RLD_DESTINATION_INVENTORY")?;
    let mut s = History::new(&c, &src)?;
    let mut d = History::new(&c, &dst)?;
    let terms = LegTerms::new(&c, &s.state, &d.state, nonce)?;
    let limit = rld_protocol::MAX_CAPSULE;
    let certified = |path: &str| -> Result<Certified> {
        rld_protocol::codec::decode(&super::read(path, limit)?, limit)
    };
    let evidence = |path: &str| -> Result<CouponEvidence> {
        rld_protocol::codec::decode(&super::read(path, limit)?, limit)
    };
    let bytes = match (mode.as_str(), inputs) {
        ("s3", []) => {
            let initial = mint(&c, &src, nonce)?;
            let mint_id = initial.id();
            s.push(initial)?;
            let (first, _) = s.sponsor(mint_id, terms.original, terms.family.id,
                                       &src.genesis.configuration, 65)?;
            s.sponsor(first, terms.original, terms.family.id, &dst.genesis.configuration, 66)?;
            let packet = s.certified()?;
            terms.funding(&c, &src, &packet)?;
            encode(&packet)
        }
        ("d1", [source]) => {
            let s3 = certified(source)?;
            let s = resume_leg(&c, &src, terms.funding(&c, &src, &s3)?)?;
            let e = reserve(&s, &mut d, terms.family.clone(), &terms.cover)?;
            let (_, bound) = terms.reservation(&c, &dst, &e)?;
            ensure!(bound == s3, "reservation did not retain received S3");
            encode(&e)
        }
        ("s5", [source, reservation]) => {
            let s3 = certified(source)?;
            let e = evidence(reservation)?;
            let (_, bound) = terms.reservation(&c, &dst, &e)?;
            ensure!(bound == s3, "D1 funds a different source branch");
            let mut s = resume_leg(&c, &src, terms.funding(&c, &src, &s3)?)?;
            let event = super::operation(&s.steps[0])?.id();
            let author = s.state.mints.get(event)?.context("S1 record missing")?;
            let previous = super::operation(&s.steps[2])?.id();
            let (ticket, material) = prepare(&mut s, previous, terms.original, &terms.cover,
                                              author, e.clone())?;
            let packet = export(&mut s, &ticket, material, terms.cover.clone())?;
            terms.release(&c, &src, &s3, &e, &packet)?;
            encode(&packet)
        }
        ("d2", [reservation, source]) => {
            let e = evidence(reservation)?;
            let s5 = certified(source)?;
            let (d1, s3) = terms.reservation(&c, &dst, &e)?;
            terms.funding(&c, &src, &s3)?;
            let release = terms.release(&c, &src, &s3, &e, &s5)?;
            let ticket_digest = release.creation.controller.ticket.digest(c.id());
            let mut d = resume_leg(&c, &dst, d1)?;
            d.submit(Command::Import(release), 73, None, vec![])?;
            let d2 = d.certified()?;
            let pins = Policy {
                currency: c.id(), destination: terms.family.destination,
                source_configuration: src.genesis.configuration.id(),
                destination_configuration: dst.genesis.configuration.id(),
                source_genesis: genesis_id(c.id(), &src.genesis),
                destination_genesis: genesis_id(c.id(), &dst.genesis),
                s5: s5.header.id(), d1: e.certified.header.id(), d2: d2.header.id(),
                controller: terms.controller, ticket_digest, recipient_atoms: PRINCIPAL,
                destination_fee_atoms: DESTINATION_FEE,
            };
            super::check(&pins, &c, &s5, &d2)?;
            encode(&d2)
        }
        _ => bail!("invalid leg"),
    };
    ensure!(bytes.len() <= limit, "oversized leg");
    let mut file = File::create_new(out)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(())
}
