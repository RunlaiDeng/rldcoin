// Offline research fixture. Every checkpoint is produced by execute_batch from
// a verified genesis. Only the signed operations below can change a balance.
use rld_protocol::merkle;

const PAYER: u8 = 50;
const ISSUER: u8 = 56;
const PRINCIPAL: Amount = Amount(86);
const DESTINATION_FEE: Amount = Amount(1);
const SPONSORSHIP: Amount = Amount(5);

struct History<'a> {
    currency: &'a Currency,
    domain: &'a Domain,
    state: State,
    steps: Vec<NativeStep>,
}

impl<'a> History<'a> {
    fn new(currency: &'a Currency, domain: &'a Domain) -> Result<Self> {
        let state = State::genesis(currency, &domain.genesis)?;
        Ok(Self { currency, domain, state, steps: vec![] })
    }

    fn push(&mut self, op: Operation) -> Result<()> {
        let parent = self.steps.last().map(|s| s.header.id())
            .unwrap_or_else(|| genesis_id(self.state.currency, &self.domain.genesis));
        let batch = Batch { operations: vec![op] };
        let (state, header) = self.state.execute_batch(self.currency, parent, &batch)?;
        let qc = self.domain.qc(header.domain, header.sequence, header.id())?;
        self.steps.push(NativeStep { batch, header, qc });
        self.state = state;
        Ok(())
    }

    fn submit(&mut self, command: Command, nonce: u8, signer: Option<u8>, covers: Vec<Cover>)
        -> Result<Id>
    {
        let mut op = Operation {
            currency: self.state.currency, home: self.state.domain, nonce: Id([nonce; 32]),
            command, covers, authorizations: vec![],
        };
        if let Some(seed) = signer {
            let signature = sign(seed, &op.signing_bytes())?;
            op.authorizations.push(Authorization { owner: owner(seed), signatures: vec![signature] });
        }
        let id = op.id();
        self.push(op)?;
        Ok(id)
    }

    fn certified(&self) -> Result<Certified> {
        let last = self.steps.last().context("missing checkpoint")?;
        Ok(Certified {
            header: last.header.clone(), qc: last.qc.clone(),
            configuration: self.state.configuration.clone(),
            receipt: replay::transcript(&self.domain.genesis, self.steps.clone(), None)?,
        })
    }

    // The Mint and both service operations have a single spendable output.
    fn change(&self, event: Id, cover: Id, spend: Amount) -> Result<(Id, Allocation)> {
        let id = hash("RLD-OUTPUT-ID", self.state.currency, &(event, 0u32));
        let out = self.state.outputs.get(id)?.context("missing funding output")?;
        let [component] = out.components.as_slice() else { anyhow::bail!("expected one component") };
        ensure!(out.home == self.state.domain && out.owner == owner(PAYER)
                && component.cover == cover, "unexpected funding origin");
        let remaining = component.amount.try_sub(spend)?;
        Ok((id, allocation(out.owner, cover, remaining)))
    }

    fn sponsor(&mut self, previous: Id, cover: Id, family: Id, beneficiary: &Configuration,
               nonce: u8) -> Result<(Id, Id)> {
        let (input, change) = self.change(previous, cover, SPONSORSHIP)?;
        let currency = self.state.currency;
        let id = hash("RLD-SERVICE-ID", currency, &(self.state.domain, Id([nonce; 32]), owner(PAYER)));
        let service = Service {
            id, owner: owner(PAYER), beneficiary: beneficiary.domain, family,
            balance: vec![Component { cover, amount: SPONSORSHIP }],
            capacity: 1, reserved: 1, renewal_payer: owner(PAYER), custodians: owner(52),
            horizon: 50, fee_policy: beneficiary.fee_policy.id(currency),
        };
        let event = self.submit(Command::FundService {
            inputs: vec![input], change: vec![change], service,
        }, nonce, Some(PAYER), vec![])?;
        Ok((event, id))
    }
}

fn allocation(owner: Owner, cover: Id, amount: Amount) -> Allocation {
    Allocation { owner, components: vec![Component { cover, amount }] }
}

// D1 authenticates two distinct service records against exactly the same S3.
fn reserve(s: &History<'_>, d: &mut History<'_>, family: Family, cover: &Cover)
    -> Result<CouponEvidence>
{
    let currency = s.state.currency;
    let s3 = s.certified()?;
    let funding = |id| -> Result<Funding> {
        Ok(Funding {
            source: s3.clone(),
            service: s.state.services.get(id)?.context("missing sponsorship")?,
            inclusion: s.state.witness("services", id)?,
        })
    };
    let policy = &s.state.configuration.fee_policy;
    let coupon = Coupon {
        family: family.id, index: 0, source: family.source, destination: family.destination,
        recipient: owner(55), kind: 0, max_amount: PRINCIPAL, max_slots: 0, roots: vec![],
        covers: vec![cover.id(currency)], use_policy: owner(PAYER),
        source_family: cover.families.iter().find(|f| f.family == family.source)
            .context("missing source cover rule")?.clone(),
        fees: FeeSchedule {
            minimum_service: policy.minimum_service, minimum_archive: policy.minimum_archive,
            minimum_work_author: policy.minimum_work_author, cancel_max: Amount(1), recovery_max: Amount(1),
        },
        cancel_policy: owner(57), recovery_policy: owner(58), close_policy: owner(59),
        proof: s.currency.proof.clone(), limits: s.currency.limits.clone(),
        source_fee_policy: policy.clone(), source_sponsor: family.source_funding,
        destination_fee_policy: d.state.configuration.fee_policy.clone(),
    };
    let key = hash("RLD-COUPON-INDEX", currency, &coupon.index);
    let mut leaves = merkle::Map::new(currency, &format!("{}/coupons", family.id));
    leaves.insert(merkle::Entry { key, value: coupon.digest(currency) })?;
    let family = Family { leaf_root: leaves.root(), ..family };
    let command = Command::CreateFamily(FamilyFunding {
        family: family.clone(), coupons: vec![coupon.clone()], covers: vec![cover.clone()],
        source_funding: funding(family.source_funding)?, funding: funding(family.funding)?,
    });
    d.submit(command, 67, Some(ISSUER), vec![])?;
    Ok(CouponEvidence {
        reservation: d.state.witness("families", family.id)?, leaf: leaves.prove_key(key)?,
        certified: d.certified()?, family, coupon,
    })
}

// S4 lifts exactly the destination credit into the expanded cover. All
// remaining value stays on the source under the original genesis cover.
fn prepare(s: &mut History<'_>, previous: Id, original: Id, cover: &Cover,
           author: MintRecord, evidence: CouponEvidence) -> Result<(Ticket, Blob)> {
    let currency = s.state.currency;
    let coupon = &evidence.coupon;
    let policy = &coupon.source_fee_policy;
    let archive = allocation(policy.archive_owner.clone(), original, policy.minimum_archive);
    let reserve = Service {
        id: hash("RLD-TRIAL-ARCHIVE", currency, &previous), owner: archive.owner.clone(),
        beneficiary: s.state.domain, family: Id::ZERO, balance: archive.components.clone(),
        capacity: 1, reserved: 1, horizon: 100, renewal_payer: owner(PAYER),
        custodians: policy.archive_custodians.clone(), fee_policy: policy.id(currency),
    };
    let fees = vec![
        Fee {
            kind: 0, payout: allocation(policy.service_owner.clone(), original, policy.minimum_service),
            mint: None, reserve: None,
        },
        Fee {
            kind: 1, payout: allocation(author.owner.clone(), original, policy.minimum_work_author),
            mint: Some(MintEvidence { record: author, certified: None, inclusion: None }), reserve: None,
        },
        Fee { kind: 2, payout: archive, mint: None, reserve: Some(reserve) },
    ];
    let lifted = PRINCIPAL.try_add(DESTINATION_FEE)?;
    let spend = lifted.try_add(policy.minimum_service)?.try_add(policy.minimum_work_author)?
        .try_add(policy.minimum_archive)?;
    let (input, change) = s.change(previous, original, spend)?;
    let expanded = cover.id(currency);
    let mut ticket = Ticket {
        id: Id::ZERO, coupon: coupon.id(currency), source: coupon.source, destination: coupon.destination,
        creator: owner(PAYER), kind: 0, inputs: vec![input], range: None,
        recipient: allocation(coupon.recipient.clone(), expanded, PRINCIPAL),
        destination_fee: allocation(coupon.destination_fee_policy.service_owner.clone(),
                                    expanded, DESTINATION_FEE),
        fees, change: vec![change], lifts: vec![Lift { from: original, to: expanded, amount: lifted }],
        cancel_policy: coupon.cancel_policy.clone(), recovery_policy: coupon.recovery_policy.clone(),
        cancel_fee: Amount(1), recovery_fee: Amount(1), nonce: Id([69; 32]),
        cancel_fee_payout: policy.service_owner.clone(), recovery_fee_payout: policy.service_owner.clone(),
    };
    ticket.id = ticket.identity(currency);
    let material = Blob(encode(&Material {
        ticket: ticket.clone(), coupon: coupon.clone(), covers: vec![cover.clone()],
        outputs: vec![ticket.recipient.clone(), ticket.destination_fee.clone()],
    }));
    let keys = vec![s.domain.leaf(true, s.state.pool_next)];
    let command = Command::PreparePayment {
        ticket: ticket.clone(), coupon: evidence, keys, material: material.clone(),
    };
    s.submit(command, 70, Some(PAYER), vec![cover.clone()])?;
    Ok((ticket, material))
}

fn export(s: &mut History<'_>, ticket: &Ticket, material: Blob, cover: Cover) -> Result<Certified> {
    let currency = s.state.currency;
    let s4 = s.certified()?;
    let controller = s.state.controllers.get(ticket.id)?.context("missing controller")?;
    ensure!(controller.ticket == *ticket && controller.pool_index == 0, "wrong controller");
    let terminal = Terminal {
        currency, controller: controller.id, initial: hash("RLD-CONTROLLER", currency, &controller),
        source_checkpoint: s4.header.id(), decision: 1, ticket_or_return: ticket.digest(currency),
        material_root: controller.material_root,
    };
    let creation = Creation {
        controller, source: s4, delegation: s.state.witness("controllers", ticket.id)?,
        coupon_use: s.state.witness("coupon_uses", ticket.coupon)?,
    };
    let witness = proof::ControllerWitness {
        currency: s.currency.clone(), creation, terminal, material, covers: vec![cover],
        cancellation_authorization: None,
    };
    // Sign only a fully verified controller outcome. S5 checks the same
    // witness again through the mandatory ObserveExport path.
    ensure!(proof::execute_controller(&witness)? == witness.terminal, "controller outcome");
    let qc = s.domain.qc(ticket.id, 0, witness.terminal.id())?;
    let receipt = Blob(rld_protocol::codec::encode_bounded(
        &witness, s.currency.limits.receipt_bytes as usize,
    )?);
    let observed = Release {
        creation: witness.creation, terminal: witness.terminal, receipt, qc,
        covers: witness.covers, material: witness.material,
    };
    s.submit(Command::ObserveExport(observed), 72, None, vec![])?;
    s.certified()
}

fn settle(c: &Currency, src: &Domain, dst: &Domain, mint_op: Operation)
    -> Result<(Policy, Certified, Certified)>
{
    let mut s = History::new(c, src)?;
    let mut d = History::new(c, dst)?;
    let currency = c.id();
    let source = s.state.domain;
    let destination = d.state.domain;
    ensure!(source == c.bootstrap && source != destination, "wrong settlement domains");
    let Command::Mint(work) = &mint_op.command else { anyhow::bail!("S1 requires a Mint") };
    let original = work.cover;
    let mint_id = mint_op.id();
    s.push(mint_op).context("S1 Mint")?;
    let author = s.state.mints.get(mint_id)?.context("missing Mint record")?;
    ensure!(author.owner == owner(PAYER), "Mint must pay the trial payer");

    let mut cover = s.state.covers.get(original)?.context("missing genesis cover")?;
    let cfg = &dst.genesis.configuration;
    cover.families.push(FamilyRule {
        family: destination, anchor: cfg.initial_anchor, succession: vec![cfg.succession],
        signatures: vec![cfg.signature_profile], custody: cfg.custody_profile,
    });
    cover.families.sort_by_key(|rule| rule.family);
    let nonce = Id([64; 32]);
    let issuer = owner(ISSUER);
    let id = hash("RLD-COUPON-FAMILY-ID", currency, &(source, destination, nonce, &issuer));
    let (first, source_funding) = s.sponsor(mint_id, original, id, &src.genesis.configuration, 65)
        .context("S2 source sponsorship")?;
    let (second, funding) = s.sponsor(first, original, id, cfg, 66)
        .context("S3 destination sponsorship")?;
    let family = Family {
        id, source, destination, nonce, issuer, count: 1, units: 1,
        leaf_root: Id::ZERO, source_funding, funding,
    };
    let evidence = reserve(&s, &mut d, family, &cover).context("D1 reservation")?;
    let d1 = evidence.certified.header.id();
    let (ticket, material) = prepare(&mut s, second, original, &cover, author, evidence)
        .context("S4 preparation")?;
    let s5 = export(&mut s, &ticket, material, cover).context("S5 export")?;
    let payload = replay::package_import(c, &s5).context("package verified S5")?;
    d.submit(Command::Import(payload), 73, None, vec![]).context("D2 import")?;
    let d2 = d.certified()?;
    let pins = Policy {
        currency, destination, source_configuration: src.genesis.configuration.id(),
        destination_configuration: cfg.id(), source_genesis: genesis_id(currency, &src.genesis),
        destination_genesis: genesis_id(currency, &dst.genesis), s5: s5.header.id(),
        d1, d2: d2.header.id(), controller: ticket.id, ticket_digest: ticket.digest(currency),
        recipient_atoms: PRINCIPAL, destination_fee_atoms: DESTINATION_FEE,
    };
    // verify_pair checks both native histories, every signed nested prefix,
    // the exact exported payload and conservation of the full issuance.
    super::check(&pins, c, &s5, &d2).context("paired settlement verification")?;
    Ok((pins, s5, d2))
}
