// Unit tests only. The signed genesis and inventories go through the ordinary
// admission verifier. No transcript may use these synthetic post-Mint inputs.
use super::*;
use crate::{pq, replay, proof::{NativeInput, NativeStep}};
use std::{env, fs::{self, File}, io::Write};

fn key(n: u8) -> Id {
    pq::public(&[n; 32])
}

fn owner(n: u8) -> Owner {
    Owner { threshold: 1, keys: vec![key(n)] }
}

fn sign(n: u8, msg: &[u8]) -> Result<Signature> {
    pq::sign(&[n; 32], msg, [9; 32])
}

fn identity(n: u8) -> DomainIdentity {
    DomainIdentity { key: key(n), nonce: Id([n; 32]) }
}

fn currency() -> Result<Currency> {
    let binding: serde_json::Value =
        serde_json::from_str(include_str!("../../../spec/EXECUTABLE_PROFILE.json"))?;
    Ok(Currency {
        bootstrap: identity(1).id(), roots: crate::ROOTS, slots: crate::SLOTS,
        reward: Amount(crate::REWARD), atoms: Amount(crate::ATOMS), cap: Amount(crate::CAP),
        proof: serde_json::from_value(binding["proof_profile"].clone())?,
        limits: Limits::default(), succession: Id::digest(b"RLD-HANDOFF-1"),
        work_profile: crate::work::profile_id(), encoding: crate::ENCODING.into(),
        bootstrap_validators: vec![key(2)], network: "research".into(), issuance_start: 1_800_000_000,
    })
}

struct Domain {
    genesis: DomainGenesis,
    inventory: PublicInventory,
    base: u8,
}

impl Domain {
    fn new(c: &Currency, base: u8, var: &str) -> Result<Self> {
        let validator = key(base + 1);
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
        // Populate every committed position; only the keys actually used here
        // have openings. Unused, unique synthetic IDs do not claim possession.
        let pool = |ctl: bool| -> Vec<Id> {
            (0..crate::KEY_COUNT).map(|i| match (ctl, i) {
                (true, 0) => key(base + 8),
                (false, 0..=4) => key(base + 2 + i as u8),
                _ => Id::digest(&encode(&(validator, ctl, i))),
            }).collect()
        };
        let inventory = PublicInventory { validator, native: pool(false), controller: pool(true) };
        let native_root = crypto::inventory_root(&cfg, validator, false, &inventory.native)?;
        let controller_root = crypto::inventory_root(&cfg, validator, true, &inventory.controller)?;
        cfg.validators.push(Validator { identity: validator, native_root, controller_root });
        let mut g = DomainGenesis {
            identity: domain, configuration: cfg, attestations: vec![],
            admission: InventoryAdmission { configuration: Id::ZERO, receipt: Blob::default() },
            identity_signature: Signature { key: Id::ZERO, bytes: Blob::default() },
        };
        g.configuration.initial_anchor = initial_anchor(c.id(), &g);
        let msg = tagged("RLD-DOMAIN-ADMISSION", c.id(), &(&g.identity, &g.configuration));
        g.identity_signature = sign(base, &msg)?;
        g.attestations.push(sign(base + 1, &msg)?);
        let w = AdmissionWitness {
            currency: c.clone(), configuration: g.configuration.clone(), inventories: vec![inventory.clone()],
        };
        let mut bad = w.clone();
        bad.inventories[0].native[0] = Id::ZERO;
        assert!(proof::execute_admission(&bad).is_err());
        let raw = encode(&NativeInput::Admission(Box::new(w)));
        let (_, config, receipt) = replay::admit(&raw)?;
        g.admission = InventoryAdmission { configuration: config.id(), receipt };
        let path = env::var_os(var).context("set both inventory paths to fresh test files")?;
        if std::path::Path::new(&path).exists() {
            ensure!(fs::read(&path)? == raw, "refusing to overwrite an inventory");
        } else {
            File::create_new(&path)?.write_all(&raw)?;
        }
        Ok(Self { genesis: g, inventory, base })
    }

    fn leaf(&self, pool: bool, i: u32) -> KeyLeaf {
        let cfg = &self.genesis.configuration;
        let v = self.inventory.validator;
        let keys = if pool { &self.inventory.controller } else { &self.inventory.native };
        let mut level: Vec<Id> = keys.iter().enumerate()
            .map(|(n, k)| crypto::key_leaf(cfg, v, pool, n as u32, *k)).collect();
        let mut path = Vec::new();
        let mut pos = i as usize;
        while level.len() > 1 {
            path.push(level[pos ^ 1]);
            pos >>= 1;
            level = level.chunks_exact(2).map(|p| crypto::key_node(cfg.currency, p[0], p[1])).collect();
        }
        KeyLeaf { validator: v, key: keys[i as usize], path }
    }

    fn qc(&self, ns: Id, seq: u64, statement: Id) -> Result<Quorum> {
        let cfg = &self.genesis.configuration;
        let ctl = seq == 0;
        let key = self.leaf(ctl, seq.saturating_sub(1) as u32);
        let mut vote = Vote {
            currency: cfg.currency, namespace: ns, configuration: cfg.id(), sequence: seq,
            view: 3, phase: 3, statement, validator: key.validator,
            signature: Signature { key: key.key, bytes: Blob::default() }, key,
        };
        let seed = self.base + if ctl { 8 } else { 1 + seq as u8 };
        vote.signature = sign(seed, &crypto::vote_bytes(&vote))?;
        let qc = Quorum { votes: vec![vote] };
        crypto::verify_quorum(cfg, ns, ctl.then_some(0), &qc, 3, statement)?;
        Ok(qc)
    }

    fn certify(&self, h: Checkpoint) -> Result<Certified> {
        Ok(Certified {
            qc: self.qc(h.domain, h.sequence, h.id())?, header: h,
            receipt: Blob::default(), configuration: self.genesis.configuration.clone(),
        })
    }
}

fn operation(home: &State, command: Command, n: u8, signer: Option<u8>, covers: Vec<Cover>)
    -> Result<Operation>
{
    let mut op = Operation {
        currency: home.currency, home: home.domain, nonce: Id([n; 32]),
        command, covers, authorizations: vec![],
    };
    if let Some(k) = signer {
        op.authorizations.push(Authorization {
            owner: owner(k), signatures: vec![sign(k, &op.signing_bytes())?],
        });
    }
    Ok(op)
}

fn batch(op: &Operation) -> Batch {
    Batch { operations: vec![op.clone()] }
}

fn allocation(k: u8, id: Id, n: u128) -> Allocation {
    Allocation { owner: owner(k), components: vec![Component { cover: id, amount: Amount(n) }] }
}

fn synthetic_header(s: &State, op: &Operation, parent: Id) -> Result<Checkpoint> {
    Ok(Checkpoint {
        profile: "RLD-NATIVE-RELATION-1".into(), currency: s.currency, domain: s.domain,
        sequence: s.sequence, predecessor: parent, old_root: Id::ZERO, new_root: s.root()?,
        batch: hash("RLD-BATCH", s.currency, &batch(op)), configuration: s.configuration.id(),
        material_root: hash("RLD-NATIVE-MATERIAL", s.currency, &vec![op.id()]),
    })
}

#[test]
fn controller_replay_signed_domains_and_private_transition_effects() -> Result<()> {
    let c = currency()?;
    let src = Domain::new(&c, 1, "RLD_PUBLIC_INVENTORY")?;
    let dst = Domain::new(&c, 21, "RLD_DESTINATION_INVENTORY")?;
    let mut s = State::genesis(&c, &src.genesis)?;
    let mut d = State::genesis(&c, &dst.genesis)?;
    let currency = c.id();
    let source = s.domain;
    let destination = d.domain;
    let mut wrong = src.genesis.clone();
    wrong.attestations[0].bytes.0[2000] ^= 1;
    assert!(State::genesis(&c, &wrong).is_err());
    wrong = dst.genesis.clone();
    wrong.identity_signature.bytes.0[2000] ^= 1;
    assert!(State::genesis(&c, &wrong).is_err());
    wrong = dst.genesis.clone();
    wrong.admission.receipt = src.genesis.admission.receipt.clone();
    assert!(State::genesis(&c, &wrong).is_err());

    // Local test-only post-Mint state. Production replay never accepts it.
    let grant = s.grants.iter().next().unwrap().clone();
    let old = s.segments.remove_key(Key::Segment(grant.id, 0))?.unwrap();
    s.segments.insert(Segment { cursor: 1, ..old })?;
    let old_cover = grant.cover;
    let mut cover = s.cover(old_cover)?;
    let source_family = cover.families[0].clone();
    cover.families.push(FamilyRule {
        family: destination, anchor: d.configuration.initial_anchor,
        succession: vec![d.configuration.succession],
        signatures: vec![d.configuration.signature_profile], custody: d.configuration.custody_profile,
    });
    cover.families.sort_by_key(|f| f.family);
    let cid = cover.id(currency);
    let author = MintRecord {
        event: Id([61; 32]), grant: grant.id, root: grant.root, slot: 0, owner: owner(54),
    };
    s.mints.insert(author.clone())?;
    s.sequence = 1;
    let mut input = Id([62; 32]);
    s.outputs.insert(Output {
        id: input, home: source, owner: owner(50), components: allocation(50, old_cover, 100).components,
    })?;
    s.invariants()?;
    let family_nonce = Id([64; 32]);
    let issuer = owner(56);
    let family_id = hash("RLD-COUPON-FAMILY-ID", currency,
        &(source, destination, family_nonce, &issuer));
    let policy = s.configuration.fee_policy.clone();
    let mut parent = Id([63; 32]);
    let mut services = vec![];
    let mut steps = vec![];
    for (nonce, home, change) in [(65u8, source, 95u128), (66, destination, 90)] {
        let service = Service {
            id: hash("RLD-SERVICE-ID", currency, &(source, Id([nonce; 32]), owner(50))),
            owner: owner(50), beneficiary: home, family: family_id,
            balance: allocation(50, old_cover, 5).components,
            capacity: 1, reserved: 1, renewal_payer: owner(50), custodians: owner(52),
            horizon: 50, fee_policy: policy.id(currency),
        };
        let op = operation(&s, Command::FundService {
            inputs: vec![input], change: vec![allocation(50, old_cover, change)], service: service.clone(),
        }, nonce, Some(50), vec![])?;
        let mut bad = op.clone();
        bad.authorizations[0].signatures[0].bytes.0[2010] ^= 1;
        assert!(s.execute_batch(&c, parent, &batch(&bad)).is_err());
        let (next, header) = s.execute_batch(&c, parent, &batch(&op))?;
        let qc = src.qc(source, header.sequence, header.id())?;
        parent = header.id();
        steps.push(NativeStep { header, qc, batch: batch(&op) });
        s = next;
        input = hash("RLD-OUTPUT-ID", currency, &(op.id(), 0u32));
        services.push(service);
    }
    let last = steps.last().unwrap();
    let mut certified = Certified {
        header: last.header.clone(), qc: last.qc.clone(), configuration: s.configuration.clone(),
        receipt: Blob::default(),
    };
    assert!(replay::transcript(&src.genesis, steps.clone(), None).is_err());
    certified.receipt = Blob(encode(&replay::Transcript {
        backend: replay::BACKEND.into(), genesis: src.genesis.clone(), steps, prior: None,
    }));
    let verifier = Verifier { currency: &c };
    assert!(verifier.native(&certified).is_err());
    let funding = |service: &Service| -> Result<Funding> {
        Ok(Funding { service: service.clone(), source: certified.clone(),
            inclusion: s.witness("services", service.id)? })
    };
    let coupon = Coupon {
        family: family_id, index: 0, source, destination, recipient: owner(55), kind: 0,
        max_amount: Amount(100), max_slots: 0, roots: vec![], covers: vec![cid],
        use_policy: owner(50), source_family,
        fees: FeeSchedule { minimum_service: Amount(1), minimum_work_author: Amount(1),
            minimum_archive: Amount(1), cancel_max: Amount(1), recovery_max: Amount(1) },
        cancel_policy: owner(57), recovery_policy: owner(58), proof: c.proof.clone(),
        limits: Limits::default(), source_fee_policy: policy.clone(), source_sponsor: services[0].id,
        destination_fee_policy: policy.clone(), close_policy: owner(59),
    };
    let key = hash("RLD-COUPON-INDEX", currency, &coupon.index);
    let mut leaves = merkle::Map::new(currency, &format!("{family_id}/coupons"));
    leaves.insert(Entry { key, value: coupon.digest(currency) })?;
    let family = Family {
        id: family_id, source, destination, nonce: family_nonce, issuer, count: 1, units: 1,
        leaf_root: leaves.root(), funding: services[1].id, source_funding: services[0].id,
    };
    let family_data = FamilyFunding {
        family: family.clone(), coupons: vec![coupon.clone()], covers: vec![cover.clone()],
        source_funding: funding(&services[0])?, funding: funding(&services[1])?,
    };
    let reserve = operation(&d, Command::CreateFamily(family_data.clone()), 67, Some(56), vec![])?;
    let d_parent = genesis_id(currency, &dst.genesis);
    replay::check_batch(&c, destination, 0, d_parent, &batch(&reserve))?;
    // Native verification rejects the truncated source history before mutating.
    assert!(d.execute_batch(&c, d_parent, &batch(&reserve)).is_err());
    let mut bad = reserve.clone();
    bad.authorizations[0].signatures[0].bytes.0[2001] ^= 1;
    assert!(d.clone().apply_family(&c, &bad, &family_data).is_err());
    d.sequence = 1;
    d.apply_family(&c, &reserve, &family_data)?;
    d.invariants()?;
    assert_eq!(d.families.get(family.id)?, Some(family.clone()));
    assert!(d.clone().apply_family(&c, &reserve, &family_data).is_err());
    let mut remote = dst.certify(synthetic_header(&d, &reserve, d_parent)?)?;
    remote.receipt = replay::transcript(&dst.genesis, vec![NativeStep {
        batch: batch(&reserve), header: remote.header.clone(), qc: remote.qc.clone(),
    }], None)?;
    assert!(verifier.native(&remote).is_err());
    let evidence = CouponEvidence {
        coupon: coupon.clone(), family: family.clone(), certified: remote.clone(),
        leaf: leaves.prove_key(key)?, reservation: d.witness("families", family.id)?,
    };
    assert!(verifier.coupon(&evidence).is_err());
    verifier.witness(&remote.header, "families", family.id,
        hash("RLD-FAMILY", currency, &family), &evidence.reservation)?;
    merkle::verify(currency, &format!("{family_id}/coupons"), family.leaf_root, &evidence.leaf)?;
    let archive = Service {
        id: Id([68; 32]), owner: owner(52), beneficiary: source, family: Id::ZERO,
        balance: allocation(52, old_cover, 1).components, capacity: 1, reserved: 1, horizon: 100,
        renewal_payer: owner(50), custodians: policy.archive_custodians.clone(),
        fee_policy: policy.id(currency),
    };
    let mut ticket = Ticket {
        id: Id::ZERO, coupon: coupon.id(currency), source, destination, creator: owner(50), kind: 0,
        inputs: vec![input], range: None, recipient: allocation(55, cid, 86),
        destination_fee: allocation(51, cid, 1), fees: vec![
            Fee { kind: 0, payout: allocation(51, old_cover, 1), mint: None, reserve: None },
            Fee { kind: 1, payout: allocation(54, old_cover, 1), mint: Some(MintEvidence {
                record: author, certified: None, inclusion: None,
            }), reserve: None },
            Fee { kind: 2, payout: allocation(52, old_cover, 1), mint: None, reserve: Some(archive) },
        ],
        change: vec![], lifts: vec![Lift { from: old_cover, to: cid, amount: Amount(87) }],
        cancel_policy: coupon.cancel_policy.clone(), recovery_policy: coupon.recovery_policy.clone(),
        cancel_fee: Amount(1), recovery_fee: Amount(1), nonce: Id([69; 32]),
        cancel_fee_payout: owner(51), recovery_fee_payout: owner(51),
    };
    ticket.id = ticket.identity(currency);
    let material = Blob(encode(&Material {
        ticket: ticket.clone(), coupon: coupon.clone(), covers: vec![cover.clone()],
        outputs: vec![ticket.recipient.clone(), ticket.destination_fee.clone()],
    }));
    let keys = vec![src.leaf(true, 0)];
    let op = operation(&s, Command::PreparePayment {
        ticket: ticket.clone(), coupon: evidence.clone(), keys: keys.clone(), material: material.clone(),
    }, 70, Some(50), vec![cover.clone()])?;
    replay::check_batch(&c, source, 3, parent, &batch(&op))?;
    assert!(replay::check_batch(&c, source, 3, Id::ZERO, &batch(&op)).is_err());
    assert!(replay::check_batch(&c, source, 2, parent, &batch(&op)).is_err());
    assert!(s.execute_batch(&c, parent, &batch(&op)).is_err());
    // Exercise the same private effect as in State::prepare, with the signed
    // operation and real coupon/fee inputs but no claim of full source replay.
    s.sequence = 4;
    s.covers.insert(cover.clone())?;
    let apply = |state: &mut State, operation: &Operation| -> Result<()> {
        state.apply_preparation(&c, operation, Preparation {
            ticket: &ticket, evidence: &evidence, keys: &keys, material: &material, claim: None,
        }, &mut 0u32)
    };
    let mut bad = op.clone();
    bad.authorizations[0].signatures[0].bytes.0[2001] ^= 1;
    assert!(apply(&mut s.clone(), &bad).is_err());
    apply(&mut s, &op)?;
    s.invariants()?;
    assert!(s.outputs.get(input)?.is_none());
    assert_eq!(s.pool_next, 1);
    assert_eq!(s.births.get(ticket.id)?.unwrap().sequence, 4);
    assert_eq!(s.coupon_uses.get(ticket.coupon)?.unwrap().controller, Some(ticket.id));
    let ctl = s.controllers.get(ticket.id)?.unwrap();
    assert_eq!(ctl.escrow, allocation(55, cid, 87).components);
    assert!(apply(&mut s.clone(), &op).is_err());
    let birth = src.certify(synthetic_header(&s, &op, parent)?)?;
    let birth_id = birth.header.id();
    let initial = hash("RLD-CONTROLLER", currency, &ctl);
    let t = Terminal {
        currency, controller: ctl.id, initial, source_checkpoint: birth_id, decision: 2,
        ticket_or_return: proof::cancellation_digest(&ctl), material_root: Id::ZERO,
    };
    let qc = src.qc(ctl.id, 0, t.id())?;
    let cancel = Cancellation {
        controller: ctl.id, terminal: t, qc,
        authorization: Authorization {
            owner: owner(57), signatures: vec![sign(57, &proof::cancellation_bytes(&ctl))?],
        },
        source_header: birth.header.clone(), source_qc: birth.qc.clone(),
        delegation: s.witness("controllers", ctl.id)?,
        coupon_use: s.witness("coupon_uses", ticket.coupon)?,
    };
    let redeem = |p: &Cancellation| operation(&s, Command::RedeemCancel(p.clone()), 71, None, vec![]);
    let mut bad = cancel.clone();
    bad.qc.votes[0].signature.bytes.0[2000] ^= 1;
    assert!(s.execute_batch(&c, birth_id, &batch(&redeem(&bad)?)).is_err());
    bad = cancel.clone();
    bad.authorization.signatures[0].bytes.0[2000] ^= 1;
    assert!(s.execute_batch(&c, birth_id, &batch(&redeem(&bad)?)).is_err());
    let redeem = redeem(&cancel)?;
    let (after, header) = s.execute_batch(&c, birth_id, &batch(&redeem))?;
    assert_eq!(after.resolutions.get(ctl.id)?.unwrap().outcome, 2);
    assert_eq!(after.redemptions.get(ctl.id)?.unwrap().operation, redeem.id());
    let refund = after.outputs.get(hash("RLD-OUTPUT-ID", currency, &(redeem.id(), 0u32)))?.unwrap();
    assert_eq!(refund.components, allocation(58, cid, 86).components);
    assert_eq!(refund.owner, owner(58));
    assert!(after.execute_batch(&c, header.id(), &batch(&redeem)).is_err());
    assert!(after.clone().resolve_controller(&ctl, 1).is_err());
    let mut released = s.clone();
    released.resolve_controller(&ctl, 1)?;
    assert!(released.execute_batch(&c, birth_id, &batch(&redeem)).is_err());
    assert_eq!(released.resolutions.get(ctl.id)?.unwrap().outcome, 1);
    assert!(released.redemptions.get(ctl.id)?.is_none());
    let mut stale = c.clone();
    stale.proof.control_root = Id::ZERO;
    assert!(replay::check_batch(&stale, source, 4, birth_id, &batch(&redeem)).is_err());
    Ok(())
}
