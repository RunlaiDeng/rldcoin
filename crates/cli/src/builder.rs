//! Offline construction against a fully replayed native store. Construction
//! never signs, reserves inputs, or substitutes for native validation.
use anyhow::{Context, Result, ensure};
use rld_protocol::{
    codec::{Amount, Blob, Id, encode, hash, sorted_unique},
    merkle,
    model::*,
    state::{State, sum},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fees {
    pub mint_event: Id,
    pub service: Amount,
    pub work_author: Amount,
    pub archive: Amount,
    pub archive_horizon: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    LocalPayment {
        inputs: Vec<Id>,
        cover: Id,
        recipient: Owner,
        amount: Amount,
        change: Owner,
        fees: Fees,
    },
    PreparePayment {
        inputs: Vec<Id>,
        cover: Id,
        creator: Owner,
        amount: Amount,
        change: Owner,
        fees: Fees,
        destination_fee: Amount,
        cancel_fee: Amount,
        recovery_fee: Amount,
        cancel_fee_payout: Owner,
        recovery_fee_payout: Owner,
        coupon: Box<CouponEvidence>,
        inventories: Vec<PublicInventory>,
    },
    PrepareClaim {
        creator: Owner,
        coupon: Box<CouponEvidence>,
        work: PlacementWork,
        inventories: Vec<PublicInventory>,
    },
    SettleArchive {
        service: Id,
    },
    FundService {
        inputs: Vec<Id>,
        cover: Id,
        change: Owner,
        owner: Owner,
        beneficiary: Id,
        family: Id,
        amount: Amount,
        capacity: u64,
        renewal_payer: Owner,
        custodians: Owner,
        horizon: u64,
        fee_policy: Id,
    },
    Family {
        source: Id,
        issuer: Owner,
        family_nonce: Id,
        funding: Box<Funding>,
        source_funding: Box<Funding>,
        coupons: Vec<Coupon>,
        covers: Vec<Cover>,
    },
    // Full protocol commands cover renewal, handoff, rejection/recovery,
    // retirement and explicit closure without a permissive RPC signing API.
    NativeCommand {
        command: Box<Command>,
        covers: Vec<Cover>,
    },
}
fn allocation(owner: Owner, cover: Id, amount: Amount) -> Allocation {
    Allocation {
        owner,
        components: if amount.0 == 0 {
            vec![]
        } else {
            vec![Component { cover, amount }]
        },
    }
}
fn validate_owner(owner: &Owner, role: &str) -> Result<()> {
    owner
        .validate()
        .with_context(|| format!("invalid {role} policy"))?;
    for (index, key) in owner.keys.iter().enumerate() {
        rld_protocol::crypto::validate_public_key(*key)
            .with_context(|| format!("invalid {role} key at position {}", index + 1))?;
    }
    Ok(())
}

// Cancellation and rejected-export recovery are mutually exclusive. Each
// fee must be payable from escrow on its own, independently of change and
// source fees. The payout owner is unused when that branch charges zero.
fn check_return_fee(
    role: &str,
    fee: Amount,
    limit: Amount,
    escrow: Amount,
    payout: &Owner,
) -> Result<()> {
    ensure!(fee <= limit, "{role} exceeds the coupon limit");
    ensure!(fee <= escrow, "{role} exceeds escrow");
    if fee.0 > 0 {
        validate_owner(payout, role)?;
    }
    Ok(())
}

pub(super) fn cover_quarantined(s: &State, id: Id) -> Result<bool> {
    let cover = s.covers.get(id)?.context("wallet cover missing")?;
    for family in &cover.families {
        if s.incidents.known(family.family, family.anchor)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn selected(s: &State, ids: &[Id], cover: Id) -> Result<Amount> {
    ensure!(
        !ids.is_empty() && ids.len() <= 64 && sorted_unique(ids),
        "ordered unique actual input IDs required"
    );
    let total = ids.iter().try_fold(Amount(0), |total, id| {
        let out = s.outputs.get(*id)?.context("input not locally available")?;
        ensure!(
            out.components.len() == 1 && out.components[0].cover == cover,
            "builder requires one exact cover; use explicit native command for mixed covers"
        );
        total.try_add(sum(&out.components)?)
    })?;
    ensure!(
        !cover_quarantined(s, cover)?,
        "selected input cover is quarantined in the local state"
    );
    Ok(total)
}
fn fees(s: &State, nonce: Id, cover: Id, f: &Fees, p: &FeePolicy) -> Result<Vec<Fee>> {
    ensure!(
        s.fee_policies.contains(p, s.currency)?,
        "fee policy not authenticated locally"
    );
    ensure!(
        f.service >= p.minimum_service
            && f.work_author >= p.minimum_work_author
            && f.archive >= p.minimum_archive
            && f.archive_horizon > 0,
        "fee policy minima/retention horizon"
    );
    let mint = s
        .mints
        .get(f.mint_event)?
        .context("prior Mint event not retained")?
        .clone();
    let archival = allocation(p.archive_owner.clone(), cover, f.archive);
    Ok(vec![
        Fee {
            kind: 0,
            payout: allocation(p.service_owner.clone(), cover, f.service),
            mint: None,
            reserve: None,
        },
        Fee {
            kind: 1,
            payout: allocation(mint.owner.clone(), cover, f.work_author),
            mint: Some(MintEvidence {
                record: mint,
                certified: None,
                inclusion: None,
            }),
            reserve: None,
        },
        Fee {
            kind: 2,
            payout: archival.clone(),
            mint: None,
            reserve: Some(Service {
                id: hash("RLD-ARCHIVE-RESERVE", s.currency, &(s.domain, nonce)),
                owner: archival.owner,
                beneficiary: s.domain,
                family: Id::ZERO,
                balance: archival.components,
                capacity: 1,
                reserved: 1,
                renewal_payer: p.archive_owner.clone(),
                custodians: p.archive_custodians.clone(),
                horizon: f.archive_horizon,
                fee_policy: p.id(s.currency),
            }),
        },
    ])
}
fn leaves(s: &State, inventories: &[PublicInventory]) -> Result<Vec<KeyLeaf>> {
    let cfg = &s.configuration;
    cfg.validators
        .iter()
        .map(|validator| {
            let inventory = inventories
                .iter()
                .find(|i| i.validator == validator.identity)
                .context("missing public controller inventory")?;
            ensure!(
                rld_protocol::crypto::validate_inventory(
                    cfg,
                    validator.identity,
                    true,
                    &inventory.controller
                )? == validator.controller_root,
                "controller inventory root"
            );
            let mut level: Vec<_> = inventory
                .controller
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    rld_protocol::crypto::key_leaf(cfg, validator.identity, true, i as u32, *k)
                })
                .collect();
            let mut index = s.pool_next as usize;
            ensure!(index < level.len(), "controller pool exhausted");
            let key = inventory.controller[index];
            let mut path = vec![];
            while level.len() > 1 {
                path.push(level[index ^ 1]);
                // The validated inventory has a power-of-two leaf count.
                // Each parent replaces a child we have already read.
                let parents = level.len() / 2;
                for i in 0..parents {
                    level[i] =
                        rld_protocol::crypto::key_node(s.currency, level[2 * i], level[2 * i + 1]);
                }
                level.truncate(parents);
                index /= 2;
            }
            Ok(KeyLeaf {
                validator: validator.identity,
                key,
                path,
            })
        })
        .collect()
}
pub fn family_id(c: Id, source: Id, destination: Id, nonce: Id, issuer: &Owner) -> Id {
    hash(
        "RLD-COUPON-FAMILY-ID",
        c,
        &(source, destination, nonce, issuer),
    )
}
pub fn build(s: &State, nonce: Id, request: Request) -> Result<Operation> {
    let mut covers = Vec::new();
    let command = match request {
        Request::LocalPayment {
            inputs,
            cover,
            recipient,
            amount,
            change,
            fees: f,
        } => {
            let total = selected(s, &inputs, cover)?;
            ensure!(amount.0 > 0, "positive recipient amount");
            let fees = fees(s, nonce, cover, &f, &s.configuration.fee_policy)?;
            let cost = fees
                .iter()
                .try_fold(amount, |n, f| n.try_add(sum(&f.payout.components)?))?;
            let remainder = total.try_sub(cost)?;
            // Check usable recipient/change identities before producing a
            // draft to sign. This is a friendly-builder guard, not consensus.
            validate_owner(&recipient, "local payment recipient")?;
            let mut outputs = vec![allocation(recipient, cover, amount)];
            if remainder.0 > 0 {
                validate_owner(&change, "local payment change")?;
                outputs.push(allocation(change, cover, remainder));
            }
            Command::LocalTransfer {
                inputs,
                outputs,
                fees,
                lifts: vec![],
            }
        }
        Request::PreparePayment {
            inputs,
            cover,
            creator,
            amount,
            change,
            fees: f,
            destination_fee,
            cancel_fee,
            recovery_fee,
            cancel_fee_payout,
            recovery_fee_payout,
            coupon,
            inventories,
        } => {
            let total = selected(s, &inputs, cover)?;
            ensure!(
                amount.0 > 0
                    && amount <= coupon.coupon.max_amount
                    && coupon.coupon.covers.contains(&cover),
                "coupon principal/cover"
            );
            let terms = &coupon.coupon;
            ensure!(
                terms.kind == 0 && terms.source == s.domain,
                "payment coupon kind/source"
            );
            ensure!(
                f.service >= terms.fees.minimum_service
                    && f.work_author >= terms.fees.minimum_work_author
                    && f.archive >= terms.fees.minimum_archive
                    && destination_fee >= terms.destination_fee_policy.minimum_service,
                "coupon or destination fee minimum"
            );
            let escrow = amount.try_add(destination_fee)?;
            check_return_fee(
                "cancel fee",
                cancel_fee,
                terms.fees.cancel_max,
                escrow,
                &cancel_fee_payout,
            )?;
            check_return_fee(
                "recovery fee",
                recovery_fee,
                terms.fees.recovery_max,
                escrow,
                &recovery_fee_payout,
            )?;
            validate_owner(&creator, "payment creator")?;
            validate_owner(&terms.recipient, "payment recipient")?;
            validate_owner(&terms.cancel_policy, "cancellation")?;
            validate_owner(&terms.recovery_policy, "recovery")?;
            validate_owner(
                &terms.destination_fee_policy.service_owner,
                "destination service",
            )?;
            let fees = fees(s, nonce, cover, &f, &terms.source_fee_policy)?;
            let cost = fees
                .iter()
                .try_fold(escrow, |n, f| n.try_add(sum(&f.payout.components)?))?;
            let remainder = total.try_sub(cost)?;
            if remainder.0 > 0 {
                validate_owner(&change, "payment change")?;
            }
            let mut ticket = Ticket {
                id: Id::ZERO,
                coupon: coupon.coupon.id(s.currency),
                source: s.domain,
                destination: coupon.coupon.destination,
                creator,
                kind: 0,
                inputs,
                range: None,
                recipient: allocation(coupon.coupon.recipient.clone(), cover, amount),
                destination_fee: allocation(
                    coupon.coupon.destination_fee_policy.service_owner.clone(),
                    cover,
                    destination_fee,
                ),
                fees,
                change: if remainder.0 > 0 {
                    vec![allocation(change, cover, remainder)]
                } else {
                    vec![]
                },
                lifts: vec![],
                cancel_policy: coupon.coupon.cancel_policy.clone(),
                recovery_policy: coupon.coupon.recovery_policy.clone(),
                cancel_fee,
                recovery_fee,
                nonce,
                cancel_fee_payout,
                recovery_fee_payout,
            };
            ticket.id = ticket.identity(s.currency);
            let definition = s.covers.get(cover)?.context("cover definition")?;
            covers.push(definition.clone());
            let material = Material {
                outputs: vec![ticket.recipient.clone(), ticket.destination_fee.clone()],
                ticket: ticket.clone(),
                coupon: coupon.coupon.clone(),
                covers: vec![definition],
            };
            Command::PreparePayment {
                ticket,
                coupon: *coupon,
                keys: leaves(s, &inventories)?,
                material: Blob(encode(&material)),
            }
        }
        Request::PrepareClaim {
            creator,
            coupon,
            work,
            inventories,
        } => {
            ensure!(work.claimant == creator, "claim author");
            rld_protocol::work::verify_claim(s.currency, &work)?;
            let mut ticket = Ticket {
                id: Id::ZERO,
                coupon: coupon.coupon.id(s.currency),
                source: s.domain,
                destination: coupon.coupon.destination,
                creator: creator.clone(),
                kind: 1,
                inputs: vec![],
                range: Some(work.range.clone()),
                recipient: allocation(coupon.coupon.recipient.clone(), work.range.cover, Amount(0)),
                destination_fee: allocation(
                    coupon.coupon.destination_fee_policy.service_owner.clone(),
                    work.range.cover,
                    Amount(0),
                ),
                fees: vec![],
                change: vec![],
                lifts: vec![],
                cancel_policy: bound_claim_policy(&coupon.coupon.cancel_policy, &creator, 1),
                recovery_policy: bound_claim_policy(&coupon.coupon.recovery_policy, &creator, 1),
                cancel_fee: Amount(0),
                recovery_fee: Amount(0),
                nonce,
                cancel_fee_payout: creator.clone(),
                recovery_fee_payout: creator,
            };
            ticket.id = ticket.identity(s.currency);
            let definition = s
                .covers
                .get(work.range.cover)?
                .context("cover definition")?;
            covers.push(definition.clone());
            let material = Material {
                ticket: ticket.clone(),
                coupon: coupon.coupon.clone(),
                covers: vec![definition],
                outputs: vec![],
            };
            Command::PrepareClaim {
                ticket,
                coupon: *coupon,
                work,
                keys: leaves(s, &inventories)?,
                material: Blob(encode(&material)),
            }
        }
        Request::SettleArchive { service } => {
            let reserve = s
                .services
                .get(service)?
                .context("archive reserve missing")?;
            ensure!(
                reserve.family == Id::ZERO
                    && reserve.beneficiary == s.domain
                    && sum(&reserve.balance)?.0 > 0,
                "funded local archive reserve required"
            );
            validate_owner(&reserve.owner, "archive owner")?;
            validate_owner(&reserve.custodians, "archive custodians")?;
            for part in &reserve.balance {
                ensure!(
                    !cover_quarantined(s, part.cover)?,
                    "archive balance is quarantined"
                );
            }
            Command::PayService {
                service,
                payouts: vec![Allocation {
                    owner: reserve.custodians.clone(),
                    components: reserve.balance.clone(),
                }],
                fees: vec![],
            }
        }
        Request::FundService {
            inputs,
            cover,
            change,
            owner,
            beneficiary,
            family,
            amount,
            capacity,
            renewal_payer,
            custodians,
            horizon,
            fee_policy,
        } => {
            let remainder = selected(s, &inputs, cover)?.try_sub(amount)?;
            ensure!(
                amount.0 > 0 && capacity > 0 && horizon > 0 && family != Id::ZERO,
                "funded service amount/capacity/horizon/family"
            );
            if beneficiary == s.domain {
                ensure!(
                    fee_policy == s.configuration.fee_policy.id(s.currency),
                    "local service requires the current fee policy"
                );
            }
            validate_owner(&owner, "service owner")?;
            validate_owner(&renewal_payer, "service renewal payer")?;
            validate_owner(&custodians, "service custodians")?;
            if remainder.0 > 0 {
                validate_owner(&change, "service change")?;
            }
            let id = hash("RLD-SERVICE-ID", s.currency, &(s.domain, nonce, &owner));
            ensure!(s.services.get(id)?.is_none(), "service already exists");
            Command::FundService {
                inputs,
                change: if remainder.0 > 0 {
                    vec![allocation(change, cover, remainder)]
                } else {
                    vec![]
                },
                service: Service {
                    id,
                    owner,
                    beneficiary,
                    family,
                    balance: vec![Component { cover, amount }],
                    capacity,
                    reserved: capacity,
                    renewal_payer,
                    custodians,
                    horizon,
                    fee_policy,
                },
            }
        }
        Request::Family {
            source,
            issuer,
            family_nonce,
            funding,
            source_funding,
            mut coupons,
            covers: definitions,
        } => {
            ensure!(
                !coupons.is_empty() && coupons.len() <= 4096,
                "finite coupon inventory"
            );
            let id = family_id(s.currency, source, s.domain, family_nonce, &issuer);
            let cfg = &source_funding.source.configuration;
            for (index, coupon) in coupons.iter_mut().enumerate() {
                coupon.family = id;
                coupon.index = index as u32;
                coupon.source = source;
                coupon.destination = s.domain;
                coupon.source_sponsor = source_funding.service.id;
                coupon.destination_fee_policy = s.configuration.fee_policy.clone();
                coupon.source_family = FamilyRule {
                    family: source,
                    anchor: cfg.initial_anchor,
                    succession: vec![cfg.succession],
                    signatures: vec![cfg.signature_profile],
                    custody: cfg.custody_profile,
                };
            }
            let mut entries: Vec<_> = coupons
                .iter()
                .map(|c| merkle::Entry {
                    key: hash("RLD-COUPON-INDEX", s.currency, &c.index),
                    value: c.digest(s.currency),
                })
                .collect();
            entries.sort_by_key(|e| e.key);
            let family = Family {
                id,
                source,
                destination: s.domain,
                nonce: family_nonce,
                issuer,
                leaf_root: merkle::root(s.currency, &format!("{id}/coupons"), &entries)?,
                count: coupons.len() as u32,
                funding: funding.service.id,
                units: coupons.len() as u64,
                source_funding: source_funding.service.id,
            };
            covers = definitions.clone();
            Command::CreateFamily(FamilyFunding {
                family,
                funding: *funding,
                source_funding: *source_funding,
                coupons,
                covers: definitions,
            })
        }
        Request::NativeCommand {
            command,
            covers: definitions,
        } => {
            covers = definitions;
            *command
        }
    };
    covers.sort_by_key(|c| c.id(s.currency));
    covers.dedup();
    let op = Operation {
        currency: s.currency,
        home: s.domain,
        nonce,
        command,
        covers,
        authorizations: vec![],
    };
    ensure!(
        encode(&op).len() + 256 * 1024 < rld_protocol::MAX_CAPSULE,
        "complete operation carriage limit"
    );
    Ok(op)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rld_protocol::{
        applied::AppliedIndex, incidents::Incidents, mints::Mints, mutable::Mutable,
        permanent::Permanent, table::Table, utxo::Outputs,
    };

    fn draft_fixture() -> (State, Owner, Request) {
        // A compact, zero-value offline state fixture. Only an RFC public key
        // is used, with no signing key, proof, node, or broadcast.
        let public =
            Id::parse("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
        let owner = Owner {
            threshold: 1,
            keys: vec![public],
        };
        let currency = Id([31; 32]);
        let domain = Id([32; 32]);
        let configuration = Configuration {
            currency,
            domain,
            epoch: 0,
            first_sequence: 0,
            pool_epoch: 0,
            validators: vec![Validator {
                identity: public,
                native_root: Id([33; 32]),
                controller_root: Id([34; 32]),
            }],
            initial_anchor: Id([35; 32]),
            succession: Id::digest(b"RLD-HANDOFF-1"),
            signature_profile: Id::digest(b"RLD-ED25519-HEIGHT-POOL-PBFT-SUMMARY-2"),
            custody_profile: Id([36; 32]),
            limits: Limits::default(),
            fee_policy: FeePolicy {
                service_owner: owner.clone(),
                archive_owner: owner.clone(),
                archive_custodians: owner.clone(),
                minimum_service: Amount(1),
                minimum_archive: Amount(1),
                minimum_work_author: Amount(1),
            },
        };
        configuration.validate().unwrap();
        macro_rules! empty {
            ($ty:ident,$name:ident) => {
                $ty::new(currency, &format!("{domain}/{}", stringify!($name)))
            };
        }
        let mut state = State {
            currency,
            domain,
            sequence: 2,
            configuration,
            outputs: Outputs::new(currency, domain),
            grants: empty!(Table, grants),
            segments: empty!(Table, segments),
            controllers: empty!(Permanent, controllers),
            births: empty!(Permanent, births),
            coupon_uses: empty!(Mutable, coupon_uses),
            families: empty!(Permanent, families),
            decisions: empty!(Permanent, decisions),
            redemptions: empty!(Permanent, redemptions),
            services: empty!(Mutable, services),
            covers: empty!(Permanent, covers),
            mints: Mints::new(currency, domain),
            applied: empty!(AppliedIndex, applied),
            incidents: Incidents::new(currency, domain),
            pool_next: 0,
            minted: Amount(rld_protocol::REWARD),
            pace: Default::default(),
            retired: Amount(0),
            used_funding: Permanent::new(currency, &format!("{domain}/funding")),
            resolutions: empty!(Permanent, resolutions),
            fee_policies: empty!(Permanent, fee_policies),
        };
        state
            .fee_policies
            .insert(state.configuration.fee_policy.clone())
            .unwrap();
        let definition = Cover {
            families: vec![FamilyRule {
                family: domain,
                anchor: state.configuration.initial_anchor,
                succession: vec![state.configuration.succession],
                signatures: vec![state.configuration.signature_profile],
                custody: state.configuration.custody_profile,
            }],
            proof_suites: vec![Id([37; 32])],
            custody_rules: vec![state.configuration.custody_profile],
            incident_rule: Id::digest(b"RLD-CONSERVATIVE-FAMILY-INCIDENT-1"),
        };
        definition.validate().unwrap();
        state.configuration.accepts(&definition).unwrap();
        let cover = definition.id(currency);
        state.covers.insert(definition).unwrap();
        let mint_event = Id([38; 32]);
        state
            .mints
            .insert(MintRecord {
                event: mint_event,
                grant: Id([39; 32]),
                root: 0,
                slot: 0,
                owner: owner.clone(),
            })
            .unwrap();
        let input = Id([40; 32]);
        state
            .outputs
            .insert(Output {
                id: input,
                owner: owner.clone(),
                home: domain,
                components: vec![Component {
                    cover,
                    amount: Amount(100),
                }],
            })
            .unwrap();
        let request = Request::LocalPayment {
            inputs: vec![input],
            cover,
            recipient: owner.clone(),
            amount: Amount(10),
            change: owner.clone(),
            fees: Fees {
                mint_event,
                service: Amount(1),
                work_author: Amount(1),
                archive: Amount(1),
                archive_horizon: 1,
            },
        };
        state.invariants().unwrap();
        (state, owner, request)
    }

    #[test]
    fn issuance_is_an_integral_number_of_recorded_rewards() {
        let (mut state, _, _) = draft_fixture();
        let reward = rld_protocol::REWARD;
        assert_eq!(state.mints.len(), 1);
        for invalid in [reward - 1, reward + 1, reward * 2, rld_protocol::CAP] {
            state.minted = Amount(invalid);
            assert!(state.invariants().is_err());
        }
        state.minted = Amount(reward);
        state.invariants().unwrap();
    }

    #[test]
    fn native_command_request_keeps_the_same_json_and_operation() {
        let (state, _, request) = draft_fixture();
        let nonce = Id([47; 32]);
        let op = build(&state, nonce, request).unwrap();
        let json = serde_json::json!({
            "kind": "native_command",
            "command": op.command,
            "covers": op.covers,
        });
        let request: Request = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(&request).unwrap(), json);
        assert_eq!(build(&state, nonce, request).unwrap(), op);
    }

    #[test]
    fn return_fee_is_bounded_by_both_signed_maximum_and_available_escrow() {
        let (_, owner, _) = draft_fixture();
        let unused = Owner {
            threshold: 0,
            keys: vec![],
        };
        let check = |fee, limit, payout: &Owner| {
            check_return_fee(
                "recovery fee",
                Amount(fee),
                Amount(limit),
                Amount(11),
                payout,
            )
        };
        assert!(check(0, 0, &unused).is_ok());
        assert!(check(1, 1, &unused).is_err());
        assert!(check(11, 11, &owner).is_ok());
        assert!(check(11, 10, &owner).is_err());
        assert!(check(12, 12, &owner).is_err());
    }

    #[test]
    fn service_drafts_check_current_local_terms_and_only_materialized_change() {
        let (mut state, owner, request) = draft_fixture();
        let Request::LocalPayment { inputs, cover, .. } = request else {
            unreachable!()
        };
        let policy = state.configuration.fee_policy.id(state.currency);
        let nonce = Id([45; 32]);
        let family = Id([46; 32]);
        let external = Id([47; 32]);
        let bad = Owner {
            threshold: 1,
            keys: vec![Id::ZERO],
        };
        let request =
            |amount, change: &Owner, family, beneficiary, fee_policy| Request::FundService {
                inputs: inputs.clone(),
                cover,
                change: change.clone(),
                owner: owner.clone(),
                beneficiary,
                family,
                amount: Amount(amount),
                capacity: 1,
                renewal_payer: owner.clone(),
                custodians: owner.clone(),
                horizon: 1,
                fee_policy,
            };
        let local = state.domain;
        for invalid in [
            request(99, &bad, family, local, policy),
            request(99, &owner, Id::ZERO, local, policy),
            request(99, &owner, family, local, external),
        ] {
            assert!(build(&state, nonce, invalid).is_err());
        }
        assert!(
            build(
                &state,
                nonce,
                request(99, &owner, family, external, external)
            )
            .is_ok()
        );
        let valid = request(100, &bad, family, local, policy);
        let op = build(&state, nonce, valid.clone()).unwrap();
        let Command::FundService {
            change, service, ..
        } = op.command
        else {
            unreachable!()
        };
        assert!(change.is_empty());
        state.services.insert(service).unwrap();
        assert!(
            build(&state, nonce, valid)
                .unwrap_err()
                .to_string()
                .contains("already exists")
        );
    }

    #[test]
    fn friendly_draft_agrees_with_wallet_quarantine_for_the_selected_cover() {
        let (mut state, owner, request) = draft_fixture();
        let report = crate::balance_report(&state, owner.keys[0]).unwrap();
        assert_eq!(report["spendable_atomic"], "100");
        assert!(
            build(&state, Id([41; 32]), request.clone())
                .unwrap()
                .authorizations
                .is_empty()
        );
        // Populate the already-recorded marker only: the test neither creates
        // nor validates an incident evidence pair.
        let marker = |anchor| Incident {
            family: state.domain,
            anchor,
            first: Blob(vec![]),
            second: Blob(vec![]),
        };
        state.incidents.insert(marker(Id([42; 32]))).unwrap();
        assert!(build(&state, Id([41; 32]), request.clone()).is_ok());
        state
            .incidents
            .insert(marker(state.configuration.initial_anchor))
            .unwrap();
        let report = crate::balance_report(&state, owner.keys[0]).unwrap();
        assert_eq!(report["spendable_atomic"], "0");
        assert_eq!(report["quarantined_atomic"], "100");
        let error = build(&state, Id([41; 32]), request)
            .expect_err("wallet-quarantined inputs cannot be drafted");
        assert!(error.to_string().contains("quarantined"));
    }

    #[test]
    fn local_draft_checks_every_owner_that_receives_an_output() {
        let (state, owner, request) = draft_fixture();
        let nonce = Id([45; 32]);
        assert!(build(&state, nonce, request.clone()).is_ok());

        let mut bad_threshold = request.clone();
        if let Request::LocalPayment { recipient, .. } = &mut bad_threshold {
            recipient.threshold = 2;
        }
        let weak_key = Owner {
            threshold: 1,
            keys: vec![Id::ZERO],
        };
        assert!(weak_key.validate().is_ok());
        assert!(rld_protocol::crypto::validate_public_key(Id::ZERO).is_err());
        let mut bad_recipient = request.clone();
        if let Request::LocalPayment { recipient, .. } = &mut bad_recipient {
            *recipient = weak_key.clone();
        }
        let mut bad_change = request;
        if let Request::LocalPayment { change, .. } = &mut bad_change {
            *change = weak_key;
        }

        let rejection_messages: Vec<_> = [bad_threshold, bad_recipient, bad_change.clone()]
            .into_iter()
            .map(|request| {
                build(&state, nonce, request)
                    .err()
                    .map(|error| error.to_string())
            })
            .collect();
        for (actual, field) in rejection_messages
            .iter()
            .zip(["recipient", "recipient", "change"])
        {
            assert!(
                actual.as_deref().is_some_and(|error| error.contains(field)),
                "expected a field-specific owner rejection; all three outcomes: {rejection_messages:?}"
            );
        }

        // Exact spend creates no change allocation, so its unused policy never
        // becomes an output. The valid recipient and fee allocations still fit.
        if let Request::LocalPayment { amount, .. } = &mut bad_change {
            *amount = Amount(97);
        }
        let draft = build(&state, nonce, bad_change).unwrap();
        let Command::LocalTransfer { outputs, .. } = draft.command else {
            panic!("expected local transfer");
        };
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].owner, owner);
        assert_eq!(outputs[0].components[0].amount, Amount(97));
    }
}

#[cfg(test)]
#[path = "payment_acceptance_research.rs"]
mod payment_acceptance_research;
