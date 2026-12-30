//! Immutable authenticated host observations for building proof witnesses.
//! These carry no signing authority. Publication still rechecks the exact real
//! receipt and its retained local checkpoint in the live native executor.
use crate::{runtime::Initial, store::MAX_RECORD};
use anyhow::{Context, Result, ensure};
use rld_protocol::{
    codec::{Id, decode, hash},
    mints::index::Claim as MintClaim,
    model::*,
    proof,
    state::State,
};
use std::sync::Arc;

// Count canonical bytes without allocating a complete encoded State. The guest
// already refuses inputs above MAX_RECORD; enforce that while constructing the
// host witness, before retaining an oversized step vector.
#[derive(Debug)]
struct WitnessBudgetExceeded;
impl std::fmt::Display for WitnessBudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "native witness exceeds guest input byte bound")
    }
}
impl std::error::Error for WitnessBudgetExceeded {}
struct WitnessBudget {
    bytes: usize,
    exceeded: bool,
}
impl minicbor::encode::Write for WitnessBudget {
    type Error = std::io::Error;
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let Some(next) = self
            .bytes
            .checked_add(bytes.len())
            .filter(|n| *n <= MAX_RECORD)
        else {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "native witness exceeds guest input byte bound",
            ));
        };
        self.bytes = next;
        Ok(())
    }
}
impl WitnessBudget {
    fn charge<T: minicbor::Encode<()>>(&mut self, value: &T) -> Result<()> {
        let result = value.encode(&mut minicbor::Encoder::new(&mut *self), &mut ());
        if self.exceeded {
            return Err(WitnessBudgetExceeded.into());
        }
        result?;
        Ok(())
    }
}

fn compact_capacity(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<rld_protocol::merkle::CompleteSubtreeRequired>()
        .is_some()
        || error
            .downcast_ref::<rld_protocol::permanent::capture::CaptureBudgetExceeded>()
            .is_some()
}

// These captures are cumulative: a controller proof also needs service,
// definition, output and permanent maps. Mint correspondence is optional
// and depends on the availability of its separate certificate.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CaptureDepth {
    Permanent,
    Outputs,
    Definitions,
    Service,
    Controllers,
}

struct CapturedMaps {
    native: proof::IndexedPermanentWitness,
    outputs: Option<rld_protocol::permanent::access::Access<Output>>,
    mints: Option<rld_protocol::mints::IndexedAccess>,
    definitions: Option<proof::DefinitionAccess>,
    service: Option<proof::ServiceAccess>,
    controllers: Option<proof::ControllerAccess>,
}

// This is a scheduling budget, not a limit on the Mint index relation.
const MINT_INDEX_BATCH: u64 = 64;

fn mint_target(
    mut lo: u64,
    mut lower: MintClaim,
    mut hi: u64,
    mut upper: MintClaim,
    mut claim_at: impl FnMut(u64) -> Result<MintClaim>,
) -> Result<Option<u64>> {
    let ordered = |a: &MintClaim, b: &MintClaim| {
        a.currency == b.currency && a.home == b.home && (a.count < b.count || a == b)
    };
    ensure!(
        lo <= hi
            && (lo != 0 || lower.count == 0)
            && upper.count <= u64::from(rld_protocol::ROOTS) * u64::from(rld_protocol::SLOTS)
            && ordered(&lower, &upper)
            && (lo != hi || lower == upper),
        "Mint correspondence count/prefix mismatch"
    );
    if lower == upper {
        return Ok(None);
    }
    let base = lower.count;
    if upper.count - base <= MINT_INDEX_BATCH {
        return Ok(Some(hi));
    }

    // Counts only grow. Find the last committed height inside the budget,
    // including any intervening blocks with no new records. If the first
    // increase alone exceeds it, that entire block must still make progress.
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        let claim = claim_at(mid)?;
        ensure!(
            ordered(&lower, &claim) && ordered(&claim, &upper),
            "Mint correspondence count/prefix mismatch"
        );
        if claim.count - base <= MINT_INDEX_BATCH {
            lo = mid;
            lower = claim;
        } else {
            hi = mid;
            upper = claim;
        }
    }
    Ok(Some(if lower.count == base { hi } else { lo }))
}

#[derive(Clone)]
pub struct ProofContext {
    pub(crate) initial: Initial,
    pub(crate) state_index: Option<Arc<crate::state_index::StateIndex>>,
    pub(crate) state: Arc<State>,
    pub(crate) history: crate::history::History,
    pub(crate) proofs: crate::receipts::Receipts,
    pub(crate) mint_certificates: crate::mint_certificates::Certificates,
}
impl ProofContext {
    pub fn mint_claim_at(&self, at: u64) -> Result<rld_protocol::mints::index::Claim> {
        ensure!(at <= self.state.sequence, "future Mint root");
        if at == self.state.sequence {
            return self.state.mints.index_claim();
        }
        if at == 0 {
            return rld_protocol::mints::Mints::new(self.state.currency, self.state.domain)
                .index_claim();
        }
        let (_, snapshot) = self
            .history
            .material(at)?
            .context("Mint native history anchor")?;
        crate::state_storage::Backings::capture(&self.state)
            .historical(&snapshot)?
            .mint_claim()
    }
    pub fn next_mint_index_target(&self) -> Result<Option<u64>> {
        // The witness already supports starting from the empty index. Do
        // not schedule a proof for it, even after many non-Mint blocks.
        let (at, base) = match self.mint_certificates.latest()? {
            Some((at, certificate)) => (at, certificate.claim.clone()),
            None => (0, self.mint_claim_at(0)?),
        };
        mint_target(
            at,
            base,
            self.state.sequence,
            self.mint_claim_at(self.state.sequence)?,
            |sequence| self.mint_claim_at(sequence),
        )
    }
    pub fn mint_index_input(&self, at: u64) -> Result<proof::NativeInput> {
        use rld_protocol::mints::index::{Append, Witness};
        let expected = self.mint_claim_at(at)?;
        let target = self.state_at(at)?;
        let base = self
            .mint_certificates
            .latest()?
            .filter(|(sequence, _)| *sequence <= at);
        let (mut prior, predecessor) = if let Some((sequence, certificate)) = base {
            rld_protocol::mints::index::verify(&self.initial.currency, &certificate)?;
            let state = self.state_at(sequence)?;
            ensure!(
                state.mints.index_claim()? == certificate.claim,
                "Mint correspondence base observation"
            );
            (state.mints, Some(certificate.as_ref().clone()))
        } else {
            (self.state.mints.empty_storage()?, None)
        };
        let mut witness = Witness {
            currency: self.initial.currency.clone(),
            home: self.state.domain,
            predecessor,
            complete: None,
            steps: vec![],
        };
        let budget = rld_protocol::permanent::capture::Budget::new(MAX_RECORD, 128)?;
        budget.charge(&witness)?;
        let result = (|| -> Result<()> {
            for value in target.mints.records() {
                let value = value?;
                if let Some(old) = prior.get(value.event)? {
                    ensure!(old == value, "changed prior Mint correspondence record");
                    continue;
                }
                if witness.steps.len() >= 4096 {
                    return Err(rld_protocol::permanent::capture::CaptureBudgetExceeded.into());
                }
                let (event, absence) = prior.access(value.event)?;
                ensure!(event.is_none(), "Mint correspondence event duplicate");
                let (slot, slot_absence) =
                    prior.slot_access(rld_protocol::mints::slot_key(value.root, value.slot))?;
                ensure!(slot.is_none(), "Mint correspondence slot duplicate");
                let step = Append {
                    record: value.clone(),
                    event_absence: absence.context("Mint event absence")?,
                    slot_absence: slot_absence.context("Mint slot absence")?,
                };
                budget.charge(&step)?;
                let old = prior.index_claim()?;
                let events = rld_protocol::merkle::insert_absent(
                    self.state.currency,
                    &format!("{}/mints", self.state.domain),
                    old.events,
                    &rld_protocol::table::Record::entry(&value, self.state.currency),
                    &step.event_absence,
                )?;
                let slot_record = rld_protocol::mints::Slot {
                    root: value.root,
                    slot: value.slot,
                    event: value.event,
                };
                let slots = rld_protocol::merkle::insert_absent(
                    self.state.currency,
                    &format!("{}/mint-slots-aux", self.state.domain),
                    old.slots,
                    &rld_protocol::table::Record::entry(&slot_record, self.state.currency),
                    &step.slot_absence,
                )?;
                prior.insert(value)?;
                let new = prior.index_claim()?;
                ensure!(
                    new.events == events && new.slots == slots,
                    "Mint correspondence compact/full update differs"
                );
                witness.steps.push(step);
            }
            ensure!(
                prior.index_claim()? == expected,
                "Mint correspondence target differs"
            );
            prior.seal()?;
            Ok(())
        })();
        match result {
            Ok(()) => Ok(proof::NativeInput::MintIndex(Box::new(witness))),
            Err(error)
                if error
                    .downcast_ref::<rld_protocol::merkle::CompleteSubtreeRequired>()
                    .is_some()
                    || error
                        .downcast_ref::<rld_protocol::permanent::capture::CaptureBudgetExceeded>()
                        .is_some() =>
            {
                let mut witness = Witness {
                    currency: self.initial.currency.clone(),
                    home: self.state.domain,
                    predecessor: None,
                    complete: Some(vec![]),
                    steps: vec![],
                };
                let budget = rld_protocol::permanent::capture::Budget::new(MAX_RECORD, 128)?;
                budget.charge(&witness)?;
                for value in target.mints.records() {
                    let value = value?;
                    budget.charge(&value)?;
                    witness
                        .complete
                        .as_mut()
                        .context("Mint complete fallback")?
                        .push(value)
                }
                Ok(proof::NativeInput::MintIndex(Box::new(witness)))
            }
            Err(error) => Err(error),
        }
    }
    pub fn cancel_draft(&self, id: Id) -> Result<(Controller, Cancellation)> {
        let c = self
            .state
            .controllers
            .get(id)?
            .context("controller")?
            .clone();
        let birth = self.state.births.get(id)?.context("birth")?;
        let h = self.history.at(birth.sequence)?.context("birth header")?;
        let context = self;
        let terminal = Terminal {
            currency: self.state.currency,
            controller: id,
            initial: hash("RLD-CONTROLLER", self.state.currency, &c),
            source_checkpoint: h.header.id(),
            decision: 2,
            ticket_or_return: proof::cancellation_digest(&c),
            material_root: Id::ZERO,
        };
        let cancel = Cancellation {
            controller: id,
            terminal,
            qc: Quorum { votes: vec![] },
            authorization: Authorization {
                owner: c.ticket.cancel_policy.clone(),
                signatures: vec![],
            },
            source_header: h.header.clone(),
            source_qc: h.qc.clone(),
            delegation: context.witness_at(birth.sequence, "controllers", id)?,
            coupon_use: context.witness_at(birth.sequence, "coupon_uses", c.ticket.coupon)?,
        };
        Ok((c, cancel))
    }
    pub fn query_at(
        &self,
        sequence: u64,
        collection: &str,
        key: Id,
    ) -> Result<crate::state_index::StateQuery> {
        let record = self
            .history
            .at(sequence)?
            .context("query requires a retained native checkpoint")?;
        if let Some(index) = &self.state_index {
            match index.query(&record.header, collection, key) {
                Ok(Some(query)) => return Ok(query),
                Ok(None) => {}
                Err(error) => index.note(&error),
            }
        }
        let state = self.state_at(sequence)?;
        ensure!(
            state.root()? == record.header.new_root,
            "query native replay root"
        );
        let top = state.top()?;
        let top_key = hash(
            "RLD-COLLECTION",
            state.currency,
            &(state.domain, collection),
        );
        let top_position = top
            .binary_search_by_key(&top_key, |e| e.key)
            .map_err(|_| anyhow::anyhow!("state collection"))?;
        let top = rld_protocol::merkle::prove(
            state.currency,
            &format!("{}/state", state.domain),
            &top,
            top_position,
        )?;
        let tag = format!("{}/{}", state.domain, collection);
        let (member, absence) =
            if let Some(query) = crate::state_storage::Backings::query(&state, collection, key)? {
                query
            } else {
                let entries = state.collection(collection)?;
                match entries.binary_search_by_key(&key, |e| e.key) {
                    Ok(i) => (
                        Some(rld_protocol::merkle::prove(
                            state.currency,
                            &tag,
                            &entries,
                            i,
                        )?),
                        None,
                    ),
                    Err(i) => (
                        None,
                        Some(rld_protocol::merkle::Absence {
                            left: if i > 0 {
                                Some(rld_protocol::merkle::prove(
                                    state.currency,
                                    &tag,
                                    &entries,
                                    i - 1,
                                )?)
                            } else {
                                None
                            },
                            right: if i < entries.len() {
                                Some(rld_protocol::merkle::prove(
                                    state.currency,
                                    &tag,
                                    &entries,
                                    i,
                                )?)
                            } else {
                                None
                            },
                            count: entries.len() as u64,
                        }),
                    ),
                }
            };
        let query = crate::state_index::StateQuery {
            collection: collection.into(),
            top,
            member,
            absence,
        };
        query.verify(&record.header, key)?;
        Ok(query)
    }
    pub fn witness_at(&self, sequence: u64, collection: &str, key: Id) -> Result<StateWitness> {
        if sequence == 0 {
            return self.state_at(0)?.witness(collection, key);
        }
        self.query_at(sequence, collection, key)?.membership()
    }
    pub fn state_at(&self, sequence: u64) -> Result<State> {
        ensure!(sequence <= self.state.sequence, "future state");
        if sequence == self.state.sequence {
            return Ok(self.state.as_ref().clone());
        }
        if let (Some(index), Some((record, snapshot))) =
            (&self.state_index, self.history.material(sequence)?)
        {
            match crate::state_storage::Backings::capture(&self.state)
                .historical(&snapshot)
                .and_then(|backings| index.load(&record.header, backings))
            {
                Ok(Some(state)) => return Ok(state),
                Ok(None) => {}
                Err(error) => index.note(&error),
            }
        }
        let mut s = State::genesis(&self.initial.currency, &self.initial.genesis)?;
        crate::state_storage::Backings::capture(&self.state)
            .empty()?
            .attach_genesis(&mut s)?;
        let mut head = rld_protocol::state::genesis_id(s.currency, &self.initial.genesis);
        for c in self.history.range(0, sequence) {
            let c = c?;
            let (mut next, h) = s.execute_batch(&self.initial.currency, head, &c.batch)?;
            ensure!(h == c.header, "retained history replay");
            crate::state_storage::Backings::seal(&mut next)?;
            head = h.id();
            s = next;
        }
        ensure!(s.sequence == sequence, "history gap");
        Ok(s)
    }
    fn native_base(&self, sequence: u64) -> Result<proof::NativeWitness> {
        ensure!(
            sequence > 0 && sequence <= self.state.sequence,
            "proof target"
        );
        let predecessor = self.proofs.before(sequence)?.map(|p| p.as_ref().clone());
        let base = predecessor.as_ref().map_or(0, |p| p.header.sequence);
        ensure!(
            sequence.checked_sub(base).is_some_and(|n| n <= 4096),
            "native proof span exceeds guest step bound; certify an intermediate checkpoint first"
        );
        let state = self.state_at(base)?;
        Ok(proof::NativeWitness {
            currency: self.initial.currency.clone(),
            genesis: if predecessor.is_none() {
                Some(self.initial.genesis.clone())
            } else {
                None
            },
            predecessor,
            state,
            steps: vec![],
        })
    }
    pub fn native_witness(&self, sequence: u64) -> Result<proof::NativeWitness> {
        let mut witness = self.native_base(sequence)?;
        let base = witness.state.sequence;
        // Reserve a conservative fixed allowance for NativeInput/array framing.
        let mut budget = WitnessBudget {
            bytes: 128,
            exceeded: false,
        };
        budget.charge(&witness)?;
        for c in self.history.range(base, sequence) {
            let c = c?;
            budget.charge(&(&c.batch, &c.header, &c.qc))?;
            witness.steps.push(proof::NativeStep {
                batch: c.batch.clone(),
                header: c.header.clone(),
                qc: c.qc.clone(),
            });
        }
        Ok(witness)
    }
    pub fn native_input(&self, sequence: u64) -> Result<proof::NativeInput> {
        let witness = self.native_base(sequence)?;
        if witness.predecessor.is_none() {
            return Ok(proof::NativeInput::Execution(Box::new(
                self.native_witness(sequence)?,
            )));
        }
        let claim = witness.state.mints.index_claim()?;
        let mint_certificate = self.mint_certificates.get(claim.events)?;
        if let Some(certificate) = &mint_certificate {
            rld_protocol::mints::index::verify(&witness.currency, certificate)?;
            ensure!(
                certificate.claim == claim,
                "definition Mint correspondence differs from predecessor"
            );
        }
        let certificate = mint_certificate.as_ref().map(|c| (**c).clone());
        match self.indexed_controllers(witness.clone(), sequence, certificate.clone()) {
            Ok(w) => return Ok(proof::NativeInput::IndexedControllers(Box::new(w))),
            Err(e) if compact_capacity(&e) => {}
            Err(e) => return Err(e),
        }
        if certificate.is_some() {
            match self.indexed_controllers(witness.clone(), sequence, None) {
                Ok(w) => return Ok(proof::NativeInput::IndexedControllers(Box::new(w))),
                Err(e) if compact_capacity(&e) => {}
                Err(e) => return Err(e),
            }
        }
        match self.indexed_service(witness.clone(), sequence, certificate.clone()) {
            Ok(w) => return Ok(proof::NativeInput::IndexedService(Box::new(w))),
            Err(e) if compact_capacity(&e) => {}
            Err(e) => return Err(e),
        }
        if certificate.is_some() {
            match self.indexed_service(witness.clone(), sequence, None) {
                Ok(w) => return Ok(proof::NativeInput::IndexedService(Box::new(w))),
                Err(e) if compact_capacity(&e) => {}
                Err(e) => return Err(e),
            }
        }
        match self.indexed_definitions(witness.clone(), sequence, certificate.clone()) {
            Ok(w) => return Ok(proof::NativeInput::IndexedDefinitions(Box::new(w))),
            Err(e) if compact_capacity(&e) => {}
            Err(e) => return Err(e),
        }
        if certificate.is_some() {
            // A Mint-only compact-height refusal must not force complete
            // historical definitions when their own access path still fits.
            match self.indexed_definitions(witness.clone(), sequence, None) {
                Ok(w) => return Ok(proof::NativeInput::IndexedDefinitions(Box::new(w))),
                Err(e) if compact_capacity(&e) => {}
                Err(e) => return Err(e),
            }
        }
        if let Some(certificate) = mint_certificate {
            match self.indexed_mint(witness.clone(), sequence, (*certificate).clone()) {
                Ok(w) => return Ok(proof::NativeInput::IndexedMint(Box::new(w))),
                Err(e) if compact_capacity(&e) => {}
                Err(e) => return Err(e),
            }
        }
        match self.indexed_utxo(witness.clone(), sequence) {
            Ok(w) => return Ok(proof::NativeInput::IndexedUtxo(Box::new(w))),
            Err(e) if compact_capacity(&e) => {}
            Err(e) => return Err(e),
        }
        match self.indexed_permanent(witness.clone(), sequence) {
            Ok(w) => return Ok(proof::NativeInput::IndexedPermanent(Box::new(w))),
            Err(e) if compact_capacity(&e) => {}
            Err(e) => return Err(e),
        }
        match self.indexed_native(witness, sequence) {
            Ok(w) => Ok(proof::NativeInput::IndexedExecution(Box::new(w))),
            Err(e)
                if e.downcast_ref::<rld_protocol::merkle::CompleteSubtreeRequired>()
                    .is_some()
                    || e.downcast_ref::<WitnessBudgetExceeded>().is_some() =>
            {
                Ok(proof::NativeInput::Execution(Box::new(
                    self.native_witness(sequence)?,
                )))
            }
            Err(e) => Err(e),
        }
    }
    fn indexed_utxo(
        &self,
        n: proof::NativeWitness,
        sequence: u64,
    ) -> Result<proof::IndexedUtxoWitness> {
        let CapturedMaps {
            native, outputs, ..
        } = self.indexed_maps(n, sequence, CaptureDepth::Outputs, None)?;
        Ok(proof::IndexedUtxoWitness {
            native,
            outputs: outputs.context("UTXO capture missing")?,
        })
    }
    fn indexed_permanent(
        &self,
        n: proof::NativeWitness,
        sequence: u64,
    ) -> Result<proof::IndexedPermanentWitness> {
        Ok(self
            .indexed_maps(n, sequence, CaptureDepth::Permanent, None)?
            .native)
    }
    fn indexed_mint(
        &self,
        n: proof::NativeWitness,
        sequence: u64,
        certificate: rld_protocol::mints::index::Certificate,
    ) -> Result<proof::IndexedMintWitness> {
        let CapturedMaps {
            native,
            outputs,
            mints,
            ..
        } = self.indexed_maps(n, sequence, CaptureDepth::Outputs, Some(certificate))?;
        Ok(proof::IndexedMintWitness {
            native: proof::IndexedUtxoWitness {
                native,
                outputs: outputs.context("Mint UTXO capture missing")?,
            },
            mints: mints.context("Mint capture missing")?,
        })
    }
    fn indexed_definitions(
        &self,
        n: proof::NativeWitness,
        sequence: u64,
        certificate: Option<rld_protocol::mints::index::Certificate>,
    ) -> Result<proof::IndexedDefinitionWitness> {
        let CapturedMaps {
            native,
            outputs,
            mints,
            definitions,
            ..
        } = self.indexed_maps(n, sequence, CaptureDepth::Definitions, certificate)?;
        Ok(proof::IndexedDefinitionWitness {
            native: proof::IndexedUtxoWitness {
                native,
                outputs: outputs.context("definition UTXO capture missing")?,
            },
            mints,
            definitions: definitions.context("definition capture missing")?,
        })
    }
    fn indexed_service(
        &self,
        n: proof::NativeWitness,
        sequence: u64,
        certificate: Option<rld_protocol::mints::index::Certificate>,
    ) -> Result<proof::IndexedServiceWitness> {
        let CapturedMaps {
            native,
            outputs,
            mints,
            definitions,
            service,
            ..
        } = self.indexed_maps(n, sequence, CaptureDepth::Service, certificate)?;
        Ok(proof::IndexedServiceWitness {
            native: proof::IndexedDefinitionWitness {
                native: proof::IndexedUtxoWitness {
                    native,
                    outputs: outputs.context("service UTXO capture")?,
                },
                mints,
                definitions: definitions.context("service definition capture")?,
            },
            service: service.context("service capture missing")?,
        })
    }
    fn indexed_controllers(
        &self,
        n: proof::NativeWitness,
        sequence: u64,
        certificate: Option<rld_protocol::mints::index::Certificate>,
    ) -> Result<proof::IndexedControllerWitness> {
        let CapturedMaps {
            native,
            outputs,
            mints,
            definitions,
            service,
            controllers,
        } = self.indexed_maps(n, sequence, CaptureDepth::Controllers, certificate)?;
        Ok(proof::IndexedControllerWitness {
            native: proof::IndexedServiceWitness {
                native: proof::IndexedDefinitionWitness {
                    native: proof::IndexedUtxoWitness {
                        native,
                        outputs: outputs.context("controller UTXO capture")?,
                    },
                    mints,
                    definitions: definitions.context("controller definition capture")?,
                },
                service: service.context("controller service capture")?,
            },
            controllers: controllers.context("controller capture missing")?,
        })
    }
    fn indexed_maps(
        &self,
        mut native: proof::NativeWitness,
        sequence: u64,
        depth: CaptureDepth,
        mint_certificate: Option<rld_protocol::mints::index::Certificate>,
    ) -> Result<CapturedMaps> {
        use rld_protocol::permanent::capture::Budget;
        let budget = Budget::new(MAX_RECORD, 128)?;
        let mut state = native.state.clone();
        let c = state.currency;
        let d = state.domain;
        let (map, births) =
            state
                .births
                .clone()
                .capture(c, &format!("{d}/births"), budget.clone())?;
        state.births = map;
        let (map, decisions) =
            state
                .decisions
                .clone()
                .capture(c, &format!("{d}/decisions"), budget.clone())?;
        state.decisions = map;
        let (map, redemptions) =
            state
                .redemptions
                .clone()
                .capture(c, &format!("{d}/redemptions"), budget.clone())?;
        state.redemptions = map;
        let (map, resolutions) =
            state
                .resolutions
                .clone()
                .capture(c, &format!("{d}/resolutions"), budget.clone())?;
        state.resolutions = map;
        let (map, funding) =
            state
                .used_funding
                .clone()
                .capture(c, &format!("{d}/funding"), budget.clone())?;
        state.used_funding = map;
        let outputs = if depth >= CaptureDepth::Outputs {
            let (map, trace) = state.outputs.clone().capture(budget.clone())?;
            state.outputs = map;
            Some(trace)
        } else {
            None
        };
        let mints = if let Some(certificate) = &mint_certificate {
            ensure!(
                certificate.claim == state.mints.index_claim()?,
                "capture Mint correspondence base"
            );
            let (map, trace) = state.mints.clone().capture(budget.clone())?;
            state.mints = map;
            native.state.mints = rld_protocol::mints::Mints::new(c, d);
            budget.charge(&trace.metadata(certificate.clone()))?;
            Some(trace)
        } else {
            None
        };
        let definitions = if depth >= CaptureDepth::Definitions {
            let (covers, cover_trace) =
                state
                    .covers
                    .clone()
                    .capture(c, &format!("{d}/covers"), budget.clone())?;
            let (policies, policy_trace) = state.fee_policies.clone().capture(
                c,
                &format!("{d}/fee_policies"),
                budget.clone(),
            )?;
            state.covers = covers;
            state.fee_policies = policies;
            crate::state_storage::Backings::clear_definition_material(&mut native.state);
            budget.charge(&(&cover_trace.metadata(), &policy_trace.metadata()))?;
            Some((cover_trace, policy_trace))
        } else {
            None
        };
        let service = if depth >= CaptureDepth::Service {
            let (map, services) =
                state
                    .services
                    .clone()
                    .capture(c, &format!("{d}/services"), budget.clone())?;
            state.services = map;
            let (map, coupons) = state.coupon_uses.clone().capture(
                c,
                &format!("{d}/coupon_uses"),
                budget.clone(),
            )?;
            state.coupon_uses = map;
            let (map, families) =
                state
                    .families
                    .clone()
                    .capture(c, &format!("{d}/families"), budget.clone())?;
            state.families = map;
            crate::state_storage::Backings::clear_service_material(&mut native.state);
            budget.charge(&(
                &services.metadata(),
                &coupons.metadata(),
                &families.metadata(),
            ))?;
            Some((services, coupons, families))
        } else {
            None
        };
        let controllers = if depth >= CaptureDepth::Controllers {
            let (map, controllers) = state.controllers.clone().capture(
                c,
                &format!("{d}/controllers"),
                budget.clone(),
            )?;
            state.controllers = map;
            let (map, incidents) = state.incidents.clone().capture(budget.clone())?;
            state.incidents = map;
            crate::state_storage::Backings::clear_controller_material(&mut native.state);
            budget.charge(&(&controllers.metadata(), &incidents.metadata()))?;
            Some((controllers, incidents))
        } else {
            None
        };
        let base = state.sequence;
        let mut head = native
            .predecessor
            .as_ref()
            .context("indexed maps predecessor")?
            .header
            .id();
        let mut complete = state.applied.clone();
        let tag = format!("{d}/applied");
        let mut applied = complete.full_access(c, &tag)?;
        crate::state_storage::Backings::clear_permanent_material(&mut native.state);
        if let Some(trace) = &outputs {
            native.state.outputs = rld_protocol::utxo::Outputs::new(c, d);
            budget.charge(&trace.metadata())?;
        }
        budget.charge(&(
            &native,
            &applied,
            &births.metadata(),
            &decisions.metadata(),
            &redemptions.metadata(),
            &resolutions.metadata(),
            &funding.metadata(),
        ))?;
        for record in self.history.range(base, sequence) {
            let record = record?;
            budget.charge(&(&record.batch, &record.header, &record.qc))?;
            for op in &record.batch.operations {
                let id = op.id();
                let digest = Id::digest(&rld_protocol::codec::encode(op));
                let step = complete.access_step(id)?;
                budget.charge(&step)?;
                if let Some(old) = complete.get(id)? {
                    ensure!(old.digest == digest, "changed indexed maps operation");
                } else {
                    let root = rld_protocol::merkle::insert_absent(
                        c,
                        &tag,
                        complete.commitment(c, &tag)?,
                        &rld_protocol::merkle::Entry {
                            key: id,
                            value: digest,
                        },
                        step.absence
                            .as_ref()
                            .context("indexed maps operation absence")?,
                    )?;
                    complete.insert(Applied { id, digest })?;
                    ensure!(
                        complete.commitment(c, &tag)? == root,
                        "indexed maps operation root"
                    );
                }
                applied.steps.push(step);
            }
            let (mut next, header) = state.execute_batch(&native.currency, head, &record.batch)?;
            ensure!(
                header == record.header
                    && next.applied.commitment(c, &tag)? == complete.commitment(c, &tag)?,
                "captured native replay differs from verified history"
            );
            crate::state_storage::Backings::seal(&mut next)?;
            complete.seal_storage()?;
            head = header.id();
            state = next;
            native.steps.push(proof::NativeStep {
                batch: record.batch.clone(),
                header: record.header.clone(),
                qc: record.qc.clone(),
            });
        }
        // Capture extraction requires every execution observation to be gone.
        // Read-tracking is shared across clones; monetary roots remain per clone.
        drop(state);
        let permanent = proof::PermanentAccess {
            births: births.finish()?,
            decisions: decisions.finish()?,
            redemptions: redemptions.finish()?,
            resolutions: resolutions.finish()?,
            funding: funding.finish()?,
        };
        let outputs = outputs.map(|trace| trace.finish()).transpose()?;
        let definitions = definitions
            .map(|(covers, fee_policies)| -> Result<_> {
                Ok(proof::DefinitionAccess {
                    covers: covers.finish()?,
                    fee_policies: fee_policies.finish()?,
                })
            })
            .transpose()?;
        let service = service
            .map(|(services, coupon_uses, families)| -> Result<_> {
                Ok(proof::ServiceAccess {
                    services: services.finish()?,
                    coupon_uses: coupon_uses.finish()?,
                    families: families.finish()?,
                })
            })
            .transpose()?;
        let controllers = controllers
            .map(|(controllers, incidents)| -> Result<_> {
                Ok(proof::ControllerAccess {
                    controllers: controllers.finish()?,
                    incidents: incidents.finish()?,
                })
            })
            .transpose()?;
        let mints = match (mints, mint_certificate) {
            (Some(trace), Some(certificate)) => Some(trace.finish(certificate)?),
            (None, None) => None,
            _ => anyhow::bail!("Mint capture/certificate mismatch"),
        };
        Ok(CapturedMaps {
            native: proof::IndexedPermanentWitness {
                native: proof::IndexedNativeWitness {
                    currency: native.currency,
                    predecessor: native.predecessor.context("indexed maps predecessor")?,
                    state: native.state,
                    steps: native.steps,
                    applied,
                },
                permanent,
            },
            outputs,
            mints,
            definitions,
            service,
            controllers,
        })
    }
    fn indexed_native(
        &self,
        mut native: proof::NativeWitness,
        sequence: u64,
    ) -> Result<proof::IndexedNativeWitness> {
        let c = native.state.currency;
        let tag = format!("{}/applied", native.state.domain);
        let base = native.state.sequence;
        let mut complete = native.state.applied.clone();
        let mut access = complete.full_access(c, &tag)?;
        native.state.applied = rld_protocol::applied::AppliedIndex::new(c, &tag);
        let mut budget = WitnessBudget {
            bytes: 128,
            exceeded: false,
        };
        budget.charge(&(&native, &access))?;
        for record in self.history.range(base, sequence) {
            let record = record?;
            budget.charge(&(&record.batch, &record.header, &record.qc))?;
            for op in &record.batch.operations {
                let id = op.id();
                let digest = Id::digest(&rld_protocol::codec::encode(op));
                let step = complete.access_step(id)?;
                budget.charge(&step)?;
                if let Some(old) = complete.get(id)? {
                    ensure!(
                        old.digest == digest,
                        "changed retained operation in proof input"
                    );
                } else {
                    let root = rld_protocol::merkle::insert_absent(
                        c,
                        &tag,
                        complete.commitment(c, &tag)?,
                        &rld_protocol::merkle::Entry {
                            key: id,
                            value: digest,
                        },
                        step.absence.as_ref().context("new operation absence")?,
                    )?;
                    complete.insert(Applied { id, digest })?;
                    ensure!(
                        root == complete.commitment(c, &tag)?,
                        "indexed and complete applied roots differ"
                    );
                }
                access.steps.push(step);
            }
            complete.seal_storage()?;
            native.steps.push(proof::NativeStep {
                batch: record.batch.clone(),
                header: record.header.clone(),
                qc: record.qc.clone(),
            });
        }
        Ok(proof::IndexedNativeWitness {
            currency: native.currency,
            predecessor: native.predecessor.context("indexed native predecessor")?,
            state: native.state,
            steps: native.steps,
            applied: access,
        })
    }
    pub fn creation(&self, id: Id) -> Result<Creation> {
        let controller = self
            .state
            .controllers
            .get(id)?
            .context("controller")?
            .clone();
        let birth = self.state.births.get(id)?.context("birth")?;
        let certified = self
            .proofs
            .get(birth.sequence)?
            .context("historical creation proof is not ready")?
            .as_ref()
            .clone();
        Ok(Creation {
            delegation: self.witness_at(birth.sequence, "controllers", id)?,
            coupon_use: self.witness_at(birth.sequence, "coupon_uses", controller.ticket.coupon)?,
            controller,
            source: certified,
        })
    }
    pub fn controller_witness(&self, id: Id) -> Result<proof::ControllerWitness> {
        let creation = self.creation(id)?;
        let c = &creation.controller;
        let birth = self.state.births.get(id)?.context("controller birth")?;
        let born = self
            .history
            .at(birth.sequence)?
            .and_then(|record| {
                record
                    .batch
                    .operations
                    .iter()
                    .find_map(|op| match &op.command {
                        Command::PreparePayment {
                            ticket, material, ..
                        }
                        | Command::PrepareClaim {
                            ticket, material, ..
                        } if ticket.id == id => Some(material.clone()),
                        _ => None,
                    })
            })
            .context("retained preparation material")?;
        let m: Material = decode(&born.0, rld_protocol::MAX_CAPSULE)?;
        let terminal = Terminal {
            currency: c.configuration.currency,
            controller: id,
            initial: hash("RLD-CONTROLLER", c.configuration.currency, c),
            source_checkpoint: creation.source.header.id(),
            decision: 1,
            ticket_or_return: c.ticket.digest(c.configuration.currency),
            material_root: c.material_root,
        };
        Ok(proof::ControllerWitness {
            currency: self.initial.currency.clone(),
            creation,
            terminal,
            material: born,
            covers: m.covers,
            cancellation_authorization: None,
        })
    }
}

#[cfg(test)]
mod mint_target_tests {
    use super::*;

    // Only the scheduling observations are synthetic. The scheduler neither
    // issues nor verifies certificates.
    fn claim(count: u64) -> MintClaim {
        MintClaim {
            currency: Id([1; 32]),
            home: Id([2; 32]),
            events: Id::digest(&count.to_be_bytes()),
            slots: Id::digest(&count.to_le_bytes()),
            count,
        }
    }

    fn plan(counts: &[u64], start: u64) -> Result<Option<u64>> {
        let end = counts.len() as u64 - 1;
        let get = |at: u64| claim(counts[at as usize]);
        mint_target(start, get(start), end, get(end), |at| Ok(get(at)))
    }

    #[test]
    fn empty_or_unchanged_index_is_idle() -> Result<()> {
        assert_eq!(plan(&[0], 0)?, None);
        assert_eq!(plan(&[0, 0, 0], 0)?, None);
        assert_eq!(plan(&[0, 8, 8, 8], 1)?, None);
        Ok(())
    }

    #[test]
    fn explicit_empty_witness_still_executes() -> Result<()> {
        use rld_protocol::{ATOMS, CAP, ENCODING, REWARD, ROOTS, SLOTS, codec::Amount, mints};

        let home = Id([2; 32]);
        let currency = Currency {
            bootstrap: home,
            roots: ROOTS,
            slots: SLOTS,
            reward: Amount(REWARD),
            atoms: Amount(ATOMS),
            cap: Amount(CAP),
            proof: crate::executable_profile()?,
            limits: Limits::default(),
            succession: Id::digest(b"RLD-HANDOFF-1"),
            work_profile: rld_protocol::work::profile_id(),
            encoding: ENCODING.into(),
            bootstrap_validators: vec![Id([3; 32])],
            network: "research".into(),
            issuance_start: 1_800_000_000,
        };
        let expected = mints::Mints::new(currency.id(), home).index_claim()?;
        let witness = mints::index::Witness {
            currency,
            home,
            predecessor: None,
            complete: None,
            steps: vec![],
        };
        assert_eq!(mints::index::execute(&witness)?, expected);
        Ok(())
    }

    #[test]
    fn schedule_the_tip_immediately_when_it_fits() -> Result<()> {
        for n in [1, 63, 64] {
            let at = mint_target(1, claim(9), 500, claim(9 + n), |_| unreachable!())?;
            assert_eq!(at, Some(500));
        }
        assert_eq!(plan(&[0, 1, 2, 3], 0)?, Some(3));
        Ok(())
    }

    #[test]
    fn coalesce_sparse_history_without_splitting_a_block() -> Result<()> {
        let counts = [0, 0, 3, 60, 64, 64, 75, 101, 129];
        assert_eq!(plan(&counts, 0)?, Some(5));
        assert_eq!(plan(&counts, 5)?, Some(7));
        assert_eq!(plan(&counts, 7)?, Some(8));
        assert_eq!(plan(&[0, 0, 0, 79, 79, 100], 0)?, Some(3));
        assert_eq!(plan(&[0, 6, 6, 71], 1)?, Some(3));
        Ok(())
    }

    #[test]
    fn search_is_logarithmic_even_at_the_height_limit() -> Result<()> {
        let mut reads = 0;
        let found = mint_target(0, claim(0), u64::MAX, claim(65), |_| {
            reads += 1;
            Ok(claim(64))
        })?;
        assert_eq!(found, Some(u64::MAX - 1));
        assert!(reads <= 64);
        Ok(())
    }

    #[test]
    fn refuse_inconsistent_observations_and_propagate_history_errors() {
        assert!(plan(&[1, 2], 0).is_err());
        assert!(plan(&[0, 7, 6], 1).is_err());
        assert!(plan(&[0, 100, 65], 0).is_err());
        assert!(plan(&[0, u64::MAX], 0).is_err());
        assert!(mint_target(2, claim(0), 1, claim(0), |_| unreachable!()).is_err());
        assert!(mint_target(1, claim(2), 1, claim(3), |_| unreachable!()).is_err());
        let mut changed = claim(3);
        changed.slots = Id::ZERO;
        assert!(mint_target(1, claim(3), 2, changed, |_| unreachable!()).is_err());
        let error = mint_target(0, claim(0), 2, claim(70), |_| anyhow::bail!("missing"));
        assert_eq!(error.unwrap_err().to_string(), "missing");
    }
}
