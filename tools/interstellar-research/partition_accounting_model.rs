//! B07 serial accounting fixture. No network, keys, consensus, proofs, or real assets.
#![cfg(test)]

use std::collections::{BTreeMap, VecDeque};

type Atoms = u128;
const ATOMS: Atoms = 1_000_000_000_000_000_000_000_000;
const CAP: Atoms = 21_000_000 * ATOMS;
const SEED: u64 = 0x7a63_b007_2026_1219;
const SCENARIOS: usize = 12;
const RANDOM_STEPS_PER_SCENARIO: usize = 15_000;
const LOTS: usize = 24;
const TRACE_LEN: usize = 16;

// [kind: unissued, issued][domain][source/source lock, in flight/source,
//  accepted destination, redeemed source]. In-flight domain labels are
// origin labels for accounting only; they carry no spendable balance.
type Book = [[[Atoms; 4]; 3]; 2];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Domain {
    A,
    S,
    B,
}

impl Domain {
    const ALL: [Self; 3] = [Self::A, Self::S, Self::B];

    fn index(self) -> usize {
        match self {
            Self::A => 0,
            Self::S => 1,
            Self::B => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Quota,
    Issued,
}

impl Kind {
    fn index(self) -> usize {
        match self {
            Self::Quota => 0,
            Self::Issued => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Source,
    Locked,
    Flight,
    // A confirmed local cancellation comes with source knowledge. A confirmed
    // destination refusal needs a separate business-record arrival at source.
    AwaitingReturn { source_knows: bool },
    Destination,
    Returned,
}

// A review revision belongs to one transfer ticket, not to a route or lot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Review {
    None,
    Open(u32),
    Cleared(u32),
}

impl Review {
    fn revision(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Open(revision) | Self::Cleared(revision) => revision,
        }
    }

    fn active(self) -> bool {
        matches!(self, Self::Open(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Lot {
    amount: Atoms,
    kind: Kind,
    epoch: u32,
    origin: Domain,
    target: Domain,
    stage: Stage,
    review: Review,
}

impl Lot {
    fn slot(self) -> (usize, usize, usize) {
        let (domain, role) = match self.stage {
            Stage::Source | Stage::Locked => (self.origin, 0),
            Stage::Flight | Stage::AwaitingReturn { .. } => (self.origin, 1),
            Stage::Destination => (self.target, 2),
            Stage::Returned => (self.origin, 3),
        };
        (self.kind.index(), domain.index(), role)
    }

    fn active_owner(self) -> Option<Domain> {
        match self.stage {
            Stage::Source | Stage::Returned => Some(self.origin),
            Stage::Destination => Some(self.target),
            Stage::Locked | Stage::Flight | Stage::AwaitingReturn { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    Open,
    Temporary,
    Permanent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ticket {
    lot: usize,
    epoch: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransferEvent {
    IssueFixture,
    Prepare(Domain),
    ExportConfirmedFixture,
    CancelConfirmedFixture,
    AcceptConfirmedFixture,
    RefuseConfirmedFixture,
    RefusalRecordArrivedFixture,
    RedeemConfirmedFixture,
    ReviewRequiredFixture(u32),
    ReviewClearedFixture(u32),
    RelayObserved,
    TimeoutObserved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Lot(Ticket, TransferEvent),
    SetLink {
        from: Domain,
        to: Domain,
        state: Link,
    },
    SetClock {
        domain: Domain,
        offset: i64,
    },
    Tick(u32),
}

impl Event {
    fn is_business_input(self) -> bool {
        matches!(
            self,
            Self::Lot(_, operation)
                if !matches!(operation, TransferEvent::RelayObserved | TransferEvent::TimeoutObserved)
        )
    }

    fn label(self) -> &'static str {
        use TransferEvent::*;
        match self {
            Self::Lot(_, IssueFixture) => "issue_fixture",
            Self::Lot(_, Prepare(_)) => "prepare",
            Self::Lot(_, ExportConfirmedFixture) => "export_fixture",
            Self::Lot(_, CancelConfirmedFixture) => "cancel_fixture",
            Self::Lot(_, AcceptConfirmedFixture) => "accept_fixture",
            Self::Lot(_, RefuseConfirmedFixture) => "refuse_fixture",
            Self::Lot(_, RefusalRecordArrivedFixture) => "refusal_record_fixture",
            Self::Lot(_, RedeemConfirmedFixture) => "redeem_fixture",
            Self::Lot(_, ReviewRequiredFixture(_)) => "review_required_fixture",
            Self::Lot(_, ReviewClearedFixture(_)) => "review_cleared_fixture",
            Self::Lot(_, RelayObserved) => "observe_relay",
            Self::Lot(_, TimeoutObserved) => "observe_timeout",
            Self::SetLink {
                state: Link::Open, ..
            } => "link_open",
            Self::SetLink {
                state: Link::Temporary,
                ..
            } => "link_temporary",
            Self::SetLink {
                state: Link::Permanent,
                ..
            } => "link_permanent",
            Self::SetClock { .. } => "clock_offset",
            Self::Tick(_) => "clock_tick",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    Applied,
    Unchanged,
    StaleTicket,
    WrongStage,
    InvalidRoute,
    AlreadyIssued,
    Reviewing,
    ReviewRevisionMismatch,
    TemporaryPartition,
    PermanentPartition,
    ClosedLocalWindow,
    NoEffectObservation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct World {
    lots: Vec<Lot>,
    book: Book,
    issued_cumulative: Atoms,
    links: [[Link; 3]; 3],
    local_offset: [i64; 3],
    tick: i64,
}

impl World {
    fn new() -> Self {
        // Lot zero is an untouched reserve in all scenarios. Other lots are
        // finite synthetic test amounts, including one smallest unit.
        let mut lots = Vec::new();
        let issued_at_start = 0;
        let mut allocated = 0;
        for i in 1..LOTS {
            let amount = if i == 1 { 1 } else { (i as Atoms - 1) * ATOMS };
            allocated += amount;
            lots.push(Lot {
                amount,
                kind: Kind::Quota,
                epoch: 0,
                origin: Domain::A,
                target: Domain::S,
                stage: Stage::Source,
                review: Review::None,
            });
        }
        lots.insert(
            0,
            Lot {
                amount: CAP - allocated,
                ..lots[0]
            },
        );
        let mut book = [[[0; 4]; 3]; 2];
        book[0][Domain::A.index()][0] = CAP;
        Self {
            lots,
            book,
            issued_cumulative: issued_at_start,
            links: [[Link::Open; 3]; 3],
            local_offset: [0; 3],
            tick: 0,
        }
    }

    fn ticket(&self, lot: usize) -> Ticket {
        Ticket {
            lot,
            epoch: self.lots[lot].epoch,
        }
    }

    fn delivery_blocker(&self, from: Domain, to: Domain) -> Option<Outcome> {
        match self.links[from.index()][to.index()] {
            Link::Permanent => return Some(Outcome::PermanentPartition),
            Link::Temporary => return Some(Outcome::TemporaryPartition),
            Link::Open => {}
        }
        let period = [5, 7, 11][to.index()];
        let open_for = [2, 3, 4][to.index()];
        let phase = (self.tick.rem_euclid(period)
            + self.local_offset[to.index()].rem_euclid(period))
        .rem_euclid(period);
        (phase >= open_for).then_some(Outcome::ClosedLocalWindow)
    }

    fn update_lot(
        &mut self,
        ticket: Ticket,
        before: Lot,
        after: Lot,
    ) -> Result<Outcome, &'static str> {
        let from = before.slot();
        let to = after.slot();
        let mut book = self.book;
        if from != to {
            let amount = before.amount;
            book[from.0][from.1][from.2] = book[from.0][from.1][from.2]
                .checked_sub(amount)
                .ok_or("incremental book overdraft")?;
            book[to.0][to.1][to.2] = book[to.0][to.1][to.2]
                .checked_add(amount)
                .ok_or("incremental book overflow")?;
        }
        let mut issued = self.issued_cumulative;
        if before.kind != after.kind {
            if before.kind != Kind::Quota || after.kind != Kind::Issued {
                return Err("invalid quota/issued transition");
            }
            issued = issued
                .checked_add(before.amount)
                .ok_or("cumulative issuance overflow")?;
        }
        self.book = book;
        self.issued_cumulative = issued;
        self.lots[ticket.lot] = after;
        Ok(Outcome::Applied)
    }

    fn apply_lot(&mut self, ticket: Ticket, event: TransferEvent) -> Result<Outcome, &'static str> {
        use TransferEvent::*;
        let before = self.lots[ticket.lot];
        if before.epoch != ticket.epoch {
            return Ok(Outcome::StaleTicket);
        }
        let mut after = before;
        match event {
            RelayObserved | TimeoutObserved => return Ok(Outcome::NoEffectObservation),
            ReviewRequiredFixture(revision) | ReviewClearedFixture(revision) => {
                if matches!(
                    before.stage,
                    Stage::Source | Stage::Destination | Stage::Returned
                ) {
                    return Ok(Outcome::WrongStage);
                }
                let current = before.review.revision();
                if revision == 0 || revision < current {
                    return Ok(Outcome::ReviewRevisionMismatch);
                }
                after.review = match (event, before.review) {
                    (ReviewRequiredFixture(_), _) if revision > current => Review::Open(revision),
                    (ReviewRequiredFixture(_), _) => return Ok(Outcome::Unchanged),
                    (ReviewClearedFixture(_), Review::Open(r)) if r == revision => {
                        Review::Cleared(revision)
                    }
                    (ReviewClearedFixture(_), Review::Cleared(r)) if r == revision => {
                        return Ok(Outcome::Unchanged);
                    }
                    _ => return Ok(Outcome::ReviewRevisionMismatch),
                };
            }
            _ if before.review.active() => return Ok(Outcome::Reviewing),
            IssueFixture => {
                let Some(owner) = before.active_owner() else {
                    return Ok(Outcome::WrongStage);
                };
                if before.kind == Kind::Issued {
                    return Ok(Outcome::AlreadyIssued);
                }
                after.kind = Kind::Issued;
                // A new synthetic allocation record replaces the depleted
                // quota; no prior ticket is applicable to it.
                after.epoch = before.epoch.checked_add(1).ok_or("lot epoch overflow")?;
                after.origin = owner;
                after.stage = Stage::Source;
                after.review = Review::None;
            }
            Prepare(target) => {
                let Some(owner) = before.active_owner() else {
                    return Ok(Outcome::WrongStage);
                };
                if target == owner {
                    return Ok(Outcome::InvalidRoute);
                }
                after.origin = owner;
                after.target = target;
                after.epoch = before.epoch.checked_add(1).ok_or("lot epoch overflow")?;
                after.stage = Stage::Locked;
                after.review = Review::None;
            }
            ExportConfirmedFixture if before.stage == Stage::Locked => after.stage = Stage::Flight,
            CancelConfirmedFixture if before.stage == Stage::Locked => {
                after.stage = Stage::AwaitingReturn { source_knows: true };
            }
            AcceptConfirmedFixture | RefuseConfirmedFixture if before.stage == Stage::Flight => {
                if let Some(blocker) = self.delivery_blocker(before.origin, before.target) {
                    return Ok(blocker);
                }
                after.stage = if event == AcceptConfirmedFixture {
                    Stage::Destination
                } else {
                    Stage::AwaitingReturn {
                        source_knows: false,
                    }
                };
            }
            RefusalRecordArrivedFixture
                if before.stage
                    == (Stage::AwaitingReturn {
                        source_knows: false,
                    }) =>
            {
                if let Some(blocker) = self.delivery_blocker(before.target, before.origin) {
                    return Ok(blocker);
                }
                after.stage = Stage::AwaitingReturn { source_knows: true };
            }
            RedeemConfirmedFixture
                if before.stage == (Stage::AwaitingReturn { source_knows: true }) =>
            {
                after.stage = Stage::Returned;
            }
            _ => return Ok(Outcome::WrongStage),
        }
        self.update_lot(ticket, before, after)
    }

    fn apply(&mut self, event: Event) -> Result<Outcome, &'static str> {
        match event {
            Event::Lot(ticket, operation) => self.apply_lot(ticket, operation),
            Event::SetLink { from, to, state } => {
                if from == to {
                    return Ok(Outcome::InvalidRoute);
                }
                let link = &mut self.links[from.index()][to.index()];
                if *link == state {
                    return Ok(Outcome::Unchanged);
                }
                if *link == Link::Permanent {
                    return Ok(Outcome::PermanentPartition);
                }
                *link = state;
                Ok(Outcome::Applied)
            }
            Event::SetClock { domain, offset } => {
                let value = &mut self.local_offset[domain.index()];
                if *value == offset {
                    return Ok(Outcome::Unchanged);
                }
                *value = offset;
                Ok(Outcome::Applied)
            }
            Event::Tick(delta) => {
                self.tick = self
                    .tick
                    .checked_add(i64::from(delta))
                    .ok_or("fixture clock overflow")?;
                Ok(Outcome::Applied)
            }
        }
    }

    fn audit(&self) -> Result<(), &'static str> {
        let mut independent: Book = [[[0; 4]; 3]; 2];
        let mut by_kind = [0_u128; 2];
        for (id, lot) in self.lots.iter().enumerate() {
            if lot.amount == 0 || (id == 0 && lot.kind != Kind::Quota) {
                return Err("zero lot or reserve changed kind");
            }
            if lot.origin == lot.target && !matches!(lot.stage, Stage::Source) {
                return Err("a transfer crossed no domain");
            }
            if lot.review.active()
                && matches!(
                    lot.stage,
                    Stage::Source | Stage::Destination | Stage::Returned
                )
            {
                return Err("active balance tagged for transfer review");
            }
            let row = if lot.kind == Kind::Quota { 0 } else { 1 };
            // Reconstruct independent of slot() and of the event transition.
            let contributions = [
                (
                    lot.origin,
                    matches!(lot.stage, Stage::Source | Stage::Locked),
                ),
                (
                    lot.origin,
                    matches!(lot.stage, Stage::Flight | Stage::AwaitingReturn { .. }),
                ),
                (lot.target, lot.stage == Stage::Destination),
                (lot.origin, lot.stage == Stage::Returned),
            ];
            if contributions.iter().filter(|(_, present)| *present).count() != 1 {
                return Err("lot has zero or multiple positions");
            }
            for (col, (domain, present)) in contributions.into_iter().enumerate() {
                if present {
                    let count = &mut independent[row][domain.index()][col];
                    *count = count
                        .checked_add(lot.amount)
                        .ok_or("audit bucket overflow")?;
                }
            }
            by_kind[row] = by_kind[row]
                .checked_add(lot.amount)
                .ok_or("audit kind overflow")?;
        }
        if independent != self.book {
            return Err("independent snapshot disagrees with book");
        }
        if by_kind[1] != self.issued_cumulative {
            return Err("issued ledger does not match cumulative issuance");
        }
        if by_kind[0].checked_add(self.issued_cumulative) != Some(CAP) {
            return Err("issued plus unissued exceeds or falls short of fixture cap");
        }
        Ok(())
    }
}

// The seed mixer and counter are deterministic test scheduling only.
struct Schedule(u64);

impl Schedule {
    fn choose(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.0 >> 32) as usize % n
    }

    fn event(&mut self, b: &World, recent: &VecDeque<(usize, Event, Outcome)>) -> (Event, bool) {
        use TransferEvent::*;
        let choice = self.choose(100);
        if choice < 11 && !recent.is_empty() {
            return (recent[self.choose(recent.len())].1, true);
        }
        let domain = Domain::ALL[self.choose(3)];
        let other = Domain::ALL[(domain.index() + 1 + self.choose(2)) % 3];
        match choice {
            0..=15 => (Event::Tick((self.choose(13) + 1) as u32), false),
            16..=19 => (
                Event::SetClock {
                    domain,
                    offset: self.choose(21) as i64 - 10,
                },
                false,
            ),
            20..=24 => (
                Event::SetLink {
                    from: domain,
                    to: other,
                    state: if self.choose(2) == 0 {
                        Link::Open
                    } else {
                        Link::Temporary
                    },
                },
                false,
            ),
            _ => {
                // Reserve autonomous changes in the permanently partitioned route
                // of the scripted case; random actions operate on the other lots.
                let id = 9 + self.choose(LOTS - 9);
                let mut t = b.ticket(id);
                if t.epoch > 0 && self.choose(10) == 0 {
                    t.epoch -= 1;
                }
                let action = match self.choose(16) {
                    0 => IssueFixture,
                    1..=3 => Prepare(other),
                    4..=5 => ExportConfirmedFixture,
                    6 => CancelConfirmedFixture,
                    7 => AcceptConfirmedFixture,
                    8 => RefuseConfirmedFixture,
                    9 => RefusalRecordArrivedFixture,
                    10 => RedeemConfirmedFixture,
                    11 => ReviewRequiredFixture(b.lots[id].review.revision().saturating_add(1)),
                    12 => ReviewClearedFixture(b.lots[id].review.revision()),
                    13 => RelayObserved,
                    _ => TimeoutObserved,
                };
                (Event::Lot(t, action), false)
            }
        }
    }
}

#[derive(Default)]
struct Counts {
    classified: BTreeMap<(&'static str, Outcome), usize>,
    replayed_by_scheduler: usize,
    business_inputs: usize,
    steps: usize,
}

struct Run<'a> {
    scenario: usize,
    seed: u64,
    b: World,
    step: usize,
    recent: VecDeque<(usize, Event, Outcome)>,
    counts: &'a mut Counts,
}

impl Run<'_> {
    #[track_caller]
    fn failure(&self, event: Event, reason: &str) -> ! {
        panic!(
            "B07 first failure: master_seed={SEED:#018x} scenario={} scenario_seed={:#018x} \
             step={} global_step={} event={event:?} reason={reason}\npreceding {TRACE_LEN} events: {:?}",
            self.scenario,
            self.seed,
            self.step,
            self.counts.steps + 1,
            self.recent,
        )
    }

    fn check(&mut self, event: Event, expected: Option<Outcome>) {
        self.step += 1;
        let before_book = self.b.book;
        let before_issued = self.b.issued_cumulative;
        let prior_lot = if let Event::Lot(ticket, _) = event {
            Some((ticket.lot, self.b.lots[ticket.lot]))
        } else {
            None
        };
        let actual = self
            .b
            .apply(event)
            .unwrap_or_else(|e| self.failure(event, e));
        if expected.is_some() && expected != Some(actual) {
            self.failure(event, &format!("expected {expected:?}; got {actual:?}"));
        }
        let inventory_immutable = actual != Outcome::Applied || !matches!(event, Event::Lot(_, _));
        if inventory_immutable
            && (self.b.book != before_book
                || self.b.issued_cumulative != before_issued
                || prior_lot.is_some_and(|(i, old)| self.b.lots[i] != old))
        {
            self.failure(event, "a non-accounting event mutated inventory");
        }
        if let Some((id, previous)) = prior_lot {
            let new = self.b.lots[id];
            let increase = if previous.kind != new.kind {
                previous.amount
            } else {
                0
            };
            if new.amount != previous.amount
                || before_issued.checked_add(increase) != Some(self.b.issued_cumulative)
            {
                self.failure(event, "lot principal or issuance delta differs");
            }
        }
        if let Err(e) = self.b.audit() {
            self.failure(event, e);
        }
        self.counts.steps += 1;
        self.counts.business_inputs += usize::from(event.is_business_input());
        *self
            .counts
            .classified
            .entry((event.label(), actual))
            .or_default() += 1;
        if self.recent.len() == TRACE_LEN {
            self.recent.pop_front();
        }
        self.recent.push_back((self.step, event, actual));
    }

    fn must(&mut self, event: Event, expected: Outcome) {
        self.check(event, Some(expected));
    }

    fn by_lot(&mut self, id: usize, op: TransferEvent, expected: Outcome) {
        self.must(Event::Lot(self.b.ticket(id), op), expected);
    }

    fn scripted_cases(&mut self) {
        use Domain::*;
        use Outcome::*;
        use TransferEvent::*;
        // Quota: out-of-order accept; then A -> S and only S gets availability.
        // Replay the accept and the former preparation generation.
        self.by_lot(1, AcceptConfirmedFixture, WrongStage);
        let old = self.b.ticket(1);
        self.by_lot(1, Prepare(S), Applied);
        self.by_lot(1, ExportConfirmedFixture, Applied);
        self.by_lot(1, AcceptConfirmedFixture, Applied);
        self.by_lot(1, AcceptConfirmedFixture, WrongStage);
        self.must(Event::Lot(old, Prepare(S)), StaleTicket);
        self.by_lot(1, IssueFixture, Applied);
        self.by_lot(1, IssueFixture, AlreadyIssued);

        // Two distinct tickets, the two permitted serializations of cancellation/export.
        self.by_lot(2, Prepare(S), Applied);
        self.by_lot(2, CancelConfirmedFixture, Applied);
        self.by_lot(2, ExportConfirmedFixture, WrongStage);
        self.by_lot(2, RedeemConfirmedFixture, Applied);
        self.by_lot(2, RedeemConfirmedFixture, WrongStage);
        self.by_lot(3, Prepare(S), Applied);
        self.by_lot(3, ExportConfirmedFixture, Applied);
        self.by_lot(3, CancelConfirmedFixture, WrongStage);
        self.by_lot(3, ReviewRequiredFixture(1), Applied);
        self.by_lot(3, RefuseConfirmedFixture, Reviewing);
        self.by_lot(3, ReviewClearedFixture(1), Applied);
        self.by_lot(3, RefuseConfirmedFixture, Applied);
        self.by_lot(3, AcceptConfirmedFixture, WrongStage);
        self.by_lot(3, RedeemConfirmedFixture, WrongStage);
        self.must(
            Event::SetLink {
                from: S,
                to: A,
                state: Link::Temporary,
            },
            Applied,
        );
        self.by_lot(3, RefusalRecordArrivedFixture, TemporaryPartition);
        self.must(
            Event::SetLink {
                from: S,
                to: A,
                state: Link::Open,
            },
            Applied,
        );
        self.by_lot(3, RefusalRecordArrivedFixture, Applied);
        self.by_lot(3, RedeemConfirmedFixture, Applied);

        // Issued money: clock offset blocks the destination window but never
        // releases or duplicates inventory; accepting it beats later refusal.
        self.by_lot(4, IssueFixture, Applied);
        self.by_lot(4, Prepare(B), Applied);
        self.by_lot(4, ExportConfirmedFixture, Applied);
        self.must(
            Event::SetClock {
                domain: B,
                offset: 6,
            },
            Applied,
        );
        self.by_lot(4, AcceptConfirmedFixture, ClosedLocalWindow);
        self.by_lot(4, TimeoutObserved, NoEffectObservation);
        self.must(
            Event::SetClock {
                domain: B,
                offset: 0,
            },
            Applied,
        );
        self.by_lot(4, AcceptConfirmedFixture, Applied);
        self.by_lot(4, RefuseConfirmedFixture, WrongStage);

        // Both books retain unresolved lots on a direction closed for good.
        self.by_lot(5, IssueFixture, Applied);
        for id in [5, 6] {
            self.by_lot(id, Prepare(B), Applied);
            self.by_lot(id, ExportConfirmedFixture, Applied);
        }
        self.must(
            Event::SetLink {
                from: A,
                to: B,
                state: Link::Permanent,
            },
            Applied,
        );
        for id in [5, 6] {
            self.by_lot(id, RelayObserved, NoEffectObservation);
            self.by_lot(id, AcceptConfirmedFixture, PermanentPartition);
            self.by_lot(id, RefuseConfirmedFixture, PermanentPartition);
            self.by_lot(id, TimeoutObserved, NoEffectObservation);
            self.by_lot(id, RedeemConfirmedFixture, WrongStage);
        }
        self.must(
            Event::SetLink {
                from: A,
                to: B,
                state: Link::Open,
            },
            PermanentPartition,
        );
    }

    fn end_checks(&self) {
        let e = Event::Tick(0); // Checkpoint label only; not an additional event.
        for id in [5, 6] {
            if self.b.lots[id].stage != Stage::Flight {
                self.failure(e, "permanently disconnected lot no longer in flight");
            }
        }
        if self.b.lots[1].origin != Domain::S
            || self.b.lots[1].amount != 1
            || self.b.lots[1].kind != Kind::Issued
            || self.b.lots[4].stage != Stage::Destination
            || self.b.lots[4].target != Domain::B
            || self.b.lots[2].stage != Stage::Returned
            || self.b.lots[3].stage != Stage::Returned
        {
            self.failure(e, "scripted ownership checkpoint mismatch");
        }
    }
}

#[test]
fn b07_seeded_partition_accounting_audits_both_books_after_each_business_event() {
    let mut counts = Counts::default();
    for scenario in 0..SCENARIOS {
        let seed = SEED.wrapping_add((scenario as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut schedule = Schedule(seed);
        let mut run = Run {
            scenario,
            seed,
            b: World::new(),
            step: 0,
            recent: VecDeque::with_capacity(TRACE_LEN),
            counts: &mut counts,
        };
        run.b.audit().expect("invalid initial snapshot");
        run.scripted_cases();
        // Retain script traces in the full event count, but choose random-phase
        // duplicates only from that phase so the deterministic script stays fixed.
        run.recent.clear();
        for _ in 0..RANDOM_STEPS_PER_SCENARIO {
            let (event, duplicated) = schedule.event(&run.b, &run.recent);
            run.counts.replayed_by_scheduler += usize::from(duplicated);
            run.check(event, None);
        }
        run.end_checks();
    }
    assert!(
        counts.business_inputs >= 100_000,
        "too few business inputs: {}",
        counts.business_inputs
    );
    assert!(counts.replayed_by_scheduler > 0);
    assert_eq!(counts.classified.values().sum::<usize>(), counts.steps);
    for required in [
        ("issue_fixture", Outcome::Applied),
        ("prepare", Outcome::StaleTicket),
        ("accept_fixture", Outcome::Applied),
        ("accept_fixture", Outcome::ClosedLocalWindow),
        ("accept_fixture", Outcome::PermanentPartition),
        ("refusal_record_fixture", Outcome::TemporaryPartition),
        ("redeem_fixture", Outcome::Applied),
        ("export_fixture", Outcome::WrongStage),
        ("refuse_fixture", Outcome::Reviewing),
        ("observe_timeout", Outcome::NoEffectObservation),
    ] {
        assert!(
            counts.classified.get(&required).is_some_and(|n| *n > 0),
            "missing coverage: {required:?}"
        );
    }
    println!(
        "B07 offline model seed={SEED:#018x}; scenarios={SCENARIOS}; events={}; \
         business inputs={}; explicitly duplicated inputs={}; one audit per event, plus initial snapshot checks",
        counts.steps, counts.business_inputs, counts.replayed_by_scheduler,
    );
    for ((event, outcome), count) in counts.classified {
        println!("{event:24} {outcome:?}: {count}");
    }
}

#[test]
fn e04_prior_review_clearance_never_releases_a_new_hold() {
    use Domain::*;
    use Outcome::*;
    use TransferEvent::*;
    let mut world = World::new();
    let lot = 4;
    assert_eq!(
        world.apply_lot(world.ticket(lot), IssueFixture),
        Ok(Applied)
    );
    assert_eq!(world.apply_lot(world.ticket(lot), Prepare(B)), Ok(Applied));
    let ticket = world.ticket(lot);
    assert_eq!(world.apply_lot(ticket, ExportConfirmedFixture), Ok(Applied));
    let original_book = world.book;
    assert_eq!(
        world.apply_lot(ticket, ReviewRequiredFixture(1)),
        Ok(Applied)
    );
    assert_eq!(
        world.apply_lot(ticket, ReviewClearedFixture(1)),
        Ok(Applied)
    );
    assert_eq!(
        world.apply_lot(ticket, ReviewRequiredFixture(2)),
        Ok(Applied)
    );
    for invalid in [
        ReviewClearedFixture(1),
        ReviewClearedFixture(3),
        ReviewRequiredFixture(1),
    ] {
        let before = world.clone();
        let observed = world.apply_lot(ticket, invalid);
        assert_eq!(observed, Ok(ReviewRevisionMismatch));
        assert_eq!(world, before);
        assert_eq!(world.lots[lot].review, Review::Open(2));
        assert_eq!(world.book, original_book);
        world.audit().unwrap();
    }
    println!("prior review clearance withheld; second hold and both books unchanged");
    for blocked in [
        AcceptConfirmedFixture,
        RefuseConfirmedFixture,
        RedeemConfirmedFixture,
    ] {
        assert_eq!(world.apply_lot(ticket, blocked), Ok(Reviewing));
    }
    assert_eq!(
        world.apply_lot(ticket, ReviewClearedFixture(2)),
        Ok(Applied)
    );
    assert_eq!(
        world.apply_lot(ticket, ReviewRequiredFixture(2)),
        Ok(Unchanged)
    );
    assert_eq!(
        world.apply_lot(ticket, ReviewClearedFixture(2)),
        Ok(Unchanged)
    );
    assert_eq!(world.lots[lot].review, Review::Cleared(2));
    assert_eq!(world.book, original_book);
    world.audit().unwrap();
}

#[test]
fn e04_review_clearance_scoped_to_ticket_and_recovery_still_needs_return_record() {
    use Domain::*;
    use Outcome::*;
    use TransferEvent::*;
    let mut world = World::new();
    let lot = 3;
    assert_eq!(
        world.apply_lot(world.ticket(lot), IssueFixture),
        Ok(Applied)
    );
    assert_eq!(world.apply_lot(world.ticket(lot), Prepare(B)), Ok(Applied));
    let old = world.ticket(lot);
    assert_eq!(world.apply_lot(old, ExportConfirmedFixture), Ok(Applied));
    assert_eq!(
        world.apply_lot(old, ReviewClearedFixture(1)),
        Ok(ReviewRevisionMismatch)
    );
    assert_eq!(
        world.apply_lot(old, ReviewRequiredFixture(0)),
        Ok(ReviewRevisionMismatch)
    );
    assert_eq!(world.apply_lot(old, ReviewRequiredFixture(1)), Ok(Applied));
    assert_eq!(world.apply_lot(old, ReviewClearedFixture(1)), Ok(Applied));
    assert_eq!(world.apply_lot(old, RefuseConfirmedFixture), Ok(Applied));
    assert_eq!(world.apply_lot(old, RedeemConfirmedFixture), Ok(WrongStage));
    assert_eq!(
        world.apply(Event::SetLink {
            from: B,
            to: A,
            state: Link::Temporary
        }),
        Ok(Applied)
    );
    assert_eq!(
        world.apply_lot(old, RefusalRecordArrivedFixture),
        Ok(TemporaryPartition)
    );
    assert_eq!(
        world.apply_lot(old, TimeoutObserved),
        Ok(NoEffectObservation)
    );
    assert_eq!(world.apply_lot(old, RedeemConfirmedFixture), Ok(WrongStage));
    assert_eq!(
        world.apply(Event::SetLink {
            from: B,
            to: A,
            state: Link::Open
        }),
        Ok(Applied)
    );
    assert_eq!(
        world.apply_lot(old, RefusalRecordArrivedFixture),
        Ok(Applied)
    );
    assert_eq!(world.apply_lot(old, RedeemConfirmedFixture), Ok(Applied));
    assert_eq!(world.apply_lot(old, RedeemConfirmedFixture), Ok(WrongStage));
    assert_eq!(world.apply_lot(old, Prepare(S)), Ok(Applied));
    let next = world.ticket(lot);
    assert_eq!(world.apply_lot(next, ReviewRequiredFixture(1)), Ok(Applied));
    let before = world.clone();
    assert_eq!(
        world.apply_lot(old, ReviewClearedFixture(1)),
        Ok(StaleTicket)
    );
    assert_eq!(
        world.apply_lot(old, RedeemConfirmedFixture),
        Ok(StaleTicket)
    );
    assert_eq!(world, before);
    assert_eq!(world.lots[lot].review, Review::Open(1));
    assert_eq!(world.lots[lot].target, S);
    world.audit().unwrap();
}

// B09 timing prerequisite only; no version validator or handoff in World.
#[path = "b09_delay_window_fixture.rs"]
mod b09_delay_window_fixture;
