//! Pure application-level travel-wallet projection. All observations are test fixtures.
#![cfg(test)]

type Atoms = u128;
type Moment = u64;
type TransferId = &'static str;
type Traveler = &'static str;
type CurrencyFixture = &'static str;

const ATOMS_PER_RLD: Atoms = 1_000_000_000_000_000_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Domain {
    Earth,
    Ship,
    Base,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Trip {
    currency: CurrencyFixture,
    origin: Domain,
    destination: Domain,
    traveler: Traveler,
    transfer: TransferId,
    planned_principal: Atoms,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Observation {
    // Both values are in the clock of this observation's own local session.
    at: Moment,
    valid_before: Moment,
}

impl Observation {
    fn is_current(self, now: Moment) -> bool {
        self.at <= now && now < self.valid_before
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Progress {
    PlannedOnly,
    AlreadyReleased,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReceiverFixture {
    currency: CurrencyFixture,
    from: Domain,
    to: Domain,
    observation: Observation,
    accepting: bool,
    local_capacity: Atoms,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HoldReason {
    NoCheckedReceiver,
    WrongRoute,
    WrongCurrency,
    ReceiverCheckNotCurrent,
    ReceiverUnavailable,
    InvalidPlan,
    InsufficientReceiverCapacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DepartureView {
    Hold(HoldReason),
    ManualReviewAvailable,
    TrackExistingTransfer,
}

fn departure(
    trip: Trip,
    progress: Progress,
    receiver: Option<ReceiverFixture>,
    now_in_receiver_session: Moment,
) -> DepartureView {
    use DepartureView::*;
    use HoldReason::*;
    if progress == Progress::AlreadyReleased {
        return TrackExistingTransfer;
    }
    if trip.origin == trip.destination || trip.planned_principal == 0 || trip.transfer.is_empty() {
        return Hold(InvalidPlan);
    }
    let Some(f) = receiver else {
        return Hold(NoCheckedReceiver);
    };
    if (f.from, f.to) != (trip.origin, trip.destination) {
        return Hold(WrongRoute);
    }
    if f.currency != trip.currency {
        return Hold(WrongCurrency);
    }
    if !f.observation.is_current(now_in_receiver_session) {
        return Hold(ReceiverCheckNotCurrent);
    }
    if !f.accepting {
        return Hold(ReceiverUnavailable);
    }
    if f.local_capacity < trip.planned_principal {
        return Hold(InsufficientReceiverCapacity);
    }
    ManualReviewAvailable
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OriginView {
    OutcomeUnknown,
    RelayOnly,
    DestinationReceiptRecordedAtOrigin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControlFixture {
    TravelerCanAct,
    Unknown,
    NotPermitted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ImportFixture {
    transfer: TransferId,
    principal: Atoms,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BookingFixture {
    Neither,
    QuoteOnly { valid_before: Moment },
    IndependentlyConfirmedLocalRight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocalObservationFixture {
    currency: CurrencyFixture,
    domain: Domain,
    traveler: Traveler,
    view_revision: u64,
    observation: Observation,
    settled_principal: Atoms,
    held_principal: Atoms,
    separate_fee_reserve: Atoms,
    control: ControlFixture,
    checked_import: Option<ImportFixture>,
    booking: BookingFixture,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalEvidence {
    Missing,
    CachedOrRelayReport,
    CheckedHere(LocalObservationFixture),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ArrivalSession {
    now: Moment,
    latest_known_local_revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EvidenceIssue {
    MissingLocalObservation,
    OriginOrCacheIsNotLocalEvidence,
    WrongDomainOrTraveler,
    WrongCurrency,
    ObservationNotCurrent,
    OlderThanKnownLocalRevision,
    HoldsExceedSettledPrincipal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransferLine {
    NotVerifiedHere,
    NotFoundInLocalObservation,
    ConflictingLocalImportRecord,
    CheckedLocalImport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StayLine {
    Unverified,
    NoBookingRecorded,
    QuoteNotAStayRight,
    ExpiredQuote,
    LocalStayRightConfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocalView {
    observed_at: Moment,
    revision: u64,
    settled_principal: Atoms,
    held_principal: Atoms,
    uncommitted_principal: Atoms,
    separate_fee_reserve: Atoms,
    control: ControlFixture,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ArrivalView {
    destination: Domain,
    origin: OriginView,
    local: Result<LocalView, EvidenceIssue>,
    transfer: TransferLine,
    stay: StayLine,
}

fn project_arrival(
    trip: Trip,
    evidence: LocalEvidence,
    origin: OriginView,
    session: ArrivalSession,
) -> ArrivalView {
    use EvidenceIssue::*;
    let unavailable = |issue| ArrivalView {
        destination: trip.destination,
        origin,
        local: Err(issue),
        transfer: TransferLine::NotVerifiedHere,
        stay: StayLine::Unverified,
    };
    let f = match evidence {
        LocalEvidence::Missing => return unavailable(MissingLocalObservation),
        LocalEvidence::CachedOrRelayReport => return unavailable(OriginOrCacheIsNotLocalEvidence),
        LocalEvidence::CheckedHere(f) => f,
    };
    if (f.domain, f.traveler) != (trip.destination, trip.traveler) {
        return unavailable(WrongDomainOrTraveler);
    }
    if f.currency != trip.currency {
        return unavailable(WrongCurrency);
    }
    if !f.observation.is_current(session.now) {
        return unavailable(ObservationNotCurrent);
    }
    if f.view_revision < session.latest_known_local_revision {
        return unavailable(OlderThanKnownLocalRevision);
    }
    let Some(uncommitted_principal) = f.settled_principal.checked_sub(f.held_principal) else {
        return unavailable(HoldsExceedSettledPrincipal);
    };
    let transfer = match f.checked_import {
        Some(e) if (e.transfer, e.principal) == (trip.transfer, trip.planned_principal) => {
            TransferLine::CheckedLocalImport
        }
        Some(_) => TransferLine::ConflictingLocalImportRecord,
        None => TransferLine::NotFoundInLocalObservation,
    };
    let stay = match f.booking {
        BookingFixture::Neither => StayLine::NoBookingRecorded,
        BookingFixture::QuoteOnly { valid_before } if session.now >= valid_before => {
            StayLine::ExpiredQuote
        }
        BookingFixture::QuoteOnly { .. } => StayLine::QuoteNotAStayRight,
        BookingFixture::IndependentlyConfirmedLocalRight => StayLine::LocalStayRightConfirmed,
    };
    ArrivalView {
        destination: trip.destination,
        origin,
        local: Ok(LocalView {
            observed_at: f.observation.at,
            revision: f.view_revision,
            settled_principal: f.settled_principal,
            held_principal: f.held_principal,
            uncommitted_principal,
            separate_fee_reserve: f.separate_fee_reserve,
            control: f.control,
        }),
        transfer,
        stay,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestView {
    InvalidZeroPrincipal,
    NoObservedCurrentLocalFunds,
    TravelerAuthorityUnverified,
    TravelerCannotAct,
    InsufficientLocalPrincipal,
    InsufficientFeeReserve,
    LocalConditionsMetAtObservation,
}

// Display/preflight only; a successful projection carries no execution authority.
fn check_proposed_local_purchase(view: ArrivalView, principal: Atoms, fee: Atoms) -> RequestView {
    use RequestView::*;
    if principal == 0 {
        return InvalidZeroPrincipal;
    }
    let Ok(local) = view.local else {
        return NoObservedCurrentLocalFunds;
    };
    match local.control {
        ControlFixture::Unknown => return TravelerAuthorityUnverified,
        ControlFixture::NotPermitted => return TravelerCannotAct,
        ControlFixture::TravelerCanAct => {}
    }
    if principal > local.uncommitted_principal {
        return InsufficientLocalPrincipal;
    }
    if fee > local.separate_fee_reserve {
        return InsufficientFeeReserve;
    }
    LocalConditionsMetAtObservation
}

const fn whole(units: Atoms) -> Atoms {
    match units.checked_mul(ATOMS_PER_RLD) {
        Some(amount) => amount,
        None => panic!("fixture overflows atom precision"),
    }
}

const TRIP: Trip = Trip {
    currency: "research-currency-fixture",
    origin: Domain::Earth,
    destination: Domain::Base,
    traveler: "traveler-example",
    transfer: "base-preposition-example",
    planned_principal: whole(50),
};
const CURRENT: Observation = Observation {
    at: 10,
    valid_before: 20,
};
const SESSION: ArrivalSession = ArrivalSession {
    now: 12,
    latest_known_local_revision: 3,
};

fn receiver() -> ReceiverFixture {
    ReceiverFixture {
        currency: TRIP.currency,
        from: Domain::Earth,
        to: Domain::Base,
        observation: CURRENT,
        accepting: true,
        local_capacity: whole(50),
    }
}

fn local() -> LocalObservationFixture {
    LocalObservationFixture {
        currency: TRIP.currency,
        domain: Domain::Base,
        traveler: TRIP.traveler,
        view_revision: 3,
        observation: CURRENT,
        settled_principal: whole(38),
        held_principal: 0,
        separate_fee_reserve: 3,
        control: ControlFixture::TravelerCanAct,
        checked_import: Some(ImportFixture {
            transfer: TRIP.transfer,
            principal: whole(50),
        }),
        booking: BookingFixture::IndependentlyConfirmedLocalRight,
    }
}

#[test]
fn e05_departure_checks_exact_route_currency_units_and_current_readiness() {
    let r = receiver();
    for (input, now, expected) in [
        (None, 12, HoldReason::NoCheckedReceiver),
        (
            Some(ReceiverFixture {
                accepting: false,
                ..r
            }),
            12,
            HoldReason::ReceiverUnavailable,
        ),
        (
            Some(ReceiverFixture {
                to: Domain::Ship,
                ..r
            }),
            12,
            HoldReason::WrongRoute,
        ),
        (
            Some(ReceiverFixture {
                currency: "other-fixture",
                ..r
            }),
            12,
            HoldReason::WrongCurrency,
        ),
        (Some(r), 20, HoldReason::ReceiverCheckNotCurrent),
        (Some(r), 9, HoldReason::ReceiverCheckNotCurrent),
        (
            Some(ReceiverFixture {
                local_capacity: whole(50) - 1,
                ..r
            }),
            12,
            HoldReason::InsufficientReceiverCapacity,
        ),
    ] {
        assert_eq!(
            departure(TRIP, Progress::PlannedOnly, input, now),
            DepartureView::Hold(expected)
        );
    }
    let invalid = Trip {
        planned_principal: 0,
        ..TRIP
    };
    assert_eq!(
        departure(invalid, Progress::PlannedOnly, Some(r), 12),
        DepartureView::Hold(HoldReason::InvalidPlan)
    );
    assert_eq!(
        departure(TRIP, Progress::PlannedOnly, Some(r), 12),
        DepartureView::ManualReviewAvailable
    );
}

#[test]
fn e05_after_release_loss_of_contact_never_suggests_a_fresh_send() {
    for input in [
        None,
        Some(receiver()),
        Some(ReceiverFixture {
            accepting: false,
            ..receiver()
        }),
    ] {
        assert_eq!(
            departure(TRIP, Progress::AlreadyReleased, input, 100),
            DepartureView::TrackExistingTransfer
        );
    }
}

#[test]
fn e03_known_local_zero_is_distinct_from_unverified_even_if_origin_has_receipt() {
    let source = OriginView::DestinationReceiptRecordedAtOrigin;
    for (evidence, issue) in [
        (
            LocalEvidence::Missing,
            EvidenceIssue::MissingLocalObservation,
        ),
        (
            LocalEvidence::CachedOrRelayReport,
            EvidenceIssue::OriginOrCacheIsNotLocalEvidence,
        ),
    ] {
        let screen = project_arrival(TRIP, evidence, source, SESSION);
        assert_eq!(screen.origin, source);
        assert_eq!(screen.local, Err(issue));
        assert_eq!(screen.transfer, TransferLine::NotVerifiedHere);
        assert_eq!(
            check_proposed_local_purchase(screen, 1, 0),
            RequestView::NoObservedCurrentLocalFunds
        );
    }
    let here = LocalObservationFixture {
        settled_principal: 0,
        checked_import: None,
        booking: BookingFixture::Neither,
        ..local()
    };
    let screen = project_arrival(TRIP, LocalEvidence::CheckedHere(here), source, SESSION);
    assert_eq!(
        (
            screen.destination,
            screen.local.unwrap().uncommitted_principal
        ),
        (Domain::Base, 0)
    );
    assert_eq!(screen.transfer, TransferLine::NotFoundInLocalObservation);
    assert_eq!(screen.stay, StayLine::NoBookingRecorded);
    assert_eq!(
        check_proposed_local_purchase(screen, 1, 0),
        RequestView::InsufficientLocalPrincipal
    );
}

#[test]
fn e03_true_local_observation_stays_usable_when_origin_receipt_is_lost_or_only_relayed() {
    for origin in [
        OriginView::OutcomeUnknown,
        OriginView::RelayOnly,
        OriginView::DestinationReceiptRecordedAtOrigin,
    ] {
        let view = project_arrival(TRIP, LocalEvidence::CheckedHere(local()), origin, SESSION);
        let b = view.local.unwrap();
        assert_eq!((b.observed_at, b.revision), (10, 3));
        assert_eq!(view.origin, origin);
        assert_eq!(view.transfer, TransferLine::CheckedLocalImport);
        assert_eq!(view.stay, StayLine::LocalStayRightConfirmed);
        assert_eq!(b.uncommitted_principal, whole(38)); // not 38 + 50
        assert_eq!(
            check_proposed_local_purchase(view, whole(38), 3),
            RequestView::LocalConditionsMetAtObservation
        );
    }
}

#[test]
fn e03_wrong_party_domain_or_old_observation_cannot_unlock_local_view() {
    let base = local();
    for (f, session, issue) in [
        (
            LocalObservationFixture {
                domain: Domain::Ship,
                ..base
            },
            SESSION,
            EvidenceIssue::WrongDomainOrTraveler,
        ),
        (
            LocalObservationFixture {
                traveler: "other",
                ..base
            },
            SESSION,
            EvidenceIssue::WrongDomainOrTraveler,
        ),
        (
            LocalObservationFixture {
                currency: "other-fixture",
                ..base
            },
            SESSION,
            EvidenceIssue::WrongCurrency,
        ),
        (
            base,
            ArrivalSession { now: 20, ..SESSION },
            EvidenceIssue::ObservationNotCurrent,
        ),
        (
            LocalObservationFixture {
                view_revision: 2,
                ..base
            },
            SESSION,
            EvidenceIssue::OlderThanKnownLocalRevision,
        ),
        (
            LocalObservationFixture {
                held_principal: base.settled_principal + 1,
                ..base
            },
            SESSION,
            EvidenceIssue::HoldsExceedSettledPrincipal,
        ),
    ] {
        let view = project_arrival(
            TRIP,
            LocalEvidence::CheckedHere(f),
            OriginView::OutcomeUnknown,
            session,
        );
        assert_eq!(view.local, Err(issue));
        assert_eq!(view.stay, StayLine::Unverified);
        assert_eq!(view.transfer, TransferLine::NotVerifiedHere);
    }
}

#[test]
fn e03_availability_checks_rights_holds_and_fee_in_independent_integer_buckets() {
    let base = LocalObservationFixture {
        held_principal: 1,
        booking: BookingFixture::QuoteOnly { valid_before: 20 },
        ..local()
    };
    let checked = |b| {
        project_arrival(
            TRIP,
            LocalEvidence::CheckedHere(b),
            OriginView::OutcomeUnknown,
            SESSION,
        )
    };
    let spend = whole(38) - 1;
    let view = checked(base);
    assert_eq!(view.stay, StayLine::QuoteNotAStayRight);
    let display = view.local.unwrap();
    assert_eq!(
        (
            display.settled_principal,
            display.held_principal,
            display.uncommitted_principal
        ),
        (whole(38), 1, spend)
    );
    assert_eq!(
        check_proposed_local_purchase(view, 0, 0),
        RequestView::InvalidZeroPrincipal
    );
    assert_eq!(
        check_proposed_local_purchase(view, spend + 1, 1),
        RequestView::InsufficientLocalPrincipal
    );
    assert_eq!(
        check_proposed_local_purchase(view, spend, 4),
        RequestView::InsufficientFeeReserve
    );
    assert_eq!(
        check_proposed_local_purchase(view, spend, 3),
        RequestView::LocalConditionsMetAtObservation
    );
    for (control, expected) in [
        (
            ControlFixture::Unknown,
            RequestView::TravelerAuthorityUnverified,
        ),
        (ControlFixture::NotPermitted, RequestView::TravelerCannotAct),
    ] {
        let view = checked(LocalObservationFixture { control, ..base });
        assert_eq!(view.local.unwrap().uncommitted_principal, spend);
        assert_eq!(check_proposed_local_purchase(view, 1, 0), expected);
    }
}

#[test]
fn e03_old_quote_and_mismatched_import_do_not_change_the_observed_balance() {
    let b = LocalObservationFixture {
        checked_import: Some(ImportFixture {
            transfer: TRIP.transfer,
            principal: whole(50) - 1,
        }),
        booking: BookingFixture::QuoteOnly { valid_before: 12 },
        ..local()
    };
    let view = project_arrival(
        TRIP,
        LocalEvidence::CheckedHere(b),
        OriginView::OutcomeUnknown,
        SESSION,
    );
    assert_eq!(view.transfer, TransferLine::ConflictingLocalImportRecord);
    assert_eq!(view.stay, StayLine::ExpiredQuote);
    assert_eq!(view.local.unwrap().uncommitted_principal, whole(38));
}
