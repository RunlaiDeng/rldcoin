//! Deterministic delayed-input schedule for the existing B07 accounting model.
//! Coupon availability, arrival and confirmed results are synthetic fixture inputs.
//! These tests do not model packet carriage, handoff or version compatibility.

use super::{Atoms, Domain, Event, Kind, Outcome, Stage, Ticket, TransferEvent, World};

const LOT: usize = 1; // Exactly one smallest issued unit after IssueFixture.
const AMOUNT: Atoms = 1;
const JULIAN_YEAR_SECONDS: u32 = 31_557_600;
const ONE_WAY: u32 = (JULIAN_YEAR_SECONDS / 100) * 424;
const TWO_WAY: u32 = 2 * ONE_WAY;
const FRESH_FIRST_ARRIVAL: u32 = 3 * ONE_WAY;

fn apply(world: &mut World, event: Event, expected: Outcome) {
    assert_eq!(
        world.apply(event),
        Ok(expected),
        "at t={} seconds: {event:?}",
        world.tick
    );
    world.audit().expect("both accounting books reconcile");
}

fn at(world: &mut World, absolute_seconds: u32) {
    let previous = u32::try_from(world.tick).expect("nonnegative fixture clock");
    let delta = absolute_seconds
        .checked_sub(previous)
        .expect("monotone test schedule");
    apply(world, Event::Tick(delta), Outcome::Applied);
    assert_eq!(world.tick, i64::from(absolute_seconds));
}

fn booked(world: &World, stage: Stage, origin_available: Atoms, in_flight: Atoms, target: Atoms) {
    let issued = &world.book[Kind::Issued.index()];
    assert_eq!(world.lots[LOT].stage, stage);
    assert_eq!(world.lots[LOT].amount, AMOUNT);
    assert_eq!(world.issued_cumulative, AMOUNT);
    assert_eq!(
        issued[Domain::A.index()],
        [origin_available, in_flight, 0, 0]
    );
    assert_eq!(issued[Domain::B.index()], [0, 0, target, 0]);
    assert_eq!(issued[Domain::S.index()], [0; 4]);
}

fn issue_at_origin() -> World {
    let mut world = World::new();
    let issuance = Event::Lot(world.ticket(LOT), TransferEvent::IssueFixture);
    apply(&mut world, issuance, Outcome::Applied);
    booked(&world, Stage::Source, AMOUNT, 0, 0);
    world
}

fn export_with_available_coupon_fixture(world: &mut World) -> Ticket {
    let prepare = Event::Lot(world.ticket(LOT), TransferEvent::Prepare(Domain::B));
    apply(world, prepare, Outcome::Applied);
    let ticket = world.ticket(LOT);
    apply(
        world,
        Event::Lot(ticket, TransferEvent::ExportConfirmedFixture),
        Outcome::Applied,
    );
    booked(world, Stage::Flight, 0, AMOUNT, 0);
    ticket
}

fn observe_only(world: &mut World, ticket: Ticket) {
    use TransferEvent::*;
    for observation in [RelayObserved, TimeoutObserved] {
        let before = world.clone();
        apply(
            world,
            Event::Lot(ticket, observation),
            Outcome::NoEffectObservation,
        );
        assert_eq!(*world, before);
    }
}

fn only_one_import(world: &mut World, ticket: Ticket) {
    use TransferEvent::*;
    apply(
        world,
        Event::Lot(ticket, AcceptConfirmedFixture),
        Outcome::Applied,
    );
    booked(world, Stage::Destination, 0, 0, AMOUNT);
    let after = world.clone();
    for already_closed in [
        AcceptConfirmedFixture,
        RefuseConfirmedFixture,
        RedeemConfirmedFixture,
    ] {
        apply(
            world,
            Event::Lot(ticket, already_closed),
            Outcome::WrongStage,
        );
        assert_eq!(*world, after);
    }
}

#[test]
fn b09_prepositioned_one_way_arrival_waits_for_existing_local_window() {
    use TransferEvent::*;

    assert_eq!(ONE_WAY, 133_804_224);
    let mut world = issue_at_origin();
    let ticket = export_with_available_coupon_fixture(&mut world); // t=0
    at(&mut world, ONE_WAY - 1); // No complete-packet input before arrival.
    observe_only(&mut world, ticket);
    booked(&world, Stage::Flight, 0, AMOUNT, 0);

    // B's existing fixture accepts only phases 0..=3 modulo 11. Arrival
    // is phase 4, the first closed second; the next opening is t+7.
    at(&mut world, ONE_WAY);
    let import = Event::Lot(ticket, AcceptConfirmedFixture);
    let before = world.clone();
    apply(&mut world, import, Outcome::ClosedLocalWindow);
    assert_eq!(world, before);
    at(&mut world, ONE_WAY + 6);
    apply(&mut world, import, Outcome::ClosedLocalWindow);
    booked(&world, Stage::Flight, 0, AMOUNT, 0);
    at(&mut world, ONE_WAY + 7);
    only_one_import(&mut world, ticket);
}

#[test]
fn b09_fresh_coupon_request_schedules_three_legs_without_early_credit() {
    assert_eq!(TWO_WAY, 267_608_448);
    assert_eq!(FRESH_FIRST_ARRIVAL, 401_412_672);
    let mut world = issue_at_origin();

    // The source fixture has no coupon at t=0. Request A→B and coupon
    // B→A are schedule markers only, not World operations.
    at(&mut world, ONE_WAY);
    booked(&world, Stage::Source, AMOUNT, 0, 0);
    at(&mut world, TWO_WAY - 1);
    booked(&world, Stage::Source, AMOUNT, 0, 0);
    at(&mut world, TWO_WAY);
    let ticket = export_with_available_coupon_fixture(&mut world);
    at(&mut world, FRESH_FIRST_ARRIVAL - 1);
    observe_only(&mut world, ticket);
    booked(&world, Stage::Flight, 0, AMOUNT, 0);
    at(&mut world, FRESH_FIRST_ARRIVAL); // phase 1 is inside B's toy window.
    only_one_import(&mut world, ticket);

    // A much later repeat of the same delivery is not a new terminal event.
    at(&mut world, 4 * ONE_WAY);
    let after = world.clone();
    apply(
        &mut world,
        Event::Lot(ticket, TransferEvent::AcceptConfirmedFixture),
        Outcome::WrongStage,
    );
    assert_eq!(world, after);
}
