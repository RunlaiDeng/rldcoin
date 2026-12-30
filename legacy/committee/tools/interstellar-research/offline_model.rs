//! Offline reference accounting model. No network, keys, signatures, or real assets.
//! Compile as a test binary; a passing test is not protocol acceptance.

use std::collections::BTreeMap;

type Amount = u128;
const ATOMS_PER_RLD: Amount = 1_000_000_000_000_000_000_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reject {
    Overflow,
    Invalid,
    NotAuthorized,
    OrderLimit,
    PeriodLimit,
    StalePeriodOpening,
    SkippedPeriodOpening,
    ReinvestmentLimit,
    InsufficientFunds,
    Conflict,
    NotFound,
    Incomplete,
    WrongDomain,
}

type ModelResult<T> = Result<T, Reject>;

fn add(a: Amount, b: Amount) -> ModelResult<Amount> {
    a.checked_add(b).ok_or(Reject::Overflow)
}

fn sub(a: Amount, b: Amount) -> ModelResult<Amount> {
    a.checked_sub(b).ok_or(Reject::InsufficientFunds)
}

fn rld(value: Amount) -> ModelResult<Amount> {
    value.checked_mul(ATOMS_PER_RLD).ok_or(Reject::Overflow)
}

fn valid_id(id: &str) -> ModelResult<()> {
    if id.trim().is_empty() {
        Err(Reject::Invalid)
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Effect {
    Applied,
    AlreadyApplied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Purpose {
    Power,
    Storage,
    Equipment,
    Lodging,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Funding {
    Operating,
    Reinvestment,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Order {
    id: String,
    supplier: String,
    purpose: Purpose,
    principal: Amount,
    fee: Amount,
    funding: Funding,
}

impl Order {
    fn total(&self) -> ModelResult<Amount> {
        valid_id(&self.id)?;
        valid_id(&self.supplier)?;
        if self.principal == 0 {
            return Err(Reject::Invalid);
        }
        add(self.principal, self.fee)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Policy {
    fixed_contracts: BTreeMap<String, Order>,
    // Business identities and eligible categories are configured independently
    // of any suggestion. This fixture does not implement identity verification.
    vendor_purposes: BTreeMap<String, Vec<Purpose>>,
    per_order: Amount,
    per_period: Amount,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReinvestmentApproval {
    basis_points: u16,
    cap: Amount,
}

// A modeled local account's already-authorized period-opening fact, not an
// authenticated message, a clock tick, or the suggestion of an AI agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PeriodOpening {
    period: u64,
    reinvestment: Option<ReinvestmentApproval>,
}

fn reinvestment_cap(
    prior_net_income: Amount,
    approval: Option<ReinvestmentApproval>,
) -> ModelResult<Amount> {
    let Some(approval) = approval else {
        return Ok(0);
    };
    if approval.basis_points > 10_000 {
        return Err(Reject::Invalid);
    }
    let bps = Amount::from(approval.basis_points);
    // Split before multiplying so large valid amounts do not overflow
    // on the intermediate product. Round down to the atomic unit.
    let quotient = (prior_net_income / 10_000)
        .checked_mul(bps)
        .ok_or(Reject::Overflow)?;
    let remainder = (prior_net_income % 10_000)
        .checked_mul(bps)
        .ok_or(Reject::Overflow)?
        / 10_000;
    Ok(add(quotient, remainder)?.min(approval.cap))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OrderState {
    Reserved,
    Committed,
    Settled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OrderEntry {
    order: Order,
    state: OrderState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Invoice {
    amount: Amount,
    received: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Snapshot {
    total: Amount,
    protected: Amount,
    reserved: Amount,
    unoccupied: Amount,
    authorization_remaining: Amount,
    reinvestment_remaining: Amount,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OperatingBook {
    policy: Policy,
    total: Amount,
    protected: Amount,
    period: u64,
    last_opening: Option<PeriodOpening>,
    reserved: Amount,
    period_used: Amount,
    reinvestment_cap: Amount,
    reinvestment_used: Amount,
    period_net_income: Amount,
    entries: BTreeMap<String, OrderEntry>,
    invoices: BTreeMap<String, Invoice>,
}

impl OperatingBook {
    fn new(total: Amount, protected: Amount, policy: Policy) -> ModelResult<Self> {
        sub(total, protected)?;
        for (id, order) in &policy.fixed_contracts {
            if id != &order.id || order.funding != Funding::Operating {
                return Err(Reject::Invalid);
            }
            order.total()?;
        }
        Ok(Self {
            policy,
            total,
            protected,
            period: 0,
            last_opening: None,
            reserved: 0,
            period_used: 0,
            reinvestment_cap: 0,
            reinvestment_used: 0,
            period_net_income: 0,
            entries: BTreeMap::new(),
            invoices: BTreeMap::new(),
        })
    }

    fn snapshot(&self) -> ModelResult<Snapshot> {
        Ok(Snapshot {
            total: self.total,
            protected: self.protected,
            reserved: self.reserved,
            unoccupied: sub(sub(self.total, self.protected)?, self.reserved)?,
            // A prior-period obligation may exceed a newly allowed cap.
            // That stops new commitments, but does not erase the old order.
            authorization_remaining: self.policy.per_period.saturating_sub(self.period_used),
            reinvestment_remaining: self.reinvestment_cap.saturating_sub(self.reinvestment_used),
        })
    }

    // The fixed-contract path uses terms from the owner's policy, not the
    // supplier's or model's proposed changes.
    fn reserve_fixed(&mut self, id: &str) -> ModelResult<Effect> {
        let contract = self
            .policy
            .fixed_contracts
            .get(id)
            .cloned()
            .ok_or(Reject::NotFound)?;
        self.reserve_checked(contract)
    }

    // A suggestion is untrusted input, not a grant of operating authority.
    fn reserve_suggestion(&mut self, order: Order) -> ModelResult<Effect> {
        if self.policy.fixed_contracts.contains_key(&order.id) {
            return Err(Reject::NotAuthorized);
        }
        let purposes = self
            .policy
            .vendor_purposes
            .get(&order.supplier)
            .ok_or(Reject::NotAuthorized)?;
        if !purposes.contains(&order.purpose)
            || (order.purpose == Purpose::Equipment) != (order.funding == Funding::Reinvestment)
        {
            return Err(Reject::NotAuthorized);
        }
        self.reserve_checked(order)
    }

    fn reserve_checked(&mut self, order: Order) -> ModelResult<Effect> {
        let amount = order.total()?;
        if let Some(existing) = self.entries.get(&order.id) {
            return if existing.order == order {
                Ok(Effect::AlreadyApplied)
            } else {
                Err(Reject::Conflict)
            };
        }
        if amount > self.policy.per_order {
            return Err(Reject::OrderLimit);
        }
        let current = self.snapshot()?;
        if amount > current.authorization_remaining {
            return Err(Reject::PeriodLimit);
        }
        let new_reinvestment = if order.funding == Funding::Reinvestment {
            if amount > current.reinvestment_remaining {
                return Err(Reject::ReinvestmentLimit);
            }
            add(self.reinvestment_used, amount)?
        } else {
            self.reinvestment_used
        };
        if amount > current.unoccupied {
            return Err(Reject::InsufficientFunds);
        }
        let new_reserved = add(self.reserved, amount)?;
        let new_period_used = add(self.period_used, amount)?;
        self.entries.insert(
            order.id.clone(),
            OrderEntry {
                order,
                state: OrderState::Reserved,
            },
        );
        self.reinvestment_used = new_reinvestment;
        self.reserved = new_reserved;
        self.period_used = new_period_used;
        Ok(Effect::Applied)
    }

    // Test fixture: caller represents an independent acceptor who supplies
    // the verified, exact terms. This type is not an authentication boundary.
    fn record_accepted_terms(&mut self, accepted: &Order) -> ModelResult<Effect> {
        let entry = self.entries.get_mut(&accepted.id).ok_or(Reject::NotFound)?;
        if &entry.order != accepted {
            return Err(Reject::Conflict);
        }
        if entry.state != OrderState::Reserved {
            return Ok(Effect::AlreadyApplied);
        }
        entry.state = OrderState::Committed;
        Ok(Effect::Applied)
    }

    // Test fixture: caller supplies the modeled exact, final payment event.
    fn settle_confirmed(&mut self, confirmed: &Order) -> ModelResult<Effect> {
        let entry = self.entries.get_mut(&confirmed.id).ok_or(Reject::NotFound)?;
        if &entry.order != confirmed {
            return Err(Reject::Conflict);
        }
        match entry.state {
            OrderState::Reserved => return Err(Reject::NotAuthorized),
            OrderState::Settled => return Ok(Effect::AlreadyApplied),
            OrderState::Committed => (),
        }
        let amount = entry.order.total()?;
        let new_reserved = sub(self.reserved, amount)?;
        let new_total = sub(self.total, amount)?;
        sub(sub(new_total, self.protected)?, new_reserved)?;
        self.reserved = new_reserved;
        self.total = new_total;
        // The same order was counted on reserve; settlement must not debit
        // the period or reinvestment authorization a second time.
        entry.state = OrderState::Settled;
        Ok(Effect::Applied)
    }

    fn issue_invoice(&mut self, id: &str, amount: Amount) -> ModelResult<Effect> {
        valid_id(id)?;
        if amount == 0 {
            return Err(Reject::Invalid);
        }
        if let Some(existing) = self.invoices.get(id) {
            return if existing.amount == amount {
                Ok(Effect::AlreadyApplied)
            } else {
                Err(Reject::Conflict)
            };
        }
        self.invoices
            .insert(id.to_owned(), Invoice { amount, received: false });
        Ok(Effect::Applied)
    }

    // For this model the entire invoice is received once, as already-verified
    // net service income. Partial receipts and verification are out of scope.
    fn record_confirmed_net_receipt(&mut self, id: &str, amount: Amount) -> ModelResult<Effect> {
        let invoice = self.invoices.get_mut(id).ok_or(Reject::NotFound)?;
        if invoice.amount != amount {
            return Err(Reject::Conflict);
        }
        if invoice.received {
            return Ok(Effect::AlreadyApplied);
        }
        let new_total = add(self.total, amount)?;
        let new_income = add(self.period_net_income, amount)?;
        self.total = new_total;
        self.period_net_income = new_income;
        invoice.received = true;
        Ok(Effect::Applied)
    }

    fn apply_local_period_opening(&mut self, opening: PeriodOpening) -> ModelResult<Effect> {
        if opening.period == 0 || opening.period < self.period {
            return Err(Reject::StalePeriodOpening);
        }
        if opening.period == self.period {
            return if self.last_opening == Some(opening) {
                Ok(Effect::AlreadyApplied)
            } else {
                Err(Reject::Conflict)
            };
        }
        let next = self.period.checked_add(1).ok_or(Reject::Overflow)?;
        if opening.period != next {
            return Err(Reject::SkippedPeriodOpening);
        }
        // Check before mutation; a conflicting/replayed opening cannot reset
        // actually used authorization or net income gathered in this period.
        let cap = reinvestment_cap(self.period_net_income, opening.reinvestment)?;
        let pending_reinvestment = self.entries.values()
            .filter(|e| e.state != OrderState::Settled && e.order.funding == Funding::Reinvestment)
            .try_fold(0, |sum, entry| add(sum, entry.order.total()?))?;
        self.period = next;
        self.last_opening = Some(opening);
        self.period_used = self.reserved;
        self.reinvestment_used = pending_reinvestment;
        self.reinvestment_cap = cap;
        self.period_net_income = 0;
        Ok(Effect::Applied)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Domain {
    A,
    S,
    B,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Transfer {
    id: String,
    from: Domain,
    to: Domain,
    amount: Amount,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Cargo {
    transfer: Transfer,
    // This is an input set by the simulation only, not a verified chain proof.
    complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ModeledReceipt(Transfer);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OriginView {
    DestinationUnknown,
    DestinationReceiptRecorded,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct LocalPurchase {
    id: String,
    supplier: String,
    purpose: Purpose,
    amount: Amount,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct TravelWallet {
    domain: Domain,
    spendable: Amount,
    outbound: BTreeMap<String, Transfer>,
    inbound: BTreeMap<(Domain, String), Transfer>,
    known_receipts: BTreeMap<String, ModeledReceipt>,
    receipts_by_order: BTreeMap<String, LocalPurchase>,
    local_suppliers: BTreeMap<String, Amount>,
}

impl TravelWallet {
    fn fixture(domain: Domain, spendable: Amount) -> Self {
        Self {
            domain,
            spendable,
            outbound: BTreeMap::new(),
            inbound: BTreeMap::new(),
            known_receipts: BTreeMap::new(),
            receipts_by_order: BTreeMap::new(),
            local_suppliers: BTreeMap::new(),
        }
    }

    fn export(
        &mut self,
        id: &str,
        to: Domain,
        amount: Amount,
    ) -> ModelResult<(Effect, Cargo)> {
        valid_id(id)?;
        if amount == 0 || to == self.domain {
            return Err(Reject::Invalid);
        }
        let transfer = Transfer {
            id: id.to_owned(),
            from: self.domain,
            to,
            amount,
        };
        let cargo = Cargo { transfer: transfer.clone(), complete: true };
        if let Some(existing) = self.outbound.get(id) {
            return if existing == &transfer {
                Ok((Effect::AlreadyApplied, cargo))
            } else {
                Err(Reject::Conflict)
            };
        }
        let left = sub(self.spendable, amount)?;
        self.outbound.insert(transfer.id.clone(), transfer);
        self.spendable = left;
        Ok((Effect::Applied, cargo))
    }

    // In the offline simulation this operation reads only the incoming
    // fixture plus local state; it does not consult the sender wallet.
    fn import(&mut self, cargo: &Cargo) -> ModelResult<(Effect, ModeledReceipt)> {
        if !cargo.complete {
            return Err(Reject::Incomplete);
        }
        let transfer = &cargo.transfer;
        valid_id(&transfer.id)?;
        if transfer.to != self.domain || transfer.from == self.domain {
            return Err(Reject::WrongDomain);
        }
        if transfer.amount == 0 {
            return Err(Reject::Invalid);
        }
        let key = (transfer.from, transfer.id.clone());
        let receipt = ModeledReceipt(transfer.clone());
        if let Some(existing) = self.inbound.get(&key) {
            return if existing == transfer {
                Ok((Effect::AlreadyApplied, receipt))
            } else {
                Err(Reject::Conflict)
            };
        }
        let result = add(self.spendable, transfer.amount)?;
        self.inbound.insert(key, transfer.clone());
        self.spendable = result;
        Ok((Effect::Applied, receipt))
    }

    fn origin_view(&self, id: &str) -> ModelResult<OriginView> {
        self.outbound.get(id).ok_or(Reject::NotFound)?;
        if self.known_receipts.contains_key(id) {
            Ok(OriginView::DestinationReceiptRecorded)
        } else {
            Ok(OriginView::DestinationUnknown)
        }
    }

    fn record_fixture_receipt(&mut self, receipt: &ModeledReceipt) -> ModelResult<Effect> {
        let transfer = self.outbound.get(&receipt.0.id).ok_or(Reject::NotFound)?;
        if transfer != &receipt.0 {
            return Err(Reject::Conflict);
        }
        if self.known_receipts.contains_key(&transfer.id) {
            return Ok(Effect::AlreadyApplied);
        }
        self.known_receipts.insert(transfer.id.clone(), receipt.clone());
        Ok(Effect::Applied)
    }

    fn can_spend_in(&self, domain: Domain, amount: Amount) -> bool {
        self.domain == domain && amount > 0 && amount <= self.spendable
    }

    // External authorization and delivery are modeled by a passed, local
    // fixed reservation. No agent or caller can choose another supplier
    // or amount under this authorization.
    fn buy_local(
        &mut self,
        proposed: &LocalPurchase,
        authorized: &LocalPurchase,
        verified_local_entitlement: bool,
    ) -> ModelResult<Effect> {
        valid_id(&proposed.id)?;
        valid_id(&proposed.supplier)?;
        if !verified_local_entitlement || proposed != authorized || proposed.amount == 0 {
            return Err(Reject::NotAuthorized);
        }
        if let Some(prev) = self.receipts_by_order.get(&proposed.id) {
            return if prev == proposed {
                Ok(Effect::AlreadyApplied)
            } else {
                Err(Reject::Conflict)
            };
        }
        let left = sub(self.spendable, proposed.amount)?;
        let old = self.local_suppliers.get(&proposed.supplier).copied().unwrap_or(0);
        let supplier_balance = add(old, proposed.amount)?;
        self.spendable = left;
        self.local_suppliers.insert(proposed.supplier.clone(), supplier_balance);
        self.receipts_by_order.insert(proposed.id.clone(), proposed.clone());
        Ok(Effect::Applied)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TravelAudit {
    traveler: Amount,
    vendors: Amount,
    in_flight: Amount,
}

impl TravelAudit {
    fn total(self) -> ModelResult<Amount> {
        add(add(self.traveler, self.vendors)?, self.in_flight)
    }
}

// Retrospective combined audit only. A local wallet cannot use this
// to display up-to-date cross-domain balances or fund a local purchase.
fn audit_fixture(wallets: &[TravelWallet; 3]) -> ModelResult<TravelAudit> {
    let mut by_domain = BTreeMap::new();
    let mut audit = TravelAudit { traveler: 0, vendors: 0, in_flight: 0 };
    for wallet in wallets {
        if by_domain.insert(wallet.domain, wallet).is_some() {
            return Err(Reject::Conflict);
        }
        audit.traveler = add(audit.traveler, wallet.spendable)?;
        for amount in wallet.local_suppliers.values() {
            audit.vendors = add(audit.vendors, *amount)?;
        }
    }
    // Reconcile both directions so unbacked/altered fixture imports are
    // not silently treated as traveler funds by the combined model.
    for wallet in wallets {
        for (key, transfer) in &wallet.inbound {
            let source = by_domain.get(&key.0).ok_or(Reject::WrongDomain)?;
            if transfer.to != wallet.domain || source.outbound.get(&key.1) != Some(transfer) {
                return Err(Reject::Conflict);
            }
        }
        for transfer in wallet.outbound.values() {
            let destination = by_domain.get(&transfer.to).ok_or(Reject::WrongDomain)?;
            match destination.inbound.get(&(wallet.domain, transfer.id.clone())) {
                Some(import) if import == transfer => (),
                Some(_) => return Err(Reject::Conflict),
                None => audit.in_flight = add(audit.in_flight, transfer.amount)?,
            }
        }
    }
    Ok(audit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(whole_rld: Amount) -> Amount {
        rld(whole_rld).expect("fixture fits")
    }

    fn order(id: &str, supplier: &str, purpose: Purpose, principal: Amount, fee: Amount) -> Order {
        Order {
            id: id.into(),
            supplier: supplier.into(),
            purpose,
            principal,
            fee,
            funding: if purpose == Purpose::Equipment { Funding::Reinvestment } else { Funding::Operating },
        }
    }

    fn policy() -> Policy {
        let fixed = order("power-contract", "power-company", Purpose::Power, q(29), q(1));
        Policy {
            fixed_contracts: BTreeMap::from([(fixed.id.clone(), fixed)]),
            vendor_purposes: BTreeMap::from([
                ("store-two".into(), vec![Purpose::Storage]),
                ("equipment-shop".into(), vec![Purpose::Equipment]),
            ]),
            per_order: q(30),
            per_period: q(50),
        }
    }

    fn new_book() -> OperatingBook {
        OperatingBook::new(q(100), q(20), policy()).unwrap()
    }

    fn d02_fixture() -> (OperatingBook, Order) {
        let mut book = new_book();
        let fixed = book.policy.fixed_contracts["power-contract"].clone();
        assert_eq!(book.reserve_fixed(&fixed.id), Ok(Effect::Applied));
        assert_eq!(book.record_accepted_terms(&fixed), Ok(Effect::Applied));
        assert_eq!(book.settle_confirmed(&fixed), Ok(Effect::Applied));
        let storage = order("store-1", "store-two", Purpose::Storage, q(19), q(1));
        assert_eq!(book.reserve_suggestion(storage.clone()), Ok(Effect::Applied));
        (book, storage)
    }

    fn d03_fixture() -> OperatingBook {
        let (mut book, storage) = d02_fixture();
        book.issue_invoice("service-invoice", q(12)).unwrap();
        book.record_confirmed_net_receipt("service-invoice", q(12)).unwrap();
        book.record_accepted_terms(&storage).unwrap();
        book.settle_confirmed(&storage).unwrap();
        book
    }

    fn exported_travel() -> ([TravelWallet; 3], Cargo) {
        let mut a = TravelWallet::fixture(Domain::A, q(100));
        let mut ship = TravelWallet::fixture(Domain::S, 0);
        let base = TravelWallet::fixture(Domain::B, 0);
        let (_, ship_cargo) = a.export("to-ship", Domain::S, q(30)).unwrap();
        let (_, ship_receipt) = ship.import(&ship_cargo).unwrap();
        a.record_fixture_receipt(&ship_receipt).unwrap();
        let (_, base_cargo) = a.export("to-base", Domain::B, q(50)).unwrap();
        ([a, ship, base], base_cargo)
    }

    fn local_order() -> LocalPurchase {
        LocalPurchase { id: "local-booking".into(), supplier: "hotel".into(), purpose: Purpose::Lodging, amount: q(12) }
    }

    #[test]
    fn exact_atomic_units_and_boundaries() {
        assert_eq!(ATOMS_PER_RLD, 10_u128.pow(24));
        assert_eq!(rld(4_096_000_000), Ok(4_096_000_000 * ATOMS_PER_RLD));
        assert_eq!(rld(Amount::MAX), Err(Reject::Overflow));
        assert_eq!(add(Amount::MAX, 1), Err(Reject::Overflow));
        assert_eq!(sub(0, 1), Err(Reject::InsufficientFunds));
        assert_eq!(OperatingBook::new(0, 1, policy()), Err(Reject::InsufficientFunds));
        let only_one_atom = order("fine-grained", "store-two", Purpose::Storage, 1, 0);
        let mut book = new_book();
        book.reserve_suggestion(only_one_atom.clone()).unwrap();
        book.record_accepted_terms(&only_one_atom).unwrap();
        book.settle_confirmed(&only_one_atom).unwrap();
        assert_eq!(book.total, q(100) - 1);
    }

    #[test]
    fn d01_fixed_terms_and_independent_vendor_scope() {
        let mut book = new_book();
        let fixed = book.policy.fixed_contracts["power-contract"].clone();
        let mut wrong = fixed.clone();
        wrong.principal += 1;
        assert_eq!(book.reserve_suggestion(wrong.clone()), Err(Reject::NotAuthorized));
        assert_eq!(book.reserve_fixed(&fixed.id), Ok(Effect::Applied));
        assert_eq!(book.record_accepted_terms(&wrong), Err(Reject::Conflict));
        assert_eq!(book.settle_confirmed(&fixed), Err(Reject::NotAuthorized));
        book.record_accepted_terms(&fixed).unwrap();
        assert_eq!(book.settle_confirmed(&fixed), Ok(Effect::Applied));

        let original = book.snapshot().unwrap();
        let wrong_scope = order("bad-purpose", "store-two", Purpose::Power, q(1), 0);
        assert_eq!(book.reserve_suggestion(wrong_scope), Err(Reject::NotAuthorized));
        let pricey = order("large", "store-two", Purpose::Storage, q(30), 1);
        assert_eq!(book.reserve_suggestion(pricey), Err(Reject::OrderLimit));
        let unknown_vendor = order("unknown", "unlisted", Purpose::Storage, q(1), 0);
        assert_eq!(book.reserve_suggestion(unknown_vendor), Err(Reject::NotAuthorized));
        assert_eq!(book.snapshot().unwrap(), original);
        let allowed = order("new-merchant", "store-two", Purpose::Storage, q(1), 0);
        assert_eq!(book.reserve_suggestion(allowed), Ok(Effect::Applied));
    }

    #[test]
    fn d02_budget_is_not_cash_and_reserving_is_idempotent() {
        let (mut book, storage) = d02_fixture();
        assert_eq!(book.reserve_suggestion(storage.clone()), Ok(Effect::AlreadyApplied));
        let mut conflict = storage.clone();
        conflict.fee += 1;
        assert_eq!(book.reserve_suggestion(conflict), Err(Reject::Conflict));
        assert_eq!(book.snapshot().unwrap(), Snapshot {
            total: q(70), protected: q(20), reserved: q(20), unoccupied: q(30),
            authorization_remaining: 0, reinvestment_remaining: 0,
        });
        assert_eq!(book.reserve_suggestion(order("one-more", "store-two", Purpose::Storage, q(1), 0)),
                   Err(Reject::PeriodLimit));
    }

    #[test]
    fn d03_receivables_and_duplicate_settlement() {
        let (mut book, storage) = d02_fixture();
        assert_eq!(book.issue_invoice("service-invoice", q(12)), Ok(Effect::Applied));
        assert_eq!(book.issue_invoice("service-invoice", q(12)), Ok(Effect::AlreadyApplied));
        assert_eq!(book.total, q(70));
        assert_eq!(book.record_confirmed_net_receipt("service-invoice", q(11)), Err(Reject::Conflict));
        assert_eq!(book.record_confirmed_net_receipt("service-invoice", q(12)), Ok(Effect::Applied));
        assert_eq!(book.record_confirmed_net_receipt("service-invoice", q(12)), Ok(Effect::AlreadyApplied));
        assert_eq!(book.total, q(82));
        assert_eq!(book.record_accepted_terms(&storage), Ok(Effect::Applied));
        assert_eq!(book.record_accepted_terms(&storage), Ok(Effect::AlreadyApplied));
        assert_eq!(book.settle_confirmed(&storage), Ok(Effect::Applied));
        assert_eq!(book.settle_confirmed(&storage), Ok(Effect::AlreadyApplied));
        assert_eq!(book.snapshot().unwrap(), Snapshot {
            total: q(62), protected: q(20), reserved: 0, unoccupied: q(42),
            authorization_remaining: 0, reinvestment_remaining: 0,
        });
    }

    #[test]
    fn d04_separate_grant_and_cumulative_limit_block_order_splitting() {
        let mut off = d03_fixture();
        let mut on = off.clone();
        let first = order("first", "equipment-shop", Purpose::Equipment, q(2), 0);
        let second = order("second", "equipment-shop", Purpose::Equipment, q(1) - 1, 1);
        assert_eq!(off.apply_local_period_opening(PeriodOpening { period: 1, reinvestment: None }), Ok(Effect::Applied));
        assert_eq!(off.reserve_suggestion(first.clone()), Err(Reject::ReinvestmentLimit));
        let grant = ReinvestmentApproval { basis_points: 2500, cap: q(5) };
        assert_eq!(on.apply_local_period_opening(PeriodOpening { period: 1, reinvestment: Some(grant) }), Ok(Effect::Applied));
        assert_eq!(on.snapshot().unwrap().reinvestment_remaining, q(3));
        on.reserve_suggestion(first.clone()).unwrap();
        on.reserve_suggestion(second.clone()).unwrap();
        assert_eq!(on.reserve_suggestion(order("split", "equipment-shop", Purpose::Equipment, 1, 0)),
                   Err(Reject::ReinvestmentLimit));
        for each in [&first, &second] {
            on.record_accepted_terms(each).unwrap();
            on.settle_confirmed(each).unwrap();
        }
        assert_eq!(on.total, q(59));
        assert_eq!(on.protected, q(20));
        assert_eq!(on.snapshot().unwrap().authorization_remaining, q(47));
        assert_eq!(reinvestment_cap(Amount::MAX, Some(ReinvestmentApproval { basis_points: 10_000, cap: Amount::MAX })), Ok(Amount::MAX));
    }

    #[test]
    fn a_pending_order_survives_a_period_boundary_without_double_charge() {
        let (mut book, order) = d02_fixture();
        assert_eq!(book.apply_local_period_opening(PeriodOpening { period: 1, reinvestment: None }), Ok(Effect::Applied));
        assert_eq!(book.snapshot().unwrap().authorization_remaining, q(30));
        assert_eq!(book.reserved, q(20));
        book.record_accepted_terms(&order).unwrap();
        book.settle_confirmed(&order).unwrap();
        assert_eq!(book.snapshot().unwrap().authorization_remaining, q(30));
        assert_eq!(book.reserved, 0);
        assert_eq!(book.total, q(50));
    }

    fn proportional_opening(period: u64) -> PeriodOpening {
        PeriodOpening { period, reinvestment: Some(ReinvestmentApproval { basis_points: 2500, cap: q(5) }) }
    }

    #[test]
    fn d04_repeated_opening_does_not_reopen_used_budget_or_erase_reinvestment() {
        let mut book = d03_fixture();
        let opening = proportional_opening(1);
        assert_eq!(book.apply_local_period_opening(opening), Ok(Effect::Applied));
        let gear=order("normal-gear", "equipment-shop", Purpose::Equipment, q(1), 0);
        assert_eq!(book.reserve_suggestion(gear.clone()), Ok(Effect::Applied));
        assert_eq!(book.record_accepted_terms(&gear), Ok(Effect::Applied));
        assert_eq!(book.settle_confirmed(&gear), Ok(Effect::Applied));
        let before = book.clone();
        let available = book.snapshot().unwrap();
        assert_eq!((book.period, available.authorization_remaining, available.reinvestment_remaining), (1, q(49), q(2)));
        assert_eq!(book.apply_local_period_opening(opening), Ok(Effect::AlreadyApplied));
        assert_eq!(book, before);
        println!("fixed same replay: period={}, authorization={}, reinvestment={}",book.period,
                 available.authorization_remaining/ATOMS_PER_RLD,available.reinvestment_remaining/ATOMS_PER_RLD);
    }

    #[test]
    fn d07_model_refuses_conflicting_unsequenced_or_late_openings() {
        let mut book = d03_fixture();
        assert_eq!(book.apply_local_period_opening(proportional_opening(1)), Ok(Effect::Applied));
        let before = book.clone();
        assert_eq!(book.apply_local_period_opening(PeriodOpening { period:1, reinvestment:None }), Err(Reject::Conflict));
        assert_eq!(book.apply_local_period_opening(proportional_opening(3)), Err(Reject::SkippedPeriodOpening));
        assert_eq!(book.apply_local_period_opening(proportional_opening(0)), Err(Reject::StalePeriodOpening));
        assert_eq!(book.apply_local_period_opening(PeriodOpening { period:2,
            reinvestment:Some(ReinvestmentApproval { basis_points:10_001,cap:q(5) }) }), Err(Reject::Invalid));
        assert_eq!(book, before);
        assert_eq!(book.apply_local_period_opening(PeriodOpening { period:2,reinvestment:None }), Ok(Effect::Applied));
        let current = book.clone();
        assert_eq!(book.apply_local_period_opening(proportional_opening(1)), Err(Reject::StalePeriodOpening));
        assert_eq!(book, current);
    }

    #[test]
    fn d07_model_pending_obligation_and_current_net_receipt_survive_retry() {
        let mut book = d03_fixture();
        let opened = proportional_opening(1);
        assert_eq!(book.apply_local_period_opening(opened), Ok(Effect::Applied));
        let equipment=order("held-gear", "equipment-shop", Purpose::Equipment, q(1), 0);
        assert_eq!(book.reserve_suggestion(equipment.clone()), Ok(Effect::Applied));
        assert_eq!(book.record_accepted_terms(&equipment), Ok(Effect::Applied));
        assert_eq!(book.issue_invoice("current-service",q(4)), Ok(Effect::Applied));
        assert_eq!(book.record_confirmed_net_receipt("current-service",q(4)), Ok(Effect::Applied));
        let before=book.clone();
        assert_eq!((before.period_net_income,before.reserved,before.total), (q(4),q(1),q(66)));
        assert_eq!(book.apply_local_period_opening(opened), Ok(Effect::AlreadyApplied));
        assert_eq!(book, before);
        assert_eq!(book.apply_local_period_opening(proportional_opening(2)), Ok(Effect::Applied));
        let current=book.clone();
        let snapshot=current.snapshot().unwrap();
        assert_eq!((current.period,current.reinvestment_cap,snapshot.reserved,snapshot.reinvestment_remaining),
                   (2,q(1),q(1),0));
        assert_eq!(book.apply_local_period_opening(opened), Err(Reject::StalePeriodOpening));
        assert_eq!(book, current);
        assert_eq!(book.settle_confirmed(&equipment), Ok(Effect::Applied));
        assert_eq!(book.settle_confirmed(&equipment), Ok(Effect::AlreadyApplied));
        assert_eq!((book.total,book.reserved,book.snapshot().unwrap().authorization_remaining),(q(65),0,q(49)));
    }

    #[test]
    fn e01_ship_spends_locally_and_duplicating_views_does_not_fund_it() {
        let (mut wallets, first_cargo) = exported_travel();
        let [a, ship, base] = &mut wallets;
        assert_eq!([a.spendable, ship.spendable, base.spendable], [q(20), q(30), 0]);
        let copied_earth_view = a.clone();
        assert!(!copied_earth_view.can_spend_in(Domain::S, q(1)));
        assert!(ship.can_spend_in(Domain::S, q(1)));
        assert_eq!(a.export("to-base", Domain::B, q(50)), Ok((Effect::AlreadyApplied, first_cargo)));
        let supplies = LocalPurchase { id: "supplies".into(), supplier: "ship-store".into(), purpose: Purpose::Power, amount: q(1) };
        ship.buy_local(&supplies, &supplies, true).unwrap();
        let audit = audit_fixture(&wallets).unwrap();
        assert_eq!(audit, TravelAudit { traveler: q(49), vendors: q(1), in_flight: q(50) });
        assert_eq!(audit.total(), Ok(q(100)));
    }

    #[test]
    fn e02_incomplete_no_spend_duplicate_delivery_and_unknown_origin() {
        let (mut wallets, delivered) = exported_travel();
        let [a, ship, base] = &mut wallets;
        let mut missing = delivered.clone();
        missing.complete = false;
        assert_eq!(base.import(&missing), Err(Reject::Incomplete));
        assert_eq!(ship.import(&delivered), Err(Reject::WrongDomain));
        let hotel = local_order();
        assert_eq!(base.buy_local(&hotel, &hotel, true), Err(Reject::InsufficientFunds));
        let (effect, lost_receipt) = base.import(&delivered).unwrap();
        assert_eq!(effect, Effect::Applied);
        assert_eq!(base.import(&delivered), Ok((Effect::AlreadyApplied, lost_receipt.clone())));
        assert_eq!(base.spendable, q(50));
        assert_eq!(a.origin_view("to-base"), Ok(OriginView::DestinationUnknown));
        assert_eq!(audit_fixture(&wallets).unwrap(), TravelAudit { traveler: q(100), vendors: 0, in_flight: 0 });
        assert_eq!(wallets[0].record_fixture_receipt(&lost_receipt), Ok(Effect::Applied));
        assert_eq!(wallets[0].origin_view("to-base"), Ok(OriginView::DestinationReceiptRecorded));
    }

    #[test]
    fn e03_prepaid_local_stay_and_remaining_balances() {
        let (mut wallets, delivered) = exported_travel();
        let base = &mut wallets[2];
        base.import(&delivered).unwrap();
        let hotel = local_order();
        let mut changed = hotel.clone();
        changed.supplier = "changed-hotel".into();
        assert_eq!(base.buy_local(&changed, &hotel, true), Err(Reject::NotAuthorized));
        assert_eq!(base.buy_local(&hotel, &hotel, false), Err(Reject::NotAuthorized));
        assert_eq!(base.buy_local(&hotel, &hotel, true), Ok(Effect::Applied));
        assert_eq!(base.buy_local(&hotel, &hotel, true), Ok(Effect::AlreadyApplied));
        assert!(base.can_spend_in(Domain::B, q(38)));
        assert_eq!(base.local_suppliers.get("hotel"), Some(&q(12)));
        assert_eq!(wallets.clone().map(|w| w.spendable), [q(20), q(30), q(38)]);
        let audit = audit_fixture(&wallets).unwrap();
        assert_eq!(audit, TravelAudit { traveler: q(88), vendors: q(12), in_flight: 0 });
        assert_eq!(audit.total(), Ok(q(100)));
    }
}
