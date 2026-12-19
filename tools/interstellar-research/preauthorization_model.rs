//! Serial, in-memory preauthorization fixture. No node, wallet I/O, network, keys or funds.
//! Every apparent confirmation below is a labeled test input; none is verified cryptographically.

#![cfg(test)]

use std::collections::BTreeMap;

type Atoms = u128;
type Order = &'static str;
type Account = &'static str;
type Condition = &'static str;

const ATOMS_PER_RLD: Atoms = 1_000_000_000_000_000_000_000_000;
const LOCAL_FEE_FIXTURE: Atoms = 1;

fn rld(whole: Atoms) -> Option<Atoms> {
    whole.checked_mul(ATOMS_PER_RLD)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Terms {
    recipient: Account,
    amount: Atoms,
    condition: Condition,
    independent_inspector: Account,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Open,
    RevokedHere,
    PaidHere,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Agreement {
    terms: Terms,
    stage: Stage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InspectionFixture {
    Missing,
    Rejected,
    Confirmed {
        inspector: Account,
        condition: Condition,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServiceFixture {
    Ready,
    LocalAgentOffline,
    InsufficientLocalVotes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Claim {
    order: Order,
    recipient: Account,
    amount: Atoms,
    inspection: InspectionFixture,
    service: ServiceFixture,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Presentment {
    ReceiveTicketOnly,
    Claim(Claim),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthorizationFailure {
    TicketIsNotAuthorization,
    UnknownOrder,
    ConflictingClaimTerms,
    RevokedHere,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServicePause {
    FeeFundingInsufficient,
    LocalAgentOffline,
    InsufficientLocalVotes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decline {
    RejectedInspectionFixture,
    BudgetInsufficient,
    InvalidPurchaseFixture,
    ConflictingPurchaseTerms,
    BuyerBalanceInsufficient,
    PurchaseFeeReserveInsufficient,
    Arithmetic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClaimResult {
    NotAuthorized(AuthorizationFailure),
    NeedsInspectionFixture,
    Paused(ServicePause),
    Declined(Decline),
    EligibleInModel,
    NewlySettledInModel(Atoms),
    AlreadySettledInModel(Atoms),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EventResult {
    RevokedInModel,
    AlreadyRevokedInModel,
    AlreadySettledInModel,
    UnknownOrder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClaimRecord {
    presented: Presentment,
    result: ClaimResult,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OriginActionFixture {
    NoPaymentDecision,
    QueuedPayment { recipient: Account, amount: Atoms },
    QueuedRevocation { order: Order },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OriginDisplay {
    NoLocalInstruction,
    QueuedLocally,
    RelayedOnly,
}

// Every transmission fixture used here lacks a destination receipt.
fn origin_display(action: OriginActionFixture, relay_seen: bool) -> (OriginDisplay, &'static str) {
    let label = match (action, relay_seen) {
        (OriginActionFixture::NoPaymentDecision, _) => OriginDisplay::NoLocalInstruction,
        (_, false) => OriginDisplay::QueuedLocally,
        (_, true) => OriginDisplay::RelayedOnly,
    };
    (label, "B settlement unknown to A")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PurchaseFixture {
    local_id: &'static str,
    buyer: Account,
    seller: Account,
    amount: Atoms,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PurchaseResult {
    New,
    AlreadySettled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LocalModel {
    initial_fixture_total: Atoms,
    budget: Atoms,
    fee_reserve: Atoms,
    collected_fees: Atoms,
    balances: BTreeMap<Account, Atoms>,
    orders: BTreeMap<Order, Agreement>,
    settled_purchases: BTreeMap<&'static str, PurchaseFixture>,
    claim_records: Vec<ClaimRecord>,
}

impl LocalModel {
    fn new(budget: Atoms, fee_reserve: Atoms) -> Option<Self> {
        Some(Self {
            initial_fixture_total: budget.checked_add(fee_reserve)?,
            budget,
            fee_reserve,
            collected_fees: 0,
            balances: BTreeMap::new(),
            orders: BTreeMap::new(),
            settled_purchases: BTreeMap::new(),
            claim_records: Vec::new(),
        })
    }

    fn balance(&self, account: Account) -> Atoms {
        self.balances.get(account).copied().unwrap_or_default()
    }

    fn total(&self) -> Option<Atoms> {
        self.balances.values().try_fold(
            self.budget
                .checked_add(self.fee_reserve)?
                .checked_add(self.collected_fees)?,
            |total, balance| total.checked_add(*balance),
        )
    }

    fn add_prior_authorization_fixture(&mut self, order: Order, terms: Terms) -> bool {
        if order.is_empty()
            || terms.amount == 0
            || terms.condition.is_empty()
            || terms.recipient.is_empty()
            || terms.independent_inspector.is_empty()
            || terms.recipient == terms.independent_inspector
            || self.orders.contains_key(order)
        {
            return false;
        }
        self.orders.insert(
            order,
            Agreement {
                terms,
                stage: Stage::Open,
            },
        );
        true
    }

    // Exactly one caller-selected serial ordering in B; no synchronization is modeled.
    fn confirm_revocation_in_b_fixture(&mut self, order: Order) -> EventResult {
        let Some(agreement) = self.orders.get_mut(order) else {
            return EventResult::UnknownOrder;
        };
        match agreement.stage {
            Stage::Open => {
                agreement.stage = Stage::RevokedHere;
                EventResult::RevokedInModel
            }
            Stage::RevokedHere => EventResult::AlreadyRevokedInModel,
            Stage::PaidHere => EventResult::AlreadySettledInModel,
        }
    }

    // A view can show a claim as eligible, but only submit can change the modeled balance.
    fn preview(&self, presentment: Presentment) -> ClaimResult {
        let Presentment::Claim(claim) = presentment else {
            return ClaimResult::NotAuthorized(AuthorizationFailure::TicketIsNotAuthorization);
        };
        let Some(agreement) = self.orders.get(claim.order) else {
            return ClaimResult::NotAuthorized(AuthorizationFailure::UnknownOrder);
        };
        let terms = agreement.terms;
        if (claim.recipient, claim.amount) != (terms.recipient, terms.amount) {
            return ClaimResult::NotAuthorized(AuthorizationFailure::ConflictingClaimTerms);
        }
        if agreement.stage == Stage::RevokedHere {
            return ClaimResult::NotAuthorized(AuthorizationFailure::RevokedHere);
        }
        match claim.inspection {
            InspectionFixture::Missing => return ClaimResult::NeedsInspectionFixture,
            InspectionFixture::Confirmed {
                inspector,
                condition,
            } if inspector == terms.independent_inspector && condition == terms.condition => {}
            InspectionFixture::Rejected | InspectionFixture::Confirmed { .. } => {
                return ClaimResult::Declined(Decline::RejectedInspectionFixture);
            }
        }
        if agreement.stage == Stage::PaidHere {
            return ClaimResult::AlreadySettledInModel(terms.amount);
        }
        match claim.service {
            ServiceFixture::Ready => {}
            ServiceFixture::LocalAgentOffline => {
                return ClaimResult::Paused(ServicePause::LocalAgentOffline);
            }
            ServiceFixture::InsufficientLocalVotes => {
                return ClaimResult::Paused(ServicePause::InsufficientLocalVotes);
            }
        }
        if self.fee_reserve < LOCAL_FEE_FIXTURE {
            return ClaimResult::Paused(ServicePause::FeeFundingInsufficient);
        }
        if self.budget < terms.amount {
            return ClaimResult::Declined(Decline::BudgetInsufficient);
        }
        ClaimResult::EligibleInModel
    }

    fn settle_if_eligible(&mut self, claim: Claim) -> ClaimResult {
        let Some(budget) = self.budget.checked_sub(claim.amount) else {
            return ClaimResult::Declined(Decline::BudgetInsufficient);
        };
        let Some(fee_reserve) = self.fee_reserve.checked_sub(LOCAL_FEE_FIXTURE) else {
            return ClaimResult::Paused(ServicePause::FeeFundingInsufficient);
        };
        let Some(collected_fees) = self.collected_fees.checked_add(LOCAL_FEE_FIXTURE) else {
            return ClaimResult::Declined(Decline::Arithmetic);
        };
        let Some(recipient_balance) = self.balance(claim.recipient).checked_add(claim.amount)
        else {
            return ClaimResult::Declined(Decline::Arithmetic);
        };
        let Some(agreement) = self.orders.get_mut(claim.order) else {
            return ClaimResult::NotAuthorized(AuthorizationFailure::UnknownOrder);
        };
        agreement.stage = Stage::PaidHere;
        self.budget = budget;
        self.fee_reserve = fee_reserve;
        self.collected_fees = collected_fees;
        self.balances.insert(claim.recipient, recipient_balance);
        ClaimResult::NewlySettledInModel(claim.amount)
    }

    fn submit(&mut self, presentment: Presentment) -> ClaimResult {
        let result = match (self.preview(presentment), presentment) {
            (ClaimResult::EligibleInModel, Presentment::Claim(claim)) => {
                self.settle_if_eligible(claim)
            }
            (result, _) => result,
        };
        self.claim_records.push(ClaimRecord {
            presented: presentment,
            result,
        });
        result
    }

    // The test harness chooses this call explicitly. It is not a general spending API.
    fn settle_local_purchase_fixture(
        &mut self,
        purchase: PurchaseFixture,
    ) -> Result<PurchaseResult, Decline> {
        if purchase.amount == 0
            || purchase.local_id.is_empty()
            || purchase.buyer.is_empty()
            || purchase.seller.is_empty()
            || purchase.buyer == purchase.seller
        {
            return Err(Decline::InvalidPurchaseFixture);
        }
        if let Some(already) = self.settled_purchases.get(purchase.local_id) {
            return if already == &purchase {
                Ok(PurchaseResult::AlreadySettled)
            } else {
                Err(Decline::ConflictingPurchaseTerms)
            };
        }
        let buyer_balance = self
            .balance(purchase.buyer)
            .checked_sub(purchase.amount)
            .ok_or(Decline::BuyerBalanceInsufficient)?;
        let seller_balance = self
            .balance(purchase.seller)
            .checked_add(purchase.amount)
            .ok_or(Decline::Arithmetic)?;
        let fee_reserve = self
            .fee_reserve
            .checked_sub(LOCAL_FEE_FIXTURE)
            .ok_or(Decline::PurchaseFeeReserveInsufficient)?;
        let collected_fees = self
            .collected_fees
            .checked_add(LOCAL_FEE_FIXTURE)
            .ok_or(Decline::Arithmetic)?;
        self.balances.insert(purchase.buyer, buyer_balance);
        self.balances.insert(purchase.seller, seller_balance);
        self.fee_reserve = fee_reserve;
        self.collected_fees = collected_fees;
        self.settled_purchases.insert(purchase.local_id, purchase);
        Ok(PurchaseResult::New)
    }
}

fn amount(whole: Atoms) -> Atoms {
    rld(whole).expect("whole RLD fixture must fit")
}

fn prior_authorization(
    b: &mut LocalModel,
    order: Order,
    recipient: Account,
    whole: Atoms,
) -> Claim {
    let terms = Terms {
        recipient,
        amount: amount(whole),
        condition: "agreed delivery",
        independent_inspector: "independent B inspector",
    };
    assert!(b.add_prior_authorization_fixture(order, terms));
    Claim {
        order,
        recipient,
        amount: terms.amount,
        inspection: InspectionFixture::Confirmed {
            inspector: terms.independent_inspector,
            condition: terms.condition,
        },
        service: ServiceFixture::Ready,
    }
}

fn assert_conserved(b: &LocalModel) {
    assert_eq!(b.total(), Some(b.initial_fixture_total));
}

#[test]
fn c01_fixed_b_inputs_remote_payment_decisions_cannot_change_b() {
    let mut initial = LocalModel::new(amount(100), 3).unwrap();
    let intended = prior_authorization(&mut initial, "delivery", "merchant-a", 30);
    let actions = [
        OriginActionFixture::NoPaymentDecision,
        OriginActionFixture::QueuedPayment {
            recipient: "merchant-a",
            amount: amount(30),
        },
        OriginActionFixture::QueuedPayment {
            recipient: "merchant-b",
            amount: amount(50),
        },
    ];
    let without_trigger = [initial.clone(), initial.clone(), initial.clone()];
    for (i, (action, b)) in actions.into_iter().zip(&without_trigger).enumerate() {
        // A's decisions are fixtures in this test, never inputs to B.
        assert_eq!(b, &initial);
        assert_eq!(b.budget, amount(100));
        assert_eq!(b.balance("merchant-a"), 0);
        assert_eq!(b.balance("merchant-b"), 0);
        assert!(b.claim_records.is_empty());
        assert_eq!(
            origin_display(action, false),
            (
                if i == 0 {
                    OriginDisplay::NoLocalInstruction
                } else {
                    OriginDisplay::QueuedLocally
                },
                "B settlement unknown to A",
            ),
        );
    }
    let with_same_local_trigger = without_trigger.map(|mut b| {
        assert_eq!(
            b.submit(Presentment::Claim(intended)),
            ClaimResult::NewlySettledInModel(amount(30))
        );
        assert_eq!(b.balance("merchant-a"), amount(30));
        assert_conserved(&b);
        b
    });
    assert_eq!(with_same_local_trigger[0], with_same_local_trigger[1]);
    assert_eq!(with_same_local_trigger[1], with_same_local_trigger[2]);
}

#[test]
fn c02_fixture_recipient_reuses_thirty_with_fees_in_separate_atomics() {
    let mut b = LocalModel::new(amount(100), 4).unwrap();
    let claim = prior_authorization(&mut b, "delivery", "first merchant", 30);
    let purchase = PurchaseFixture {
        local_id: "second-sale",
        buyer: "first merchant",
        seller: "second merchant",
        amount: amount(10),
    };

    assert_eq!(
        b.preview(Presentment::Claim(claim)),
        ClaimResult::EligibleInModel
    );
    assert_eq!(b.balance("first merchant"), 0);
    assert_eq!(
        b.settle_local_purchase_fixture(purchase),
        Err(Decline::BuyerBalanceInsufficient)
    );
    assert_eq!(b.fee_reserve, 4);
    assert_eq!(
        b.submit(Presentment::Claim(claim)),
        ClaimResult::NewlySettledInModel(amount(30))
    );
    assert_eq!(
        (b.budget, b.balance("first merchant"), b.fee_reserve),
        (amount(70), amount(30), 3)
    );
    assert_eq!(
        b.settle_local_purchase_fixture(purchase),
        Ok(PurchaseResult::New)
    );
    assert_eq!(
        b.settle_local_purchase_fixture(purchase),
        Ok(PurchaseResult::AlreadySettled)
    );
    assert_eq!(
        b.settle_local_purchase_fixture(PurchaseFixture {
            amount: amount(11),
            ..purchase
        }),
        Err(Decline::ConflictingPurchaseTerms)
    );
    assert_eq!(
        (b.budget, b.fee_reserve, b.collected_fees),
        (amount(70), 2, 2)
    );
    assert_eq!(b.balance("first merchant"), amount(20));
    assert_eq!(b.balance("second merchant"), amount(10));
    assert_conserved(&b);
}

#[test]
fn c03_either_serial_order_allows_only_one_sixty_and_a_retry_costs_nothing() {
    let mut initial = LocalModel::new(amount(100), 4).unwrap();
    let x = prior_authorization(&mut initial, "order-x", "merchant-x", 60);
    let y = prior_authorization(&mut initial, "order-y", "merchant-y", 60);
    for [first, second] in [[x, y], [y, x]] {
        let mut b = initial.clone();
        assert_eq!(
            b.submit(Presentment::Claim(first)),
            ClaimResult::NewlySettledInModel(amount(60))
        );
        assert_eq!(
            b.submit(Presentment::Claim(second)),
            ClaimResult::Declined(Decline::BudgetInsufficient)
        );
        // A clone carries the simulated authoritative journal; no disk restart is exercised.
        let mut continued = b.clone();
        assert_eq!(
            continued.submit(Presentment::Claim(first)),
            ClaimResult::AlreadySettledInModel(amount(60))
        );
        let altered = Claim {
            amount: amount(59),
            ..first
        };
        assert_eq!(
            continued.submit(Presentment::Claim(altered)),
            ClaimResult::NotAuthorized(AuthorizationFailure::ConflictingClaimTerms)
        );
        assert_eq!(continued.claim_records.len(), 4);
        assert_eq!((continued.budget, continued.fee_reserve), (amount(40), 3));
        assert_eq!(continued.collected_fees, 1);
        assert_eq!(continued.balance(first.recipient), amount(60));
        assert_eq!(continued.balance(second.recipient), 0);
        assert_eq!(continued.orders[first.order].stage, Stage::PaidHere);
        assert_eq!(continued.orders[second.order].stage, Stage::Open);
        assert_conserved(&continued);
    }
}

#[test]
fn c04_b_uses_its_serial_confirmation_order_not_unreceived_remote_revocation() {
    let mut initial = LocalModel::new(amount(100), 4).unwrap();
    let claim = prior_authorization(&mut initial, "delivery", "merchant", 30);

    let mut revoke_first = initial.clone();
    assert_eq!(
        revoke_first.confirm_revocation_in_b_fixture(claim.order),
        EventResult::RevokedInModel
    );
    assert_eq!(
        revoke_first.confirm_revocation_in_b_fixture(claim.order),
        EventResult::AlreadyRevokedInModel
    );
    assert_eq!(
        revoke_first.submit(Presentment::Claim(claim)),
        ClaimResult::NotAuthorized(AuthorizationFailure::RevokedHere)
    );
    assert_eq!(revoke_first.balance("merchant"), 0);
    assert_eq!(revoke_first.budget, amount(100));
    assert_eq!(revoke_first.fee_reserve, 4);
    assert_conserved(&revoke_first);

    for action_at_a in [
        OriginActionFixture::NoPaymentDecision,
        OriginActionFixture::QueuedRevocation { order: claim.order },
    ] {
        let mut pay_first = initial.clone();
        let observed_relay = action_at_a != OriginActionFixture::NoPaymentDecision;
        let (display, receipt_status) = origin_display(action_at_a, observed_relay);
        assert_eq!(receipt_status, "B settlement unknown to A");
        if observed_relay {
            assert_eq!(display, OriginDisplay::RelayedOnly);
        }
        // No confirmed event was delivered to B before the claim.
        assert_eq!(pay_first, initial);
        assert_eq!(
            pay_first.submit(Presentment::Claim(claim)),
            ClaimResult::NewlySettledInModel(amount(30))
        );
        assert_eq!(
            pay_first.confirm_revocation_in_b_fixture(claim.order),
            EventResult::AlreadySettledInModel
        );
        assert_eq!(pay_first.balance("merchant"), amount(30));
        assert_eq!((pay_first.budget, pay_first.fee_reserve), (amount(70), 3));
        assert_conserved(&pay_first);
    }
}

#[test]
fn c05_incomplete_fixtures_explain_wait_or_rejection_without_credit() {
    let mut funded = LocalModel::new(amount(100), 4).unwrap();
    let good = prior_authorization(&mut funded, "delivery", "merchant", 30);
    let mut unfunded_fee = LocalModel::new(amount(100), 0).unwrap();
    prior_authorization(&mut unfunded_fee, "delivery", "merchant", 30);
    let cases = [
        (
            &mut funded,
            vec![
                (
                    Presentment::ReceiveTicketOnly,
                    ClaimResult::NotAuthorized(AuthorizationFailure::TicketIsNotAuthorization),
                ),
                (
                    Presentment::Claim(Claim {
                        order: "unlisted",
                        ..good
                    }),
                    ClaimResult::NotAuthorized(AuthorizationFailure::UnknownOrder),
                ),
                (
                    Presentment::Claim(Claim {
                        inspection: InspectionFixture::Missing,
                        ..good
                    }),
                    ClaimResult::NeedsInspectionFixture,
                ),
                (
                    Presentment::Claim(Claim {
                        inspection: InspectionFixture::Rejected,
                        ..good
                    }),
                    ClaimResult::Declined(Decline::RejectedInspectionFixture),
                ),
                (
                    Presentment::Claim(Claim {
                        inspection: InspectionFixture::Confirmed {
                            inspector: good.recipient,
                            condition: "agreed delivery",
                        },
                        ..good
                    }),
                    ClaimResult::Declined(Decline::RejectedInspectionFixture),
                ),
                (
                    Presentment::Claim(Claim {
                        inspection: InspectionFixture::Confirmed {
                            inspector: "independent B inspector",
                            condition: "different delivery",
                        },
                        ..good
                    }),
                    ClaimResult::Declined(Decline::RejectedInspectionFixture),
                ),
                (
                    Presentment::Claim(Claim {
                        recipient: "different merchant",
                        ..good
                    }),
                    ClaimResult::NotAuthorized(AuthorizationFailure::ConflictingClaimTerms),
                ),
                (
                    Presentment::Claim(Claim {
                        service: ServiceFixture::LocalAgentOffline,
                        ..good
                    }),
                    ClaimResult::Paused(ServicePause::LocalAgentOffline),
                ),
                (
                    Presentment::Claim(Claim {
                        service: ServiceFixture::InsufficientLocalVotes,
                        ..good
                    }),
                    ClaimResult::Paused(ServicePause::InsufficientLocalVotes),
                ),
            ],
        ),
        (
            &mut unfunded_fee,
            vec![(
                Presentment::Claim(good),
                ClaimResult::Paused(ServicePause::FeeFundingInsufficient),
            )],
        ),
    ];
    for (b, cases) in cases {
        let fee_before = b.fee_reserve;
        for (presented, result) in cases {
            assert_eq!(b.preview(presented), result);
            assert_eq!(b.submit(presented), result);
            assert_eq!(
                b.claim_records.last(),
                Some(&ClaimRecord { presented, result })
            );
            assert_eq!(
                (b.budget, b.fee_reserve, b.collected_fees),
                (amount(100), fee_before, 0)
            );
            assert!(b.balances.is_empty());
            assert_eq!(b.orders[good.order].stage, Stage::Open);
            assert_conserved(b);
        }
    }
}

#[test]
fn checked_amounts_preserve_one_atom_and_reject_invalid_or_overflowing_fixtures() {
    assert_eq!(rld(1), Some(10_u128.pow(24)));
    assert_eq!(rld(u128::MAX), None);
    assert!(LocalModel::new(u128::MAX, 1).is_none());
    let mut b = LocalModel::new(1, 1).unwrap();
    let mut terms = Terms {
        recipient: "merchant",
        amount: 0,
        condition: "agreed delivery",
        independent_inspector: "inspector",
    };
    assert!(!b.add_prior_authorization_fixture("tiny", terms));
    terms.amount = 1;
    let mut dependent_terms = terms;
    dependent_terms.independent_inspector = dependent_terms.recipient;
    assert!(!b.add_prior_authorization_fixture("tiny", dependent_terms));
    assert!(b.add_prior_authorization_fixture("tiny", terms));
    assert!(!b.add_prior_authorization_fixture("tiny", terms));

    let claim = Claim {
        order: "tiny",
        recipient: terms.recipient,
        amount: 1,
        inspection: InspectionFixture::Confirmed {
            inspector: terms.independent_inspector,
            condition: terms.condition,
        },
        service: ServiceFixture::Ready,
    };
    assert_eq!(
        b.submit(Presentment::Claim(claim)),
        ClaimResult::NewlySettledInModel(1)
    );
    assert_eq!(
        (
            b.budget,
            b.balance("merchant"),
            b.fee_reserve,
            b.collected_fees
        ),
        (0, 1, 0, 1)
    );
    assert_conserved(&b);
}
