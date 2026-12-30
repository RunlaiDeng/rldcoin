//! Deterministic monetary scenarios, separate from mining and network operations.
use rld::{
    ATOMS, CAP,
    pow::{INTERVAL, Network},
};

const YEAR: u64 = 31_557_600; // exactly 365.25 days
const LIMIT: u64 = (CAP / ATOMS) as u64;

#[derive(Clone, Copy)]
struct Pace {
    spacing: u64, // seconds between batches, first batch at the start of the year
    batch: u64,   // accepted blocks sharing each timestamp, zero during a halt
}

impl Pace {
    // Exact sum of the recurrence x[i] = min(x[i-1] + batch, released[i]).
    // The uncapped release line is linear, so only its two endpoints can bind.
    fn supply(self, initial: u64, start: u64, groups: u64) -> u64 {
        if groups == 0 {
            return initial;
        }
        let first = start + 1;
        LIMIT
            .min(initial + groups * self.batch)
            .min(first + (groups - 1) * self.batch)
            .min(first + (groups - 1) * self.spacing)
    }

    fn check_group(self, net: &Network, initial: u64, start: u64, group: u64) {
        let mut issued = u128::from(self.supply(initial, start, group)) * ATOMS;
        let time = net.start() + start + group * self.spacing;
        for _ in 0..self.batch {
            issued += net.subsidy(issued, time);
        }
        assert_eq!(
            issued,
            u128::from(self.supply(initial, start, group + 1)) * ATOMS
        );
    }
}

fn simulate(name: &str, pace: impl Fn(u64) -> Pace) -> u64 {
    let net = Network::testnet();
    let (mut issued, mut blocks) = (0, 0);
    let mut cap_second = None;
    for year in 0..10_000 {
        let p = pace(year);
        assert!(YEAR.is_multiple_of(p.spacing));
        let groups = YEAR / p.spacing;
        let start = year * YEAR;
        let next = p.supply(issued, start, groups);
        // Audit both ends of every period against the node's real subsidy function.
        p.check_group(&net, issued, start, 0);
        p.check_group(&net, issued, start, groups - 1);
        if issued < LIMIT && next == LIMIT {
            // Locate and check the first timestamp to exhaust the issuance cap.
            let (mut lo, mut hi) = (0, groups);
            while hi - lo > 1 {
                let mid = lo + (hi - lo) / 2;
                if p.supply(issued, start, mid) == LIMIT {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            p.check_group(&net, issued, start, lo);
            cap_second = Some(start + lo * p.spacing);
        }
        assert!((issued..=issued + p.batch * groups).contains(&next));
        assert!(next <= (start + YEAR).min(LIMIT));
        issued = next;
        blocks += p.batch * groups;
        if [1, 100, 110, 150, 1_000, 10_000].contains(&(year + 1)) {
            println!(
                "pace={name} years={} blocks={blocks} issued_rld={issued} zero_subsidy_blocks={}",
                year + 1,
                blocks - issued
            );
        }
    }
    let end = cap_second.expect("each predefined scenario must reach the cap in 10,000 years");
    assert_eq!(u128::from(issued) * ATOMS, CAP);
    println!("pace={name} cap_offset_seconds={end}");
    end
}

// Per accepted block after subsidy exhaustion. These are assumptions, not fee rules.
fn budget(count: u128, fee: u128, cost: u128) -> (u128, Option<u128>) {
    assert!(count <= Network::testnet().max_transactions() as u128);
    assert!(fee > 0 || count == 0);
    (count * fee, (count > 0).then(|| cost.div_ceil(count)))
}

fn main() {
    assert_eq!(CAP, u128::from(LIMIT) * ATOMS);
    for (name, spacing) in [("fast", 1), ("target", INTERVAL), ("slow", 60)] {
        let end = simulate(name, |_| Pace { spacing, batch: 1 });
        assert_eq!(end, (LIMIT - 1) * spacing);
    }
    let burst = Pace {
        spacing: 1,
        batch: 2,
    };
    assert_eq!(simulate("burst", |_| burst), LIMIT - 1);
    let end = simulate("gap", |year| match year {
        100..110 => Pace {
            spacing: 1,
            batch: 0,
        },
        110..150 => burst,
        _ => Pace {
            spacing: INTERVAL,
            batch: 1,
        },
    });
    let at_150 = 100 * YEAR / INTERVAL + 40 * YEAR * 2;
    assert_eq!(end, 150 * YEAR + (LIMIT - at_150 - 1) * INTERVAL);

    // Assuming INTERVAL seconds per block from the opening second throughout.
    let post_cap_blocks = u128::from(10_000 * YEAR / INTERVAL - LIMIT);
    let cost = ATOMS / 100;
    for (count, fee) in [(0, 0), (1, 1), (16, ATOMS / 10_000), (64, ATOMS / 1_000)] {
        let (gross, minimum) = budget(count, fee, cost);
        let threshold = minimum.map_or("unreachable".into(), |v| v.to_string());
        let total_fees = gross * post_cap_blocks;
        let total_cost = cost * post_cap_blocks;
        println!(
            "post_cap_tx={count} fee_atoms={fee} gross_atoms={gross} cost_atoms={cost} break_even_fee_atoms={threshold} covers_cost={}",
            gross >= cost
        );
        println!(
            "target_post_cap_blocks={post_cap_blocks} total_fee_atoms={total_fees} total_cost_atoms={total_cost}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_scenarios() {
        main();
    }

    #[test]
    fn aggregate_matches_every_native_block_in_short_runs() {
        let net = Network::testnet();
        for spacing in [1, 2, 10, 60] {
            for batch in [0, 1, 2, 5] {
                let pace = Pace { spacing, batch };
                for (initial, start) in [
                    (0, 0),
                    (0, 50),
                    (17, 17),
                    (LIMIT - 30, LIMIT - 30),
                    (LIMIT - 100, LIMIT + 1),
                    (LIMIT, LIMIT + 1),
                ] {
                    let mut native = u128::from(initial) * ATOMS;
                    for group in 0..200 {
                        let time = net.start() + start + group * spacing;
                        for _ in 0..batch {
                            native += net.subsidy(native, time);
                        }
                        assert_eq!(
                            native,
                            u128::from(pace.supply(initial, start, group + 1)) * ATOMS
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn fees_round_up_to_whole_atoms() {
        assert_eq!(budget(0, 0, 10), (0, None));
        assert_eq!(budget(3, 3, 10), (9, Some(4)));
        assert_eq!(budget(3, 4, 10), (12, Some(4)));
    }
}
