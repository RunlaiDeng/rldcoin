use super::*;
use crate::{payment::Account, wallet::Wallet};

#[test]
fn zero_allocation_and_slot_boundaries() {
    let net = Network::default();
    let tip = net.genesis();
    assert_eq!((tip.issued, tip.height, tip.total_work), (0, 0, 0));
    assert_eq!(
        net.id(),
        "85faf483a864762b553692f2d6ab8f08dcbddbb9eb6f23d882552945d0f3e0eb"
    );
    assert_eq!(net.subsidy(0, START - 1), 0);
    assert_eq!(net.subsidy(0, START), ATOMS);
    assert_eq!(net.subsidy(ATOMS, START), 0);
    assert_eq!(net.subsidy(ATOMS, START + 1), ATOMS);
    assert_eq!(net.subsidy(0, u64::MAX), ATOMS);
    let last = START + 4_095_999_999;
    assert_eq!(net.subsidy(CAP - ATOMS, last - 1), 0);
    assert_eq!(net.subsidy(CAP - ATOMS, last), ATOMS);
    assert_eq!(net.subsidy(CAP, u64::MAX), 0);
}

#[test]
fn last_slot_then_fees_only() -> Result<()> {
    // Synthetic, fully allocated prefix for the cap boundary, never a genesis import.
    let net = Network::dev("end-of-issuance", START)?;
    let alice = Wallet::generate();
    let bob = Wallet::generate().address();
    let last_miner = Wallet::generate().address();
    let fee_miner = Wallet::generate().address();
    let mut state = Accounts::from([(
        alice.address(),
        Account {
            balance: CAP - ATOMS,
            nonce: 0,
        },
    )]);
    let mut parent = net.genesis();
    parent.issued = CAP - ATOMS;
    parent.height = 4_095_999_999;
    parent.state_root = state_root(&net.id(), &state, parent.issued)?;
    let time = START + 4_095_999_999;
    let last = net
        .mine(&parent, &state, &last_miner, vec![], time, 2048)?
        .unwrap();
    let full = net.verify(&parent, &mut state, &last, time)?;
    assert_eq!(full.issued, CAP);
    assert_eq!(state[&last_miner].balance, ATOMS);
    let tx = alice.pay(&net.id(), &bob, ATOMS, 17, 1)?;
    let next = net
        .mine(&full, &state, &fee_miner, vec![tx.clone()], time + 1, 2048)?
        .unwrap();
    let tip = net.verify(&full, &mut state, &next, time + 1)?;
    assert_eq!(tip.issued, CAP);
    assert_eq!(state[&fee_miner].balance, 17);
    assert_eq!(state[&bob].balance, ATOMS);
    assert_eq!(state.values().map(|v| v.balance).sum::<u128>(), CAP);
    assert!(
        net.job(&tip, &state, &fee_miner, vec![tx], time + 2)
            .is_err()
    );
    Ok(())
}

#[test]
fn time_window_and_consensus_domains() -> Result<()> {
    let net = Network::dev("open-research", START)?;
    let miner = "12".repeat(32);
    let tip = net.genesis();
    let now = tip.timestamp;
    let b = net
        .mine(
            &tip,
            &Accounts::new(),
            &miner,
            vec![],
            now + FUTURE_SECONDS,
            1024,
        )?
        .unwrap();
    assert!(net.verify(&tip, &mut Accounts::new(), &b, now).is_ok());
    assert!(net.verify(&tip, &mut Accounts::new(), &b, now - 1).is_err());
    for other in [
        Network::default(),
        Network::dev("open-research", START - 1)?,
        Network::dev("mars", START)?,
    ] {
        assert_ne!(other.id(), net.id());
        assert!(
            other
                .verify(&other.genesis(), &mut Accounts::new(), &b, now)
                .is_err()
        );
    }
    assert!(
        net.job(&tip, &Accounts::new(), &miner, vec![], now - 1)
            .is_err()
    );
    Ok(())
}

#[test]
fn retarget_is_bounded_and_uses_work_not_height() {
    let span = (WINDOW - 1) * INTERVAL;
    assert_eq!(retarget(4, span), 4);
    assert_eq!(retarget(4, 0), 8);
    assert_eq!(retarget(4, span * 2), 2);
    assert_eq!(retarget(1, u64::MAX), 1);
    assert_eq!(retarget(MAX_DIFFICULTY, 0), MAX_DIFFICULTY);
    for d in [1, 2, 4, 64, MAX_DIFFICULTY] {
        assert_eq!(u128::from(u64::MAX / d) + 1, (1u128 << 64) / u128::from(d));
    }
}

#[test]
fn invalid_state_and_work_cannot_advance() -> Result<()> {
    let net = Network::dev("checks", 100)?;
    let miner = "3".repeat(64);
    let tip = net.genesis();
    let mut job = net.job(&tip, &Accounts::new(), &miner, vec![], 100)?;
    assert!(job.search(0)?.is_none());
    let mut bad = job.block.clone();
    while meets(&job.argon, &hex::decode(bad.id())?, bad.difficulty)? {
        bad.nonce = bad.nonce.wrapping_add(1);
    }
    let err = net
        .verify(&tip, &mut Accounts::new(), &bad, 100)
        .unwrap_err();
    assert_eq!(err.to_string(), "insufficient proof of work");
    job.block.state_root = "ab".repeat(32);
    job.prefix = job.block.prefix();
    let inconsistent = job.search(4096)?.unwrap();
    let err = net
        .verify(&tip, &mut Accounts::new(), &inconsistent, 100)
        .unwrap_err();
    assert_eq!(err.to_string(), "state root mismatch");
    Ok(())
}

#[test]
fn no_authority_or_extra_mint_fields() -> Result<()> {
    let net = Network::dev("shape", 100)?;
    let job = net.job(
        &net.genesis(),
        &Accounts::new(),
        &"01".repeat(32),
        vec![],
        100,
    )?;
    let mut wire = serde_json::to_value(&job.block)?;
    for field in [
        "authority",
        "subsidy",
        "administrator",
        "committee",
        "total_work",
        "fee_split",
    ] {
        wire[field] = serde_json::json!(1);
        assert!(serde_json::from_value::<Block>(wire.clone()).is_err());
        wire.as_object_mut().unwrap().remove(field);
    }
    Ok(())
}
