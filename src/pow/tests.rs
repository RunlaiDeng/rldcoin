use super::*;
#[cfg(feature = "wallet")]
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

#[cfg(feature = "wallet")]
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
    let mut state = Accounts::new();
    let err = net
        .verify(&tip, &mut state, &inconsistent, 100)
        .unwrap_err();
    assert_eq!(err.to_string(), "state root mismatch");
    assert!(state.is_empty(), "invalid state root must not mint");

    let mut exhausted = tip.clone();
    exhausted.total_work = u128::MAX;
    let valid = net.mine(&tip, &state, &miner, vec![], 100, 4096)?.unwrap();
    let err = net.verify(&exhausted, &mut state, &valid, 100).unwrap_err();
    assert_eq!(err.to_string(), "work overflow");
    assert!(state.is_empty(), "late rejection must not mint");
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

#[test]
fn public_testnet_rehearsal_and_research_never_share_history() -> Result<()> {
    let testnet = Network::testnet();
    let rehearsal = Network::candidate(1_900_000_000)?;
    assert_eq!(
        testnet.id(),
        "17de0fa7768f711175ee0476ba89dd90f68ea5176bb972bcf79666f62a50abc0"
    );
    assert_eq!(
        rehearsal.id(),
        "8984d105d7a6bed58a6f9b3afb406865d0c430b2450369bdb36600bf40a554e6"
    );
    let domains = [
        Network::default(),
        Network::dev(testnet.domain(), testnet.start())?,
        Network::dev(rehearsal.domain(), rehearsal.start())?,
        Network::candidate(testnet.start())?,
        rehearsal,
        testnet,
    ];
    #[cfg(feature = "wallet")]
    let sender = Wallet::generate();
    let recipient = "cd".repeat(32);
    for (i, net) in domains.iter().enumerate() {
        let parent = net.genesis();
        assert_eq!(parent.genesis_message.is_some(), net.is_v2());
        assert_eq!(
            serde_json::to_value(&parent)?
                .get("genesis_message")
                .is_some(),
            net.is_v2()
        );
        assert_eq!(parent.issued, 0);
        assert_eq!(parent.id, net.id());
        assert_eq!(parent.total_work, 0);
        if !net.is_dev() {
            assert_eq!(net.costs(), (65536, 3));
            assert_eq!(parent.next_difficulty, if net.is_v2() { 4 } else { 64 });
        }
        #[cfg(feature = "wallet")]
        let payment = sender.pay(&net.id(), &recipient, 123, 1, 1)?;
        let job = net.job(&parent, &Accounts::new(), &recipient, vec![], net.start())?;
        if net.is_candidate() {
            let error = net
                .verify(&parent, &mut Accounts::new(), &job.block, net.start() - 1)
                .unwrap_err();
            assert_eq!(error.to_string(), "candidate start pending");
        }
        for other in &domains[..i] {
            assert_ne!(other.id(), net.id());
            assert_ne!(other.directory(), net.directory());
            #[cfg(feature = "wallet")]
            assert!(payment.verify(&other.id()).is_err());
            assert!(other.shape(&other.genesis(), &job.block).is_err());
        }
    }
    assert!(Network::candidate(0).is_err());
    assert!(Network::candidate(u64::MAX).is_err());
    Ok(())
}

#[test]
fn monetary_plan_is_reviewable_but_needs_two_matching_build_pins() -> Result<()> {
    // Offline test fixture only. No date in this test represents a launch.
    let time = "1900000000";
    let plan = Network::mainnet_plan(time.parse()?)?;
    let id = "2bb76cab663856989ac67c11004e2c2445b997bcfa26d09eb0aa73377fdf48cd";
    assert_eq!(plan.id(), id);
    assert_eq!(plan.genesis().issued, 0);
    assert_eq!(
        plan.genesis().genesis_message.as_deref(),
        Some("铸造于地球\n愿有一天，地球二字不再多余")
    );
    assert_eq!(
        plan.genesis().state_root,
        "a8a55df1f3e0971dd76702a8d8702d3495e0943cb917cf1fb688b8679e367d5b"
    );
    assert_eq!(Network::from_pins(Some(time), Some(id))?, plan);
    assert!(Network::from_pins(None, None).is_err());
    assert!(Network::from_pins(None, Some(id)).is_err());
    assert!(Network::from_pins(Some(time), None).is_err());
    assert!(Network::from_pins(Some("1900000001"), Some(id)).is_err());
    assert!(Network::from_pins(Some("01900000000"), Some(id)).is_err());
    assert!(Network::from_pins(Some(time), Some(&Network::testnet().id())).is_err());
    assert!(plan.require_launch(plan.start() - 1).is_err());
    for other in [
        Network::default(),
        Network::testnet(),
        Network::dev(plan.domain(), plan.start())?,
        Network::candidate(plan.start())?,
        Network::mainnet_plan(plan.start() + 1)?,
    ] {
        assert_ne!(plan.id(), other.id());
        assert_ne!(plan.directory(), other.directory());
    }
    if option_env!("RLD_MAINNET_START").is_none() || option_env!("RLD_MAINNET_ID").is_none() {
        assert!(Network::mainnet().is_err());
        assert!(plan.require_launch(plan.start()).is_err());
        assert!(
            plan.job(
                &plan.genesis(),
                &Accounts::new(),
                &"ab".repeat(32),
                vec![],
                plan.start()
            )
            .is_err()
        );
    }
    Ok(())
}

#[cfg(feature = "wallet")]
#[test]
fn expanded_profiles_fit_sixty_four_authorizations() -> Result<()> {
    let net = Network::testnet();
    assert_eq!(
        (net.max_transactions(), net.max_block_bytes()),
        (64, 800 * 1024)
    );
    assert_eq!(
        (
            Network::default().max_transactions(),
            Network::default().max_block_bytes()
        ),
        (32, 400 * 1024)
    );
    let signer = Wallet::generate();
    let to = Wallet::generate().address();
    let mut accounts = Accounts::new();
    accounts.insert(
        signer.address(),
        Account {
            balance: ATOMS,
            nonce: 0,
        },
    );
    let mut parent = net.genesis();
    parent.issued = ATOMS;
    parent.height = 1;
    parent.state_root = state_root(&net.id(), &accounts, ATOMS)?;
    let mut payments = Vec::new();
    for nonce in 1..=64 {
        payments.push(signer.pay(&net.id(), &to, 10, 1, nonce)?);
    }
    let job = net.job(&parent, &accounts, &to, payments.clone(), net.start() + 1)?;
    let len = serde_json::to_vec(&job.block)?.len();
    assert!(len <= net.max_block_bytes());
    assert!(job.block.fits(len));
    assert!(!job.block.fits(len - 1));
    payments.push(signer.pay(&net.id(), &to, 10, 1, 65)?);
    assert!(
        net.job(&parent, &accounts, &to, payments, net.start() + 1)
            .is_err()
    );
    Ok(())
}

#[cfg(feature = "wallet")]
#[test]
fn transfers_and_fees_commit_together_only_after_verification() -> Result<()> {
    let net = Network::dev("mint", 100)?;
    let mut state = Accounts::new();
    let owner = Wallet::generate();
    let miner = "ab".repeat(32);
    let recipient = "cd".repeat(32);
    let genesis = net.genesis();
    let first = net
        .mine(&genesis, &state, &owner.address(), vec![], 100, 4096)?
        .unwrap();
    let parent = net.verify(&genesis, &mut state, &first, 100)?;
    let before = state.clone();
    let a = owner.pay(&net.id(), &recipient, 23, 2, 1)?;
    let b = owner.pay(&net.id(), &recipient, 17, 3, 2)?;

    let mut job = net.job(&parent, &state, &miner, vec![a.clone(), b], 101)?;
    let valid = job.search(4096)?.unwrap();
    // First transfer succeeds, second transfer is stale. No changes may leak.
    job.block.transactions[1] = a;
    job.prefix = job.block.prefix();
    let invalid = job.search(4096)?.unwrap();
    let err = net.verify(&parent, &mut state, &invalid, 101).unwrap_err();
    assert_eq!(err.to_string(), "payment nonce");
    assert_eq!(state, before);

    let tip = net.verify(&parent, &mut state, &valid, 101)?;
    assert_eq!(tip.issued, 2 * ATOMS);
    assert_eq!(
        state[&owner.address()],
        Account {
            balance: ATOMS - 45,
            nonce: 2
        }
    );
    assert_eq!(state[&recipient].balance, 40);
    assert_eq!(state[&miner].balance, ATOMS + 5);
    assert_eq!(state.values().map(|a| a.balance).sum::<u128>(), tip.issued);
    Ok(())
}

#[test]
fn v2_low_work_start_and_delayed_blocks_use_actual_work() -> Result<()> {
    let net = Network::candidate(1_700_000_000)?;
    let parent = net.genesis();
    let time = parent.timestamp;
    assert_eq!(parent.next_difficulty, 4);
    for (gap, work) in [(0, 4), (59, 4), (60, 2), (119, 2), (120, 1), (3600, 1)] {
        assert_eq!(net.required_work(&parent, time + gap), work);
    }
    let mut high = parent.clone();
    high.next_difficulty = MAX_DIFFICULTY;
    assert_eq!(net.required_work(&high, u64::MAX), 1);
    assert_eq!(
        Network::testnet().required_work(&high, u64::MAX),
        MAX_DIFFICULTY
    );
    let mut state = Accounts::new();
    let miner = "01".repeat(32);
    let mut b = net
        .mine(&parent, &state, &miner, vec![], time + 120, 1)?
        .unwrap();
    assert_eq!(b.difficulty, 1);
    assert_eq!(b.parent, net.id());
    let mut altered = parent.clone();
    altered.genesis_message = Some(format!("{GENESIS_MESSAGE}\n"));
    assert!(net.shape(&altered, &b).is_err());
    altered.genesis_message = None;
    assert!(net.shape(&altered, &b).is_err());
    assert!(net.verify(&parent, &mut state, &b, time + 89).is_err());
    b.difficulty = 4;
    assert!(net.shape(&parent, &b).is_err());
    b.difficulty = 1;
    let tip = net.verify(&parent, &mut state, &b, time + 120)?;
    assert!(tip.genesis_message.is_none());
    assert_eq!(
        (tip.issued, tip.total_work, tip.next_difficulty),
        (ATOMS, 1, 1)
    );
    assert_eq!(tip.state_root, net.state_root(&state, ATOMS)?);
    Ok(())
}

#[test]
fn v2_regular_windows_include_the_boundary_gap_and_recover() -> Result<()> {
    let net = Network::candidate(100)?;
    let mut parent = net.genesis();
    let mut b = net
        .job(&parent, &Accounts::new(), &"12".repeat(32), vec![], 101)?
        .block;
    for (span, next) in [(59, 8), (60, 4), (80, 4), (120, 4), (121, 2)] {
        parent.height = 7;
        b.height = 8;
        parent.timestamp = parent.window_start + span - 1;
        b.timestamp = parent.timestamp + 1;
        assert_eq!(net.next_target(&parent, &b), (b.timestamp, next));
    }
    b.timestamp = parent.timestamp + 60;
    b.difficulty = net.required_work(&parent, b.timestamp);
    assert_eq!(net.next_target(&parent, &b), (b.timestamp, 2));
    parent.window_start = b.timestamp;
    parent.next_difficulty = 2;
    b.height = 16;
    b.timestamp += 50;
    assert_eq!(net.next_target(&parent, &b), (b.timestamp, 4));
    Ok(())
}
