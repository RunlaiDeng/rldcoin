//! Canonical S1 for an isolated pair of public research domains.
//! No wallet, network, spendable secrets, or alternative work rule.
use super::Policy;
use anyhow::{Context, Result, ensure, bail};
use rld_protocol::{
    codec::{Amount, Blob, Id, encode, hash, tagged},
    crypto, model::*, pq, work,
    proof::{self, NativeInput, NativeStep, Verifier},
    replay::{self, Transcript}, state::{State, genesis_id, initial_anchor},
};
use std::{env, fs::{self, File}, io::Write};

include!("domains.rs");

fn mint(c: &Currency, src: &Domain, nonce: u64) -> Result<Operation> {
    let s = State::genesis(c, &src.genesis)?;
    ensure!(c.network == "research" && c.bootstrap == s.domain && s.sequence == 0
            && s.minted == Amount(0), "expected untouched research genesis");
    let grant = s.grants.iter().find(|g| g.root == 0).context("root grant")?;
    let segment = s.segments.get_key(rld_protocol::table::Key::Segment(grant.id, 0))
        .context("initial segment")?;
    let mut n = Id::ZERO;
    n.0[24..].copy_from_slice(&nonce.to_be_bytes());
    let mut w = Work {
        grant: grant.id, slot: 0, home: s.domain, anchor: segment.mint_anchor,
        payout: owner(50), cover: grant.cover, nonce: n, mint_time: c.issuance_start,
        challenge: s.pace.challenge, signature: Signature { key: key(50), bytes: Blob::default() },
    };
    w.signature = sign(50, &work::mint_bytes(c.id(), &w))?;
    Ok(Operation {
        currency: c.id(), home: s.domain, nonce: Id([61; 32]), command: Command::Mint(w),
        authorizations: vec![], covers: vec![],
    })
}

fn sample() -> Result<()> {
    let c = currency()?;
    let src = Domain::new(&c, 1, "RLD_PUBLIC_INVENTORY")?;
    let op = mint(&c, &src, 0)?;
    let Command::Mint(w) = &op.command else { bail!("missing issuance"); };
    let body = work::mint_bytes(c.id(), w);
    crypto::verify_signature(&w.signature, &body)?;
    let digest = work::evaluate(c.id(), &body)?;
    println!("{}", serde_json::json!({
        "currency": c.id(), "work_profile": work::profile_id(), "genesis": genesis_id(c.id(), &src.genesis),
        "body": hex::encode(body), "result": hex::encode(digest),
        "meets": work::meets(digest, 1), "minted": false, "network": c.network,
    }));
    Ok(())
}
