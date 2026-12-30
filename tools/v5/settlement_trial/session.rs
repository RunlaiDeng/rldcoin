//! One verification per process. No sharing between requests or on disk.
use crate::{
    codec::{Blob, Id}, model::{Batch, Checkpoint, Configuration, Currency, DomainGenesis},
    replay::INVENTORY_LIMIT, state::State,
};
use anyhow::{Context, Result, ensure};
use std::{cell::RefCell, env, fs::File, io::Read, path::Path};

const FILES: [&str; 2] = ["RLD_PUBLIC_INVENTORY", "RLD_DESTINATION_INVENTORY"];
type Admission = (Currency, Configuration, Blob);

struct Transition {
    c: Currency, parent: Id, batch: Batch, before: State, after: (State, Checkpoint),
}

#[derive(Default)]
struct Session {
    inputs: Option<[Vec<u8>; 2]>,
    admissions: Vec<(Vec<u8>, Admission)>,
    origins: Vec<(Currency, DomainGenesis, State)>,
    transitions: Vec<Transition>,
    hits: [usize; 3],
}

thread_local! {
    static RUN: RefCell<Session> = RefCell::new(Session::default());
}

fn read(name: &str) -> Result<Vec<u8>> {
    let p = env::var_os(name).context("missing inventory")?;
    ensure!(Path::new(&p).symlink_metadata()?.is_file(), "regular inventory required");
    let f = File::open(p)?;
    let meta = f.metadata()?;
    ensure!(meta.is_file() && meta.len() <= INVENTORY_LIMIT as u64 && meta.len() > 0, "inventory size");
    let mut bytes = vec![];
    f.take(INVENTORY_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == meta.len(), "unstable inventory");
    Ok(bytes)
}

pub fn begin() -> Result<()> {
    let files = [read(FILES[0])?, read(FILES[1])?];
    RUN.with_borrow_mut(|s| {
        ensure!(s.inputs.is_none(), "nested session");
        s.inputs = Some(files);
        Ok(())
    })
}

pub fn finish() -> Result<()> { finish_count(7) }

pub fn finish_count(expected: usize) -> Result<()> {
    let session = RUN.with_borrow_mut(std::mem::take);
    let files = session.inputs.context("no active snapshot")?;
    for (name, original) in FILES.into_iter().zip(files) {
        ensure!(read(name)? == original, "inventory changed during verification");
    }
    ensure!(session.origins.len() == 2 && session.transitions.len() == expected,
            "unexpected number of validated origins or transitions");
    eprintln!("validated two origins and {expected} transitions, reused {} admissions, {} origins, {} transitions",
              session.hits[0], session.hits[1], session.hits[2]);
    Ok(())
}

pub fn inventory(name: &str) -> Result<Vec<u8>> {
    let index = FILES.iter().position(|&k| name == k).context("unknown inventory")?;
    RUN.with_borrow(|s| Ok(s.inputs.as_ref().context("no snapshot")?[index].clone()))
}

pub fn admission(bytes: &[u8], check: impl FnOnce() -> Result<Admission>) -> Result<Admission> {
    if let Some(found) = RUN.with_borrow_mut(|s| {
        let (_, entry) = s.admissions.iter().find(|(raw, _)| raw.as_slice() == bytes)?;
        s.hits[0] += 1;
        Some(entry.clone())
    }) { return Ok(found); }
    let valid = check()?;
    RUN.with_borrow_mut(|s| {
        if s.admissions.len() < 2 { s.admissions.push((bytes.to_vec(), valid.clone())); }
    });
    Ok(valid)
}

pub fn origin(c: &Currency, g: &DomainGenesis, check: impl FnOnce() -> Result<State>) -> Result<State> {
    if let Some(found) = RUN.with_borrow_mut(|s| {
        let (_, _, state) = s.origins.iter().find(|(cur, genesis, _)| cur == c && genesis == g)?;
        s.hits[1] += 1;
        Some(state.clone())
    }) { return Ok(found); }
    let valid = check()?;
    RUN.with_borrow_mut(|s| {
        if s.origins.len() < 2 { s.origins.push((c.clone(), g.clone(), valid.clone())); }
    });
    Ok(valid)
}

// Only full in-memory states reached from locally authenticated genesis are
// eligible. QCs, headers and final balances remain mandatory in the caller.
// An error cannot populate a slot. A hit requires the entire signed batch.
pub fn transition(before: &State, c: &Currency, parent: Id, batch: &Batch,
                  execute: impl FnOnce() -> Result<(State, Checkpoint)>)
    -> Result<(State, Checkpoint)>
{
    if let Some(found) = RUN.with_borrow_mut(|s| {
        let old = s.transitions.iter().find(|t| t.parent == parent && t.c == *c
                                           && t.batch == *batch && t.before == *before)?;
        s.hits[2] += 1;
        Some(old.after.clone())
    }) { return Ok(found); }
    let after = execute()?;
    RUN.with_borrow_mut(|s| {
        if s.transitions.len() < 8 {
            s.transitions.push(Transition { c: c.clone(), parent, batch: batch.clone(),
                before: before.clone(), after: after.clone() });
        }
    });
    Ok(after)
}
