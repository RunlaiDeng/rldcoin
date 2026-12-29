//! Isolated V5 public-key inventory relation, shared by the host and zkVM.
//! No signing or spending authority. All integers in job bytes are big endian.
use anyhow::{Result, bail, ensure};
use crate::codec::Id;
use std::{cmp::Reverse, collections::BinaryHeap};

type Hash = [u8; 32];
const RANGE: &[u8] = b"RLD-V5-RANGE-1";
const ROSTER: &[u8] = b"RLD-V5-ROSTER-1";
const PROFILE: &[u8] = b"RLD-V5-HOST-INVENTORY-1/ML-DSA-65/SHA-256/4096/65536";
const PUB: usize = 1952;
const KEYS: usize = 65536;
const HEADER: usize = 112; // self image, currency, domain, epoch, controller epoch
const SCOPE: usize = 41; // validator, pool, first, length
const ROW: usize = PUB + 2 * (32 + KEYS * 32);
pub const MAX_INPUT: usize = 1 + HEADER + 1 + 7 * ROW;

fn hash(data: &[u8]) -> Hash {
    Id::digest(data).0
}

// Fixed stack buffers also avoid repeated allocations in the guest.
fn tagged<const N: usize>(fields: &[&[u8]]) -> Hash {
    let mut bytes = [0u8; N];
    let mut offset = 0;
    for field in fields {
        bytes[offset..offset + field.len()].copy_from_slice(field);
        offset += field.len();
    }
    hash(&bytes[..offset])
}

fn key_id(raw: &[u8]) -> Hash {
    // Exactly 32 bytes of rho and 6 * 320 bytes of packed t1. The inventory
    // checks the fixed-width encoding, not a signature or proof of possession.
    tagged::<2048>(&[b"RLD-RESEARCH-PQ-KEY-ID-V1", &[1], raw])
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    ensure!(rest.len() >= n, "truncated inventory");
    let (field, tail) = rest.split_at(n);
    *rest = tail;
    Ok(field)
}

fn check_header(h: &[u8]) -> Result<()> {
    ensure!(h.len() == HEADER && h[..96].chunks_exact(32).all(|id| id != [0; 32]), "empty ID");
    Ok(())
}

fn scope_fields(scope: &[u8]) -> Result<(usize, usize)> {
    ensure!(scope.len() == SCOPE && scope[..32] != [0; 32] && scope[32] < 2, "key scope");
    let start = u32::from_be_bytes(scope[33..37].try_into()?) as usize;
    let n = u32::from_be_bytes(scope[37..41].try_into()?) as usize;
    ensure!(n.is_power_of_two() && n <= KEYS && start <= KEYS - n && start % n == 0,
            "invalid key range");
    Ok((start, n))
}

fn scope(id: &[u8], role: u8, start: usize, n: usize) -> [u8; SCOPE] {
    let mut s = [0u8; SCOPE];
    s[..32].copy_from_slice(id);
    s[32] = role;
    s[33..37].copy_from_slice(&(start as u32).to_be_bytes());
    s[37..].copy_from_slice(&(n as u32).to_be_bytes());
    s
}

fn fold(mut roots: Vec<Hash>) -> Hash {
    while roots.len() > 1 {
        for i in 0..roots.len() / 2 {
            roots[i] = tagged::<80>(&[b"RLD-V5-NODE", &roots[i * 2], &roots[i * 2 + 1]]);
        }
        roots.truncate(roots.len() / 2);
    }
    roots[0]
}

fn journal(h: &[u8], s: &[u8], root: &[u8], sorted: &[u8]) -> Vec<u8> {
    [RANGE, h, s, root, &hash(sorted)].concat()
}

pub fn check_journal(mut bytes: &[u8], image: Hash) -> Result<()> {
    let range = bytes.starts_with(RANGE);
    bytes = bytes.strip_prefix(if range { RANGE } else { ROSTER })
        .ok_or_else(|| anyhow::anyhow!("unknown V5 journal"))?;
    let h = take(&mut bytes, HEADER)?;
    check_header(h)?;
    ensure!(h[..32] == image, "wrong self image");
    if range {
        scope_fields(take(&mut bytes, SCOPE)?)?;
        ensure!(bytes.len() == 64, "range journal length");
    } else {
        ensure!(bytes.len() == 33 && matches!(bytes[0], 1 | 4 | 7), "roster journal shape");
    }
    Ok(())
}

fn raw(h: &[u8], s: &[u8], data: &[u8], indexed: bool) -> Result<Vec<u8>> {
    let (start, n) = scope_fields(s)?;
    let stride = PUB + if indexed { 2 } else { 0 };
    ensure!(n <= 4096 && data.len() == n * stride, "raw shard length");
    let (data, order) = data.split_at(n * PUB);
    let role = s[32];
    let epoch = if role == 0 { &h[96..104] } else { &h[104..112] };
    let profile = hash(PROFILE);
    let mut ids = Vec::with_capacity(n);
    let mut leaves = Vec::with_capacity(n);
    for (i, public) in data.chunks_exact(PUB).enumerate() {
        let id = key_id(public);
        let pos = ((start + i) as u32).to_be_bytes();
        leaves.push(tagged::<192>(&[b"RLD-V5-LEAF", &profile, &h[32..96],
                                    &s[..33], epoch, &pos, &id]));
        ids.push(id);
    }
    if indexed {
        // The hint is untrusted. Exactly n in-bounds indices and strictly
        // increasing output imply distinct indices, hence full coverage.
        let mut sorted = Vec::with_capacity(n);
        for bytes in order.chunks_exact(2) {
            let i = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
            ensure!(i < n, "index outside shard");
            sorted.push(ids[i]);
        }
        ids = sorted;
    } else {
        ids.sort_unstable();
    }
    ensure!(ids.windows(2).all(|w| w[0] < w[1]), "duplicate shard key");
    Ok(journal(h, s, &fold(leaves), ids.as_flattened()))
}

// Every key in every exact-length run is consumed. A repeated or decreasing
// identifier, including one shared with any validator identity, rejects the job.
fn merge(mut runs: Vec<&[u8]>, expected: usize, retain: bool) -> Result<Vec<u8>> {
    let mut heap = BinaryHeap::with_capacity(runs.len());
    for (k, stream) in runs.iter_mut().enumerate() {
        let v: Hash = take(stream, 32)?.try_into()?;
        heap.push(Reverse((v, k)));
    }
    let mut output = Vec::with_capacity(if retain { expected * 32 } else { 0 });
    let mut previous = None;
    let mut count = 0;
    while let Some(Reverse((id, k))) = heap.pop() {
        ensure!(previous.is_none_or(|p| p < id), "shared or unsorted public key");
        previous = Some(id);
        count += 1;
        if retain {
            output.extend_from_slice(&id);
        }
        if !runs[k].is_empty() {
            heap.push(Reverse((take(&mut runs[k], 32)?.try_into()?, k)));
        }
    }
    ensure!(count == expected, "incomplete key streams");
    Ok(output)
}

/// The verifier fixes the self image in the final journal. Each parent
/// reconstructs its exact child statements before requesting receipt checks.
pub fn run<F>(mut input: &[u8], mut verify: F) -> Result<Vec<u8>>
where
    F: FnMut(Hash, &[u8]) -> Result<()>,
{
    ensure!(input.len() <= MAX_INPUT, "inventory limit");
    let mode = take(&mut input, 1)?[0];
    let h = take(&mut input, HEADER)?;
    check_header(h)?;
    let image: Hash = h[..32].try_into()?;
    match mode {
        1 | 4 => raw(h, take(&mut input, SCOPE)?, input, mode == 4),
        2 => {
            let s = take(&mut input, SCOPE)?;
            let (start, n) = scope_fields(s)?;
            let fan = take(&mut input, 1)?[0] as usize;
            ensure!(matches!(fan, 2 | 4 | 8 | 16) && fan <= n, "fanout");
            let size = n / fan;
            ensure!(input.len() == 32 * (fan + n), "merge length");
            let mut roots = Vec::with_capacity(fan);
            let mut runs = Vec::with_capacity(fan);
            for i in 0..fan {
                let child = scope(&s[..32], s[32], start + i * size, size);
                let root = take(&mut input, 32)?;
                let ids = take(&mut input, size * 32)?;
                verify(image, &journal(h, &child, root, ids))?;
                roots.push(root.try_into()?);
                runs.push(ids);
            }
            let sorted = merge(runs, n, true)?;
            Ok(journal(h, s, &fold(roots), &sorted))
        }
        3 => {
            let n = take(&mut input, 1)?[0] as usize;
            ensure!(matches!(n, 1 | 4 | 7) && input.len() == n * ROW, "roster bounds");
            let mut rows = Vec::with_capacity(n * 96);
            let mut identities: Vec<Hash> = Vec::with_capacity(n);
            let mut runs = Vec::with_capacity(n * 2 + 1);
            for _ in 0..n {
                let id = key_id(take(&mut input, PUB)?);
                ensure!(id != [0; 32] && identities.last().is_none_or(|p| *p < id),
                        "identity order");
                identities.push(id);
                rows.extend_from_slice(&id);
                for role in 0..2 {
                    let root = take(&mut input, 32)?;
                    let ids = take(&mut input, KEYS * 32)?;
                    verify(image, &journal(h, &scope(&id, role, 0, KEYS), root, ids))?;
                    rows.extend_from_slice(root);
                    runs.push(ids);
                }
            }
            runs.push(identities.as_flattened());
            merge(runs, n * (2 * KEYS + 1), false)?;
            Ok([ROSTER, h, &[n as u8], &hash(&rows)].concat())
        }
        _ => bail!("unknown inventory job"),
    }
}

#[cfg(test)]
#[path = "v5_tests.rs"]
mod tests;
