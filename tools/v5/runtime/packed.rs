//! V5 admission for both provers. The ordinary canonical CBOR witness and
//! independently recomputed host journal remain authoritative. The prover
//! may supply a fixed-width encoding and untrusted sorting permutation.
use crate::{
    KEY_COUNT,
    codec::{Id, decode, encode},
    model::{AdmissionWitness, Configuration, Currency, PublicInventory},
};
use anyhow::{Result, ensure};

const KEYS: usize = KEY_COUNT as usize;
const MAX_DESCRIPTOR: usize = 1024 * 1024;

pub fn check_order(keys: &[Id], order: &[u32]) -> Result<()> {
    ensure!(!keys.is_empty() && order.len() == keys.len(), "order size");
    // N strictly increasing values from N positions imply N distinct
    // positions, complete coverage and no duplicate key anywhere.
    let mut previous = None;
    for &index in order {
        let current = keys.get(index as usize).ok_or_else(|| anyhow::anyhow!("order range"))?;
        ensure!(previous.is_none_or(|p| p < current), "shared or unordered public signing key");
        previous = Some(current);
    }
    Ok(())
}

pub struct Packed {
    pub descriptor: Vec<u8>,
    pub pools: Vec<u8>,
    pub order: Vec<u32>,
}

pub fn pack(w: &AdmissionWitness) -> Result<Packed> {
    let validators = &w.configuration.validators;
    ensure!((1..=127).contains(&validators.len()) && w.inventories.len() == validators.len(),
            "admission roster count");
    let descriptor = encode(&(&w.currency, &w.configuration));
    ensure!(descriptor.len() <= MAX_DESCRIPTOR, "descriptor bound");
    let mut pools = Vec::with_capacity(validators.len() * 2 * KEYS * 32);
    let mut ids = Vec::with_capacity(validators.len() * (1 + 2 * KEYS));
    ids.extend(validators.iter().map(|v| v.identity));
    for (v, inv) in validators.iter().zip(&w.inventories) {
        ensure!(v.identity == inv.validator && inv.native.len() == KEYS
                && inv.controller.len() == KEYS, "admission pool shape");
        for id in inv.native.iter().chain(&inv.controller) {
            ids.push(*id);
            pools.extend_from_slice(&id.0);
        }
    }
    let mut order: Vec<u32> = (0..u32::try_from(ids.len())?).collect();
    order.sort_unstable_by_key(|&i| ids[i as usize]);
    check_order(&ids, &order)?;
    Ok(Packed { descriptor, pools, order })
}

pub fn descriptor(data: &[u8]) -> Result<(Currency, Configuration)> {
    ensure!(!data.is_empty() && data.len() <= MAX_DESCRIPTOR, "descriptor bytes");
    let (currency, config): (Currency, Configuration) = decode(data, MAX_DESCRIPTOR)?;
    currency.validate()?;
    config.validate()?;
    ensure!(config.currency == currency.id() && (1..=127).contains(&config.validators.len()),
            "descriptor currency or roster");
    Ok((currency, config))
}

pub fn unpack(data: &[u8], raw: &[u8]) -> Result<AdmissionWitness> {
    let (currency, configuration) = descriptor(data)?;
    let width = 32 * KEYS;
    ensure!(raw.len() == configuration.validators.len() * 2 * width, "pool bytes");
    let keys = |bytes: &[u8]| bytes.chunks_exact(32)
        .map(|k| Id(k.try_into().expect("32-byte chunks"))).collect();
    let inventories = configuration.validators.iter().zip(raw.chunks_exact(2 * width))
        .map(|(v, pair)| PublicInventory {
            validator: v.identity, native: keys(&pair[..width]), controller: keys(&pair[width..]),
        }).collect();
    Ok(AdmissionWitness { currency, configuration, inventories })
}

#[cfg(target_os = "zkvm")]
pub fn run_guest() -> Result<Vec<u8>> {
    use risc0_zkvm::guest::env;
    let length: u32 = env::read();
    ensure!((1..=MAX_DESCRIPTOR as u32).contains(&length), "admission descriptor");
    let mut data = vec![0u8; length as usize];
    env::read_slice(&mut data);
    let n = descriptor(&data)?.1.validators.len();
    let mut pools = vec![0u8; n * 2 * KEYS * 32];
    env::read_slice(&mut pools);
    let witness = unpack(&data, &pools)?;
    drop(pools);
    let mut order = vec![0u32; n * (1 + 2 * KEYS)];
    env::read_slice(&mut order);
    crate::proof::ordered_admission(&witness, Some(&order))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_permutation_agrees_with_full_sort() {
        let mut ids: Vec<Id> = (0..4097u32).map(|i| Id::digest(&i.to_be_bytes())).collect();
        let mut order: Vec<u32> = (0..ids.len() as u32).collect();
        order.sort_unstable_by_key(|&i| ids[i as usize]);
        check_order(&ids, &order).unwrap();
        let mut reference = ids.clone();
        reference.sort_unstable();
        assert_eq!(reference, order.iter().map(|&i| ids[i as usize]).collect::<Vec<_>>());
        assert!(check_order(&ids, &order[1..]).is_err());
        let mut bad = order.clone();
        bad.swap(1, 2);
        assert!(check_order(&ids, &bad).is_err());
        bad = order.clone();
        bad[7] = order[8];
        assert!(check_order(&ids, &bad).is_err());
        bad[7] = u32::MAX;
        assert!(check_order(&ids, &bad).is_err());
        ids[order[8] as usize] = ids[order[7] as usize];
        assert!(check_order(&ids, &order).is_err());
    }
}
