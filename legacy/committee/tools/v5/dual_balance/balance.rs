//! Domain balance proofs. Signed history, work and identifiers are also
//! checked by independent replay outside these arithmetic circuits.
use super::{Builder, C, CircuitConfig, Data, F, Field, Key, Proof, Target, fe};
use anyhow::{Result, ensure};
use plonky2::{
    iop::witness::{PartialWitness, WitnessWrite},
    plonk::proof::ProofWithPublicInputsTarget,
    util::serialization::DefaultGateSerializer,
};

pub const TAG: &[u8] = b"RLD-V5-DUAL-BALANCE-1";
const REWARD: u128 = 1_000_000_000_000_000_000_000_000;
// Public big-endian u32 words. Both roles bind context, currency,
// controller, ticket digest, and the transferred amount.
const COMMON: usize = 36;
const SOURCE: usize = COMMON + 16 + 12; // S5, root, issued, remaining, reserved
const DEST: usize = COMMON + 32 + 12;   // D2, root, outputs, issued, recipient, fee
const TOTAL: usize = SOURCE + DEST - COMMON;

fn circuit(kind: usize) -> Builder {
    let mut b = Builder::new(CircuitConfig::standard_recursion_config());
    let mut sep: Vec<_> = TAG.iter().map(|&x| fe(x as usize)).collect();
    sep.push(fe(kind));
    b.set_domain_separator(sep);
    b
}

fn nonzero(b: &mut Builder, words: &[Target]) {
    let sum = b.add_many(words.iter().copied());
    let zero = b.zero();
    let empty = b.is_equal(sum, zero);
    b.connect(empty.target, zero);
}

fn fixed(b: &mut Builder, words: &[Target], amount: u128) {
    for (i, &t) in words.iter().enumerate() {
        let v = b.constant(F::from_canonical_u32((amount >> (32*(3-i))) as u32));
        b.connect(t, v);
    }
}

fn total(b: &mut Builder, expected: &[Target], addends: &[&[Target]]) {
    // At most three u32s plus carry always fit 34 bits.
    let mut carry = b.zero();
    for i in (0..4).rev() {
        let mut s = carry;
        for a in addends { s = b.add(s, a[i]); }
        let (lo, hi) = b.split_low_high(s, 32, 34);
        b.connect(lo, expected[i]);
        carry = hi;
    }
    let zero = b.zero();
    b.connect(carry, zero);
}

struct Side {
    data: Data,
    x: Vec<Target>,
}

impl Side {
    fn build(source: bool) -> Self {
        let mut b = circuit(if source { 1 } else { 2 });
        let n = if source { SOURCE } else { DEST };
        let x = b.add_virtual_targets(n);
        for &t in &x { b.range_check(t, 32); }
        for id in x[..32].chunks_exact(8).chain(x[COMMON..n-12].chunks_exact(8)) {
            nonzero(&mut b, id);
        }
        let transfer = &x[32..COMMON];
        let issued = &x[n-12..n-8];
        let a = &x[n-8..n-4];
        let z = &x[n-4..];
        for value in [transfer, a, z] { nonzero(&mut b, value); }
        if source {
            fixed(&mut b, issued, REWARD);
            total(&mut b, issued, &[a, z, transfer]);
        } else {
            fixed(&mut b, issued, 0);
            total(&mut b, transfer, &[a, z]);
            let mut identical = b.one();
            for i in 0..8 {
                let eq = b.is_equal(x[COMMON+16+i], x[COMMON+24+i]);
                identical = b.mul(identical, eq.target);
            }
            let zero = b.zero();
            b.connect(identical, zero);
        }
        b.register_public_inputs(&x);
        Self { data: b.build::<C>(), x }
    }

    fn prove(&self, row: &[F]) -> Result<Proof> {
        ensure!(self.x.len() == row.len(), "domain statement length");
        let mut pw = PartialWitness::new();
        for (&t, &v) in self.x.iter().zip(row) { pw.set_target(t, v)?; }
        let proof = self.data.prove(pw)?;
        self.data.verify(proof.clone())?;
        Ok(proof)
    }
}

struct Pair {
    data: Data,
    proofs: [ProofWithPublicInputsTarget<2>; 2],
}

impl Pair {
    fn build(s: &Key, d: &Key) -> Self {
        let mut b = circuit(3);
        let proofs = [s,d].map(|key| {
            let vk = b.constant_verifier_data::<C>(&key.verifier_only);
            let p = b.add_virtual_proof_with_pis(&key.common);
            b.verify_proof::<C>(&p, &vk, &key.common);
            p
        });
        let [l,r] = proofs.each_ref().map(|p| p.public_inputs.as_slice());
        for i in 0..COMMON { b.connect(l[i], r[i]); }
        b.register_public_inputs(l);
        b.register_public_inputs(&r[COMMON..]);
        Self { data: b.build::<C>(), proofs }
    }

    fn prove(&self, s: &Proof, d: &Proof) -> Result<Proof> {
        let mut pw = PartialWitness::new();
        pw.set_proof_with_pis_target(&self.proofs[0], s)?;
        pw.set_proof_with_pis_target(&self.proofs[1], d)?;
        let proof = self.data.prove(pw)?;
        self.data.verify(proof.clone())?;
        Ok(proof)
    }
}

fn key(source: bool) -> Key { Side::build(source).data.verifier_data() }

pub fn root_key() -> Result<Vec<u8>> {
    Pair::build(&key(true), &key(false)).data.verifier_data()
        .to_bytes(&DefaultGateSerializer).map_err(|_| anyhow::anyhow!("key encoding"))
}

pub fn prove_side(source: bool, bytes: &[u8]) -> Result<Vec<u8>> {
    let raw = bytes.strip_prefix(TAG).ok_or_else(|| anyhow::anyhow!("claim type"))?;
    ensure!(raw.len() == TOTAL * 4, "claim length");
    let x = raw.chunks_exact(4).map(|word| {
        F::from_canonical_u32(u32::from_be_bytes(word.try_into().unwrap()))
    }).collect::<Vec<_>>();
    let row = if source { x[..SOURCE].to_vec() } else { [&x[..COMMON], &x[SOURCE..]].concat() };
    Ok(Side::build(source).prove(&row)?.to_bytes())
}

pub fn aggregate(source: &[u8], dest: &[u8]) -> Result<Vec<u8>> {
    let s = key(true);
    let d = key(false);
    let parse = |raw: &[u8], k: &Key| -> Result<Proof> {
        let p = Proof::from_bytes(raw.to_vec(), &k.common)?;
        ensure!(p.to_bytes() == raw, "noncanonical child");
        k.verify(p.clone())?;
        Ok(p)
    };
    let left = parse(source, &s)?;
    let right = parse(dest, &d)?;
    Ok(Pair::build(&s, &d).prove(&left, &right)?.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amount(words: &mut [F], n: u128) {
        for (i, w) in words.iter_mut().enumerate() {
            *w = F::from_canonical_u32((n >> (32*(3-i))) as u32);
        }
    }

    #[test]
    fn two_roles_and_shared_transfer() -> Result<()> {
        let s = Side::build(true);
        let d = Side::build(false);
        let pair = Pair::build(&s.data.verifier_data(), &d.data.verifier_data());
        let mut x = vec![F::ONE; SOURCE];
        let mut y = vec![F::ONE; DEST];
        y[COMMON+24] = fe(2);
        amount(&mut x[32..36], 87);
        amount(&mut y[32..36], 87);
        amount(&mut x[52..56], REWARD);
        amount(&mut x[56..60], REWARD-98);
        amount(&mut x[60..64], 11);
        amount(&mut y[68..72], 0);
        amount(&mut y[72..76], 86);
        amount(&mut y[76..80], 1);
        let a = s.prove(&x)?;
        let b = d.prove(&y)?;
        pair.prove(&a, &b)?;
        for offset in [0,8,16,24] {
            let mut z = y.clone();
            z[offset] += F::ONE;
            assert!(pair.prove(&a, &d.prove(&z)?).is_err());
        }
        let mut z = y.clone();
        z[35] += F::ONE;
        z[75] += F::ONE;
        assert!(pair.prove(&a, &d.prove(&z)?).is_err());
        for offset in [35,55,59,63] {
            let mut z = x.clone();
            z[offset] += F::ONE;
            assert!(s.prove(&z).is_err());
        }
        for offset in [35,71,75,79] {
            let mut z = y.clone();
            z[offset] += F::ONE;
            assert!(d.prove(&z).is_err());
        }
        y[COMMON+24] = F::ONE;
        assert!(d.prove(&y).is_err());
        amount(&mut x[56..60], u128::MAX);
        amount(&mut x[60..64], REWARD-86);
        assert!(s.prove(&x).is_err());
        Ok(())
    }
}
