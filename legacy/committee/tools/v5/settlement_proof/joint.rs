//! Aggregate eight exact slot openings with the two-domain balance proof.
//! Public inputs retain every u32. The caller checks the exact signed history.
use super::{Builder,C,CircuitConfig,Data,F,Field,Key,Proof,Target,fe,balance,membership};
use anyhow::{Result,ensure};
use plonky2::{
    iop::witness::{PartialWitness, WitnessWrite},
    plonk::proof::ProofWithPublicInputsTarget,
    util::serialization::DefaultGateSerializer,
};

const TAG: &[u8] = b"RLD-V5-VOTES-BALANCE-1";
const ROW: usize = 58;
const MONEY: usize = 108;

fn eq(b: &mut Builder, a: &[Target], c: &[Target]) {
    assert_eq!(a.len(),c.len());
    for (&x,&y) in a.iter().zip(c) { b.connect(x,y); }
}

fn link(b: &mut Builder, m: &[Target], paths: &[Target]) {
    assert_eq!(m.len(), MONEY);
    assert_eq!(paths.len(), 8*ROW);
    let rows = paths.chunks_exact(ROW).collect::<Vec<_>>();
    // S1..5, source controller position zero, D1..2. Both domains
    // have a single validator. The keys themselves differ by position.
    for (i,row) in rows.iter().enumerate() {
        let base = if i < 6 { 0 } else { 6 };
        eq(b, &m[8..16], &row[..8]);
        eq(b, &row[8..32], &rows[base][8..32]);
        eq(b, &row[50..58], &rows[base][50..58]);
        let ctl = i == 5;
        let pool = b.constant(fe(usize::from(ctl)));
        let slot = b.constant(fe(if ctl { 0 } else { i-base }));
        b.connect(row[32], pool);
        b.connect(row[33], slot);
        if !ctl { eq(b, &row[42..50], &rows[base][42..50]); }
    }
    // Distinct source and destination.
    let mut same = b.one();
    for i in 8..16 {
        let bit = b.is_equal(rows[0][i], rows[6][i]);
        same = b.mul(same, bit.target);
    }
    let zero = b.zero();
    b.connect(same, zero);
    for i in 1..8 {
        for j in 0..i {
            let mut same = b.one();
            for k in 34..42 {
                let bit = b.is_equal(rows[i][k],rows[j][k]);
                same = b.mul(same,bit.target);
            }
            b.connect(same,zero);
        }
    }
}

struct Join {
    data: Data,
    proofs: [ProofWithPublicInputsTarget<2>; 2],
}

impl Join {
    fn build(a: &Key, b: &Key, level: usize) -> Self {
        let mut builder = Builder::new(CircuitConfig::standard_recursion_config());
        let mut sep: Vec<_> = TAG.iter().map(|&x| fe(x as usize)).collect();
        sep.push(fe(level));
        builder.set_domain_separator(sep);
        let proofs = [a,b].map(|vk| {
            let trusted = builder.constant_verifier_data::<C>(&vk.verifier_only);
            let p = builder.add_virtual_proof_with_pis(&vk.common);
            builder.verify_proof::<C>(&p, &trusted, &vk.common);
            p
        });
        let [left,right] = proofs.each_ref().map(|p| p.public_inputs.as_slice());
        if level == 4 { link(&mut builder, left, right); }
        builder.register_public_inputs(left);
        builder.register_public_inputs(right);
        Self { data: builder.build::<C>(), proofs }
    }

    fn prove(&self, a: &Proof, b: &Proof) -> Result<Proof> {
        let mut pw = PartialWitness::new();
        pw.set_proof_with_pis_target(&self.proofs[0], a)?;
        pw.set_proof_with_pis_target(&self.proofs[1], b)?;
        let root = self.data.prove(pw)?;
        self.data.verify(root.clone())?;
        Ok(root)
    }
}

fn key(data: Vec<u8>) -> Result<Key> {
    Key::from_bytes(data, &DefaultGateSerializer).map_err(|_| anyhow::anyhow!("child key"))
}
fn parse(raw: &[u8], vk: &Key) -> Result<Proof> {
    let p = Proof::from_bytes(raw.to_vec(), &vk.common)?;
    ensure!(p.to_bytes()==raw, "noncanonical child");
    vk.verify(p.clone())?;
    Ok(p)
}

pub fn assemble(input: Option<(&[u8], &[Vec<u8>])>) -> Result<(Vec<u8>,Option<Vec<u8>>)> {
    let mut vk = key(membership::key()?)?;
    let mut batch = if let Some((_, paths)) = input {
        ensure!(paths.len() == 8, "eight member proofs required");
        paths.iter().map(|raw| parse(raw, &vk)).collect::<Result<Vec<_>>>()?
    } else { Vec::new() };
    for level in 1..=3 {
        let join = Join::build(&vk, &vk, level);
        batch = batch.chunks_exact(2).map(|p| join.prove(&p[0], &p[1])).collect::<Result<Vec<_>>>()?;
        vk = join.data.verifier_data();
    }
    let balance = key(balance::root_key()?)?;
    let root = Join::build(&balance, &vk, 4);
    let encoded = root.data.verifier_data().to_bytes(&DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("key encoding"))?;
    let proof = if let Some((raw, _)) = input {
        let child = parse(raw,&balance)?;
        ensure!(batch.len()==1, "missing vote proof");
        Some(root.prove(&child, &batch[0])?.to_bytes())
    } else { None };
    Ok((encoded, proof))
}
