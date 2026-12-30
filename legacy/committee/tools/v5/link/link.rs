//! Bind an authenticated slot to the exact ordered roster behind a payment subproof.
//! The validator descriptor and selected pool root remain local policy inputs.
use super::*;
use plonky2::{
    iop::{target::BoolTarget, witness::{PartialWitness, WitnessWrite}},
    plonk::proof::ProofWithPublicInputsTarget,
    util::serialization::DefaultGateSerializer,
};
mod opening;

type Child = ProofWithPublicInputsTarget<2>;
pub const TAG: &[u8] = b"RLD-V5-LINK-1";

fn key(raw: Vec<u8>, width: usize) -> Result<Key> {
    let vk = Key::from_bytes(raw, &DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("child verifier encoding"))?;
    ensure!(vk.common.num_public_inputs == width, "wrong child");
    Ok(vk)
}

fn parse(raw: Vec<u8>, vk: &Key) -> Result<Proof> {
    ensure!(!raw.is_empty() && raw.len() <= 1 << 20, "child size");
    let proof = Proof::from_bytes(raw.clone(), &vk.common)?;
    ensure!(proof.to_bytes() == raw && proof.public_inputs.len() == vk.common.num_public_inputs,
            "child encoding");
    vk.verify(proof.clone())?;
    Ok(proof)
}

fn child(b: &mut Builder, vk: &Key) -> Child {
    let target = b.add_virtual_proof_with_pis(&vk.common);
    let verifier = b.constant_verifier_data::<C>(&vk.verifier_only);
    b.verify_proof::<C>(&target, &verifier, &vk.common);
    target
}

fn connect(b: &mut Builder, a: &[Target], c: &[Target]) {
    assert_eq!(a.len(), c.len());
    for (&x, &y) in a.iter().zip(c) { b.connect(x, y); }
}

fn choose(b: &mut Builder, bits: &[BoolTarget], ids: &[Id<Target>]) -> Id<Target> {
    assert_eq!(ids.len(), 1 << bits.len());
    let mut rows = ids.to_vec();
    for &bit in bits {
        rows = rows.chunks_exact(2).map(|p| {
            std::array::from_fn(|i| b.select(bit, p[1][i], p[0][i]))
        }).collect();
    }
    rows[0]
}

// Repack eight big-endian 32-bit words exactly as ORDER-2's [32,56,56,56,56].
fn pack(b: &mut Builder, words: &[Target]) -> Id<Target> {
    assert_eq!(words.len(), 8);
    let mut bits = Vec::new();
    for &w in &words[1..] {
        bits.extend(b.split_le(w, 32).into_iter().rev());
    }
    let mut id = [words[0]; 5];
    for (dst, row) in id[1..].iter_mut().zip(bits.chunks_exact(56)) {
        *dst = row.iter().fold(b.zero(), |v, bit| b.mul_const_add(fe(2), v, bit.target));
    }
    id
}

struct Branch {
    index: Target,
    rows: Vec<Id<Target>>,
    siblings: Vec<[Target; 4]>,
    tail: Vec<Id<Target>>,
}

impl Branch {
    fn build(b: &mut Builder, n: usize, tail_count: usize, a: &[Target], path: &[Target]) -> Self {
        let width = n.ilog2() as usize;
        let index = b.add_virtual_target();
        let bits = b.split_le(index, width + 1);
        let tail_flag = bits[width];
        let tail_bits = tail_count.ilog2() as usize;
        let zero = b.zero();
        // Tail records use the first block as their auxiliary opening. Only
        // the low 0 or 2 bits may be nonzero in the offset of a tail record.
        for bit in &bits[tail_bits..width] {
            let invalid = b.mul(tail_flag.target, bit.target);
            b.connect(invalid, zero);
        }
        let mut allocate = |len: usize| -> Vec<Id<Target>> {
            (0..len).map(|_| std::array::from_fn(|_| b.add_virtual_target())).collect()
        };
        let rows = allocate(BLOCK);
        let tail = allocate(tail_count);
        let entry = choose(b, &bits[..9], &rows);
        let extra = choose(b, &bits[..tail_bits], &tail);
        let selected: Id<_> = std::array::from_fn(|i| b.select(tail_flag, extra[i], entry[i]));
        let commitment = pack(b, &path[34..42]);
        connect(b, &selected, &commitment);

        // The order proof already range-checks the complete committed stream.
        // This opening matches that fixed-width field encoding directly.
        let mut start = zero;
        for (k, bit) in bits[..width].iter().enumerate().skip(9) {
            start = b.mul_const_add(fe(1 << k), bit.target, start);
        }
        let mut input = vec![b.constant(F::from_canonical_u32(LEAF))];
        input.extend_from_slice(&a[..8]);
        input.extend([start, b.constant(fe(BLOCK))]);
        input.extend_from_slice(rows.as_flattened());
        let mut root = b.hash_n_to_hash_no_pad::<H>(input).elements;
        let mut siblings = Vec::new();
        let mut span = BLOCK;
        for &side in &bits[9..width] {
            let sibling: [Target; 4] = std::array::from_fn(|_| b.add_virtual_target());
            siblings.push(sibling);
            start = b.mul_const_add(-fe(span), side.target, start);
            span *= 2;
            let last = span == n;
            let size = span + if last { tail_count } else { 0 };
            let mut data = vec![b.constant(F::from_canonical_u32(JOIN))];
            data.extend_from_slice(&a[..8]);
            data.extend([start, b.constant(fe(size))]);
            for i in 0..4 { data.push(b.select(side, sibling[i], root[i])); }
            for i in 0..4 { data.push(b.select(side, root[i], sibling[i])); }
            if last { data.extend_from_slice(tail.as_flattened()); }
            root = b.hash_n_to_hash_no_pad::<H>(data).elements;
        }
        b.connect(start, zero);
        connect(b, &root, &a[20..24]);
        Self { index, rows, siblings, tail }
    }

    fn assign(&self, pw: &mut PartialWitness<F>, stream: &Stream, index: usize) -> Result<()> {
        let (rows, siblings, tail) = opening::open(stream, index)?;
        ensure!(rows.len() == self.rows.len() && siblings.len() == self.siblings.len()
                && tail.len() == self.tail.len(), "branch shape");
        pw.set_target(self.index, fe(index))?;
        for (targets, values) in self.rows.iter().chain(&self.tail).zip(rows.iter().chain(&tail)) {
            pw.set_target_arr(targets, values)?;
        }
        for (targets, values) in self.siblings.iter().zip(&siblings) {
            pw.set_target_arr(targets, values)?;
        }
        Ok(())
    }
}

pub struct Link {
    count: usize,
    children: [Key; 2],
    targets: [Child; 2],
    branch: Branch,
    data: Data,
}

impl Link {
    pub fn build(count: usize, steps: usize) -> Result<Self> {
        ensure!(matches!(count, 131073 | 524292) && matches!(steps, 2 | 4 | 8 | 16), "shape");
        let (n, tail) = shape(count)?;
        let [_, _, combined] = bridge::Bridge::build(count, steps)?.keys()?;
        let children = [key(combined, 69)?, key(membership::key()?, 58)?];
        let mut b = Builder::new(CircuitConfig::standard_recursion_config());
        let mut domain: Vec<_> = TAG.iter().map(|&c| fe(c as usize)).collect();
        domain.extend([fe(count), fe(steps)]);
        b.set_domain_separator(domain);
        let targets = [child(&mut b, &children[0]), child(&mut b, &children[1])];
        let a = &targets[0].public_inputs;
        let p = &targets[1].public_inputs;
        connect(&mut b, &a[..8], &p[50..58]);
        connect(&mut b, &a[37..61], &p[..24]);
        let branch = Branch::build(&mut b, n, tail, a, p);
        b.register_public_inputs(a);
        b.register_public_inputs(p);
        b.register_public_inputs(&[branch.index]);
        Ok(Self { count, children, targets, branch, data: b.build::<C>() })
    }

    pub fn keys(&self) -> Result<[Vec<u8>; 3]> {
        let encode = |k: &Key| k.to_bytes(&DefaultGateSerializer)
            .map_err(|_| anyhow::anyhow!("verifier encoding"));
        Ok([encode(&self.children[0])?, encode(&self.children[1])?, encode(&self.data.verifier_data())?])
    }

    pub fn prove(&self, combined: Vec<u8>, membership: Vec<u8>, stream: Stream, index: usize) -> Result<Vec<u8>> {
        ensure!(stream.ids.len() == self.count && index < self.count, "count or index");
        let a = parse(combined, &self.children[0])?;
        let p = parse(membership, &self.children[1])?;
        let mut pw = PartialWitness::new();
        pw.set_proof_with_pis_target(&self.targets[0], &a)?;
        pw.set_proof_with_pis_target(&self.targets[1], &p)?;
        self.branch.assign(&mut pw, &stream, index)?;
        let proof = self.data.prove(pw)?;
        self.data.verify(proof.clone())?;
        Ok(proof.to_bytes())
    }
}
