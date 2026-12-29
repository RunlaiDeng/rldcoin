//! Experimental RLD V5 ordering subproof. This crate has no ledger authority.
#![forbid(unsafe_code)]
use anyhow::{ensure, Result};
use plonky2::{
    field::types::{Field, PrimeField64},
    iop::target::Target,
    plonk::{
        circuit_builder::CircuitBuilder,
        circuit_data::{CircuitConfig, CircuitData, VerifierCircuitData},
        config::{GenericConfig, Hasher, PoseidonGoldilocksConfig},
        proof::ProofWithPublicInputs,
    },
};
mod aggregate;
mod generate;
pub use generate::{key, prove};

type C = PoseidonGoldilocksConfig;
type F = <C as GenericConfig<2>>::F;
type H = <C as GenericConfig<2>>::InnerHasher;
type Builder = CircuitBuilder<F, 2>;
type Data = CircuitData<F, C, 2>;
type Key = VerifierCircuitData<F, C, 2>;
type Proof = ProofWithPublicInputs<F, C, 2>;
type Id<T> = [T; 8];
pub const BLOCK: usize = 512;
pub const LIMIT: usize = 4 * 131073;
const LEAF: u32 = 0x524c4401;
const JOIN: u32 = 0x524c4402;
const WIDTH: usize = 30;

fn fe(n: usize) -> F {
    F::from_canonical_usize(n)
}

fn builder(kind: u32, count: usize) -> Builder {
    let mut b = Builder::new(CircuitConfig::standard_recursion_config());
    let mut domain: Vec<_> = b"RLD-V5-ORDER-1".iter().map(|&v| fe(v as usize)).collect();
    domain.extend([F::from_canonical_u32(kind), fe(count)]);
    b.set_domain_separator(domain);
    b
}

// Exact-length 32-bit limbs, most significant first. The externally anchored
// context is SHA-256 of the canonical RLD admission journal.
pub struct Stream {
    context: Id<F>,
    ids: Vec<Id<F>>,
}

fn id(bytes: &[u8]) -> Id<F> {
    std::array::from_fn(|i| F::from_canonical_u32(u32::from_be_bytes(
        bytes[4*i..4*i+4].try_into().unwrap())))
}

// Full one/four-validator statements contain 2^17 slots per validator and
// one extra identity. Smaller shapes are allowed only as research samples.
fn shape(count: usize) -> Result<(usize, usize)> {
    ensure!((2*BLOCK..=LIMIT).contains(&count), "unsupported count");
    let n = 1usize << count.ilog2();
    let tail = count - n;
    ensure!(matches!(tail, 0 | 1 | 4), "unsupported extra keys");
    Ok((n, tail))
}

impl Stream {
    pub fn read(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() >= 64 && bytes.len() % 32 == 0, "stream length");
        shape(bytes.len()/32 - 1)?;
        ensure!(bytes[..32] != [0;32], "empty context");
        Ok(Self { context: id(&bytes[..32]), ids: bytes[32..].chunks_exact(32).map(id).collect() })
    }

    // Recompute the public statement from the independently sourced stream,
    // without any proof, sorting, hints, or values supplied by the prover.
    pub fn statement(&self) -> Vec<u8> {
        let count = self.ids.len();
        let (n, _) = shape(count).unwrap();
        let mut roots = Vec::new();
        for (i, block) in self.ids[..n].chunks_exact(BLOCK).enumerate() {
            let mut input = vec![F::from_canonical_u32(LEAF)];
            input.extend(self.context);
            input.extend([fe(i*BLOCK), fe(BLOCK)]);
            input.extend_from_slice(block.as_flattened());
            roots.push(H::hash_no_pad(&input).elements);
        }
        let mut span = BLOCK;
        while span < n {
            span *= 2;
            let tail = if span == n { &self.ids[n..] } else { &[] };
            roots = roots.chunks_exact(2).enumerate().map(|(i, pair)| {
                let mut input = vec![F::from_canonical_u32(JOIN)];
                input.extend(self.context);
                input.extend([fe(i*span), fe(span + tail.len())]);
                input.extend_from_slice(pair.as_flattened());
                input.extend_from_slice(tail.as_flattened());
                H::hash_no_pad(&input).elements
            }).collect();
        }
        let mut claim = self.context.to_vec();
        claim.extend([F::ZERO, fe(count)]);
        claim.extend(self.ids[0]);
        claim.extend(self.ids[count-1]);
        claim.extend(roots[0]);
        let mut out = b"RLD-V5-ORDER-1".to_vec();
        for x in claim {
            out.extend(x.to_canonical_u64().to_be_bytes());
        }
        out
    }
}

// All input limbs have already been range checked. Subtract left + 1
// from right, propagating borrow from least to most significant. Each
// intermediate is in [0,2^33), far below the field modulus.
fn strict(b: &mut Builder, left: &[Target], right: &[Target]) {
    assert_eq!((left.len(), right.len()), (8,8));
    let one = b.one();
    let mut carry = b.zero();
    for i in (0..8).rev() {
        let delta = b.sub(right[i], left[i]);
        let d = b.add_const(delta, F::from_canonical_u32(u32::MAX));
        let full = b.add(d, carry);
        carry = b.split_le(full, 33)[32].target;
    }
    b.connect(carry, one);
}

fn allocate_ids(b: &mut Builder, count: usize, previous: &[Target]) -> Vec<Id<Target>> {
    let mut out = Vec::with_capacity(count);
    let mut prev = previous.to_vec();
    for _ in 0..count {
        let row = std::array::from_fn(|_| b.add_virtual_target());
        for x in row {
            b.range_check(x, 32);
        }
        strict(b, &prev, &row);
        prev.copy_from_slice(&row);
        out.push(row);
    }
    out
}

fn publish(b: &mut Builder, kind: u32, header: &[Target], first: &[Target], last: &[Target], body: &[Target]) {
    assert_eq!((header.len(), first.len(), last.len()), (10,8,8));
    let mut input = vec![b.constant(F::from_canonical_u32(kind))];
    input.extend_from_slice(header);
    input.extend_from_slice(body);
    let root = b.hash_n_to_hash_no_pad::<H>(input);
    b.register_public_inputs(header);
    b.register_public_inputs(first);
    b.register_public_inputs(last);
    b.register_public_inputs(&root.elements);
}
