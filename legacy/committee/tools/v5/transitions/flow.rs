//! V5 arithmetic subproof for a chain of single-cover payments, optionally
//! starting with one Mint. The trusted row exporter checks the actual ledger.
//! This circuit has no authority to approve signatures, work or state roots.
use super::{Builder, C, CircuitConfig, Data, F, Field, H, Hasher, Key, PrimeField64, Proof, Target, fe};
use anyhow::{Result, ensure};
use plonky2::{
    iop::witness::{PartialWitness, WitnessWrite},
    plonk::proof::ProofWithPublicInputsTarget,
    util::serialization::DefaultGateSerializer,
};

pub const TAG: &[u8] = b"RLD-V5-FLOW-1";
pub const LIMIT: usize = 65_536;
pub const ROW: usize = 141 * 4;
const REWARD: u128 = 1_000_000_000_000_000_000_000_000;
const ROOTS: u32 = 4096;
const SLOTS: u32 = 1_000_000;
const CAP: u128 = REWARD * (ROOTS * SLOTS) as u128;

// Offsets in big-endian u32 limbs. Amounts are four limbs each.
const SEQ: usize = 88;
const MINT: usize = 89;
const ROOT: usize = 90;
const SLOT: usize = 91;
const COUNT: usize = 92;
const BEFORE: usize = 93;
const AFTER: usize = 97;
const INPUT: usize = 101;
const PAID: usize = 105;
const CHANGE: usize = 109;
const FEES: usize = 113;
const MINIMA: usize = 125;
const ISSUED: usize = 137;
const ENDPOINT: usize = 0x46530001;
const STEP: usize = 0x46530002;
const JOIN: usize = 0x46530003;

fn circuit(span: usize) -> Builder {
    let mut b = Builder::new(CircuitConfig::standard_recursion_config());
    let mut separator: Vec<_> = TAG.iter().map(|&c| fe(c as usize)).collect();
    separator.push(fe(span));
    b.set_domain_separator(separator);
    b
}

// A shared state boundary binds currency, home, configuration, cover, minima,
// height, header, state root, UTXO, UTXO amount and lifetime minted atoms.
fn boundary<T: Copy>(row: &[T], post: bool, tag: T, height: T) -> Vec<T> {
    let mut state = vec![tag, height];
    state.extend_from_slice(&row[..32]);
    state.extend_from_slice(&row[MINIMA..ISSUED]);
    let delta = if post { 8 } else { 0 };
    for i in [32, 48, 64] {
        state.extend_from_slice(&row[i + delta..i + delta + 8]);
    }
    let delta = if post { 4 } else { 0 };
    for i in [INPUT, BEFORE] {
        state.extend_from_slice(&row[i + delta..i + delta + 4]);
    }
    state
}

fn empty(b: &mut Builder, limbs: &[Target]) -> Target {
    // At most eight u32 limbs. Their sum cannot wrap in this field.
    let total = b.add_many(limbs.iter().copied());
    let zero = b.zero();
    b.is_equal(total, zero).target
}

fn at_most(b: &mut Builder, x: Target, limit: u32) {
    let bound = b.constant(F::from_canonical_u32(limit));
    let slack = b.sub(bound, x);
    b.range_check(slack, 32);
}

fn at_least(b: &mut Builder, lhs: &[Target], rhs: &[Target]) {
    let mut carry = b.one();
    for i in (0..4).rev() {
        let delta = b.sub(lhs[i], rhs[i]);
        let shifted = b.add_const(delta, F::from_canonical_u32(u32::MAX));
        let word = b.add(shifted, carry);
        carry = b.split_le(word, 33)[32].target;
    }
    let one = b.one();
    b.connect(carry, one);
}

fn word(x: u128, i: usize) -> F {
    F::from_canonical_u32((x >> (32 * (3 - i))) as u32)
}

// count * 10^24 in base 2^16. Each temporary fits 48 bits even at u32::MAX.
fn supply(b: &mut Builder, count: Target, amount: &[Target]) {
    at_most(b, count, ROOTS * SLOTS);
    let zero = b.zero();
    let mut carry = zero;
    for i in 0..4 {
        let (lo, hi) = b.split_low_high(amount[3-i], 16, 32);
        for (half, expected) in [lo, hi].into_iter().enumerate() {
            let factor = (REWARD >> (16*(2*i+half))) as u16;
            let product = b.mul_const_add(fe(factor as usize), count, carry);
            let (digit, next) = b.split_low_high(product, 16, 48);
            b.connect(digit, expected);
            carry = next;
        }
    }
    b.connect(carry, zero);
}

fn constrain(b: &mut Builder, r: &[Target]) {
    for &x in r {
        b.range_check(x, 32);
    }
    let zero = b.zero();
    let one = b.one();
    let mint = r[MINT];
    b.range_check(mint, 1);
    let transfer = b.sub(one, mint);
    let previous = b.sub(r[SEQ], one);
    b.range_check(previous, 16);
    for (i, id) in r[..SEQ].chunks_exact(8).enumerate() {
        let z = empty(b, id);
        b.connect(z, if i == 8 { mint } else { zero });
    }
    let count_after = b.add(r[COUNT], mint);
    b.range_check(count_after, 32);
    supply(b, r[COUNT], &r[BEFORE..AFTER]);
    supply(b, count_after, &r[AFTER..INPUT]);
    at_most(b, r[ROOT], ROOTS - 1);
    at_most(b, r[SLOT], SLOTS - 1);
    for &v in &[r[ROOT], r[SLOT]] {
        let off = b.mul(transfer, v);
        b.connect(off, zero);
    }
    let input_empty = empty(b, &r[INPUT..PAID]);
    b.connect(input_empty, mint);
    let paid_empty = empty(b, &r[PAID..CHANGE]);
    b.connect(paid_empty, zero);
    let cap: Vec<_> = (0..4).map(|i| b.constant(word(CAP, i))).collect();
    at_least(b, &cap, &r[INPUT..PAID]);
    for idx in 0..3 {
        let offset = MINIMA + idx * 4;
        let fee = FEES + idx * 4;
        let minimum = &r[offset..offset + 4];
        let z = empty(b, minimum);
        b.connect(z, zero);
        let required: Vec<_> = minimum.iter().map(|&x| b.mul(transfer, x)).collect();
        at_least(b, &r[fee..fee + 4], &required);
    }
    // Mint creates exactly one paid output, no change and no fee legs.
    for &x in &r[CHANGE..MINIMA] {
        let disabled = b.mul(mint, x);
        b.connect(disabled, zero);
    }
    let mut carry = zero;
    for i in (0..4).rev() {
        let reward = b.mul_const(word(REWARD, i), mint);
        b.connect(reward, r[ISSUED+i]);
        let available = b.add(r[INPUT+i], reward);
        let sum = b.add_many([carry, r[PAID+i], r[CHANGE+i], r[FEES+i], r[FEES+4+i], r[FEES+8+i]]);
        let (low, next) = b.split_low_high(sum, 32, 35);
        b.connect(low, available);
        carry = next;
    }
    b.connect(carry, zero);
}

struct Leaf {
    data: Data,
    row: Vec<Target>,
}

impl Leaf {
    fn build() -> Self {
        let mut b = circuit(1);
        let row: Vec<_> = (0..ROW/4).map(|_| b.add_virtual_target()).collect();
        constrain(&mut b, &row);
        let tag = b.constant(fe(ENDPOINT));
        let one = b.one();
        let previous = b.sub(row[SEQ], one);
        let first = b.hash_n_to_hash_no_pad::<H>(boundary(&row, false, tag, previous));
        let last = b.hash_n_to_hash_no_pad::<H>(boundary(&row, true, tag, row[SEQ]));
        let mut body = vec![b.constant(fe(STEP))];
        body.extend_from_slice(&row);
        let root = b.hash_n_to_hash_no_pad::<H>(body);
        b.register_public_input(one);
        for digest in [first, last, root] {
            b.register_public_inputs(&digest.elements);
        }
        Self { data: b.build::<C>(), row }
    }

    fn prove(&self, values: &[F]) -> Result<Proof> {
        ensure!(values.len() == self.row.len(), "row length");
        let mut pw = PartialWitness::new();
        pw.set_target_arr(&self.row, values)?;
        let receipt = self.data.prove(pw)?;
        self.data.verify(receipt.clone())?;
        Ok(receipt)
    }
}

struct Parent {
    data: Data,
    pair: [ProofWithPublicInputsTarget<2>; 2],
}

impl Parent {
    fn build(child: &Key, span: usize) -> Self {
        let mut b = circuit(span);
        let vk = b.constant_verifier_data::<C>(&child.verifier_only);
        let half = b.constant(fe(span / 2));
        let pair: [_; 2] = std::array::from_fn(|_| {
            let p = b.add_virtual_proof_with_pis(&child.common);
            b.verify_proof::<C>(&p, &vk, &child.common);
            b.connect(p.public_inputs[0], half);
            p
        });
        let [l,r] = pair.each_ref().map(|p| p.public_inputs.as_slice());
        for i in 0..4 {
            b.connect(l[5+i], r[1+i]);
        }
        let size = b.constant(fe(span));
        let mut input = vec![b.constant(fe(JOIN)), size];
        input.extend_from_slice(&l[9..13]);
        input.extend_from_slice(&r[9..13]);
        let root = b.hash_n_to_hash_no_pad::<H>(input);
        b.register_public_input(size);
        b.register_public_inputs(&l[1..5]);
        b.register_public_inputs(&r[5..9]);
        b.register_public_inputs(&root.elements);
        Self { data: b.build::<C>(), pair }
    }

    fn prove(&self, left: &Proof, right: &Proof) -> Result<Proof> {
        let mut pw = PartialWitness::new();
        pw.set_proof_with_pis_target(&self.pair[0], left)?;
        pw.set_proof_with_pis_target(&self.pair[1], right)?;
        let receipt = self.data.prove(pw)?;
        self.data.verify(receipt.clone())?;
        Ok(receipt)
    }
}

fn shape(n: usize) -> Result<()> {
    ensure!((2..=LIMIT).contains(&n) && n.is_power_of_two(), "chain length");
    Ok(())
}

pub fn key(n: usize) -> Result<Vec<u8>> {
    shape(n)?;
    let mut vk = Leaf::build().data.verifier_data();
    for i in 1..=n.ilog2() {
        vk = Parent::build(&vk, 1 << i).data.verifier_data();
    }
    vk.to_bytes(&DefaultGateSerializer).map_err(|_| anyhow::anyhow!("key encoding"))
}

pub struct Trace(Vec<Vec<F>>);

impl Trace {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let rows = bytes.strip_prefix(TAG).ok_or_else(|| anyhow::anyhow!("trace type"))?;
        ensure!(rows.len() % ROW == 0, "truncated row");
        shape(rows.len()/ROW)?;
        Ok(Self(rows.chunks_exact(ROW).map(|row| {
            row.chunks_exact(4).map(|x| F::from_canonical_u32(u32::from_be_bytes(x.try_into().unwrap()))).collect()
        }).collect()))
    }

    // Reconstruct the public commitment independently of any prover. Callers
    // must source these records from their own trusted adapter.
    pub fn claim(&self) -> Vec<u8> {
        let first = &self.0[0];
        let last = self.0.last().unwrap();
        let mut public = vec![fe(self.0.len())];
        for (row, post, height) in [(first,false,first[SEQ]-F::ONE),(last,true,last[SEQ])] {
            public.extend(H::hash_no_pad(&boundary(row, post, fe(ENDPOINT), height)).elements);
        }
        let mut roots: Vec<_> = self.0.iter().map(|row| {
            let mut payload = vec![fe(STEP)];
            payload.extend_from_slice(row);
            H::hash_no_pad(&payload).elements
        }).collect();
        let mut span = 1;
        while roots.len() > 1 {
            span *= 2;
            roots = roots.chunks_exact(2).map(|p| {
                let mut payload = vec![fe(JOIN), fe(span)];
                payload.extend_from_slice(p.as_flattened());
                H::hash_no_pad(&payload).elements
            }).collect();
        }
        public.extend(roots[0]);
        let mut claim = TAG.to_vec();
        for x in public {
            claim.extend(x.to_canonical_u64().to_be_bytes());
        }
        claim
    }

    pub fn prove(&self) -> Result<Vec<u8>> {
        let leaf = Leaf::build();
        let mut proofs = self.0.iter().map(|r| leaf.prove(r)).collect::<Result<Vec<_>>>()?;
        let mut vk = leaf.data.verifier_data();
        drop(leaf);
        for i in 1..=proofs.len().ilog2() {
            let parent = Parent::build(&vk, 1 << i);
            proofs = proofs.chunks_exact(2).map(|p| parent.prove(&p[0], &p[1])).collect::<Result<Vec<_>>>()?;
            vk = parent.data.verifier_data();
        }
        let root = proofs.pop().unwrap();
        let seal = root.to_bytes();
        vk.verify(root)?;
        ensure!(seal.len() <= 1 << 20, "proof limit");
        Ok(seal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_amount(row: &mut [F], start: usize, x: u128) {
        for i in 0..4 {
            row[start+i] = word(x, i);
        }
    }

    fn fixture() -> (Vec<F>, Vec<F>) {
        let mut m = vec![F::ZERO; ROW/4];
        for i in 0..11 {
            m[i*8] = fe(i+1);
        }
        m[64] = F::ZERO;
        m[SEQ] = F::ONE;
        m[MINT] = F::ONE;
        m[ROOT] = fe(4095);
        m[SLOT] = fe(999999);
        m[COUNT] = fe(4_095_999_999);
        set_amount(&mut m, BEFORE, CAP-REWARD);
        set_amount(&mut m, AFTER, CAP);
        set_amount(&mut m, PAID, REWARD);
        set_amount(&mut m, ISSUED, REWARD);
        for i in 0..3 {
            set_amount(&mut m, MINIMA + 4*i, 1);
        }
        let mut p = m.clone();
        for k in [32,48,64] {
            p[k] = m[k+8];
            p[k+8] = fe(k+50);
        }
        p[SEQ] = fe(2);
        p[MINT] = F::ZERO;
        p[ROOT] = F::ZERO;
        p[SLOT] = F::ZERO;
        p[COUNT] = fe(4_096_000_000);
        set_amount(&mut p, BEFORE, CAP);
        set_amount(&mut p, INPUT, REWARD);
        set_amount(&mut p, PAID, REWARD-3);
        set_amount(&mut p, ISSUED, 0);
        for i in 0..3 {
            set_amount(&mut p, FEES + 4*i, 1);
        }
        (m, p)
    }

    #[test]
    fn arithmetic_rejections() -> Result<()> {
        let (m, p) = fixture();
        let leaf = Leaf::build();
        for (offset, value) in [(ROOT,4096), (SLOT,1_000_000), (MINT,2), (SEQ,0), (SEQ,65537)] {
            let mut wrong = m.clone();
            wrong[offset] = fe(value);
            assert!(leaf.prove(&wrong).is_err());
        }
        let mut over = m.clone();
        over[COUNT] = fe(4_096_000_000);
        set_amount(&mut over, BEFORE, CAP);
        set_amount(&mut over, AFTER, CAP+REWARD);
        assert!(leaf.prove(&over).is_err());
        let mut wrong = m;
        set_amount(&mut wrong, PAID, REWARD+1);
        set_amount(&mut wrong, ISSUED, REWARD+1);
        assert!(leaf.prove(&wrong).is_err());
        for (i, value) in [
            (INPUT,REWARD+1), (INPUT,REWARD+0xffff_ffff_0000_0001), (PAID,REWARD),
            (BEFORE,CAP-1), (AFTER,CAP-1), (ISSUED,1), (MINIMA,0), (MINIMA+4,2), (MINIMA+8,2),
        ] {
            let mut wrong = p.clone();
            set_amount(&mut wrong, i, value);
            assert!(leaf.prove(&wrong).is_err());
        }
        let mut wrapped = p;
        set_amount(&mut wrapped, CHANGE, u128::MAX);
        set_amount(&mut wrapped, PAID, REWARD-2);
        assert!(leaf.prove(&wrapped).is_err());
        Ok(())
    }

    #[test]
    fn valid_children_must_conserve_the_boundary() -> Result<()> {
        let leaf = Leaf::build();
        let pair = Parent::build(&leaf.data.verifier_data(), 2);
        let (m, p) = fixture();
        let left = leaf.prove(&m)?;
        let right = leaf.prove(&p)?;
        pair.prove(&left, &right)?;
        for index in [0,8,16,24,32,48,64,SEQ] {
            let mut wrong = p.clone();
            wrong[index] += F::ONE;
            let detached = leaf.prove(&wrong)?;
            assert!(pair.prove(&left, &detached).is_err());
        }
        let mut another = p;
        set_amount(&mut another, INPUT, REWARD-1);
        set_amount(&mut another, PAID, REWARD-4);
        let detached = leaf.prove(&another)?;
        assert!(pair.prove(&left, &detached).is_err());
        Ok(())
    }
}
