//! A separately keyed circuit. Preserve every ORDER-2 public input and hash.
use super::*;
use crate::aggregate::Pair;
use plonky2::{
    iop::witness::{PartialWitness, WitnessWrite},
    util::serialization::DefaultGateSerializer,
};

type Prefix<T> = [T; 4];

fn checked_width(width: usize) -> Result<()> {
    ensure!(matches!(width, 512 | 1024 | 2048 | 4096), "unsupported leaf width");
    Ok(())
}

// With a leading implicit 1, the flags are of the form 11100.
// q_i^2=q_i*q_(i-1) and q_i*delta_(i-1)=0. Every limb before the last
// enabled one must match. The sum therefore equals just the selected
// difference. For equal or descending IDs, (difference - 1) cannot fit
// in 56 bits. All five inputs on each side remain independently bounded.
fn compare(b: &mut Builder, left: Id<Target>, right: Id<Target>, flags: Prefix<Target>) {
    let zero = b.zero();
    let mut enabled = b.one();
    let mut diff = b.sub(right[0], left[0]);
    let mut selected = diff;
    for (j, q) in flags.into_iter().enumerate() {
        let square = b.mul(q, q);
        let product = b.mul(q, enabled);
        b.connect(square, product);
        let must_match = b.mul(q, diff);
        b.connect(must_match, zero);
        enabled = q;
        diff = b.sub(right[j + 1], left[j + 1]);
        selected = b.mul_add(enabled, diff, selected);
    }
    let distance = b.add_const(selected, -F::ONE);
    b.range_check(distance, 56);
}

fn hints(a: Id<F>, b: Id<F>) -> Prefix<F> {
    let mut equal = true;
    std::array::from_fn(|j| {
        equal &= a[j] == b[j];
        if equal { F::ONE } else { F::ZERO }
    })
}

struct Range {
    data: Data,
    context: Context<Target>,
    start: Target,
    rows: Vec<Id<Target>>,
    flags: Vec<Prefix<Target>>,
}

impl Range {
    fn build(width: usize) -> Self {
        let mut b = Builder::new(CircuitConfig::standard_recursion_config());
        let mut domain: Vec<_> = b"RLD-V5-PREFIX-1".iter().map(|&v| fe(v as usize)).collect();
        domain.push(fe(width));
        b.set_domain_separator(domain);
        let context = std::array::from_fn(|_| b.add_virtual_target());
        for t in context { b.range_check(t, 32); }
        let start = b.add_virtual_target();
        b.range_check(start, 20);
        let mut prev = [b.zero(); 5];
        let mut rows = Vec::with_capacity(width);
        let mut flags = Vec::with_capacity(width);
        for _ in 0..width {
            let row = std::array::from_fn(|_| b.add_virtual_target());
            for (v, bits) in row.into_iter().zip(BITS) { b.range_check(v, bits); }
            let q = std::array::from_fn(|_| b.add_virtual_target());
            compare(&mut b, prev, row, q);
            rows.push(row);
            flags.push(q);
            prev = row;
        }

        // Preserve the 512-item leaf hashes and internal joins, even when
        // no child seal needs to be generated inside this contiguous span.
        let mut roots = Vec::new();
        for (i, chunk) in rows.chunks_exact(BLOCK).enumerate() {
            let mut input = vec![b.constant(F::from_canonical_u32(LEAF))];
            input.extend(context);
            input.extend([b.add_const(start, fe(i * BLOCK)), b.constant(fe(BLOCK))]);
            input.extend_from_slice(chunk.as_flattened());
            roots.push(b.hash_n_to_hash_no_pad::<H>(input).elements);
        }
        let mut span = BLOCK;
        while span < width {
            span *= 2;
            roots = roots.chunks_exact(2).enumerate().map(|(i, pair)| {
                let mut input = vec![b.constant(F::from_canonical_u32(JOIN))];
                input.extend(context);
                input.extend([b.add_const(start, fe(i * span)), b.constant(fe(span))]);
                input.extend_from_slice(pair.as_flattened());
                b.hash_n_to_hash_no_pad::<H>(input).elements
            }).collect();
        }
        let count = b.constant(fe(width));
        b.register_public_inputs(&context);
        b.register_public_inputs(&[start, count]);
        b.register_public_inputs(&rows[0]);
        b.register_public_inputs(&rows[width - 1]);
        b.register_public_inputs(&roots[0]);
        let gates = b.num_gates();
        let data = b.build::<C>();
        eprintln!("width={width} gates={gates} degree_bits={}",data.common.degree_bits());
        Self { data, context, start, rows, flags }
    }

    fn prove(&self, ctx: Context<F>, start: usize, ids: &[Id<F>]) -> Result<Proof> {
        ensure!(ids.len() == self.rows.len(), "incomplete range");
        let mut pw = PartialWitness::new();
        pw.set_target_arr(&self.context, &ctx)?;
        pw.set_target(self.start, fe(start))?;
        let mut prev = [F::ZERO; 5];
        for ((row, q), id) in self.rows.iter().zip(&self.flags).zip(ids) {
            pw.set_target_arr(row, id)?;
            pw.set_target_arr(q, &hints(prev, *id))?;
            prev = *id;
        }
        let proof = self.data.prove(pw)?;
        self.data.verify(proof.clone())?;
        Ok(proof)
    }
}

fn verifier(width: usize, count: usize) -> Result<Key> {
    checked_width(width)?;
    let (n, tail) = shape(count)?;
    ensure!(n >= width && (n != width || tail == 0), "unsupported proof shape");
    let mut vk = Range::build(width).data.verifier_data();
    let mut span = width;
    while span < n {
        span *= 2;
        let extra = if span == n { tail } else { 0 };
        vk = Pair::build(&vk, span/2, extra).data.verifier_data();
    }
    Ok(vk)
}

pub fn key(width: usize, count: usize) -> Result<Vec<u8>> {
    verifier(width, count)?.to_bytes(&DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("key encoding"))
}

pub fn prove(width: usize, start: usize, stream: &Stream) -> Result<Vec<u8>> {
    checked_width(width)?;
    let (n, tail) = shape(stream.ids.len())?;
    ensure!(n >= width && (n != width || tail == 0), "unsupported span");
    ensure!(start <= LIMIT - n - tail && start % n == 0 && (start == 0 || tail == 0), "offset");
    let leaf = Range::build(width);
    let mut proofs = Vec::new();
    for (i, chunk) in stream.ids[..n].chunks_exact(width).enumerate() {
        proofs.push(leaf.prove(stream.context, start + i*width, chunk)?);
    }
    let vk = leaf.data.verifier_data();
    drop(leaf);
    generate::finish(vk, proofs, width, n, &stream.ids[n..])
}

pub fn batch(width: usize, span: usize, files: Vec<Vec<u8>>, tail: &[u8]) -> Result<Vec<u8>> {
    ensure!((2..=32).contains(&files.len()) && files.len().is_power_of_two(), "workers");
    ensure!(span.is_power_of_two() && (1024..=LIMIT/files.len()).contains(&span), "span");
    ensure!(matches!(tail.len(), 32 | 128), "tail length");
    let n = span * files.len();
    shape(n + tail.len()/32)?;
    let vk = verifier(width, span)?;
    let mut proofs: Vec<Proof> = Vec::new();
    for (i, raw) in files.into_iter().enumerate() {
        ensure!(!raw.is_empty() && raw.len() <= 1<<20, "child size");
        let proof = Proof::from_bytes(raw.clone(), &vk.common)?;
        let pi = &proof.public_inputs;
        ensure!(proof.to_bytes() == raw && pi.len() == WIDTH, "child encoding");
        ensure!(pi[8] == fe(i*span) && pi[9] == fe(span), "child position");
        if let Some(prev) = proofs.last() {
            ensure!(pi[..8] == prev.public_inputs[..8], "different journal");
        }
        vk.verify(proof.clone())?;
        proofs.push(proof);
    }
    let extra: Vec<_> = tail.chunks_exact(32).map(id).collect();
    generate::finish(vk, proofs, span, n, &extra)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_flags_and_limb_limits() -> Result<()> {
        let mut b = builder(LEAF, BLOCK);
        let lhs = std::array::from_fn(|_| b.add_virtual_target());
        let rhs = std::array::from_fn(|_| b.add_virtual_target());
        let flags = std::array::from_fn(|_| b.add_virtual_target());
        for (v, bits) in lhs.into_iter().chain(rhs).zip(BITS.into_iter().cycle()) {
            b.range_check(v,bits);
        }
        compare(&mut b, lhs, rhs, flags);
        b.register_public_inputs(&lhs);
        b.register_public_inputs(&rhs);
        let data = b.build::<C>();
        let prove = |l: Id<F>, r: Id<F>, q: Prefix<F>| -> Result<()> {
            let mut pw = PartialWitness::new();
            pw.set_target_arr(&lhs,&l)?;
            pw.set_target_arr(&rhs,&r)?;
            pw.set_target_arr(&flags,&q)?;
            data.verify(data.prove(pw)?)
        };
        let z = [F::ZERO;5];
        for i in 0..5 {
            let mut l = z;
            for j in i+1..5 { l[j] = F::from_canonical_u64((1u64<<BITS[j])-1); }
            let mut r = z;
            r[i] = F::ONE;
            prove(l,r,hints(l,r))?;
            assert!(prove(r,l,hints(r,l)).is_err());
            let mut wrong = hints(l,r);
            wrong[i.min(3)] = fe(2);
            assert!(prove(l,r,wrong).is_err());
            r[i] = F::from_canonical_u64(1u64 << BITS[i]);
            assert!(prove(l,r,hints(l,r)).is_err());
        }
        assert!(prove(z,z,[F::ONE;4]).is_err());
        let mut r = z;
        r[0] = F::ONE;
        r[4] = fe(2);
        assert!(prove(z,r,[F::ONE;4]).is_err());
        assert!(prove(z,r,[F::ZERO,F::ONE,F::ONE,F::ONE]).is_err());
        Ok(())
    }
}
