use super::*;
use crate::aggregate::Pair;
use plonky2::{
    iop::witness::{PartialWitness, WitnessWrite},
    util::serialization::DefaultGateSerializer,
};

struct Leaf {
    data: Data,
    context: Context<Target>,
    start: Target,
    rows: Vec<Id<Target>>,
}

impl Leaf {
    fn build() -> Self {
        let mut b = builder(LEAF, BLOCK);
        let context = std::array::from_fn(|_| b.add_virtual_target());
        for x in context {
            b.range_check(x, 32);
        }
        let start = b.add_virtual_target();
        b.range_check(start, 20);
        let zero = b.zero();
        let rows = allocate_ids(&mut b, BLOCK, &[zero; 5]);
        let mut header = context.to_vec();
        header.extend([start, b.constant(fe(BLOCK))]);
        publish(
            &mut b,
            LEAF,
            &header,
            &rows[0],
            &rows[BLOCK - 1],
            rows.as_flattened(),
        );
        Self {
            data: b.build::<C>(),
            context,
            start,
            rows,
        }
    }

    fn prove(&self, context: Context<F>, start: usize, block: &[Id<F>]) -> Result<Proof> {
        ensure!(block.len() == BLOCK, "block size");
        let mut pw = PartialWitness::new();
        pw.set_target_arr(&self.context, &context)?;
        pw.set_target(self.start, fe(start))?;
        for (row, id) in self.rows.iter().zip(block) {
            pw.set_target_arr(row, id)?;
        }
        let proof = self.data.prove(pw)?;
        self.data.verify(proof.clone())?;
        Ok(proof)
    }
}

// Compile the verification key in a trusted process using only the count.
// Neither witness bytes nor the received proof enter key construction.
fn verifier(count: usize) -> Result<Key> {
    let (n, tail) = if count == BLOCK {
        (BLOCK, 0)
    } else {
        shape(count)?
    };
    let mut vk = Leaf::build().data.verifier_data();
    let mut size = BLOCK;
    while size < n {
        let extra = if size * 2 == n { tail } else { 0 };
        vk = Pair::build(&vk, size, extra).data.verifier_data();
        size *= 2;
    }
    Ok(vk)
}

pub fn key(count: usize) -> Result<Vec<u8>> {
    shape(count)?;
    verifier(count)?
        .to_bytes(&DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("key encoding"))
}

/// A worker receives just the trusted context and 512 sorted commitments.
pub fn prove_leaf(start: usize, bytes: &[u8]) -> Result<Vec<u8>> {
    ensure!(start <= LIMIT - BLOCK && start % BLOCK == 0, "leaf start");
    ensure!(
        bytes.len() == (BLOCK + 1) * 32 && bytes[..32] != [0; 32],
        "leaf length or context"
    );
    let rows: Vec<_> = bytes[32..].chunks_exact(32).map(id).collect();
    let proof = Leaf::build().prove(context(&bytes[..32]), start, &rows)?;
    Ok(proof.to_bytes())
}

/// Combine independently produced subtrees. Rebuild the verifier from local
/// circuit constants and check both seals before allocating a parent witness.
pub fn aggregate(span: usize, left: Vec<u8>, right: Vec<u8>, tail: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        span.is_power_of_two() && (BLOCK..=LIMIT / 2).contains(&span),
        "child span"
    );
    ensure!(matches!(tail.len(), 0 | 32 | 128), "tail length");
    ensure!(
        left.len() <= 1 << 20 && right.len() <= 1 << 20,
        "oversized child"
    );
    let vk = verifier(span)?;
    let load = |data: Vec<u8>| -> Result<Proof> {
        let proof = Proof::from_bytes(data.clone(), &vk.common)?;
        ensure!(
            proof.to_bytes() == data && proof.public_inputs.len() == WIDTH,
            "child encoding"
        );
        vk.verify(proof.clone())?;
        Ok(proof)
    };
    let (l, r) = (load(left)?, load(right)?);
    let start = l.public_inputs[8].to_canonical_u64();
    ensure!(
        start <= (LIMIT - 2 * span) as u64 && start % (2 * span) as u64 == 0,
        "parent range"
    );
    ensure!(start == 0 || tail.is_empty(), "non-root tail");
    ensure!(
        l.public_inputs[..8] == r.public_inputs[..8]
            && r.public_inputs[8].to_canonical_u64() == start + span as u64,
        "context or adjacency"
    );
    let extra: Vec<_> = tail.chunks_exact(32).map(id).collect();
    let proof = Pair::build(&vk, span, extra.len()).combine(&l, &r, &extra)?;
    Ok(proof.to_bytes())
}

pub fn prove(stream: &Stream) -> Result<Vec<u8>> {
    prove_at(stream, 0)
}

/// A worker may only start on a complete subtree boundary. Final keys
/// belong to the root. Every leaf commits to its absolute position.
pub fn prove_at(stream: &Stream, start: usize) -> Result<Vec<u8>> {
    let (n, tail) = shape(stream.ids.len())?;
    ensure!(
        start <= LIMIT - n - tail && start % n == 0 && (start == 0 || tail == 0),
        "unaligned inventory subtree"
    );
    let leaf = Leaf::build();
    let mut proofs = Vec::new();
    for (i, block) in stream.ids[..n].chunks_exact(BLOCK).enumerate() {
        proofs.push(leaf.prove(stream.context, start + i * BLOCK, block)?);
        if i % 16 == 15 {
            eprintln!("verified {} of {} inventory blocks", i + 1, n / BLOCK);
        }
    }
    let vk = leaf.data.verifier_data();
    drop(leaf);
    finish(vk, proofs, BLOCK, n, &stream.ids[n..])
}

/// Combine a complete, ordered batch of independently generated subtrees.
/// Every child is verified before folding. Compile the common prefix once,
/// then construct exactly one parent circuit per remaining level.
pub fn batch(span: usize, shards: Vec<Vec<u8>>, tail: &[u8]) -> Result<Vec<u8>> {
    let count = shards.len();
    ensure!(
        count.is_power_of_two() && (2..=32).contains(&count),
        "shard count"
    );
    ensure!(
        span.is_power_of_two() && (BLOCK..=LIMIT / count).contains(&span),
        "shard size"
    );
    ensure!(matches!(tail.len(), 0 | 32 | 128), "extra keys");
    let n = span * count;
    shape(n + tail.len() / 32)?;
    let vk = verifier(span)?;
    let mut proofs: Vec<Proof> = Vec::with_capacity(count);
    for (i, raw) in shards.into_iter().enumerate() {
        ensure!(!raw.is_empty() && raw.len() <= 1 << 20, "shard length");
        let proof = Proof::from_bytes(raw.clone(), &vk.common)?;
        let pi = &proof.public_inputs;
        ensure!(proof.to_bytes() == raw && pi.len() == WIDTH, "encoding");
        ensure!(pi[8] == fe(i * span) && pi[9] == fe(span), "shard range");
        if let Some(prev) = proofs.last() {
            ensure!(pi[..8] == prev.public_inputs[..8], "mixed contexts");
        }
        vk.verify(proof.clone())?;
        proofs.push(proof);
    }
    let extra: Vec<_> = tail.chunks_exact(32).map(id).collect();
    finish(vk, proofs, span, n, &extra)
}

fn finish(
    mut vk: Key,
    mut proofs: Vec<Proof>,
    mut size: usize,
    n: usize,
    tail: &[Id<F>],
) -> Result<Vec<u8>> {
    while size < n {
        let extra = if 2 * size == n { tail } else { &[] };
        let pair = Pair::build(&vk, size, extra.len());
        proofs = proofs
            .chunks_exact(2)
            .map(|p| pair.combine(&p[0], &p[1], extra))
            .collect::<Result<Vec<_>>>()?;
        vk = pair.data.verifier_data();
        size *= 2;
        eprintln!(
            "verified {} recursive proofs (span {})",
            proofs.len(),
            size + extra.len()
        );
    }
    ensure!(proofs.len() == 1, "incomplete tree");
    let proof = proofs.pop().unwrap();
    let bytes = proof.to_bytes();
    ensure!(bytes.len() <= 1 << 20, "proof exceeds 1 MiB");
    vk.verify(proof)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(start: usize) -> Vec<Id<F>> {
        (start..start + BLOCK)
            .map(|v| {
                let mut row = [F::ZERO; 5];
                row[4] = fe(v);
                row
            })
            .collect()
    }

    #[test]
    fn valid_shapes_and_lossless_ids() {
        for (n, tail) in [(131073, 1), (524292, 4), (1024, 0)] {
            assert_eq!(shape(n).unwrap(), (n - tail, tail));
        }
        for invalid in [0, 512, 1023, 1026, 131072 + 3, 524293] {
            assert!(shape(invalid).is_err());
        }
        let mut values = Vec::new();
        for bit in 0..256 {
            let mut bytes = [0; 32];
            bytes[31 - bit / 8] = 1 << (bit % 8);
            let row = id(&bytes);
            let mut back = Vec::new();
            for (x, bits) in row.iter().zip(BITS) {
                back.extend_from_slice(&x.to_canonical_u64().to_be_bytes()[8 - bits / 8..]);
            }
            assert_eq!(back, bytes);
            values.push(row.map(|x| x.to_canonical_u64()));
        }
        assert!(values.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn reject_zero_duplicate_and_reversed_in_leaf() {
        let leaf = Leaf::build();
        let ctx = [F::ONE; 8];
        assert!(leaf.prove(ctx, 0, &keys(0)).is_err());
        let mut rows = keys(1);
        rows[1] = rows[0];
        assert!(leaf.prove(ctx, 0, &rows).is_err());
        rows = keys(1);
        rows.swap(1, 2);
        assert!(leaf.prove(ctx, 0, &rows).is_err());
    }

    #[test]
    fn valid_children_do_not_authorize_an_invalid_merge() -> Result<()> {
        let leaf = Leaf::build();
        let ctx = [F::ONE; 8];
        let left = leaf.prove(ctx, 0, &keys(1))?;
        let right = leaf.prove(ctx, BLOCK, &keys(BLOCK + 1))?;
        let merge = Pair::build(&leaf.data.verifier_data(), BLOCK, 1);
        let extra = keys(2 * BLOCK + 1);
        let tail = &extra[..1];
        assert!(merge.combine(&left, &left, tail).is_err());
        assert!(merge.combine(&right, &left, tail).is_err());
        assert!(merge.combine(&left, &right, &[]).is_err());
        assert!(merge.combine(&left, &right, &keys(2 * BLOCK)[..1]).is_err());
        for (context, offset, start) in [
            ([fe(2); 8], BLOCK, BLOCK + 1),
            (ctx, BLOCK + 1, BLOCK + 1),
            (ctx, BLOCK, BLOCK),
            (ctx, BLOCK, BLOCK - 1),
        ] {
            let other = leaf.prove(context, offset, &keys(start))?;
            assert!(merge.combine(&left, &other, tail).is_err());
        }
        Ok(())
    }
}
