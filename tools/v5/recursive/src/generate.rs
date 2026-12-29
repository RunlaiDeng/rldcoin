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
pub fn key(count: usize) -> Result<Vec<u8>> {
    let (n, tail) = shape(count)?;
    let mut vk = Leaf::build().data.verifier_data();
    let mut size = BLOCK;
    while size < n {
        let extra = if size * 2 == n { tail } else { 0 };
        vk = Pair::build(&vk, size, extra).data.verifier_data();
        size *= 2;
    }
    vk.to_bytes(&DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("key encoding"))
}

pub fn prove(stream: &Stream) -> Result<Vec<u8>> {
    let (n, _) = shape(stream.ids.len())?;
    let leaf = Leaf::build();
    let mut proofs = Vec::new();
    for (i, block) in stream.ids[..n].chunks_exact(BLOCK).enumerate() {
        proofs.push(leaf.prove(stream.context, i * BLOCK, block)?);
        if i % 16 == 15 {
            eprintln!("verified {} of {} inventory blocks", i + 1, n / BLOCK);
        }
    }
    let mut vk = leaf.data.verifier_data();
    drop(leaf);
    let mut size = BLOCK;
    while size < n {
        let extra = if 2 * size == n { &stream.ids[n..] } else { &[] };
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
