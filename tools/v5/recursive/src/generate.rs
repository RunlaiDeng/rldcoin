use super::*;
use crate::aggregate::Pair;
use plonky2::{
    iop::witness::{PartialWitness, WitnessWrite},
    util::serialization::DefaultGateSerializer,
};

struct Leaf {
    data: Data,
    context: Id<Target>,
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
        let rows = allocate_ids(&mut b, BLOCK, &[zero;8]);
        let mut header = context.to_vec();
        header.extend([start, b.constant(fe(BLOCK))]);
        publish(&mut b, LEAF, &header, &rows[0], &rows[BLOCK-1], rows.as_flattened());
        Self { data: b.build::<C>(), context, start, rows }
    }

    fn prove(&self, context: Id<F>, start: usize, block: &[Id<F>]) -> Result<Proof> {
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
    vk.to_bytes(&DefaultGateSerializer).map_err(|_| anyhow::anyhow!("key encoding"))
}

pub fn prove(stream: &Stream) -> Result<Vec<u8>> {
    let (n, _) = shape(stream.ids.len())?;
    let leaf = Leaf::build();
    let mut proofs = Vec::new();
    for (i, block) in stream.ids[..n].chunks_exact(BLOCK).enumerate() {
        proofs.push(leaf.prove(stream.context, i*BLOCK, block)?);
        if i % 16 == 15 {
            eprintln!("verified {} of {} inventory blocks", i+1, n/BLOCK);
        }
    }
    let mut vk = leaf.data.verifier_data();
    drop(leaf);
    let mut size = BLOCK;
    while size < n {
        let extra = if 2*size == n { &stream.ids[n..] } else { &[] };
        let pair = Pair::build(&vk, size, extra.len());
        proofs = proofs.chunks_exact(2).map(|p| pair.combine(&p[0], &p[1], extra))
            .collect::<Result<Vec<_>>>()?;
        vk = pair.data.verifier_data();
        size *= 2;
        eprintln!("verified {} recursive proofs (span {})", proofs.len(), size + extra.len());
    }
    ensure!(proofs.len() == 1, "incomplete tree");
    let proof = proofs.pop().unwrap();
    let bytes = proof.to_bytes();
    ensure!(bytes.len() <= 1 << 20, "proof exceeds 1 MiB");
    vk.verify(proof)?;
    Ok(bytes)
}
