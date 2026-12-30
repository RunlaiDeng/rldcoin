//! One batch, eight ordinary membership proofs. All circuits, proof generation
//! and verification are the unmodified membership implementation.
use super::*;
use std::collections::BTreeMap;

pub const INPUT_BYTES: usize = 8 * 712;

pub struct Batch {
    pub proofs: Vec<Vec<u8>>,
    pub nodes: usize,
    pub joins: [usize; 4],
}

// A table lives only as long as one circuit in this invocation. Its indices
// name immutable, fully verified proofs, not digests or public statements.
fn intern<K: Ord>(
    data: &Data,
    index: &mut BTreeMap<K, usize>,
    proofs: &mut Vec<Proof>,
    key: K,
    make: impl FnOnce() -> Result<Proof>,
) -> Result<usize> {
    if let Some(&id) = index.get(&key) {
        // Preserve the original verifier invocation for every logical use.
        data.verify(proofs[id].clone())?;
        return Ok(id);
    }
    let id = proofs.len();
    proofs.push(make()?); // seal or merge verifies before returning
    index.insert(key, id);
    Ok(id)
}

fn parse(bytes: &[u8]) -> Result<Vec<Vec<F>>> {
    ensure!(bytes.len() == INPUT_BYTES, "expected eight complete paths");
    let mut paths = Vec::new();
    for (i, raw) in bytes.chunks_exact(712).enumerate() {
        let v: Vec<_> = raw.chunks_exact(4).map(|c| {
            F::from_canonical_u32(u32::from_be_bytes(c.try_into().unwrap()))
        }).collect();
        // Same order and shape as the eight inputs to joint::assemble.
        ensure!(v[32] == fe(usize::from(i == 5)) && v[33] == fe([0,1,2,3,4,0,0,1][i]),
                "unexpected pool or slot at path {i}");
        for start in [0, 8, 16, 24, 34, 42] {
            ensure!(v[start..start+8].iter().any(|&x| x != F::ZERO), "empty ID");
        }
        paths.push(v);
    }
    Ok(paths)
}

fn bind(data: &Data, targets: &[Target], values: &[F]) -> Result<Proof> {
    ensure!(targets.len() == values.len(), "witness width");
    let mut pw = PartialWitness::new();
    for (&target, &value) in targets.iter().zip(values) {
        pw.set_target(target, value)?;
    }
    seal(data, pw)
}

pub fn prove_batch(bytes: &[u8]) -> Result<Batch> {
    let paths = parse(bytes)?;
    let (leaf_data, raw) = leaf();
    let leaves = paths.iter().map(|v| bind(&leaf_data, &raw, &v[..50]))
        .collect::<Result<Vec<_>>>()?;
    let leaf_key = leaf_data.verifier_data();
    drop(leaf_data);

    let (step, row) = node();
    let mut index = BTreeMap::new();
    let mut current = Vec::new();
    let mut chains = Vec::new();
    for (values, selected) in paths.iter().zip(&leaves) {
        let slot = values[33].to_canonical_u64() as usize;
        let mut chain = Vec::new();
        let mut input = [F::ZERO; 25];
        input[..8].copy_from_slice(&values[..8]);
        input[9..17].copy_from_slice(&selected.public_inputs[58..66]);
        for (i, sibling) in values[50..].chunks_exact(8).enumerate() {
            input[8] = fe(slot >> i);
            input[17..].copy_from_slice(sibling);
            // Compare all 25 words, including the private sibling, the full
            // current index (not just direction), currency and child digest.
            let key = input.map(|x| x.to_canonical_u64());
            let id = intern(&step, &mut index, &mut current, key, || bind(&step, &row, &input))?;
            input[9..17].copy_from_slice(&current[id].public_inputs[18..26]);
            chain.push(id);
        }
        ensure!(chain.len() == 16 && input[9..17] == values[42..50], "wrong inventory root");
        chains.push(chain);
    }
    let nodes = current.len();
    let mut vk = step.verifier_data();
    drop(step);
    drop(index);

    let mut joins = [0; 4];
    for (depth, count) in joins.iter_mut().enumerate() {
        let circuit = join(&vk, depth);
        let mut index = BTreeMap::new();
        let mut next = Vec::new();
        for chain in &mut chains {
            ensure!(chain.len() == (16 >> depth), "incomplete chain");
            let mut parents = Vec::new();
            for pair in chain.chunks_exact(2) {
                // A pair of indices into this exact, immutable proof vector
                // selects both complete child proofs, in order. The index
                // space and the table are discarded before the next depth.
                let (left, right) = (pair[0], pair[1]);
                parents.push(intern(&circuit.0, &mut index, &mut next, (left, right),
                                    || merge(&circuit, &current[left], &current[right]))?);
            }
            *chain = parents;
        }
        *count = next.len();
        vk = circuit.0.verifier_data();
        current = next;
    }

    let root = finish(&leaf_key, &vk);
    let mut proofs = Vec::new();
    for (selected, chain) in leaves.iter().zip(&chains) {
        ensure!(chain.len() == 1, "incomplete path");
        let proof = merge(&root, selected, &current[chain[0]])?;
        ensure!(proof.public_inputs == selected.public_inputs[..58], "wrong path claim");
        let bytes = proof.to_bytes();
        ensure!(!bytes.is_empty() && bytes.len() <= 1 << 20, "proof size");
        proofs.push(bytes);
    }
    ensure!(proofs.len() == 8, "incomplete batch");
    Ok(Batch { proofs, nodes, joins })
}
