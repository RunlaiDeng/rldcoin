use super::*;
use plonky2::{
    iop::witness::{PartialWitness, WitnessWrite},
    plonk::proof::ProofWithPublicInputsTarget,
};

pub(super) struct Pair {
    pub data: Data,
    children: [ProofWithPublicInputsTarget<2>; 2],
    tail: Vec<Id<Target>>,
}

impl Pair {
    pub fn build(child: &Key, size: usize, extra: usize) -> Self {
        assert_eq!(child.common.num_public_inputs, WIDTH);
        let mut b = builder(JOIN, size * 2 + extra);
        // The child verifier is constant in the parent circuit. No target
        // controlled by a worker can select a child key or change its FRI data.
        let vk = b.constant_verifier_data::<C>(&child.verifier_only);
        let children = std::array::from_fn(|_| {
            let p = b.add_virtual_proof_with_pis(&child.common);
            b.verify_proof::<C>(&p, &vk, &child.common);
            p
        });
        let left = &children[0].public_inputs;
        let right = &children[1].public_inputs;
        for i in 0..8 {
            b.connect(left[i], right[i]);
        }
        let width = b.constant(fe(size));
        b.connect(left[9], width);
        b.connect(right[9], width);
        let next = b.add(left[8], width);
        b.connect(next, right[8]);
        strict(&mut b, &left[15..20], &right[10..15]);
        // Extra sorted entries are checked once at the top. They are not
        // necessarily identities. All types of keys share a single ordering.
        let tail = allocate_ids(&mut b, extra, &right[15..20]);
        let last = tail.last().map_or(&right[15..20], |id| id.as_slice());
        let mut header = left[..9].to_vec();
        header.push(b.constant(fe(2 * size + extra)));
        let mut body = left[20..].to_vec();
        body.extend_from_slice(&right[20..]);
        body.extend_from_slice(tail.as_flattened());
        publish(&mut b, JOIN, &header, &left[10..15], last, &body);
        Self {
            data: b.build::<C>(),
            children,
            tail,
        }
    }

    pub fn combine(&self, left: &Proof, right: &Proof, extra: &[Id<F>]) -> Result<Proof> {
        ensure!(self.tail.len() == extra.len(), "tail count");
        let mut pw = PartialWitness::new();
        pw.set_proof_with_pis_target(&self.children[0], left)?;
        pw.set_proof_with_pis_target(&self.children[1], right)?;
        for (targets, values) in self.tail.iter().zip(extra) {
            pw.set_target_arr(targets, values)?;
        }
        let proof = self.data.prove(pw)?;
        self.data.verify(proof.clone())?;
        Ok(proof)
    }
}
