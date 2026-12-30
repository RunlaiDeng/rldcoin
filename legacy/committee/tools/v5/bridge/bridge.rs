//! A recursively checked **pair of subproofs**. Ledger replay remains mandatory.
use super::*;
use plonky2::{
    iop::witness::{PartialWitness, WitnessWrite},
    plonk::proof::ProofWithPublicInputsTarget,
    util::serialization::DefaultGateSerializer,
};
mod journal;

pub const TAG: &[u8] = b"RLD-V5-BRIDGE-1";

pub struct Bridge {
    order: Key,
    flow: Key,
    parent: Data,
    a: ProofWithPublicInputsTarget<2>,
    p: ProofWithPublicInputsTarget<2>,
    opening: Vec<Target>,
}

fn child(b: &mut Builder, key: &Key) -> ProofWithPublicInputsTarget<2> {
    let vk = b.constant_verifier_data::<C>(&key.verifier_only);
    let proof = b.add_virtual_proof_with_pis(&key.common);
    b.verify_proof::<C>(&proof, &vk, &key.common);
    proof
}

fn parse_key(bytes: Vec<u8>, width: usize) -> Result<Key> {
    let key = Key::from_bytes(bytes, &DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("key decoding"))?;
    ensure!(key.common.num_public_inputs == width, "unexpected public schema");
    Ok(key)
}

fn checked(key: &Key, bytes: Vec<u8>) -> Result<Proof> {
    let p = Proof::from_bytes(bytes.clone(), &key.common)?;
    ensure!(p.to_bytes() == bytes && p.public_inputs.len() == key.common.num_public_inputs,
            "child encoding");
    key.verify(p.clone())?;
    Ok(p)
}

impl Bridge {
    pub fn build(n: usize, m: usize) -> Result<Self> {
        ensure!(matches!(n, 131073 | 524292) && matches!(m, 2 | 4 | 8 | 16), "shape");
        // Never deserialize, embed or trust a verification key from the sender.
        let order = parse_key(super::key(n)?, 24)?;
        let flow = parse_key(flow::key(m)?, 13)?;
        let mut b = Builder::new(CircuitConfig::standard_recursion_config());
        let mut domain: Vec<_> = TAG.iter().map(|&v| fe(v as usize)).collect();
        domain.extend([fe(n), fe(m)]);
        b.set_domain_separator(domain);
        let a = child(&mut b, &order);
        let p = child(&mut b, &flow);
        let zero = b.zero();
        let roster = b.constant(fe(n));
        let steps = b.constant(fe(m));
        b.connect(a.public_inputs[8], zero);
        b.connect(a.public_inputs[9], roster);
        b.connect(p.public_inputs[0], steps);

        // Open the last FLOW endpoint. Indices in this vector are zero-based.
        // [tag, height, currency, domain, configuration, cover, minima, tip,
        //  post-state, output, paid, supply]. No private row supplied by a
        // worker can replace the endpoint authenticated by the flow proof.
        let mut opening = vec![b.constant(fe(flow::ENDPOINT))];
        opening.extend((1..78).map(|_| b.add_virtual_target()));
        for (i, &x) in opening.iter().enumerate().skip(1) {
            if !(2..26).contains(&i) {
                b.range_check(x, 32);
            }
        }
        let end = b.hash_n_to_hash_no_pad::<H>(opening.clone());
        for (u, &v) in end.elements.into_iter().zip(&p.public_inputs[5..9]) {
            b.connect(u, v);
        }
        // Bind the exact payment descriptor to the ORDER context via the
        // canonical 154-byte SHA-256 journal. This also range-checks its limbs.
        let descriptor = &opening[2..26];
        let tip = &opening[46..54];
        for (u, &v) in journal::digest(&mut b, descriptor).into_iter().zip(&a.public_inputs[..8]) {
            b.connect(u, v);
        }
        b.register_public_inputs(&a.public_inputs);
        b.register_public_inputs(&p.public_inputs);
        b.register_public_inputs(descriptor);
        b.register_public_inputs(tip);
        Ok(Self { order, flow, parent: b.build::<C>(), a, p, opening })
    }

    pub fn keys(&self) -> Result<[Vec<u8>; 3]> {
        let encode = |key: &Key| key.to_bytes(&DefaultGateSerializer)
            .map_err(|_| anyhow::anyhow!("verifier encoding"));
        Ok([encode(&self.order)?, encode(&self.flow)?, encode(&self.parent.verifier_data())?])
    }

    pub fn prove(&self, order: Vec<u8>, flow: Vec<u8>, trace: &[u8]) -> Result<Vec<u8>> {
        let order = checked(&self.order, order)?;
        let flow = checked(&self.flow, flow)?;
        let trace = flow::Trace::parse(trace)?;
        let claim = trace.claim();
        let public = claim.strip_prefix(flow::TAG).ok_or_else(|| anyhow::anyhow!("flow framing"))?;
        ensure!(public.len() == 13*8, "flow claim length");
        for (field, &x) in public.chunks_exact(8).zip(&flow.public_inputs) {
            ensure!(field == x.to_canonical_u64().to_be_bytes(), "flow proof and trace differ");
        }
        let values = trace.final_opening();
        ensure!(values.len() == self.opening.len(), "endpoint");
        let mut pw = PartialWitness::new();
        pw.set_proof_with_pis_target(&self.a, &order)?;
        pw.set_proof_with_pis_target(&self.p, &flow)?;
        for (&target, &value) in self.opening[1..].iter().zip(&values[1..]) { pw.set_target(target, value)?; }
        let proof = self.parent.prove(pw)?;
        self.parent.verify(proof.clone())?;
        let raw = proof.to_bytes();
        ensure!(raw.len() <= 1 << 20, "bridge proof exceeds 1 MiB");
        Ok(raw)
    }
}
