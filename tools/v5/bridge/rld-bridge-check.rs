#![forbid(unsafe_code)]
//! Only the proof is untrusted. Reconstruct key and statement locally.
use anyhow::{Result, ensure};
use qp_plonky2_verifier::{
    C, D, F, ProofWithPublicInputs, VerifierCircuitData, field::types::PrimeField64,
    util::serialization::DefaultGateSerializer,
};
use std::{env, fs::File, io::Read};

fn read(path: &str, max: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    File::open(path)?.take(max as u64 + 1).read_to_end(&mut buf)?;
    ensure!(!buf.is_empty() && buf.len() <= max, "object size");
    Ok(buf)
}

fn main() -> Result<()> {
    const TAG: &[u8] = b"RLD-V5-BRIDGE-1";
    const WIDTH: usize = 24 + 13 + 32;
    let a: Vec<_> = env::args().collect();
    ensure!(a.len()==4, "usage: rld-bridge-check TRUSTED_KEY TRUSTED_CLAIM PROOF");
    let claim = read(&a[2], TAG.len() + WIDTH*8)?;
    let body = claim.strip_prefix(TAG).ok_or_else(|| anyhow::anyhow!("claim type"))?;
    ensure!(body.len() == WIDTH*8, "claim size");
    let fields: Vec<_> = body.chunks_exact(8).map(|x| u64::from_be_bytes(x.try_into().unwrap())).collect();
    ensure!(fields[8] == 0 && matches!(fields[9], 131073 | 524292) &&
            matches!(fields[24], 2 | 4 | 8 | 16), "unsupported shape");
    for id in fields[..8].chunks_exact(8).chain(fields[37..].chunks_exact(8)) {
        ensure!(id.iter().any(|&x| x != 0) && id.iter().all(|&x| x <= u32::MAX as u64),
                "noncanonical identifier");
    }
    let key = VerifierCircuitData::<F,C,D>::from_bytes(read(&a[1], 1<<20)?, &DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("verification key"))?;
    ensure!(key.common.num_public_inputs == WIDTH, "unexpected key");
    let bytes = read(&a[3], 1<<20)?;
    let proof = ProofWithPublicInputs::<F,C,D>::from_bytes(bytes.clone(), &key.common)?;
    ensure!(proof.to_bytes() == bytes && proof.public_inputs.len() == WIDTH, "seal encoding");
    for (expected, x) in fields.iter().zip(&proof.public_inputs) {
        ensure!(*expected == x.to_canonical_u64(), "unexpected bridge statement");
    }
    key.verify(proof)?;
    println!("RLD-V5-BRIDGE-1 verified order and payment arithmetic, no ledger authorization.");
    Ok(())
}
