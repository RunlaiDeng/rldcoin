#![forbid(unsafe_code)]
//! The key and claim come from a local policy directory, never from the peer.
use anyhow::{Result, ensure};
use qp_plonky2_verifier::{
    C, D, F, ProofWithPublicInputs, VerifierCircuitData, field::types::PrimeField64,
    util::serialization::DefaultGateSerializer,
};
use std::{env, fs::File, io::Read};

const TAG: &[u8] = b"RLD-V5-MERKLE-1";

fn bounded(path: &str, max: usize) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    File::open(path)?.take(max as u64 + 1).read_to_end(&mut v)?;
    ensure!(!v.is_empty() && v.len() <= max, "artifact size");
    Ok(v)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    ensure!(
        args.len() == 4,
        "usage: rld-path-check TRUSTED_KEY TRUSTED_CLAIM PROOF"
    );
    let claim = bounded(&args[2], TAG.len() + 232)?;
    let fields = claim
        .strip_prefix(TAG)
        .ok_or_else(|| anyhow::anyhow!("claim type"))?;
    ensure!(fields.len()==232,"public schema");
    let values:Vec<_>=fields.chunks_exact(4).map(|w|u32::from_be_bytes(w.try_into().unwrap())).collect();
    ensure!(values[32]<=1 && values[33]<65536,"pool or slot");
    for start in [0,8,16,24,34,42,50] {
        ensure!(values[start..start+8].iter().any(|&x|x!=0),"zero ID");
    }
    let key = VerifierCircuitData::<F, C, D>::from_bytes(
        bounded(&args[1], 1 << 20)?,
        &DefaultGateSerializer,
    )
    .map_err(|_| anyhow::anyhow!("invalid local key"))?;
    ensure!(key.common.num_public_inputs == 58, "wrong key type");
    let seal = bounded(&args[3], 1 << 20)?;
    let proof = ProofWithPublicInputs::<F, C, D>::from_bytes(seal.clone(), &key.common)?;
    ensure!(proof.to_bytes() == seal, "noncanonical proof");
    ensure!(proof.public_inputs.len() == 58, "claim width");
    for (expected, value) in values.iter().zip(&proof.public_inputs) {
        ensure!(
            u64::from(*expected) == value.to_canonical_u64(),
            "unexpected statement"
        );
    }
    key.verify(proof)?;
    println!("RLD-V5-MERKLE-1 verified one selected epoch-zero opening, no ledger authority");
    Ok(())
}
