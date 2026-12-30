#![forbid(unsafe_code)]
//! Local verification-key and claim files are policy inputs. Only the seal
//! comes from the untrusted worker. No circuit compiler or ledger authority.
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
    const TAG: &[u8] = b"RLD-V5-FLOW-1";
    let a: Vec<_> = env::args().collect();
    ensure!(a.len()==4, "usage: rld-flow-check TRUSTED_KEY TRUSTED_CLAIM PROOF");
    let claim = read(&a[2], TAG.len() + 104)?;
    let fields = claim.strip_prefix(TAG).ok_or_else(|| anyhow::anyhow!("claim type"))?;
    ensure!(fields.len() == 104, "claim size");
    let n = u64::from_be_bytes(fields[..8].try_into()?);
    ensure!((2..=65536).contains(&n) && n.is_power_of_two(), "chain length");
    let key = VerifierCircuitData::<F,C,D>::from_bytes(read(&a[1], 1<<20)?, &DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("verification key"))?;
    ensure!(key.common.num_public_inputs == 13, "unexpected key");
    let bytes = read(&a[3], 1<<20)?;
    let proof = ProofWithPublicInputs::<F,C,D>::from_bytes(bytes.clone(), &key.common)?;
    ensure!(proof.to_bytes() == bytes && proof.public_inputs.len() == 13, "seal encoding");
    for (expected, x) in fields.chunks_exact(8).zip(&proof.public_inputs) {
        ensure!(expected == x.to_canonical_u64().to_be_bytes(), "unexpected flow statement");
    }
    key.verify(proof)?;
    println!("RLD-V5-FLOW-1 verified {n} arithmetic steps. No ledger authorization.");
    Ok(())
}
