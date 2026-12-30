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
    const TAG: &[u8] = b"RLD-V5-LEDGER-TRACE-1";
    let a: Vec<_> = env::args().collect();
    ensure!(a.len()==4, "usage: rld-ledger-check TRUSTED_KEY TRUSTED_CLAIM PROOF");
    let claim = read(&a[2], TAG.len() + 5564)?;
    let fields = claim.strip_prefix(TAG).ok_or_else(|| anyhow::anyhow!("claim type"))?;
    ensure!(fields.len() == 5564, "claim size");
    let key = VerifierCircuitData::<F,C,D>::from_bytes(read(&a[1], 1<<20)?, &DefaultGateSerializer)
        .map_err(|_| anyhow::anyhow!("verification key"))?;
    ensure!(key.common.num_public_inputs == 1391, "unexpected key");
    let bytes = read(&a[3], 1<<20)?;
    let proof = ProofWithPublicInputs::<F,C,D>::from_bytes(bytes.clone(), &key.common)?;
    ensure!(proof.to_bytes() == bytes && proof.public_inputs.len() == 1391, "seal encoding");
    for (expected, x) in fields.chunks_exact(4).zip(&proof.public_inputs) {
        ensure!(u32::from_be_bytes(expected.try_into()?) as u64 == x.to_canonical_u64(), "unexpected ledger statement");
    }
    key.verify(proof)?;
    println!("RLD-V5-LEDGER-TRACE-1 verified seven linked headers, settlement balances and eight voter openings. No ledger authorization.");
    Ok(())
}
