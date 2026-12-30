#![forbid(unsafe_code)]
//! The key and claim come from a local policy directory, never from the peer.
use anyhow::{Result, ensure};
use qp_plonky2_verifier::{
    C, D, F, ProofWithPublicInputs, VerifierCircuitData, field::types::PrimeField64,
    util::serialization::DefaultGateSerializer,
};
use std::{env, fs::File, io::Read};

const TAG: &[u8] = b"RLD-V5-ORDER-2";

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
        "usage: rld-check TRUSTED_KEY TRUSTED_CLAIM PROOF"
    );
    let claim = bounded(&args[2], TAG.len() + 192)?;
    let fields = claim
        .strip_prefix(TAG)
        .ok_or_else(|| anyhow::anyhow!("claim type"))?;
    ensure!(
        fields.len() == 192 && fields[..64] != [0; 64] && fields[64..72] == [0; 8],
        "context or start"
    );
    let n = u64::from_be_bytes(fields[72..80].try_into()?);
    ensure!((1024..=524292).contains(&n), "count");
    ensure!(matches!(n - (1 << n.ilog2()), 0 | 1 | 4), "shape");
    let key = VerifierCircuitData::<F, C, D>::from_bytes(
        bounded(&args[1], 1 << 20)?,
        &DefaultGateSerializer,
    )
    .map_err(|_| anyhow::anyhow!("invalid local key"))?;
    ensure!(key.common.num_public_inputs == 24, "wrong key type");
    let seal = bounded(&args[3], 1 << 20)?;
    let proof = ProofWithPublicInputs::<F, C, D>::from_bytes(seal.clone(), &key.common)?;
    ensure!(proof.to_bytes() == seal, "noncanonical proof");
    ensure!(proof.public_inputs.len() == 24, "claim width");
    for (expected, value) in fields.chunks_exact(8).zip(&proof.public_inputs) {
        ensure!(
            expected == value.to_canonical_u64().to_be_bytes(),
            "unexpected statement"
        );
    }
    key.verify(proof)?;
    println!("RLD-V5-ORDER-2 verified {n} commitments. No ledger authorization.");
    Ok(())
}
