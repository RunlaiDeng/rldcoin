#![forbid(unsafe_code)]
//! The verifier key and expected LINK-1 statement are local policy inputs.
//! Only the proof may be supplied by the prover.
use anyhow::{Result, ensure};
use qp_plonky2_verifier::{
    C, D, F, ProofWithPublicInputs, VerifierCircuitData, field::types::PrimeField64,
    util::serialization::DefaultGateSerializer,
};
use std::{env, fs::File, io::Read};

const TAG: &[u8] = b"RLD-V5-LINK-1";
const WIDTH: usize = 69 + 58 + 1;
const GOLDILOCKS: u64 = 0xffff_ffff_0000_0001;

fn bounded(path: &str, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(!bytes.is_empty() && bytes.len() <= max, "artifact size");
    Ok(bytes)
}

fn parse_claim(claim: &[u8]) -> Result<Vec<u64>> {
    let body = claim.strip_prefix(TAG).ok_or_else(|| anyhow::anyhow!("claim type"))?;
    ensure!(body.len() == WIDTH * 8, "claim size");
    let fields: Vec<_> = body.chunks_exact(8)
        .map(|b| u64::from_be_bytes(b.try_into().unwrap()))
        .collect();
    ensure!(fields.iter().all(|&x| x < GOLDILOCKS), "noncanonical field element");
    let (c, tail) = fields.split_at(69);
    let (m, row) = tail.split_at(58);
    ensure!(
        c[8] == 0 && matches!(c[9], 131073 | 524292) && matches!(c[24], 2 | 4 | 8 | 16),
        "unsupported combined shape"
    );
    ensure!(row[0] < c[9], "sorted row outside inventory");
    for edge in c[10..20].chunks_exact(5) {
        ensure!(
            edge.iter().any(|&x| x != 0)
                && edge[0] < 1 << 32 && edge[1..].iter().all(|&x| x < 1 << 56),
            "noncanonical inventory endpoint"
        );
    }
    ensure!(c[10..15] < c[15..20], "unordered inventory endpoints");
    for start in [0, 37, 45, 53, 61] {
        let id = &c[start..start + 8];
        ensure!(
            id.iter().any(|&x| x != 0) && id.iter().all(|&x| x <= u32::MAX as u64),
            "noncanonical combined identifier"
        );
    }
    ensure!(m.iter().all(|&x| x <= u32::MAX as u64), "membership word width");
    ensure!(m[32] <= 1 && m[33] < 65536, "invalid pool or slot");
    for start in [0, 8, 16, 24, 34, 42, 50] {
        ensure!(m[start..start + 8].iter().any(|&x| x != 0), "zero membership identifier");
    }
    ensure!(c[37..61] == m[..24] && c[..8] == m[50..58], "different descriptor or journal");
    Ok(fields)
}

fn main() -> Result<()> {
    let a: Vec<_> = env::args().collect();
    ensure!(a.len() == 4, "usage: rld-link-check VK CLAIM PROOF");
    let fields = parse_claim(&bounded(&a[2], TAG.len() + WIDTH * 8)?)?;
    let key = VerifierCircuitData::<F, C, D>::from_bytes(
        bounded(&a[1], 1 << 20)?, &DefaultGateSerializer,
    ).map_err(|_| anyhow::anyhow!("invalid local verification key"))?;
    ensure!(key.common.num_public_inputs == WIDTH, "unexpected key");
    let seal = bounded(&a[3], 1 << 20)?;
    let proof = ProofWithPublicInputs::<F, C, D>::from_bytes(seal.clone(), &key.common)?;
    ensure!(proof.to_bytes() == seal && proof.public_inputs.len() == WIDTH, "proof encoding");
    for (expected, x) in fields.iter().zip(&proof.public_inputs) {
        ensure!(*expected == x.to_canonical_u64(), "unexpected link statement");
    }
    key.verify(proof)?;
    println!("RLD-V5-LINK-1 verified one linked opening, no ledger authority");
    Ok(())
}
