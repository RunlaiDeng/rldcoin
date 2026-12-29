//! Standalone experimental RLD ordered public-key inventory proofs.
#![forbid(unsafe_code)]
use plonky2::plonk::config::{GenericConfig, PoseidonGoldilocksConfig};

type C = PoseidonGoldilocksConfig;
type F = <C as GenericConfig<2>>::F;
