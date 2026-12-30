pub mod applied;
pub mod codec;
pub mod consensus;
pub mod crypto;
pub mod merkle;
pub mod model;
pub mod proof;
#[cfg(not(target_os = "zkvm"))]
pub mod replay;
pub mod state;
pub mod work;

pub const PROTOCOL: &str = "RLD-PAYMENT-CTRL-2";
pub const ENCODING: &str = "RLD-CBOR-2";
pub const PAPER_SHA256: &str = "30ad8bfeca1a5da98ebd92f5f1acda56348f6d9686508d3da6180c873d4487e8";
pub const ATOMS: u128 = 1_000_000_000_000_000_000_000_000;
pub const ROOTS: u32 = 4096;
pub const SLOTS: u32 = 1_000_000;
/// A certified slot issues one RLD. The budget follows from its unique coordinates.
pub const REWARD: u128 = ATOMS;
pub const CAP: u128 = ROOTS as u128 * SLOTS as u128 * REWARD;
/// Upper bound on the sum of the three mandatory minima per monetary policy.
pub const MAX_MONETARY_FEE: u128 = REWARD / 1_000;
pub const KEY_COUNT: u32 = 65_536;
pub const MAX_CAPSULE: usize = 16 * 1024 * 1024;
pub const MAX_RECEIPT: usize = 1024 * 1024;

pub mod table;

pub mod permanent;

pub mod utxo;

pub mod mints;

pub mod mutable;

pub mod incidents;
