//! Rldcoin monetary base. No network, database or private spending keys are
//! required to verify a branch. Features compose local tools around the rules.
pub mod branch;
pub mod mint;
pub mod payment;
pub mod pow;
mod signature;

#[cfg(feature = "storage")]
pub mod archive;
#[cfg(feature = "storage")]
pub mod chain;
#[cfg(feature = "node")]
pub mod peer;
#[cfg(feature = "node")]
pub mod report;
#[cfg(feature = "wallet")]
pub mod wallet;

pub use mint::{ATOMS, CAP};
pub use signature::Suite;

pub fn valid_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && s.bytes().any(|b| b != b'0')
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
