//! Public data, deterministic rules and local operator tools. No privileged identities.
pub mod archive;
pub mod chain;
pub mod payment;
pub mod peer;
pub mod pow;
pub mod wallet;

pub const ATOMS: u128 = 1_000_000_000_000_000_000_000_000;
pub const CAP: u128 = 4_096_000_000 * ATOMS;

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
