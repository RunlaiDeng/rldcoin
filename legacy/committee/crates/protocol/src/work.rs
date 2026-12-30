use crate::{
    codec::{Id, hash, tagged},
    model::*,
};
use anyhow::{Result, ensure};
use argon2::{Algorithm, Argon2, Params, Version};

pub fn profile_id() -> Id {
    Id::digest(
        b"Argon2id/v19/m65536/t3/p1/out32/target(2^240-1)/MintPace2/ClaimSlots/UTC1/W128/T256",
    )
}
pub fn mint_bytes(c: Id, w: &Work) -> Vec<u8> {
    tagged(
        "RLD-MINT",
        c,
        &(
            w.grant,
            w.slot,
            w.home,
            w.anchor,
            &w.payout,
            w.cover,
            w.nonce,
            w.mint_time,
            w.challenge,
        ),
    )
}
pub fn claim_bytes(c: Id, w: &PlacementWork) -> Vec<u8> {
    tagged(
        "RLD-CLAIM",
        c,
        &(
            w.range.grant,
            w.range.lo,
            w.range.hi,
            w.source,
            w.destination,
            w.coupon,
            &w.claimant,
            w.range.cover,
            w.nonce,
        ),
    )
}
pub fn evaluate(c: Id, z: &[u8]) -> Result<[u8; 32]> {
    let p = hash("RLD-WORK-PASSWORD", c, &crate::codec::Blob(z.to_vec()));
    let salt = hash("RLD-WORK-SALT", c, &crate::codec::Blob(z.to_vec()));
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|e| anyhow::anyhow!("{e}"))?;
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0; 32];
    a.hash_password_into(&p.0, &salt.0[..16], &mut out)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(out)
}
pub fn meets(hash: [u8; 32], weight: u32) -> bool {
    if weight == 0 || weight > 256 {
        return false;
    }
    let mut target = [255u8; 32];
    target[0] = 0;
    target[1] = 0;
    let mut carry = 0u32;
    for b in &mut target {
        let v = (carry << 8) | *b as u32;
        *b = (v / weight) as u8;
        carry = v % weight;
    }
    hash <= target
}
fn verify_mint(c: Id, w: &Work, weight: u32) -> Result<()> {
    w.payout.validate()?;
    ensure!(
        w.payout.threshold == 1 && w.payout.keys == vec![w.signature.key],
        "Mint author/payout binding"
    );
    let z = mint_bytes(c, w);
    crate::crypto::verify_signature(&w.signature, &z)?;
    ensure!(meets(evaluate(c, &z)?, weight), "insufficient Mint work");
    Ok(())
}
pub fn verify_claim(c: Id, w: &PlacementWork) -> Result<()> {
    let n = w
        .range
        .hi
        .checked_sub(w.range.lo)
        .ok_or_else(|| anyhow::anyhow!("range order"))?;
    ensure!((1..=256).contains(&n), "claim size");
    let z = claim_bytes(c, w);
    crate::crypto::authorize(&w.claimant, std::slice::from_ref(&w.authorization), &z)?;
    ensure!(meets(evaluate(c, &z)?, n), "insufficient placement work");
    Ok(())
}

/// An absolute position survives every split, installation, and return. No
/// authorization to use a range can accelerate the release of its contents.
pub fn opens_at(start: u64, root: u32, slot: u32) -> Result<u64> {
    ensure!(root < crate::ROOTS && slot < crate::SLOTS, "slot bounds");
    let offset = u64::from(slot) * u64::from(crate::ROOTS) + u64::from(root);
    start
        .checked_add(offset)
        .ok_or_else(|| anyhow::anyhow!("issuance clock overflow"))
}

const WINDOW: u32 = 128;
const TARGET: u64 = 256;
const MAX_WEIGHT: u32 = 256;
crate::record!(MintPace {
    since:u64 => 0, last:u64 => 1, count:u32 => 2, weight:u32 => 3, challenge:Id => 4
});
impl Default for MintPace {
    fn default() -> Self {
        Self {
            since: 0,
            last: 0,
            count: 0,
            weight: 1,
            challenge: Id::ZERO,
        }
    }
}

impl MintPace {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.since <= self.last
                && self.count < WINDOW
                && (1..=MAX_WEIGHT).contains(&self.weight)
                && (self.since != 0 || self == &Self::default()),
            "invalid Mint pace"
        );
        Ok(())
    }

    // Long pauses must not trap a small community at the peak work target.
    // UTC upper bounds are checked by the voting nodes, never a guest clock.
    pub fn effective_weight(&self, at: u64) -> u32 {
        let hours = (at.saturating_sub(self.last) / 3600).min(8);
        (self.weight >> hours).max(1)
    }

    pub(crate) fn verify_and_advance(&mut self, c: &Currency, root: u32, w: &Work) -> Result<()> {
        self.validate()?;
        ensure!(
            w.mint_time >= opens_at(c.issuance_start, root, w.slot)?
                && w.mint_time >= self.since
                && self.last.saturating_sub(w.mint_time) <= 120
                && w.challenge == self.challenge,
            "Mint release time or retarget window"
        );
        let currency = c.id();
        verify_mint(currency, w, self.effective_weight(w.mint_time))?;
        self.advance(currency, w.mint_time, &mint_bytes(currency, w));
        Ok(())
    }

    fn advance(&mut self, currency: Id, at: u64, event: &[u8]) {
        if self.since == 0 {
            self.since = at;
        }
        self.weight = self.effective_weight(at);
        self.last = self.last.max(at);
        self.count += 1;
        if self.count == WINDOW {
            let elapsed = (self.last - self.since).clamp(TARGET / 2, TARGET * 2);
            let adjusted = (u64::from(self.weight) * TARGET + elapsed / 2) / elapsed;
            self.weight = adjusted.clamp(1, u64::from(MAX_WEIGHT)) as u32;
            self.challenge = hash(
                "RLD-MINT-WINDOW-2",
                currency,
                &(self.challenge, self.last, self.weight, Id::digest(event)),
            );
            self.since = self.last;
            self.count = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_is_global_and_exact() {
        let start = 1_800_000_000;
        assert_eq!(opens_at(start, 0, 0).unwrap(), start);
        assert_eq!(opens_at(start, 4095, 0).unwrap(), start + 4095);
        assert_eq!(opens_at(start, 0, 1).unwrap(), start + 4096);
        let last = opens_at(start, 4095, 999_999).unwrap();
        assert_eq!(last - start, 4_095_999_999);
        assert_eq!(u128::from(last - start + 1) * crate::REWARD, crate::CAP);
        assert!(opens_at(start, 4096, 0).is_err());
        assert!(opens_at(start, 0, 1_000_000).is_err());
        assert!(opens_at(u64::MAX, 1, 0).is_err());
    }

    #[test]
    fn fast_and_slow_windows_and_restart() {
        let mut p = MintPace::default();
        let start = 1_800_000_000;
        for i in 0..127 {
            p.advance(Id::ZERO, start + i, b"sample");
        }
        assert_eq!((p.count, p.weight, p.challenge), (127, 1, Id::ZERO));
        let bytes = crate::codec::encode(&p);
        let mut restored = crate::codec::decode::<MintPace>(&bytes, bytes.len()).unwrap();
        restored.advance(Id::ZERO, start + 127, b"sample");
        assert_eq!((restored.count, restored.weight), (0, 2));
        assert_ne!(restored.challenge, Id::ZERO);
        for i in 1..=128 {
            restored.advance(Id::ZERO, start + 127 + i * 4, b"slow");
        }
        assert_eq!(restored.weight, 1);
        restored.validate().unwrap();
    }

    #[test]
    fn long_pause_and_saturation() {
        let mut p = MintPace::default();
        for _ in 0..WINDOW * 10 {
            p.advance(Id::ZERO, 1_800_000_000, b"catchup");
        }
        assert_eq!(p.weight, MAX_WEIGHT);
        assert_eq!(p.effective_weight(p.last + 3600), 128);
        assert_eq!(p.effective_weight(p.last + 28_800), 1);
        assert_eq!(p.effective_weight(u64::MAX), 1);
        p.weight = 0;
        assert!(p.validate().is_err());
    }
}
