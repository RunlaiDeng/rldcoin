//! Version 1 local body protection. All integers are big-endian u32.
//! Wire order: magic, payload length, payload, then [SHA-256, XOR page]
//! for each stripe. Data pages are interleaved across stripes. Only XOR
//! calculation pads the final partial page with zeros. Recovery checks at
//! most 32 candidate pages per damaged stripe against its original digest.
//! These checks detect local damage. Callers still verify block identity,
//! domain and consensus when replaying the recovered bytes.
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 8] = b"RLDXOR01";
const HEADER: usize = MAGIC.len() + 4;
const LIMIT: usize = 819_200;
const WIDTH: usize = 32;
const MAX_PAGE: usize = 8192;

struct Layout {
    stripes: usize,
    page: usize,
}

fn xor(target: &mut [u8], source: &[u8]) {
    for (x, y) in target.iter_mut().zip(source) {
        *x ^= y;
    }
}

impl Layout {
    fn new(len: usize) -> Result<Self> {
        ensure!((1..=LIMIT).contains(&len), "invalid archive payload size");
        let stripes = len.div_ceil(WIDTH * MAX_PAGE);
        let page = len.div_ceil(stripes * WIDTH).max(16).min(len);
        Ok(Self { stripes, page })
    }

    fn size(&self, len: usize) -> usize {
        HEADER + len + self.stripes * (32 + self.page)
    }

    fn digest(&self, data: &[u8], stripe: usize) -> [u8; 32] {
        let mut hash = Sha256::new()
            .chain_update(MAGIC)
            .chain_update((data.len() as u32).to_be_bytes())
            .chain_update((stripe as u32).to_be_bytes());
        for part in data.chunks(self.page).skip(stripe).step_by(self.stripes) {
            hash.update(part);
        }
        hash.finalize().into()
    }

    fn parity(&self, data: &[u8], stripe: usize) -> Vec<u8> {
        let mut parity = vec![0; self.page];
        for part in data.chunks(self.page).skip(stripe).step_by(self.stripes) {
            xor(&mut parity, part);
        }
        parity
    }

    fn repair(&self, data: &mut [u8], stripe: usize, record: &[u8]) -> Result<bool> {
        let (expected, parity) = record.split_at(32);
        let mut difference = self.parity(data, stripe);
        xor(&mut difference, parity);
        let changed = difference.iter().any(|b| *b != 0);
        if self.digest(data, stripe) == expected {
            // Damage to parity alone can be fixed by encoding the data again.
            return Ok(changed);
        }
        ensure!(changed, "archive stripe {stripe} checksum mismatch");
        let len = data.len();
        for start in (stripe * self.page..len).step_by(self.stripes * self.page) {
            let end = (start + self.page).min(len);
            xor(&mut data[start..end], &difference);
            if self.digest(data, stripe) == expected {
                return Ok(true);
            }
            xor(&mut data[start..end], &difference);
        }
        anyhow::bail!("cannot repair archive stripe {stripe}")
    }
}

pub(super) fn protect(payload: &[u8]) -> Result<Vec<u8>> {
    let layout = Layout::new(payload.len())?;
    let mut frame = Vec::with_capacity(layout.size(payload.len()));
    frame.extend_from_slice(MAGIC);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    for stripe in 0..layout.stripes {
        frame.extend_from_slice(&layout.digest(payload, stripe));
        frame.extend_from_slice(&layout.parity(payload, stripe));
    }
    Ok(frame)
}

/// A true flag signals that a fresh encoding should replace the damaged frame.
pub(super) fn recover(frame: &[u8]) -> Result<(Vec<u8>, bool)> {
    ensure!(
        frame.len() >= HEADER && frame.starts_with(MAGIC),
        "unknown or incomplete archive frame"
    );
    let len = u32::from_be_bytes(frame[MAGIC.len()..HEADER].try_into()?) as usize;
    let layout = Layout::new(len)?;
    ensure!(frame.len() == layout.size(len), "archive length mismatch");
    let (payload, records) = frame[HEADER..].split_at(len);
    let mut data = payload.to_vec();
    let mut corrected = false;
    for (stripe, record) in records.chunks_exact(32 + layout.page).enumerate() {
        corrected |= layout.repair(&mut data, stripe, record)?;
    }
    Ok((data, corrected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_vector_and_rejected_metadata() -> Result<()> {
        let frame = protect(b"abc")?;
        assert_eq!(
            hex::encode(&frame),
            concat!(
                "524c44584f52303100000003616263",
                "2b061bcc3ed3fae16794aec3c59e4f3a9411c19d703f01e2d3a45a7953be5485",
                "616263"
            )
        );
        for n in 0..frame.len() {
            assert!(recover(&frame[..n]).is_err());
        }
        for i in [0, HEADER - 1, HEADER + 3] {
            let mut bad = frame.clone();
            bad[i] ^= 1;
            assert!(recover(&bad).is_err());
        }
        let mut extra = frame;
        extra.push(0);
        assert!(recover(&extra).is_err());
        assert!(protect(&[]).is_err());
        assert!(protect(&vec![0; LIMIT + 1]).is_err());
        Ok(())
    }

    #[test]
    fn correct_each_stripe_and_short_final_page() -> Result<()> {
        for n in [1, 165, 5_500, 262_144, 262_145, 342_000, LIMIT] {
            let data: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let frame = protect(&data)?;
            assert_eq!(recover(&frame)?, (data.clone(), false));
            let layout = Layout::new(n)?;
            if n >= 100_000 {
                assert!(frame.len() <= n * 105 / 100);
            }
            let mut damaged = frame.clone();
            for b in &mut damaged[HEADER..HEADER + layout.stripes * layout.page] {
                *b ^= 0xa5;
            }
            assert_eq!(recover(&damaged)?, (data.clone(), true));
            let mut tail = frame.clone();
            tail[HEADER + n - 1] ^= 0x40;
            assert_eq!(recover(&tail)?, (data.clone(), true));
            let mut parity = frame;
            *parity.last_mut().unwrap() ^= 1;
            assert_eq!(recover(&parity)?, (data, true));
        }
        Ok(())
    }

    #[test]
    fn refuse_two_bad_pages_in_one_stripe_even_if_xor_cancels() -> Result<()> {
        let frame = protect(&[7; 165])?;
        for delta in [1, 2] {
            let mut damaged = frame.clone();
            damaged[HEADER] ^= 1;
            damaged[HEADER + 16] ^= delta;
            assert!(recover(&damaged).is_err());
        }
        Ok(())
    }
}
