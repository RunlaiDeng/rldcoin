//! SHA-256 for the fixed 154-byte canonical CBOR admission journal, using
//! existing Plonky2 arithmetic and Boolean decomposition gates. No hints.
//! Word arrays contain little-endian bits. Wire words are big-endian.
use super::*;

type Word = [Target; 32];
type Byte = [Target; 8];

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn num(b: &mut Builder, x: Word) -> Target {
    let mut result = x[31];
    for &bit in x[..31].iter().rev() {
        result = b.mul_const_add(fe(2), result, bit);
    }
    result
}

fn constant<const N: usize>(b: &mut Builder, x: u32) -> [Target; N] {
    std::array::from_fn(|i| b.constant(fe(((x >> i) & 1) as usize)))
}

fn sum(b: &mut Builder, terms: &[Word]) -> Word {
    // At most 7 unsummed u32 operands, so the high carry fits 3 bits.
    assert!((2..=7).contains(&terms.len()));
    let words: Vec<_> = terms.iter().map(|&word| num(b, word)).collect();
    let total = b.add_many(words);
    let bits = b.split_le(total, 35);
    std::array::from_fn(|i| bits[i].target)
}

fn xor(b: &mut Builder, x: Target, y: Target) -> Target {
    let xy = b.mul(x, y);
    let both = b.add(x, y);
    b.mul_const_add(-fe(2), xy, both)
}

fn sigma(b: &mut Builder, x: Word, r: usize, s: usize, t: usize, shift: bool) -> Word {
    std::array::from_fn(|i| {
        let h = xor(b, x[(i + r) % 32], x[(i + s) % 32]);
        if shift && i + t >= 32 { h } else { xor(b, h, x[(i+t) % 32]) }
    })
}

fn compress(b: &mut Builder, state: [Word; 8], block: &[Byte]) -> [Word; 8] {
    let mut schedule: Vec<Word> = block.chunks_exact(4).map(|bytes| {
        std::array::from_fn(|i| bytes[3-i/8][i%8])
    }).collect();
    for i in 16..64 {
        let low = sigma(b, schedule[i-15], 7, 18, 3, true);
        let high = sigma(b, schedule[i-2], 17, 19, 10, true);
        schedule.push(sum(b, &[schedule[i-16], low, schedule[i-7], high]));
    }
    let mut current = state;
    for i in 0..64 {
        let [a,bb,c,d,e,f,g,h] = current;
        let choose = std::array::from_fn(|j| {
            let delta = b.sub(f[j], g[j]);
            let x = b.mul(e[j], delta); b.add(x, g[j])
        });
        let majority = std::array::from_fn(|j| {
            let ab = b.mul(a[j], bb[j]);
            let either = xor(b, a[j], bb[j]);
            let x = b.mul(either, c[j]); b.add(x, ab)
        });
        let high = sigma(b, e, 6, 11, 25, false);
        let low = sigma(b, a, 2, 13, 22, false);
        let k = constant(b, K[i]);
        let first = sum(b, &[h, high, choose, k, schedule[i], low, majority]);
        let fifth = sum(b, &[d, h, high, choose, k, schedule[i]]);
        current = [first, a, bb, c, fifth, e, f, g];
    }
    std::array::from_fn(|i| sum(b, &[state[i], current[i]]))
}

pub(super) fn digest(b: &mut Builder, descriptor: &[Target]) -> [Target; 8] {
    assert_eq!(descriptor.len(), 24);
    let prefix = b"\x85\x78\x1eRLD-PUBLIC-INVENTORY-ADMISSION\x72RLD-PAYMENT-CTRL-5";
    let mut bytes: Vec<Byte> = prefix.iter().map(|&x| constant(b, u32::from(x))).collect();
    for id in descriptor.chunks_exact(8) {
        bytes.push(constant(b, 0x58));
        bytes.push(constant(b, 0x20));
        for &word in id {
            let bits = b.split_le(word, 32);
            for offset in [24,16,8,0] {
                bytes.push(std::array::from_fn(|i| bits[offset+i].target));
            }
        }
    }
    assert_eq!(bytes.len(), 154);
    bytes.push(constant(b, 0x80));
    bytes.resize(184, [b.zero(); 8]);
    for byte in (154u64 * 8).to_be_bytes() {
        bytes.push(constant(b, byte.into()));
    }
    let mut state = IV.map(|x| constant(b, x));
    for block in bytes.chunks_exact(64) {
        state = compress(b, state, block);
    }
    state.map(|word| num(b, word))
}
