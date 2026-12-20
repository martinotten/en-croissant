//! Rust port of the parts of `seedrandom` 3.0.5 used by `ts-fsrs` for
//! deterministic interval fuzzing.
//!
//! `seedrandom(seed)` (without options) uses ARC4 keyed by the mixed seed
//! string. The PRNG output is assembled from RC4 bytes exactly like
//! `seedrandom.js`; floating-point operations are performed in `f64` in the
//! same order as JavaScript to preserve identical doubles.

const WIDTH: usize = 256;
const CHUNKS: usize = 6;
const SIGNIFICANCE: f64 = 4_503_599_627_370_496.0; // 2^52
const OVERFLOW: f64 = 9_007_199_254_740_992.0; // 2^53
const START_DENOM: f64 = 281_474_976_710_656.0; // 256^6

pub(crate) struct SeedRandom {
    s: [u8; WIDTH],
    i: u8,
    j: u8,
}

impl SeedRandom {
    pub(crate) fn new(seed: &str) -> Self {
        let key = mix_key(seed);
        let mut s = [0u8; WIDTH];
        for (index, byte) in s.iter_mut().enumerate() {
            *byte = index as u8;
        }

        let key_len = key.len();
        let mut j: usize = 0;
        for i in 0..WIDTH {
            let t = s[i];
            j = (j + usize::from(key[i % key_len]) + usize::from(t)) & (WIDTH - 1);
            s[i] = s[j];
            s[j] = t;
        }

        let mut rng = Self { s, i: 0, j: 0 };
        // seedrandom discards the first RC4-drop[256] outputs.
        rng.discard(WIDTH);
        rng
    }

    fn next_byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        let ti = self.s[usize::from(self.i)];
        self.j = self.j.wrapping_add(ti);
        let i = usize::from(self.i);
        let j = usize::from(self.j);
        let sj = self.s[j];
        self.s[i] = sj;
        self.s[j] = ti;
        self.s[(usize::from(sj) + usize::from(ti)) & (WIDTH - 1)]
    }

    fn g(&mut self, count: usize) -> u64 {
        let mut result = 0u64;
        for _ in 0..count {
            result = result * WIDTH as u64 + u64::from(self.next_byte());
        }
        result
    }

    fn discard(&mut self, count: usize) {
        for _ in 0..count {
            self.next_byte();
        }
    }

    /// Return the next double in `[0, 1)`.
    pub(crate) fn next_f64(&mut self) -> f64 {
        let mut n = self.g(CHUNKS) as f64;
        let mut d = START_DENOM;
        let mut x = 0u32;
        while n < SIGNIFICANCE {
            n = (n + f64::from(x)) * WIDTH as f64;
            d *= WIDTH as f64;
            x = self.g(1) as u32;
        }
        while n >= OVERFLOW {
            n /= 2.0;
            d /= 2.0;
            x >>= 1;
        }
        (n + f64::from(x)) / d
    }
}

fn mix_key(seed: &str) -> Vec<u8> {
    let units: Vec<u16> = seed.encode_utf16().collect();
    if units.is_empty() {
        // ARC4 treats an empty key as [0].
        return vec![0];
    }
    let key_len = units.len().min(WIDTH);
    let mut key = vec![0u8; key_len];
    let mut smear: i32 = 0;
    for (index, code) in units.into_iter().enumerate() {
        let slot = index & (WIDTH - 1);
        // JS: smear ^= key[slot] * 19; key[slot] = mask & ((smear) + charCode).
        smear ^= i32::from(key[slot]) * 19;
        key[slot] = ((smear + i32::from(code)) & (WIDTH as i32 - 1)) as u8;
    }
    key
}

#[cfg(test)]
mod tests {
    use super::SeedRandom;

    #[test]
    fn matches_seedrandom_3_0_5_output() {
        // node -e 'console.log(require("seedrandom")("17672688000001")())'
        let value = SeedRandom::new("17672688000001").next_f64();
        assert!((value - 0.336_803_878_800_088_2).abs() < 1e-15, "{value}");
    }
}
