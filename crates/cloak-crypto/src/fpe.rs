//! Format-preserving pseudonymisation built on NIST SP 800-38G FF1 (AES-256).
//!
//! Both transformers here are *bijections*: distinct inputs always give
//! distinct outputs, so codes used as PRIMARY KEY or UNIQUE stay loadable.
//!
//! * `digits` permutes the digits of a value (optionally only the last N),
//!   keeping every other character in place.
//! * `scramble` permutes the run of ASCII digits and the run of ASCII letters
//!   independently, keeping positions, letter case and every other character.
//!   Long runs use FF1 (radix 10 from 6 digits, radix 26 from 5 letters);
//!   shorter runs use a keyed permutation table of the whole small domain,
//!   so the bijection holds at every length.

use crate::{Purpose, RootKey};
use ::fpe::ff1::{FF1, FlexibleNumeralString};
use aes::Aes256;
use std::cell::RefCell;
use std::collections::HashMap;
use thiserror::Error;
use zeroize::Zeroizing;

/// NIST SP 800-38G Rev. 1 requires radix^minlen >= 1,000,000.
const MIN_DIGITS: usize = 6;
const MIN_LETTERS: usize = 5;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FpeError {
    #[error("value has too few digits for FF1 (minimum 6)")]
    TooShort,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpeFormat {
    /// Permute digits; with `tail`, only the last N digits change.
    Digits { tail: Option<u8> },
    /// Class-preserving bijective scramble of digits and/or letters.
    Scramble { digits: bool, letters: bool },
}

/// FF1 (NIST SP 800-38G, Algorithm 7) with `u128` arithmetic, for inputs
/// whose halves fit: the general implementation uses big integers, which
/// dominate the cost for the short codes this tool scrambles. Outputs are
/// identical; `ff1_fast_matches_reference` checks that against the `fpe`
/// crate, which still handles longer inputs.
mod fast {
    use aes::Aes256;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};

    pub struct Ff1 {
        aes: Aes256,
    }

    fn pow(radix: u32, e: usize) -> Option<u128> {
        (radix as u128).checked_pow(e as u32)
    }

    fn num(radix: u32, x: &[u16]) -> u128 {
        x.iter()
            .fold(0u128, |acc, d| acc * radix as u128 + *d as u128)
    }

    fn str_m(radix: u32, mut value: u128, out: &mut [u16]) {
        for slot in out.iter_mut().rev() {
            *slot = (value % radix as u128) as u16;
            value /= radix as u128;
        }
    }

    /// `b` from step 3: bytes needed for NUM(B).
    fn b_len(radix: u32, v: usize) -> usize {
        let bits = (v as f64 * (radix as f64).log2()).ceil() as usize;
        bits.div_ceil(8)
    }

    impl Ff1 {
        pub fn new(key: &[u8; 32]) -> Self {
            Ff1 {
                aes: Aes256::new(key.into()),
            }
        }

        /// Whether `n` numerals of `radix` take the fast path: S must fit in
        /// one AES block (d ≤ 16) and every intermediate value in u128.
        pub fn fits(radix: u32, n: usize) -> bool {
            let v = n - n / 2;
            b_len(radix, v) <= 12 && pow(radix, v).is_some()
        }

        fn prf(&self, data: &[u8]) -> [u8; 16] {
            let mut y = [0u8; 16];
            for block in data.chunks(16) {
                for (a, b) in y.iter_mut().zip(block) {
                    *a ^= b;
                }
                let mut g = y.into();
                self.aes.encrypt_block(&mut g);
                y.copy_from_slice(&g);
            }
            y
        }

        pub fn encrypt(&self, radix: u32, tweak: &[u8], x: &mut [u16]) {
            let n = x.len();
            let u = n / 2;
            let v = n - u;
            let b = b_len(radix, v);
            let d = 4 * b.div_ceil(4) + 4;
            let t = tweak.len();
            let mut p = [0u8; 16];
            p[..3].copy_from_slice(&[1, 2, 1]);
            p[3..6].copy_from_slice(&radix.to_be_bytes()[1..]);
            p[6] = 10;
            p[7] = (u % 256) as u8;
            p[8..12].copy_from_slice(&(n as u32).to_be_bytes());
            p[12..16].copy_from_slice(&(t as u32).to_be_bytes());
            let pad = (16 - (t + b + 1) % 16) % 16;
            let mut q = Vec::with_capacity(t + pad + 1 + b);
            let (mut a, mut bb): (Vec<u16>, Vec<u16>) = (x[..u].to_vec(), x[u..].to_vec());
            let mut data = Vec::with_capacity(16 + t + pad + 1 + b);
            for i in 0..10u8 {
                q.clear();
                q.extend_from_slice(tweak);
                q.resize(t + pad, 0);
                q.push(i);
                let nb = num(radix, &bb).to_be_bytes();
                q.extend_from_slice(&nb[16 - b..]);
                data.clear();
                data.extend_from_slice(&p);
                data.extend_from_slice(&q);
                let r = self.prf(&data);
                let y = r[..d]
                    .iter()
                    .fold(0u128, |acc, byte| (acc << 8) | *byte as u128);
                let m = if i % 2 == 0 { u } else { v };
                let modulus = pow(radix, m).expect("checked by fits");
                let c = (num(radix, &a) % modulus + y % modulus) % modulus;
                let mut cc = vec![0u16; m];
                str_m(radix, c, &mut cc);
                a = std::mem::replace(&mut bb, cc);
            }
            x[..u].copy_from_slice(&a);
            x[u..].copy_from_slice(&bb);
        }
    }
}

pub struct FpeTransformer {
    key: Zeroizing<[u8; 32]>,
    fast: fast::Ff1,
    radix10: FF1<Aes256>,
    radix26: FF1<Aes256>,
    format: FpeFormat,
    /// Permutation tables for short runs, keyed by (radix, length).
    tables: RefCell<HashMap<(u32, usize), Vec<u32>>>,
}

impl FpeTransformer {
    pub fn new(root: &RootKey, domain: &str, format: FpeFormat) -> Self {
        let key = root.derive(Purpose::Fpe, domain);
        Self {
            radix10: FF1::<Aes256>::new(&key[..], 10).expect("radix 10 is valid"),
            radix26: FF1::<Aes256>::new(&key[..], 26).expect("radix 26 is valid"),
            fast: fast::Ff1::new(&key),
            key,
            format,
            tables: RefCell::new(HashMap::new()),
        }
    }

    /// Transforms `input` (decoded field bytes) and returns the replacement.
    pub fn apply(&self, input: &[u8]) -> Result<Vec<u8>, FpeError> {
        match self.format {
            FpeFormat::Digits { tail } => self.digits(input, tail.map(usize::from)),
            FpeFormat::Scramble { digits, letters } => Ok(self.scramble(input, digits, letters)),
        }
    }

    fn ff1(&self, radix: u32, tweak: &[u8], numerals: &mut [u16]) {
        if fast::Ff1::fits(radix, numerals.len()) {
            self.fast.encrypt(radix, tweak, numerals);
            return;
        }
        let cipher = if radix == 10 {
            &self.radix10
        } else {
            &self.radix26
        };
        let out: Vec<u16> = cipher
            .encrypt(tweak, &FlexibleNumeralString::from(numerals.to_vec()))
            .expect("length and radix were validated")
            .into();
        numerals.copy_from_slice(&out);
    }

    fn digits(&self, input: &[u8], tail: Option<usize>) -> Result<Vec<u8>, FpeError> {
        let positions: Vec<usize> = (0..input.len())
            .filter(|i| input[*i].is_ascii_digit())
            .collect();
        let count = tail.unwrap_or(positions.len());
        if positions.len() < count || count < MIN_DIGITS {
            return Err(FpeError::TooShort);
        }
        let selected = &positions[positions.len() - count..];
        let mut numerals: Vec<u16> = selected
            .iter()
            .map(|i| u16::from(input[*i] - b'0'))
            .collect();
        self.ff1(10, b"digits", &mut numerals);
        let mut out = input.to_vec();
        for (pos, digit) in selected.iter().zip(&numerals) {
            out[*pos] = b'0' + *digit as u8;
        }
        Ok(out)
    }

    fn scramble(&self, input: &[u8], scramble_digits: bool, scramble_letters: bool) -> Vec<u8> {
        // The skeleton (which positions hold digits, letters or other bytes)
        // is kept, so it can key the permutation without breaking the bijection.
        // Classes that are not scrambled stay fixed and join the skeleton.
        let skeleton: Vec<u8> = input
            .iter()
            .map(|b| match b {
                b'0'..=b'9' if scramble_digits => b'9',
                b'a'..=b'z' | b'A'..=b'Z' if scramble_letters => b'a',
                other => *other,
            })
            .collect();
        let tweak = blake3::hash(&skeleton);
        let mut out = input.to_vec();
        let digits: Vec<usize> = (0..input.len())
            .filter(|i| scramble_digits && input[*i].is_ascii_digit())
            .collect();
        let letters: Vec<usize> = (0..input.len())
            .filter(|i| scramble_letters && input[*i].is_ascii_alphabetic())
            .collect();

        let mut numerals: Vec<u16> = digits.iter().map(|i| u16::from(input[*i] - b'0')).collect();
        self.permute(10, MIN_DIGITS, tweak.as_bytes(), &mut numerals);
        for (pos, n) in digits.iter().zip(&numerals) {
            out[*pos] = b'0' + *n as u8;
        }

        let mut numerals: Vec<u16> = letters
            .iter()
            .map(|i| u16::from(input[*i].to_ascii_lowercase() - b'a'))
            .collect();
        self.permute(26, MIN_LETTERS, tweak.as_bytes(), &mut numerals);
        for (pos, n) in letters.iter().zip(&numerals) {
            let base = if input[*pos].is_ascii_uppercase() {
                b'A'
            } else {
                b'a'
            };
            out[*pos] = base + *n as u8;
        }
        out
    }

    fn permute(&self, radix: u32, min_len: usize, tweak: &[u8], numerals: &mut [u16]) {
        let len = numerals.len();
        if len == 0 {
            return;
        }
        if len >= min_len {
            let mut labelled = if radix == 10 {
                b"scramble-d".to_vec()
            } else {
                b"scramble-l".to_vec()
            };
            labelled.extend_from_slice(tweak);
            self.ff1(radix, &labelled, numerals);
            return;
        }
        // Short run: index into a keyed permutation of all radix^len values.
        let index = numerals
            .iter()
            .fold(0u32, |acc, n| acc * radix + u32::from(*n));
        let mut tables = self.tables.borrow_mut();
        let table = tables
            .entry((radix, len))
            .or_insert_with(|| self.table(radix, len));
        let mut value = table[index as usize];
        for slot in numerals.iter_mut().rev() {
            *slot = (value % radix) as u16;
            value /= radix;
        }
    }

    /// A keyed permutation of 0..radix^len, built by sorting keyed hashes.
    fn table(&self, radix: u32, len: usize) -> Vec<u32> {
        let size = radix.pow(len as u32);
        let mut order: Vec<(u64, u32)> = (0..size)
            .map(|i| {
                let mut hasher = blake3::Hasher::new_keyed(&self.key);
                hasher.update(b"scramble-table");
                hasher.update(&radix.to_le_bytes());
                hasher.update(&(len as u32).to_le_bytes());
                hasher.update(&i.to_le_bytes());
                let mut first = [0u8; 8];
                first.copy_from_slice(&hasher.finalize().as_bytes()[..8]);
                (u64::from_le_bytes(first), i)
            })
            .collect();
        order.sort_unstable();
        // table[i] = image of i: the i-th smallest hash's index.
        order.into_iter().map(|(_, i)| i).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn transformer(format: FpeFormat) -> FpeTransformer {
        FpeTransformer::new(&RootKey::from_bytes_for_testing([42; 32]), "test", format)
    }

    #[test]
    fn preserves_legacy_masks() {
        // 0.8.0 outputs for the fast path and the long-input fallback.
        let fpe = transformer(FpeFormat::Scramble {
            digits: true,
            letters: true,
        });
        for (input, expected) in [
            ("Fixture-12345678", "Yvidfvc-96312457"),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-1234567890",
                "ANMVUEMXLAYVJYLREUGORLAOBCzxccucsemwmwpzjzcacocayett-6671576491",
            ),
        ] {
            assert_eq!(fpe.apply(input.as_bytes()).unwrap(), expected.as_bytes());
        }
    }

    #[test]
    fn nist_ff1_sample_7_aes256() {
        // NIST SP 800-38G FF1 sample 7: AES-256, radix 10, empty tweak.
        let key = hex::decode("2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94")
            .unwrap();
        let ff1 = FF1::<Aes256>::new(&key, 10).unwrap();
        let pt = FlexibleNumeralString::from(vec![0u16, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let ct: Vec<u16> = ff1.encrypt(&[], &pt).unwrap().into();
        assert_eq!(ct, vec![6, 6, 5, 7, 6, 6, 7, 0, 0, 9]);
    }

    #[test]
    fn ff1_fast_matches_reference() {
        let key = [7u8; 32];
        let fast = fast::Ff1::new(&key);
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        // NIST sample 7 through the fast path.
        let nist: [u8; 32] =
            hex::decode("2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94")
                .unwrap()
                .try_into()
                .unwrap();
        let mut x = [0u16, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        fast::Ff1::new(&nist).encrypt(10, &[], &mut x);
        assert_eq!(x, [6, 6, 5, 7, 6, 6, 7, 0, 0, 9]);
        for radix in [10u32, 26] {
            let reference = FF1::<Aes256>::new(&key, radix).unwrap();
            let min = if radix == 10 { 6 } else { 5 };
            for n in min..=40 {
                if !fast::Ff1::fits(radix, n) {
                    continue;
                }
                for _ in 0..20 {
                    let x: Vec<u16> = (0..n).map(|_| (next() % radix as u64) as u16).collect();
                    let tweak: Vec<u8> =
                        (0..(next() % 20) as usize).map(|_| next() as u8).collect();
                    let want: Vec<u16> = reference
                        .encrypt(&tweak, &FlexibleNumeralString::from(x.clone()))
                        .unwrap()
                        .into();
                    let mut got = x.clone();
                    fast.encrypt(radix, &tweak, &mut got);
                    assert_eq!(got, want, "radix {radix}, n {n}");
                }
            }
        }
        assert!(fast::Ff1::fits(10, 40) && fast::Ff1::fits(26, 36) && !fast::Ff1::fits(10, 80));
    }

    #[test]
    #[ignore = "timing; run with --release -- --ignored"]
    fn ff1_speed() {
        let key = [7u8; 32];
        let reference = FF1::<Aes256>::new(&key, 10).unwrap();
        let fast = fast::Ff1::new(&key);
        let x: Vec<u16> = (0..12).map(|i| (i % 10) as u16).collect();
        let started = std::time::Instant::now();
        for _ in 0..20_000 {
            let _: Vec<u16> = reference
                .encrypt(b"t", &FlexibleNumeralString::from(x.clone()))
                .unwrap()
                .into();
        }
        let slow = started.elapsed();
        let started = std::time::Instant::now();
        for _ in 0..20_000 {
            let mut y = x.clone();
            fast.encrypt(10, b"t", &mut y);
        }
        let quick = started.elapsed();
        eprintln!("12-digit FF1 x20000: fpe crate {slow:?}, u128 path {quick:?}");
    }

    #[test]
    fn digits_preserve_length_separators_and_prefix() {
        let fpe = transformer(FpeFormat::Digits { tail: Some(6) });
        let out = fpe.apply(b"PLANT-07-000123").unwrap();
        assert_eq!(&out[..9], b"PLANT-07-");
        assert_ne!(&out[9..], b"000123");
        assert_eq!(fpe.apply(b"12345"), Err(FpeError::TooShort));
    }

    #[test]
    fn scramble_keeps_format_and_is_deterministic() {
        let fpe = transformer(FpeFormat::Scramble {
            digits: true,
            letters: true,
        });
        let out = fpe.apply(b"SUP-001/ab").unwrap();
        assert_eq!(out.len(), 10);
        assert!(out[..3].iter().all(u8::is_ascii_uppercase));
        assert_eq!(&out[3..4], b"-");
        assert!(out[4..7].iter().all(u8::is_ascii_digit));
        assert_eq!(&out[7..8], b"/");
        assert!(out[8..].iter().all(u8::is_ascii_lowercase));
        assert_eq!(out, fpe.apply(b"SUP-001/ab").unwrap());
        assert_eq!(
            fpe.apply("Ürün-İ".as_bytes()).unwrap().len(),
            "Ürün-İ".len()
        );
    }

    #[test]
    fn scramble_is_a_bijection_on_short_and_long_codes() {
        let fpe = transformer(FpeFormat::Scramble {
            digits: true,
            letters: true,
        });
        for (count, make) in [
            (
                1000usize,
                (|i: usize| format!("SUP-{i:03}")) as fn(usize) -> String,
            ),
            (5000, |i| format!("PO-2026-{i:06}")),
            (676, |i| {
                format!(
                    "{}{}-1",
                    (b'A' + (i / 26) as u8) as char,
                    (b'A' + (i % 26) as u8) as char
                )
            }),
        ] {
            let outputs: HashSet<Vec<u8>> = (0..count)
                .map(|i| fpe.apply(make(i).as_bytes()).unwrap())
                .collect();
            assert_eq!(outputs.len(), count);
        }
    }
}
