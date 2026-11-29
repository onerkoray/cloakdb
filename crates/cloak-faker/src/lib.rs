//! Deterministic fake values for commercial data.
//!
//! `stream = BLAKE3-keyed(domain_key, kind || 0 || value)`; its extendable
//! output drives every choice, so the result depends only on (run key,
//! domain, kind, input value). Equal inputs in one domain give equal outputs.

mod dict;

use cloak_crypto::{Purpose, RootKey};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeKind {
    CompanyName,
    /// Filler text no longer than the source value.
    Text,
}

impl FakeKind {
    pub const fn name(self) -> &'static str {
        match self {
            FakeKind::CompanyName => "company_name",
            FakeKind::Text => "text",
        }
    }

    /// Longest output in characters. `Text` never exceeds its input, so 0.
    pub fn max_len(self) -> usize {
        let longest = |list: &[&str]| list.iter().map(|s| s.chars().count()).max().unwrap_or(0);
        match self {
            FakeKind::CompanyName => {
                longest(dict::COMPANY_FIRST)
                    + 1
                    + longest(dict::COMPANY_SECTOR)
                    + 1
                    + longest(dict::COMPANY_SUFFIX)
            }
            FakeKind::Text => 0,
        }
    }
}

/// A keyed deterministic stream of choices.
pub struct Stream(blake3::OutputReader);

impl Stream {
    /// Uniform index below `n` (128-bit draw: bias below 2^-100).
    pub fn below(&mut self, n: usize) -> usize {
        let mut bytes = [0u8; 16];
        self.0.fill(&mut bytes);
        (u128::from_le_bytes(bytes) % n as u128) as usize
    }

    /// Uniform fraction in [0, 1) with 53 bits of precision.
    pub fn unit(&mut self) -> f64 {
        let mut bytes = [0u8; 8];
        self.0.fill(&mut bytes);
        (u64::from_le_bytes(bytes) >> 11) as f64 / (1u64 << 53) as f64
    }

    pub fn pick<'a>(&mut self, list: &[&'a str]) -> &'a str {
        list[self.below(list.len())]
    }
}

/// Keyed stream source for one (domain, purpose label).
pub struct Keyed {
    key: Zeroizing<[u8; 32]>,
    label: &'static str,
}

impl Keyed {
    pub fn new(root: &RootKey, domain: &str, label: &'static str) -> Self {
        Self {
            key: root.derive(Purpose::Faker, domain),
            label,
        }
    }

    pub fn stream(&self, value: &[u8]) -> Stream {
        let mut hasher = blake3::Hasher::new_keyed(&self.key);
        hasher.update(self.label.as_bytes());
        hasher.update(&[0]);
        hasher.update(value);
        Stream(hasher.finalize_xof())
    }
}

pub struct Faker {
    keyed: Keyed,
    kind: FakeKind,
}

impl Faker {
    pub fn new(root: &RootKey, domain: &str, kind: FakeKind) -> Self {
        Self {
            keyed: Keyed::new(root, domain, kind.name()),
            kind,
        }
    }

    pub fn apply(&self, value: &[u8]) -> String {
        let mut stream = self.keyed.stream(value);
        match self.kind {
            FakeKind::CompanyName => format!(
                "{} {} {}",
                stream.pick(dict::COMPANY_FIRST),
                stream.pick(dict::COMPANY_SECTOR),
                stream.pick(dict::COMPANY_SUFFIX)
            ),
            FakeKind::Text => {
                let budget = String::from_utf8_lossy(value).chars().count();
                let mut out = String::new();
                loop {
                    let word = stream.pick(dict::TEXT_WORDS);
                    let extra = word.chars().count() + usize::from(!out.is_empty());
                    if out.chars().count() + extra > budget {
                        break;
                    }
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(word);
                }
                if out.is_empty() && budget > 0 {
                    out = "x".repeat(budget.min(3));
                }
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> RootKey {
        RootKey::from_bytes_for_testing([3; 32])
    }

    #[test]
    fn company_names_are_deterministic_and_bounded() {
        let faker = Faker::new(&root(), "supplier", FakeKind::CompanyName);
        let a = faker.apply("Gerçek Tedarikçi A.Ş.".as_bytes());
        assert_eq!(a, faker.apply("Gerçek Tedarikçi A.Ş.".as_bytes()));
        assert!(a.chars().count() <= FakeKind::CompanyName.max_len());
        assert!(a.ends_with("A.Ş.") || a.ends_with("Şti."));
    }

    #[test]
    fn text_never_exceeds_the_source() {
        let faker = Faker::new(&root(), "notes", FakeKind::Text);
        for source in ["", "ab", "kısa not", &"uzun bir açıklama ".repeat(20)] {
            let out = faker.apply(source.as_bytes());
            assert!(
                out.chars().count() <= source.chars().count(),
                "{source:?} -> {out:?}"
            );
        }
    }

    #[test]
    fn streams_are_uniformish() {
        let keyed = Keyed::new(&root(), "d", "t");
        let mean: f64 = (0..10_000)
            .map(|i| keyed.stream(&i.to_string().into_bytes()).unit())
            .sum::<f64>()
            / 10_000.0;
        assert!((mean - 0.5).abs() < 0.02, "{mean}");
    }
}
