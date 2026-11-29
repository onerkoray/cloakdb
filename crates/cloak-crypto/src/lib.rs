//! Key material and keyed transformations for CloakDB.
//!
//! Every run owns one 256-bit [`RootKey`]. Each policy *domain* receives
//! independent sub-keys through BLAKE3's key-derivation mode, separated by
//! purpose (token, FPE, faker). Columns that share a domain therefore map equal
//! inputs to equal outputs, while different domains stay unlinkable.

pub mod audit;
pub mod fpe;

use thiserror::Error;
use zeroize::Zeroizing;

pub use fpe::{FpeError, FpeFormat, FpeTransformer};

#[derive(Debug, Error)]
pub enum Error {
    #[error("OS randomness is unavailable")]
    Random,
    #[error("key must be 64 hexadecimal characters (32 bytes)")]
    KeyFormat,
}

/// Purpose labels for domain key derivation. Adding a purpose never changes
/// keys derived for existing purposes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Token,
    Fpe,
    Faker,
    /// Keys the hashes the risk analyser keeps instead of values.
    Risk,
    /// Keys handed to WebAssembly plugins, per plugin and domain.
    Plugin,
}

impl Purpose {
    const fn context(self) -> &'static str {
        match self {
            Purpose::Token => "cloakdb 2026-11 v1 token domain key",
            Purpose::Fpe => "cloakdb 2026-11 v1 ff1-aes256 domain key",
            Purpose::Faker => "cloakdb 2026-11 v1 faker domain key",
            Purpose::Risk => "cloakdb 2026-11 v1 risk analysis key",
            Purpose::Plugin => "cloakdb 2026-11 v1 plugin domain key",
        }
    }
}

/// How the run key was obtained. Recorded (without key material) in audit reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyMode {
    /// Fresh OS randomness, never persisted: outputs cannot be linked across runs.
    Ephemeral,
    /// Supplied by the operator: outputs are stable across runs with the same key.
    Supplied,
}

impl KeyMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            KeyMode::Ephemeral => "ephemeral",
            KeyMode::Supplied => "supplied",
        }
    }
}

/// The per-run root key. Zeroized on drop and never serialized.
pub struct RootKey {
    bytes: Zeroizing<[u8; 32]>,
    mode: KeyMode,
}

impl RootKey {
    /// Draws a fresh key from the operating system CSPRNG.
    #[cfg(not(target_family = "wasm"))]
    pub fn ephemeral() -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut bytes[..]).map_err(|_| Error::Random)?;
        Ok(Self {
            bytes,
            mode: KeyMode::Ephemeral,
        })
    }

    /// Ephemeral key from caller-supplied fresh entropy, for targets without
    /// an OS RNG (the browser passes `crypto.getRandomValues` output).
    pub fn ephemeral_from_entropy(entropy: [u8; 32]) -> Self {
        Self {
            bytes: Zeroizing::new(entropy),
            mode: KeyMode::Ephemeral,
        }
    }

    /// Parses an operator-supplied key from 64 hexadecimal characters.
    pub fn from_hex(text: &str) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(text.trim(), &mut bytes[..]).map_err(|_| Error::KeyFormat)?;
        Ok(Self {
            bytes,
            mode: KeyMode::Supplied,
        })
    }

    /// Deterministic key for tests and benchmarks only.
    #[doc(hidden)]
    pub fn from_bytes_for_testing(bytes: [u8; 32]) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
            mode: KeyMode::Supplied,
        }
    }

    pub fn mode(&self) -> KeyMode {
        self.mode
    }

    /// Derives a 256-bit sub-key bound to `purpose` and `domain`.
    pub fn derive(&self, purpose: Purpose, domain: &str) -> Zeroizing<[u8; 32]> {
        let mut material = Zeroizing::new(Vec::with_capacity(32 + 1 + domain.len()));
        material.extend_from_slice(&self.bytes[..]);
        material.push(0);
        material.extend_from_slice(domain.as_bytes());
        Zeroizing::new(blake3::derive_key(purpose.context(), &material))
    }

    /// A short public identifier for a supplied key, so that two audit reports
    /// can show they used the same key without revealing it.
    pub fn fingerprint(&self) -> Option<String> {
        (self.mode == KeyMode::Supplied).then(|| {
            let digest = blake3::derive_key("cloakdb 2026-11 v1 key fingerprint", &self.bytes[..]);
            hex::encode(&digest[..8])
        })
    }
}

/// Keyed BLAKE3 pseudonym rendered as 64 lowercase hex characters.
pub struct Tokenizer {
    key: Zeroizing<[u8; 32]>,
}

impl Tokenizer {
    pub fn new(root: &RootKey, domain: &str) -> Self {
        Self {
            key: root.derive(Purpose::Token, domain),
        }
    }

    pub fn token(&self, value: &[u8]) -> [u8; 64] {
        let digest = blake3::keyed_hash(&self.key, value);
        let mut out = [0u8; 64];
        hex::encode_to_slice(digest.as_bytes(), &mut out).expect("64-byte buffer");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_and_purposes_are_separated() {
        let root = RootKey::from_bytes_for_testing([7; 32]);
        let a = root.derive(Purpose::Token, "customer_id");
        let b = root.derive(Purpose::Token, "customer_id");
        let c = root.derive(Purpose::Token, "order_id");
        let d = root.derive(Purpose::Fpe, "customer_id");
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
        assert_ne!(*a, *d);
    }

    #[test]
    fn tokens_are_stable_per_domain() {
        let root = RootKey::from_bytes_for_testing([1; 32]);
        let left = Tokenizer::new(&root, "email").token(b"x@example.invalid");
        let right = Tokenizer::new(&root, "email").token(b"x@example.invalid");
        let other = Tokenizer::new(&root, "other").token(b"x@example.invalid");
        assert_eq!(left, right);
        assert_ne!(left, other);
        assert!(
            left.iter()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }

    #[test]
    fn supplied_key_has_fingerprint_and_ephemeral_does_not() {
        let supplied = RootKey::from_hex(&"ab".repeat(32)).unwrap();
        assert_eq!(supplied.fingerprint().unwrap().len(), 16);
        assert!(RootKey::ephemeral().unwrap().fingerprint().is_none());
        assert!(RootKey::from_hex("abcd").is_err());
    }
}
