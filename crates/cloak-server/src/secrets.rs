//! Encryption at rest for connection URLs and the signing key.
//!
//! A 256-bit master key lives in `<data-dir>/master.key` (mode 0600 on Unix).
//! Values are sealed with AES-256-GCM under a fresh 96-bit nonce and stored
//! as `nonce || ciphertext`. Losing the master key makes stored connections
//! unreadable, which is the point: a copied `cloak.db` alone reveals nothing.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use std::fs;
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

pub struct Vault {
    cipher: Aes256Gcm,
}

impl Vault {
    pub fn open_or_create(path: &Path) -> Result<Self, String> {
        let mut key = Zeroizing::new([0u8; 32]);
        if path.exists() {
            let text = Zeroizing::new(
                fs::read_to_string(path).map_err(|e| format!("cannot read master key: {e}"))?,
            );
            hex::decode_to_slice(text.trim(), &mut key[..])
                .map_err(|_| "master key is corrupt".to_owned())?;
        } else {
            getrandom::fill(&mut key[..]).map_err(|_| "OS randomness is unavailable".to_owned())?;
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(path)
                .map_err(|e| format!("cannot create master key: {e}"))?;
            file.write_all(hex::encode(&key[..]).as_bytes())
                .map_err(|e| e.to_string())?;
        }
        Ok(Self {
            cipher: Aes256Gcm::new_from_slice(&key[..]).expect("32-byte key"),
        })
    }

    pub fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).expect("OS randomness");
        let mut out = nonce.to_vec();
        out.extend(
            self.cipher
                .encrypt(Nonce::from_slice(&nonce), plaintext)
                .expect("AES-GCM encryption does not fail"),
        );
        out
    }

    pub fn open(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if sealed.len() < 12 {
            return Err("sealed value is truncated".into());
        }
        let (nonce, ciphertext) = sealed.split_at(12);
        self.cipher
            .decrypt(Nonce::from_slice(nonce), ciphertext)
            .map(Zeroizing::new)
            .map_err(|_| "stored secret does not match the master key".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_and_tamper() {
        let dir = std::env::temp_dir().join(format!("cloak-vault-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("master.key");
        let vault = Vault::open_or_create(&path).unwrap();
        let sealed = vault.seal(b"postgres://user:secret@db/prod");
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
        let reopened = Vault::open_or_create(&path).unwrap();
        assert_eq!(
            &reopened.open(&sealed).unwrap()[..],
            b"postgres://user:secret@db/prod"
        );
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(reopened.open(&bad).is_err());
    }
}
