//! Encryption at rest for connection URLs and the signing key.
//!
//! A 256-bit master key lives in `<data-dir>/master.key` (mode 0600 on Unix).
//! Values are sealed with AES-256-GCM under a fresh 96-bit nonce and stored
//! as `nonce || ciphertext`. Losing the master key makes stored connections
//! unreadable, which is the point: a copied `cloak.db` alone reveals nothing.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit};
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
                .encrypt((&nonce).into(), plaintext)
                .expect("AES-GCM encryption does not fail"),
        );
        out
    }

    pub fn open(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let (nonce, ciphertext) = sealed
            .split_first_chunk::<12>()
            .ok_or_else(|| "sealed value is truncated".to_owned())?;
        self.cipher
            .decrypt(nonce.into(), ciphertext)
            .map(Zeroizing::new)
            .map_err(|_| "stored secret does not match the master key".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic fixtures sealed by 0.8.0 (985bcbd), before aes-gcm 0.11.
    #[test]
    fn opens_legacy_endpoint_and_signing_key() {
        let vault = Vault {
            cipher: Aes256Gcm::new_from_slice(&[17; 32]).unwrap(),
        };
        let mut sealed = hex::decode("ce1594258083bccd08b5868e3c17d8cd36f37b3aaebfe0bc5f5b25aaae99f0c5c500b683cd24a927a6411bda5b0444dc314f175b3d421d9cd9ad68e7b804ca7386ffe0dfe204943a12882455554786a20bae7247633ceab3989551").unwrap();
        let endpoint = crate::tls::Endpoint::from_stored(&vault.open(&sealed).unwrap()).unwrap();
        assert_eq!(endpoint.url, "postgres://fixture.invalid/demo");
        assert_eq!(endpoint.ca_pem.as_deref(), Some("fixture-ca"));

        let key = hex::decode("0855e5b978a3479e8f6d14e83f51e4d9ce6b6fb642d2772db04c818904de3b3f42b7efc135ff087b8f7e06dd49876a0146cf8c96a5afd1a3d9d7f25ed710d263edb5de059b4a64af71a79278bbc8653189e292c29f1ce769c43bfdfe").unwrap();
        assert_eq!(
            vault.open(&key).unwrap().as_slice(),
            "ab".repeat(32).as_bytes()
        );
        let wrong = Vault {
            cipher: Aes256Gcm::new_from_slice(&[18; 32]).unwrap(),
        };
        assert!(wrong.open(&sealed).is_err());
        assert!(vault.open(&sealed[..11]).is_err());
        sealed[12] ^= 1;
        assert!(vault.open(&sealed).is_err());
    }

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
