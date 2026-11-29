//! Signed audit attestations.
//!
//! An attestation is a JSON document `{format, payload, signature}`. The
//! signature covers a domain-separated, canonical (recursively key-sorted,
//! whitespace-free) encoding of `payload`, so it survives pretty-printing and
//! key reordering but not any change of content.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

pub const FORMAT: &str = "cloakdb-attestation/v1";
const SIGNING_CONTEXT: &[u8] = b"cloakdb-attestation/v1\0";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("signing key must be 64 hexadecimal characters")]
    KeyFormat,
    #[error("OS randomness is unavailable")]
    Random,
    #[error("unsupported attestation format")]
    Format,
    #[error("attestation is not signed")]
    Unsigned,
    #[error("attestation was signed by a different key than the trusted public key")]
    UntrustedKey,
    #[error("signature does not match the payload")]
    BadSignature,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    pub format: String,
    pub payload: Value,
    pub signature: Option<SignatureBlock>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureBlock {
    pub algorithm: String,
    pub public_key: String,
    pub value: String,
}

/// An Ed25519 key used to sign attestations. The seed is zeroized on drop.
pub struct AuditSigner {
    key: SigningKey,
}

impl AuditSigner {
    #[cfg(not(target_family = "wasm"))]
    pub fn generate() -> Result<Self, AuditError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).map_err(|_| AuditError::Random)?;
        Ok(Self {
            key: SigningKey::from_bytes(&seed),
        })
    }

    pub fn from_hex(text: &str) -> Result<Self, AuditError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(text.trim(), &mut seed[..]).map_err(|_| AuditError::KeyFormat)?;
        Ok(Self {
            key: SigningKey::from_bytes(&seed),
        })
    }

    pub fn secret_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.key.to_bytes()))
    }

    pub fn public_hex(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }
}

/// Recursively key-sorted, compact JSON.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(&map[key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

fn message(payload: &Value) -> Vec<u8> {
    let mut bytes = SIGNING_CONTEXT.to_vec();
    bytes.extend_from_slice(canonical_json(payload).as_bytes());
    bytes
}

pub fn attest(payload: Value, signer: Option<&AuditSigner>) -> Attestation {
    let signature = signer.map(|signer| SignatureBlock {
        algorithm: "ed25519".into(),
        public_key: signer.public_hex(),
        value: hex::encode(signer.key.sign(&message(&payload)).to_bytes()),
    });
    Attestation {
        format: FORMAT.into(),
        payload,
        signature,
    }
}

/// Outcome of a successful verification.
#[derive(Debug, PartialEq, Eq)]
pub enum Trust {
    /// Signature valid and the key matches the operator-supplied public key.
    Trusted,
    /// Signature valid against the embedded key only: proves integrity, not origin.
    SelfSigned,
}

pub fn verify(attestation: &Attestation, trusted: Option<&str>) -> Result<Trust, AuditError> {
    if attestation.format != FORMAT {
        return Err(AuditError::Format);
    }
    let block = attestation.signature.as_ref().ok_or(AuditError::Unsigned)?;
    if block.algorithm != "ed25519" {
        return Err(AuditError::Format);
    }
    let mut public = [0u8; 32];
    hex::decode_to_slice(&block.public_key, &mut public).map_err(|_| AuditError::Format)?;
    let mut signature = [0u8; 64];
    hex::decode_to_slice(&block.value, &mut signature).map_err(|_| AuditError::Format)?;
    let key = VerifyingKey::from_bytes(&public).map_err(|_| AuditError::Format)?;
    key.verify_strict(
        &message(&attestation.payload),
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| AuditError::BadSignature)?;
    // Signature first, then trust: a tampered report fails as BadSignature
    // regardless of the key it claims.
    match trusted {
        None => Ok(Trust::SelfSigned),
        Some(expected) if expected.trim().eq_ignore_ascii_case(&block.public_key) => {
            Ok(Trust::Trusted)
        }
        Some(_) => Err(AuditError::UntrustedKey),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_keys_recursively() {
        let value = json!({"b": 1, "a": {"d": [true, null], "c": "x"}});
        assert_eq!(
            canonical_json(&value),
            r#"{"a":{"c":"x","d":[true,null]},"b":1}"#
        );
    }

    #[test]
    fn sign_verify_and_tamper() {
        let signer = AuditSigner::generate().unwrap();
        let public = signer.public_hex();
        let mut report = attest(json!({"rows": 5, "tables": 2}), Some(&signer));
        assert_eq!(verify(&report, Some(&public)).unwrap(), Trust::Trusted);
        assert_eq!(verify(&report, None).unwrap(), Trust::SelfSigned);

        let other = AuditSigner::generate().unwrap().public_hex();
        assert!(matches!(
            verify(&report, Some(&other)),
            Err(AuditError::UntrustedKey)
        ));

        report.payload["rows"] = json!(6);
        assert!(matches!(
            verify(&report, Some(&public)),
            Err(AuditError::BadSignature)
        ));
    }

    #[test]
    fn signer_round_trips_through_hex() {
        let signer = AuditSigner::generate().unwrap();
        let restored = AuditSigner::from_hex(&signer.secret_hex()).unwrap();
        assert_eq!(signer.public_hex(), restored.public_hex());
        let unsigned = attest(json!({}), None);
        assert!(matches!(verify(&unsigned, None), Err(AuditError::Unsigned)));
    }
}
