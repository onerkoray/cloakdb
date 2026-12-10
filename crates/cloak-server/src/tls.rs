//! TLS for PostgreSQL connections.
//!
//! Connection strings accept the libpq `sslmode` and `sslrootcert` options.
//! `tokio-postgres` understands neither `verify-ca`/`verify-full` nor
//! `sslrootcert`, so both are lifted out of the string here and turned into a
//! rustls configuration. Certificates are always verified when TLS is used:
//!
//! | sslmode       | TLS                          | verification            |
//! |---------------|------------------------------|-------------------------|
//! | `disable`     | never                        | -                       |
//! | `prefer`      | when the server offers it    | chain and host name     |
//! | `require`     | always                       | chain and host name     |
//! | `verify-ca`   | always                       | chain only              |
//! | `verify-full` | always                       | chain and host name     |
//!
//! `prefer` and `require` are stricter than libpq, which does not verify the
//! certificate in those modes. A server with a private CA needs `sslrootcert`
//! (a PEM file on the server host) or the CA pasted into the connection.

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use std::sync::Arc;
use tokio_postgres::Config;
use tokio_postgres::config::SslMode as PgSslMode;

/// What a stored connection holds: the connection string and an optional CA
/// bundle in PEM form. Both are sealed together in the vault.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Endpoint {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
}

impl Endpoint {
    pub fn new(url: String, ca_pem: Option<String>) -> Self {
        let ca_pem = ca_pem.filter(|pem| !pem.trim().is_empty());
        Endpoint { url, ca_pem }
    }

    /// Stored form. A bare connection string from before CA support is
    /// still read back by [`Endpoint::from_stored`].
    pub fn to_stored(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn from_stored(bytes: &[u8]) -> Result<Self, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| "stored connection is not UTF-8")?;
        if text.starts_with('{') {
            serde_json::from_str(text).map_err(|e| format!("stored connection is unreadable: {e}"))
        } else {
            Ok(Endpoint::new(text.to_owned(), None))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SslMode {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl SslMode {
    fn parse(value: &str) -> Result<Self, String> {
        Ok(match value {
            "disable" => SslMode::Disable,
            "allow" | "prefer" => SslMode::Prefer,
            "require" => SslMode::Require,
            "verify-ca" => SslMode::VerifyCa,
            "verify-full" => SslMode::VerifyFull,
            other => return Err(format!("unsupported sslmode `{other}`")),
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SslMode::Disable => "disable",
            SslMode::Prefer => "prefer",
            SslMode::Require => "require",
            SslMode::VerifyCa => "verify-ca",
            SslMode::VerifyFull => "verify-full",
        }
    }
}

/// Where trusted roots come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Roots {
    /// The operating system's store (also `sslrootcert=system`).
    System,
    /// A PEM file on the server host.
    File(String),
}

/// A connection string split into what tokio-postgres reads and the TLS
/// settings it does not.
#[derive(Debug)]
pub struct Parsed {
    pub config: Config,
    pub mode: SslMode,
    pub roots: Roots,
}

pub fn parse(url: &str) -> Result<Parsed, String> {
    let (rest, lifted) = lift(url.trim(), &["sslmode", "sslrootcert"])?;
    let mut config =
        Config::from_str(&rest).map_err(|e| format!("invalid connection string: {e}"))?;
    let mut mode = SslMode::Prefer;
    let mut roots = Roots::System;
    for (key, value) in lifted {
        match key.as_str() {
            "sslmode" => mode = SslMode::parse(&value)?,
            _ if value == "system" || value.is_empty() => roots = Roots::System,
            _ => roots = Roots::File(value),
        }
    }
    config.ssl_mode(match mode {
        SslMode::Disable => PgSslMode::Disable,
        SslMode::Prefer => PgSslMode::Prefer,
        _ => PgSslMode::Require,
    });
    Ok(Parsed {
        config,
        mode,
        roots,
    })
}

/// Removes `keys` from a URL query string or a key=value string, returning
/// the remaining string and the removed pairs in order.
fn lift(input: &str, keys: &[&str]) -> Result<(String, Vec<(String, String)>), String> {
    if input.starts_with("postgres://") || input.starts_with("postgresql://") {
        let Some((base, query)) = input.split_once('?') else {
            return Ok((input.to_owned(), Vec::new()));
        };
        let mut kept = Vec::new();
        let mut lifted = Vec::new();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            if keys.contains(&key) {
                lifted.push((key.to_owned(), percent_decode(value)?));
            } else {
                kept.push(pair);
            }
        }
        let rest = if kept.is_empty() {
            base.to_owned()
        } else {
            format!("{base}?{}", kept.join("&"))
        };
        return Ok((rest, lifted));
    }
    let mut rest = String::with_capacity(input.len());
    let mut lifted = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = &input[start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i == bytes.len() || bytes[i] != b'=' {
            return Err(format!("invalid connection string: `{key}` has no value"));
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'\'' {
            i += 1;
            loop {
                match bytes.get(i) {
                    None => return Err("invalid connection string: unterminated quote".into()),
                    Some(b'\'') => {
                        i += 1;
                        break;
                    }
                    Some(b'\\') if i + 1 < bytes.len() => {
                        let c = input[i + 1..].chars().next().unwrap_or('\\');
                        value.push(c);
                        i += 1 + c.len_utf8();
                    }
                    Some(_) => {
                        let c = input[i..].chars().next().unwrap_or(' ');
                        value.push(c);
                        i += c.len_utf8();
                    }
                }
            }
        } else {
            let v = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            value.push_str(&input[v..i]);
        }
        if keys.contains(&key) {
            lifted.push((key.to_owned(), value));
        } else {
            if !rest.is_empty() {
                rest.push(' ');
            }
            rest.push_str(&input[start..i]);
        }
    }
    Ok((rest, lifted))
}

pub(crate) fn percent_decode(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = value
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or("invalid percent escape in connection string")?;
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "connection string is not UTF-8".into())
}

/// The rustls configuration for a parsed connection.
pub fn client_config(parsed: &Parsed, ca_pem: Option<&str>) -> Result<ClientConfig, String> {
    let mut store = RootCertStore::empty();
    match (ca_pem, &parsed.roots) {
        (Some(pem), _) => add_pem(&mut store, pem.as_bytes(), "the pasted CA certificate")?,
        (None, Roots::File(path)) => {
            let bytes =
                std::fs::read(path).map_err(|e| format!("cannot read sslrootcert {path}: {e}"))?;
            add_pem(&mut store, &bytes, path)?;
        }
        (None, Roots::System) => {
            let found = rustls_native_certs::load_native_certs();
            store.add_parsable_certificates(found.certs);
            if store.is_empty() && parsed.mode != SslMode::Prefer {
                return Err("the system certificate store is empty; set sslrootcert or paste the CA certificate".into());
            }
        }
    }
    // ring keeps the build free of a C toolchain beyond SQLite's; rustls
    // deprecates it only because it lacks post-quantum key exchange.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider.clone())
        .build()
        .map_err(|e| format!("cannot build certificate verifier: {e}"))?;
    let verifier: Arc<dyn ServerCertVerifier> = if parsed.mode == SslMode::VerifyCa {
        Arc::new(ChainOnly(webpki))
    } else {
        webpki
    };
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("cannot configure TLS: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// Checks that `pem` holds at least one usable certificate.
pub fn check_pem(pem: &str) -> Result<(), String> {
    add_pem(
        &mut RootCertStore::empty(),
        pem.as_bytes(),
        "the pasted CA certificate",
    )
}

fn add_pem(store: &mut RootCertStore, pem: &[u8], what: &str) -> Result<(), String> {
    let mut count = 0;
    for cert in CertificateDer::pem_slice_iter(pem) {
        let cert = cert.map_err(|e| format!("{what} is not valid PEM: {e}"))?;
        store
            .add(cert)
            .map_err(|e| format!("{what} contains an unusable certificate: {e}"))?;
        count += 1;
    }
    if count == 0 {
        return Err(format!("{what} contains no certificate"));
    }
    Ok(())
}

/// `verify-ca`: the full WebPKI check, except that a host name mismatch is
/// accepted. Expiry, chain, key usage and handshake signatures are still
/// checked by the wrapped verifier.
#[derive(Debug)]
struct ChainOnly(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for ChainOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self
            .0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// A hint added to handshake failures, which otherwise read as rustls
/// internals.
pub fn explain(error: &str) -> Option<&'static str> {
    if error.contains("UnknownIssuer") {
        Some(
            "the server certificate is not signed by a trusted CA; paste the CA certificate or set sslrootcert. A self-signed server certificate (such as the snakeoil one Debian and Ubuntu packages enable) can be pasted itself; sslmode=disable connects without TLS",
        )
    } else if error.contains("NotValidForName") || error.contains("not valid for name") {
        Some(
            "the server certificate does not name this host; connect by a name in the certificate or use sslmode=verify-ca",
        )
    } else if error.contains("UnsupportedCertVersion") {
        Some(
            "the server certificate is X.509 version 1, which cannot be verified (SQL Server's self-generated certificate is one); install a version 3 certificate",
        )
    } else if error.contains("Expired") {
        Some("the server certificate has expired")
    } else if error.contains("server does not support TLS") {
        Some("the server does not offer TLS; enable ssl on the server or use sslmode=prefer")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifts_options_from_urls() {
        let p = parse("postgres://u:p@db:5432/x?sslmode=verify-full&application_name=c&sslrootcert=%2Fetc%2Fca.pem").unwrap();
        assert_eq!(p.mode, SslMode::VerifyFull);
        assert_eq!(p.roots, Roots::File("/etc/ca.pem".into()));
        assert_eq!(p.config.get_application_name(), Some("c"));
        assert_eq!(p.config.get_ssl_mode(), PgSslMode::Require);
        let p = parse("postgresql://u@db/x").unwrap();
        assert_eq!(p.mode, SslMode::Prefer);
        assert_eq!(p.roots, Roots::System);
    }

    #[test]
    fn lifts_options_from_key_value_strings() {
        let p = parse("host=db user=ro password='a b\\'c' sslmode = verify-ca sslrootcert='/opt/my ca.pem' dbname=stok").unwrap();
        assert_eq!(p.mode, SslMode::VerifyCa);
        assert_eq!(p.roots, Roots::File("/opt/my ca.pem".into()));
        assert_eq!(p.config.get_password(), Some(&b"a b'c"[..]));
        assert_eq!(p.config.get_dbname(), Some("stok"));
        assert_eq!(
            parse("host=db sslmode=disable")
                .unwrap()
                .config
                .get_ssl_mode(),
            PgSslMode::Disable
        );
        assert_eq!(
            parse("host=db sslrootcert=system sslmode=require")
                .unwrap()
                .roots,
            Roots::System
        );
    }

    #[test]
    fn rejects_unknown_modes_and_bad_strings() {
        assert!(parse("postgres://db/x?sslmode=sometimes").is_err());
        assert!(parse("host=db password='open").is_err());
        assert!(parse("host").is_err());
    }

    #[test]
    fn endpoints_round_trip_and_read_legacy_urls() {
        let e = Endpoint::new("postgres://db/x".into(), Some("  ".into()));
        assert!(e.ca_pem.is_none());
        let e = Endpoint::new("postgres://db/x".into(), Some("PEM".into()));
        let back = Endpoint::from_stored(&e.to_stored()).unwrap();
        assert_eq!(back.ca_pem.as_deref(), Some("PEM"));
        let legacy = Endpoint::from_stored(b"postgres://db/x").unwrap();
        assert_eq!(legacy.url, "postgres://db/x");
    }

    #[test]
    fn rejects_unusable_ca_input() {
        let parsed = parse("postgres://db/x?sslmode=verify-full").unwrap();
        assert!(client_config(&parsed, Some("not a certificate")).is_err());
    }
}
