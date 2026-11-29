//! The masking report: a self-contained Turkish HTML document built from a
//! run's signed attestation, for audit files and change tickets.
//!
//! Everything in it comes from the attestation, whose signature is checked
//! before rendering; the document states the outcome of that check. It holds
//! metadata only (names, counts, rules, digests), never row values.

use crate::wording;
use cloak_crypto::audit::{self, Attestation, Trust};
use serde_json::Value;
use std::fmt::Write;

fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn text<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    let mut v = v;
    for key in path {
        v = &v[*key];
    }
    v.as_str().unwrap_or("")
}

fn number(v: &Value, key: &str) -> String {
    match v[key]
        .as_u64()
        .or_else(|| v[key].as_i64().map(|n| n.max(0) as u64))
    {
        Some(n) => group(n),
        None => "–".into(),
    }
}

/// `1234567` → `1.234.567`.
fn group(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(c);
    }
    out
}

fn rule_label(rule: &str) -> &str {
    match rule.split([' ', ':']).next().unwrap_or(rule) {
        "keep" => "aynen aktar",
        "set_null" => "NULL yap",
        "default" => "kolon varsayılanı",
        "redact" => "karart",
        "constant" => "sabit değer",
        "token" => "anahtarlı özet",
        "noise" => "sayısal gürültü",
        "round" => "yuvarla",
        "date_shift" => "tarih kaydır",
        "scramble" => "kod karıştır",
        "digits" => "rakam permütasyonu",
        "fake" => "sahte değer",
        "categorical" => "listeden seç",
        other => other,
    }
}

const STYLE: &str = "
body { font: 14px/1.5 'Segoe UI', system-ui, sans-serif; color: #1d2b3a; margin: 0; background: #f7f8f5; }
main { max-width: 980px; margin: 0 auto; padding: 32px 28px 48px; }
h1 { font-size: 24px; margin: 0 0 4px; }
h2 { font-size: 16px; margin: 28px 0 8px; padding-bottom: 4px; border-bottom: 2px solid #1d2b3a; }
p { margin: 6px 0; max-width: 78ch; }
.lead { color: #4b5a68; }
dl { display: grid; grid-template-columns: 200px 1fr; gap: 4px 16px; margin: 8px 0; }
dt { color: #4b5a68; }
dd { margin: 0; }
table { border-collapse: collapse; width: 100%; margin: 6px 0; font-size: 13px; }
th, td { text-align: left; padding: 5px 8px; border-bottom: 1px solid #cdd5cf; vertical-align: top; }
th { font-weight: 600; color: #4b5a68; }
td.n { text-align: right; font-variant-numeric: tabular-nums; }
code, .mono { font-family: Consolas, 'Cascadia Mono', ui-monospace, monospace; font-size: 12.5px; word-break: break-all; }
.verdict { padding: 10px 14px; border-left: 4px solid; margin: 12px 0; background: #fff; }
.good { border-color: #2f6f4f; } .bad { border-color: #b42318; } .warn { border-color: #a45d00; }
.finding { padding: 6px 0 6px 12px; border-left: 3px solid #a45d00; margin: 6px 0; }
.finding.high { border-color: #b42318; }
footer { margin-top: 36px; color: #7b8792; font-size: 12px; }
@media print { body { background: #fff; } main { padding: 0; } h2 { break-after: avoid; } tr { break-inside: avoid; } }
";

const SELF_SIGNED: &str = "İmza geçerli, ancak bu sunucunun anahtarıyla atılmamış.";

/// Renders the report for a committed run. `trusted` is the server's own
/// public key, so a report re-rendered from a tampered database says so.
pub fn render(attestation: &Value, trusted: &str) -> Result<String, String> {
    let parsed: Attestation = serde_json::from_value(attestation.clone())
        .map_err(|e| format!("not an attestation: {e}"))?;
    let verdict = match audit::verify(&parsed, Some(trusted)) {
        Ok(Trust::Trusted) => (
            "good",
            "İmza geçerli ve bu sunucunun anahtarıyla atılmış. Rapordaki bilgiler çalıştırma sırasında kaydedildiği hâliyle duruyor.".to_owned(),
        ),
        Ok(Trust::SelfSigned) => ("warn", SELF_SIGNED.to_owned()),
        Err(audit::AuditError::UntrustedKey) if audit::verify(&parsed, None).is_ok() => {
            ("warn", SELF_SIGNED.to_owned())
        }
        Err(e) => ("bad", format!("İmza doğrulanamadı: {e}. Bu rapora güvenmeyin.")),
    };
    let p = &parsed.payload;
    let mut h = String::new();
    let w = &mut h;
    let job = text(p, &["job", "name"]);
    let run = text(p, &["run", "id"]);
    let _ = write!(
        w,
        "<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>Maskeleme raporu: {} ({})</title><style>{STYLE}</style></head><body><main>",
        esc(job),
        esc(run)
    );
    let _ = write!(
        w,
        "<h1>Maskeleme raporu</h1><p class=\"lead\">{} işinin {} kimlikli çalıştırması. Bu belge kaynak veritabanından test ortamına aktarılan kopyanın hangi kurallarla üretildiğini kayıt altına alır; hiçbir satır değeri içermez.</p>",
        esc(job),
        esc(run)
    );
    let _ = write!(
        w,
        "<div class=\"verdict {}\">{}</div>",
        verdict.0,
        esc(&verdict.1)
    );

    let key_mode = match text(p, &["run", "key_mode"]) {
        "ephemeral" => {
            "geçici: anahtar yalnızca bu çalıştırmada bellekte vardı. Eşleme tablosu tutulmadı; maskelenmiş değerlerden gerçek değerlere dönüş yolu yok ve aynı çıktı yeniden üretilemez."
        }
        "supplied" => {
            "operatör anahtarı: aynı anahtarla yapılan çalıştırmalar aynı çıktıyı üretir. Anahtarı elinde tutan, maskelenmiş değerleri yeniden hesaplayabilir."
        }
        other => other,
    };
    let totals = &p["totals"];
    let _ = write!(
        w,
        "<h2>Özet</h2><dl>\
         <dt>Kaynak</dt><dd>{} <span class=\"mono\">({})</span></dd>\
         <dt>Hedef</dt><dd>{} <span class=\"mono\">({})</span></dd>\
         <dt>Şema</dt><dd class=\"mono\">{}</dd>\
         <dt>Başladı</dt><dd>{}</dd><dt>Bitti</dt><dd>{}</dd>\
         <dt>Yazılan</dt><dd>{} tabloda {} satır, tek transaction'da (COMMIT)</dd>\
         <dt>Anahtar</dt><dd>{}</dd>\
         <dt>Araç</dt><dd>CloakDB {}</dd></dl>",
        esc(text(p, &["source", "name"])),
        esc(text(p, &["source", "endpoint"])),
        esc(text(p, &["destination", "name"])),
        esc(text(p, &["destination", "endpoint"])),
        esc(text(p, &["job", "schema"])),
        esc(text(p, &["run", "started_at"])),
        esc(text(p, &["run", "finished_at"])),
        number(totals, "tables"),
        number(totals, "rows"),
        esc(key_mode),
        esc(text(p, &["tool", "version"])),
    );

    let _ = write!(
        w,
        "<h2>Tablolar</h2><table><thead><tr><th>Tablo</th><th>Satır</th><th>Alt küme koşulu</th></tr></thead><tbody>"
    );
    for t in p["tables"].as_array().into_iter().flatten() {
        let filter = t["filter"].as_str().map_or_else(
            || "tüm satırlar".to_owned(),
            |f| format!("<code>{}</code>", esc(f)),
        );
        let _ = write!(
            w,
            "<tr><td class=\"mono\">{}</td><td class=\"n\">{}</td><td>{filter}</td></tr>",
            esc(text(t, &["table"])),
            number(t, "rows"),
        );
    }
    let _ = write!(w, "</tbody></table>");

    let _ = write!(
        w,
        "<h2>Kolonlar ve dönüşümler</h2><p>Her kolon için uygulanan kural. Aynı alan adını paylaşan kolonlar aynı girdiyi aynı çıktıya çevirir; yabancı anahtarlar bu yüzden eşleşir.</p>\
         <table><thead><tr><th>Kolon</th><th>Kural</th><th>Dönüştürülen</th><th>NULL</th><th>Geçersiz</th></tr></thead><tbody>"
    );
    for c in p["columns"].as_array().into_iter().flatten() {
        let rule = text(c, &["rule"]);
        let action = rule.split([' ', ':']).next().unwrap_or(rule);
        let detail = match rule.strip_prefix(action) {
            Some(rest) if !rest.is_empty() => {
                format!(
                    " <span class=\"mono\">{}</span>",
                    esc(rest.trim_start_matches(':').trim())
                )
            }
            _ => String::new(),
        };
        let _ = write!(
            w,
            "<tr><td class=\"mono\">{}.{}</td><td>{}{detail}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
            esc(text(c, &["table"])),
            esc(text(c, &["column"])),
            esc(rule_label(rule)),
            number(c, "transformed"),
            number(c, "nulls"),
            number(c, "invalid"),
        );
    }
    let _ = write!(w, "</tbody></table>");

    let risk = &p["risk"];
    let findings: Vec<&Value> = risk["findings"].as_array().into_iter().flatten().collect();
    let _ = write!(
        w,
        "<h2>Yeniden tanımlama riski</h2><p>Maskelenmiş çıktı üzerinde ölçüldü: aynen aktarılan ve neredeyse her satırda farklı olan kolonlar (bağlama anahtarı) ve yarı-tanımlayıcıları aynı olan grubu k = {} satırın altında kalan kayıtlar (k-anonimlik).</p>",
        number(risk, "k")
    );
    if findings.is_empty() {
        let _ = write!(w, "<div class=\"verdict good\">Bulgu yok.</div>");
    }
    for f in findings {
        let severity = text(f, &["severity"]);
        let _ = write!(
            w,
            "<div class=\"finding {}\"><strong>{}</strong>: {}</div>",
            esc(severity),
            match severity {
                "high" => "yüksek",
                "medium" => "orta",
                _ => "bilgi",
            },
            esc(&wording::risk(f))
        );
    }

    let changes: Vec<&Value> = p["schema_changes"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let _ = write!(w, "<h2>Şema değişiklikleri</h2>");
    if changes.is_empty() {
        let _ = write!(
            w,
            "<p>Önceki başarılı çalıştırmaya göre kaynak şemada değişiklik yok (ya da bu ilk çalıştırma).</p>"
        );
    } else {
        let _ = write!(w, "<ul>");
        for c in changes {
            if let Ok(change) = serde_json::from_value::<cloak_policy::Change>(c.clone()) {
                let _ = write!(w, "<li>{}</li>", esc(&wording::change(&change)));
            }
        }
        let _ = write!(w, "</ul>");
    }

    let signature = parsed.signature.as_ref();
    let _ = write!(
        w,
        "<h2>Bütünlük</h2><dl>\
         <dt>Politika (SHA-256)</dt><dd class=\"mono\">{}</dd>\
         <dt>Kaynak katalog (SHA-256)</dt><dd class=\"mono\">{}</dd>\
         <dt>Çıktı (BLAKE3)</dt><dd class=\"mono\">{}</dd>\
         <dt>İmza anahtarı (Ed25519)</dt><dd class=\"mono\">{}</dd>\
         <dt>İmza</dt><dd class=\"mono\">{}</dd></dl>\
         <p>Bağımsız doğrulama için çalıştırma sayfasından imzalı sonucu (JSON) indirin ve şunu çalıştırın:</p>\
         <p><code>cloak verify --report sonuc.json --pubkey {}</code></p>",
        esc(text(p, &["policy", "sha256"])),
        esc(text(p, &["catalog", "sha256"])),
        esc(text(p, &["output", "blake3"])),
        esc(signature.map_or("imzasız", |s| s.public_key.as_str())),
        esc(signature.map_or("", |s| s.value.as_str())),
        esc(trusted),
    );
    let _ = write!(
        w,
        "<footer>CloakDB tarafından üretildi. Bu rapor bir hukuki değerlendirme değildir; KVKK ve GDPR kapsamındaki yükümlülükler için veri sorumlusunun değerlendirmesi gerekir.</footer></main></body></html>"
    );
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_crypto::audit::AuditSigner;
    use serde_json::json;

    #[test]
    fn renders_escaped_and_verified() {
        let signer = AuditSigner::generate().unwrap();
        let payload = json!({
            "tool": { "version": "0.4.0" },
            "job": { "name": "<script>x</script>", "schema": "public" },
            "run": { "id": "r1", "started_at": "a", "finished_at": "b", "key_mode": "ephemeral" },
            "source": { "name": "prod", "endpoint": "db:5432/erp as ro, tls verify-full" },
            "destination": { "name": "staging", "endpoint": "st:5432/erp as rw, tls prefer" },
            "totals": { "tables": 1, "rows": 1234567 },
            "tables": [{ "table": "public.orders", "rows": 1234567, "filter": "total > 0 & x < 1" }],
            "columns": [{ "table": "public.orders", "column": "total", "rule": "noise ±10%", "transformed": 10, "nulls": 0, "invalid": 0 }],
            "risk": { "k": 5, "findings": [] },
            "schema_changes": [{ "kind": "column_added", "table": "public.orders", "column": "note", "after": "text" }],
            "policy": { "sha256": "p" }, "catalog": { "sha256": "c" }, "output": { "blake3": "o" },
        });
        let attestation = serde_json::to_value(audit::attest(payload, Some(&signer))).unwrap();
        let html = render(&attestation, &signer.public_hex()).unwrap();
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("1.234.567"));
        assert!(html.contains("total &gt; 0 &amp; x &lt; 1"));
        assert!(html.contains("verdict good"));
        assert!(html.contains("public.orders.note: yeni kolon (text)"));

        let other = AuditSigner::generate().unwrap();
        assert!(
            render(&attestation, &other.public_hex())
                .unwrap()
                .contains("verdict warn")
        );

        let mut tampered = attestation.clone();
        tampered["payload"]["totals"]["rows"] = json!(1);
        assert!(
            render(&tampered, &signer.public_hex())
                .unwrap()
                .contains("verdict bad")
        );
    }
}
