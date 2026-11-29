//! The transformer catalogue shown in the UI (Turkish first, English second).

use serde_json::{Value, json};

pub fn catalog() -> Value {
    let mut list = builtin();
    if let Value::Array(items) = &mut list {
        for (name, sha256) in cloak_core::plugin::registered() {
            items.push(json!({
                "id": format!("plugin:{name}"), "family": "plugin", "tr": format!("Eklenti: {name}"), "en": format!("Plugin: {name}"),
                "desc": format!("Sunucuya kurulu WebAssembly eklentisi. İçe aktarımı olmayan, anahtarlı ve deterministik bir dönüşüm; politika modülü SHA-256 ile sabitler: {sha256}."),
                "sha256": sha256,
                "params": [ { "name": "domain", "type": "domain", "required": true } ]
            }));
        }
    }
    list
}

fn builtin() -> Value {
    json!([
        { "id": "keep", "family": "keep", "tr": "Aynen aktar", "en": "Passthrough",
          "desc": "Değeri değiştirmeden aktarır. Kimlik ve anahtar kolonlarda risk raporu bağlantı anahtarı uyarısı verebilir.", "params": [] },
        { "id": "set_null", "family": "erase", "tr": "NULL yap", "en": "Null",
          "desc": "Değeri NULL ile değiştirir. Kolonun NULL kabul etmesi gerekir.", "params": [] },
        { "id": "default", "family": "erase", "tr": "Kolon varsayılanı", "en": "Use column default",
          "desc": "Kolonu yüklemeye dahil etmez; hedefteki DEFAULT değeri geçerli olur. Üretilen kolonlar için zorunludur.", "params": [] },
        { "id": "redact", "family": "erase", "tr": "Karart", "en": "Redact",
          "desc": "Boş olmayan değerleri [redacted] ile değiştirir.", "params": [] },
        { "id": "constant", "family": "erase", "tr": "Sabit değer", "en": "Constant",
          "desc": "Boş olmayan değerleri verilen sabitle değiştirir.", "params": [ { "name": "value", "type": "text", "required": true } ] },
        { "id": "token", "family": "token", "tr": "Anahtarlı özet", "en": "Hash",
          "desc": "64 karakterlik anahtarlı BLAKE3 özeti. Aynı değer aynı alan adında hep aynı özete döner.", "params": [ { "name": "domain", "type": "domain", "required": true } ] },
        { "id": "scramble", "family": "fpe", "tr": "Kod karıştır", "en": "Character scramble",
          "desc": "Harfleri harflerle, rakamları rakamlarla değiştirir; uzunluk, büyük/küçük harf ve noktalama kalır. Birebirdir: benzersiz kodlar benzersiz kalır.",
          "params": [ { "name": "domain", "type": "domain", "required": true }, { "name": "only", "type": "enum", "values": ["digits", "letters"] } ] },
        { "id": "digits", "family": "fpe", "tr": "Rakam permütasyonu (FF1)", "en": "Format-preserving digits",
          "desc": "Rakamları NIST FF1 ile permüte eder; istenirse yalnızca son N rakam. En az 6 rakam gerekir.",
          "params": [ { "name": "domain", "type": "domain", "required": true }, { "name": "tail_digits", "type": "int", "min": 6 }, { "name": "on_invalid", "type": "on_invalid" } ] },
        { "id": "noise", "family": "numeric", "tr": "Sayısal gürültü", "en": "Numeric noise",
          "desc": "Sayıyı anahtarlı bir oranla çarpar (ör. %-10 ile %+10). Anahtar kolon verilirse aynı varlığın tüm değerleri aynı oranla değişir; oranlar ve marjlar korunur.",
          "params": [ { "name": "domain", "type": "domain", "required": true }, { "name": "min_pct", "type": "int", "required": true }, { "name": "max_pct", "type": "int", "required": true }, { "name": "decimals", "type": "int" }, { "name": "key", "type": "column" }, { "name": "on_invalid", "type": "on_invalid" } ] },
        { "id": "round", "family": "numeric", "tr": "Yuvarla", "en": "Round to step",
          "desc": "Sayıyı en yakın adıma yuvarlar (ör. 1000, 0.5). Genelleştirme ile yeniden tanımlama riskini azaltır.",
          "params": [ { "name": "step", "type": "decimal", "required": true }, { "name": "on_invalid", "type": "on_invalid" } ] },
        { "id": "date_shift", "family": "numeric", "tr": "Tarih kaydır", "en": "Date shift",
          "desc": "Tarihi ±N gün kaydırır; saat ve saat dilimi korunur. Anahtar kolon verilirse aynı kaydın tüm tarihleri aynı kaydırmayı alır, süreler korunur.",
          "params": [ { "name": "domain", "type": "domain", "required": true }, { "name": "max_days", "type": "int", "required": true, "min": 1 }, { "name": "key", "type": "column" }, { "name": "on_invalid", "type": "on_invalid" } ] },
        { "id": "fake:company_name", "family": "fake", "tr": "Sahte şirket unvanı", "en": "Fake company name",
          "desc": "Gömülü sözlükten tutarlı Türk şirket unvanı üretir.", "params": [ { "name": "domain", "type": "domain", "required": true } ] },
        { "id": "fake:text", "family": "fake", "tr": "Dolgu metin", "en": "Filler text",
          "desc": "Kaynaktan uzun olmayan Türkçe dolgu metin üretir; serbest metin kolonları için.", "params": [ { "name": "domain", "type": "domain", "required": true } ] },
        { "id": "categorical", "family": "fake", "tr": "Listeden seç", "en": "Categorical",
          "desc": "Değeri verilen listeden anahtarlı ve tutarlı biçimde seçilen bir değerle değiştirir.",
          "params": [ { "name": "domain", "type": "domain", "required": true }, { "name": "values", "type": "list", "required": true } ] }
    ])
}
