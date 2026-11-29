//! Turkish wording for run events: schema changes and plan issues.

use cloak_policy::{Change, ChangeKind};
use serde_json::Value;

fn place(table: &str, column: Option<&str>) -> String {
    match column {
        Some(column) => format!("{table}.{column}"),
        None => table.to_owned(),
    }
}

pub fn change(c: &Change) -> String {
    let at = place(&c.table, c.column.as_deref());
    let before = c.before.as_deref().unwrap_or("?");
    let after = c.after.as_deref().unwrap_or("?");
    match c.kind {
        ChangeKind::TableAdded => format!("{at}: yeni tablo"),
        ChangeKind::TableRemoved => format!("{at}: tablo kaldırıldı"),
        ChangeKind::ColumnAdded => format!("{at}: yeni kolon ({after})"),
        ChangeKind::ColumnRemoved => format!("{at}: kolon kaldırıldı ({before})"),
        ChangeKind::TypeChanged => format!("{at}: tip değişti, {before} → {after}"),
        ChangeKind::NullabilityChanged => format!("{at}: {before} → {after}"),
        ChangeKind::GeneratedChanged => format!("{at}: üretilen kolon niteliği değişti"),
        ChangeKind::DefaultChanged => format!("{at}: DEFAULT değeri eklendi ya da kaldırıldı"),
        ChangeKind::ForeignKeyAdded => format!("{at}: yeni yabancı anahtar → {after}"),
        ChangeKind::ForeignKeyRemoved => format!("{at}: yabancı anahtar kaldırıldı ({before})"),
    }
}

pub fn issue(table: &str, column: Option<&str>, code: &str) -> String {
    let at = place(table, column);
    let text = match code {
        "uncovered_table" => "tablo politikada yok",
        "uncovered_column" => "kolon için dönüştürücü seçilmemiş",
        "stale_table" => "politikadaki tablo kaynakta yok",
        "stale_column" => "politikadaki kolon kaynakta yok",
        "foreign_key_rule_mismatch" => "yabancı anahtarın iki ucu aynı dönüştürücüyü kullanmıyor",
        "destination_table_missing" => "hedefte tablo yok",
        "destination_column_missing" => "hedefte kolon yok",
        "destination_column_generated" => "hedefte kolon üretilen (generated) kolon; yazılamaz",
        "destination_type_mismatch" => "hedefteki kolon tipi kaynaktan farklı",
        "destination_capacity_smaller" => "hedefteki kolon kaynaktakinden kısa",
        "destination_required_column_not_loaded" => {
            "hedefte NOT NULL ve DEFAULT'suz kolon yüklenmiyor"
        }
        other => other,
    };
    format!("{at}: {text}")
}

/// A risk finding, from its serialized form (run log and report).
pub fn risk(f: &Value) -> String {
    let s = |k: &str| f[k].as_str().unwrap_or("");
    let n = |k: &str| f[k].as_u64().unwrap_or(0);
    match s("code") {
        "linkage_key" => format!(
            "{}.{} aynen aktarılıyor ve değerlerinin %{} kadarı tekil: üretime erişebilen biri test ortamındaki satırları bu kolonla gerçek kayıtlara geri bağlayabilir. Kolonu maskeleyin ya da riski bilerek kabul edin.",
            s("table"),
            s("column"),
            n("distinct_pct")
        ),
        "below_k" => {
            let qi: Vec<&str> = f["quasi_identifiers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            format!(
                "{}: {} / {} satır, yarı-tanımlayıcıları ({}) aynı olan küçük gruplarda; {} satır tekil. Bu kolonlardan birini genelleştirin ya da maskeleyin.",
                s("table"),
                n("rows"),
                n("total"),
                qi.join(", "),
                n("unique")
            )
        }
        "saturated" => format!(
            "{}: tekil değer sınırına ulaşıldı; sayılar alt sınırdır.",
            s("table")
        ),
        _ => s("message").to_owned(),
    }
}
