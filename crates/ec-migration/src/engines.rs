//! Engine list planning from the Tauri `engines.json` file.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::Value;

use crate::keys::find_credential_path;
use crate::preferences::{validate_path, EngineEntry};
use crate::report::{ImportReport, SkipReason};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalEngineRecord {
    #[serde(rename = "type")]
    _kind: String,
    #[serde(rename = "id", default)]
    id: Option<String>,
    name: String,
    #[serde(rename = "version", default)]
    _version: Option<String>,
    path: String,
    #[serde(rename = "image", default)]
    _image: Option<String>,
    #[serde(rename = "elo", default)]
    _elo: Option<f64>,
    #[serde(rename = "downloadSize", default)]
    _download_size: Option<f64>,
    #[serde(rename = "downloadLink", default)]
    _download_link: Option<String>,
    #[serde(rename = "loaded", default)]
    _loaded: Option<bool>,
    #[serde(rename = "go", default)]
    _go: Option<Value>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(rename = "settings", default)]
    _settings: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteEngineRecord {
    #[serde(rename = "type")]
    _kind: String,
    #[serde(rename = "id", default)]
    id: Option<String>,
    name: String,
    url: String,
    #[serde(rename = "image", default)]
    image: Option<String>,
    #[serde(rename = "loaded", default)]
    loaded: Option<bool>,
    #[serde(rename = "enabled", default)]
    enabled: Option<bool>,
    #[serde(rename = "go", default)]
    go: Option<Value>,
    #[serde(rename = "settings", default)]
    settings: Option<Value>,
}

/// Parses a Tauri `engines.json` array into GPUI engine path entries.
///
/// Local engines map to paths (with missing paths detected and reported);
/// remote `chessdb`/`lichess` engines keep their React fields so the GPUI
/// profile writer can persist them in `engines.json`.
pub fn plan_engines_value(
    value: &Value,
    base_key: &str,
    report: &mut ImportReport,
) -> Vec<EngineEntry> {
    let Some(items) = value.as_array() else {
        report.push_skipped(
            base_key,
            SkipReason::InvalidValue("engines.json must be a JSON array".into()),
        );
        return Vec::new();
    };
    let mut engines = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    for (index, item) in items.iter().enumerate() {
        let key = format!("{base_key}[{index}]");
        if let Some(path) = find_credential_path(item, "$") {
            let _ = path;
            report.push_skipped(key, SkipReason::CredentialRejected);
            continue;
        }
        let Some(object) = item.as_object() else {
            report.push_skipped(
                key,
                SkipReason::InvalidValue("engine entry must be an object".into()),
            );
            continue;
        };
        match object.get("type").and_then(Value::as_str) {
            Some("local") => {
                let record: LocalEngineRecord = match serde_json::from_value(item.clone()) {
                    Ok(record) => record,
                    Err(error) => {
                        report.push_skipped(
                            key,
                            SkipReason::InvalidValue(format!("invalid local engine: {error}")),
                        );
                        continue;
                    }
                };
                let path = match crate::preferences::path_from_str(&record.path) {
                    Ok(path) => path,
                    Err(error) => {
                        report.push_skipped(key, SkipReason::InvalidValue(error));
                        continue;
                    }
                };
                if validate_path(&path).is_err() {
                    report
                        .push_skipped(key, SkipReason::InvalidValue("invalid engine path".into()));
                    continue;
                }
                if !seen.insert(path.clone()) {
                    report.push_skipped(key, SkipReason::Duplicate);
                    continue;
                }
                let exists = path.is_file();
                engines.push(EngineEntry {
                    id: record.id.clone().unwrap_or_default(),
                    path: path.clone(),
                    name: record.name.clone(),
                    enabled: record.enabled.unwrap_or(true),
                    exists,
                    kind: "local".into(),
                    url: String::new(),
                    image: None,
                    loaded: None,
                    go: None,
                    settings: None,
                });
                if exists {
                    report.push_imported(
                        key,
                        format!(
                            "preferences.engines += {} ({})",
                            path.display(),
                            record.name
                        ),
                    );
                } else {
                    report.push_skipped(key, SkipReason::MissingPath(path));
                }
            }
            Some(kind @ ("chessdb" | "lichess")) => {
                match serde_json::from_value::<RemoteEngineRecord>(item.clone()) {
                    Ok(record) => {
                        if record.name.trim().is_empty() || record.url.trim().is_empty() {
                            report.push_skipped(
                                key,
                                SkipReason::InvalidValue(
                                    "remote engine name and url must not be empty".into(),
                                ),
                            );
                        } else {
                            let kind = kind.to_string();
                            engines.push(EngineEntry {
                                id: record.id.clone().unwrap_or_default(),
                                path: PathBuf::new(),
                                name: record.name.clone(),
                                enabled: record.enabled.unwrap_or(true),
                                exists: true,
                                kind: kind.clone(),
                                url: record.url.clone(),
                                image: record.image,
                                loaded: record.loaded,
                                go: record.go,
                                settings: record.settings,
                            });
                            report.push_imported(
                                key,
                                format!(
                                    "engines.json += {} {} ({})",
                                    kind, record.name, record.url
                                ),
                            );
                        }
                    }
                    Err(error) => report.push_skipped(
                        key,
                        SkipReason::InvalidValue(format!("invalid remote engine: {error}")),
                    ),
                }
            }
            Some(other) => report.push_skipped(
                key,
                SkipReason::InvalidValue(format!("unknown engine type `{other}`")),
            ),
            None => report.push_skipped(
                key,
                SkipReason::InvalidValue("engine entry is missing `type`".into()),
            ),
        }
    }
    engines
}

pub fn plan_engines_json(raw: &str, base_key: &str, report: &mut ImportReport) -> Vec<EngineEntry> {
    match serde_json::from_str::<Value>(raw) {
        Ok(value) => plan_engines_value(&value, base_key, report),
        Err(error) => {
            report.push_skipped(
                base_key,
                SkipReason::InvalidValue(format!("invalid engines JSON: {error}")),
            );
            Vec::new()
        }
    }
}
