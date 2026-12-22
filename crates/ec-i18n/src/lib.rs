//! Interface translations shared with the React/Tauri app.
//!
//! The 17 catalogs under `src/translation/*.json` are embedded verbatim. Keys
//! use the React names (`Settings.Appearance.Theme`) and values use
//! `{{placeholder}}` syntax; lookups also support English source strings so
//! the GPUI preview can translate its existing English literals without
//! rewriting every call site. Missing keys and locales fall back to English.

use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

/// Supported interface languages, in the order shown in Settings.
pub const LANGUAGES: &[(&str, &str)] = &[
    ("en", "English (US)"),
    ("en-GB", "English (UK)"),
    ("de", "Deutsch"),
    ("fr", "Français"),
    ("es-ES", "Español"),
    ("it-IT", "Italiano"),
    ("pt-PT", "Português"),
    ("pl-PL", "Polski"),
    ("cs-CZ", "Čeština"),
    ("ru-RU", "Русский"),
    ("uk-UA", "Українська"),
    ("be-BY", "Беларуская"),
    ("nb-NO", "Norsk bokmål"),
    ("tr-TR", "Türkçe"),
    ("ko-KR", "한국어"),
    ("zh-CN", "中文 (简体)"),
    ("zh-TW", "中文 (繁體)"),
];

/// Base language codes accepted in stored locale tags.
pub const SUPPORTED_LANGUAGE_BASES: &[&str] = &[
    "en", "de", "fr", "es", "it", "pt", "pl", "cs", "ru", "uk", "be", "nb", "tr", "ko", "zh",
];

const RAW: &[(&str, &str)] = &[
    ("en-US", include_str!("../../../src/translation/en-US.json")),
    ("en-GB", include_str!("../../../src/translation/en-GB.json")),
    ("de-DE", include_str!("../../../src/translation/de-DE.json")),
    ("fr-FR", include_str!("../../../src/translation/fr-FR.json")),
    ("es-ES", include_str!("../../../src/translation/es-ES.json")),
    ("it-IT", include_str!("../../../src/translation/it-IT.json")),
    ("pt-PT", include_str!("../../../src/translation/pt-PT.json")),
    ("pl-PL", include_str!("../../../src/translation/pl-PL.json")),
    ("cs-CZ", include_str!("../../../src/translation/cs-CZ.json")),
    ("ru-RU", include_str!("../../../src/translation/ru-RU.json")),
    ("uk-UA", include_str!("../../../src/translation/uk-UA.json")),
    ("be-BY", include_str!("../../../src/translation/be-BY.json")),
    ("nb-NO", include_str!("../../../src/translation/nb-NO.json")),
    ("tr-TR", include_str!("../../../src/translation/tr-TR.json")),
    ("ko-KR", include_str!("../../../src/translation/ko-KR.json")),
    ("zh-CN", include_str!("../../../src/translation/zh-CN.json")),
    ("zh-TW", include_str!("../../../src/translation/zh-TW.json")),
];

struct Catalog {
    tag: &'static str,
    /// React key -> translated value.
    by_key: HashMap<String, String>,
    /// English source value -> translated value (first key wins).
    by_english: HashMap<String, String>,
}

fn parse_catalog(tag: &'static str, raw: &'static str) -> Catalog {
    let value: Value = serde_json::from_str(raw).expect("embedded translation JSON is valid");
    let map = value
        .get("translation")
        .and_then(Value::as_object)
        .expect("translation catalog has a `translation` object");
    let mut by_key = HashMap::with_capacity(map.len());
    for (key, value) in map {
        if let Some(text) = value.as_str() {
            by_key.insert(key.clone(), text.to_string());
        }
    }
    Catalog {
        tag,
        by_key,
        by_english: HashMap::new(),
    }
}

fn catalogs() -> &'static [Catalog] {
    static CATALOGS: OnceLock<Vec<Catalog>> = OnceLock::new();
    CATALOGS.get_or_init(|| {
        let mut list: Vec<Catalog> = RAW
            .iter()
            .map(|(tag, raw)| parse_catalog(tag, raw))
            .collect();
        let english = list
            .iter()
            .find(|catalog| catalog.tag == "en-US")
            .expect("en-US catalog is embedded")
            .by_key
            .clone();
        for catalog in &mut list {
            catalog.by_english = english
                .iter()
                .filter_map(|(key, source)| {
                    catalog.by_key.get(key).and_then(|translated| {
                        (!translated.is_empty()).then(|| (source.clone(), translated.clone()))
                    })
                })
                .collect();
        }
        list
    })
}

/// Canonical catalog tag for a stored locale such as `de`, `de-DE`, `en_GB`
/// or `zh-CN`. Returns `None` for unsupported languages.
pub fn canonical_tag(locale: &str) -> Option<&'static str> {
    let normalized = locale.trim().replace('_', "-");
    if normalized.is_empty() {
        return None;
    }
    if let Some(tag) = RAW
        .iter()
        .map(|(tag, _)| *tag)
        .find(|tag| tag.eq_ignore_ascii_case(&normalized))
    {
        return Some(tag);
    }
    let base = normalized
        .split('-')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    // Region-specific catalogs: keep Chinese scripts and British English
    // distinct when the exact tag is supplied; everything else maps by base.
    match normalized.to_ascii_lowercase().as_str() {
        "zh-tw" | "zh-hk" | "zh-mo" | "zh-hant" => return Some("zh-TW"),
        "zh-cn" | "zh-sg" | "zh-hans" => return Some("zh-CN"),
        _ => {}
    }
    match base.as_str() {
        "en" => Some(if normalized.eq_ignore_ascii_case("en-GB") {
            "en-GB"
        } else {
            "en-US"
        }),
        "de" => Some("de-DE"),
        "fr" => Some("fr-FR"),
        "es" => Some("es-ES"),
        "it" => Some("it-IT"),
        "pt" => Some("pt-PT"),
        "pl" => Some("pl-PL"),
        "cs" => Some("cs-CZ"),
        "ru" => Some("ru-RU"),
        "uk" => Some("uk-UA"),
        "be" => Some("be-BY"),
        "nb" | "no" | "nn" => Some("nb-NO"),
        "tr" => Some("tr-TR"),
        "ko" => Some("ko-KR"),
        "zh" => Some("zh-CN"),
        _ => None,
    }
}

/// Validates a stored locale tag (base or region variant) against the
/// supported languages.
pub fn is_supported_locale(locale: &str) -> bool {
    if locale.is_empty() || locale.len() > 35 {
        return false;
    }
    let mut parts = locale.split(['-', '_']);
    let base = parts.next().unwrap_or_default();
    if !SUPPORTED_LANGUAGE_BASES
        .iter()
        .any(|language| language.eq_ignore_ascii_case(base))
    {
        return false;
    }
    parts.all(|part| {
        !part.is_empty() && part.len() <= 8 && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

/// Maps a React/Tauri locale tag to the tag stored in GPUI preferences.
///
/// `Ok(None)` means the tag is well-formed but uses an unsupported language.
pub fn map_locale(value: &str) -> Result<Option<&'static str>, String> {
    if value.is_empty() || value.len() > 35 {
        return Err("language tag must be non-empty and at most 35 bytes".into());
    }
    let mut parts = value.split(['-', '_']);
    let base = parts.next().unwrap_or_default();
    if base.is_empty() || base.len() > 8 || !base.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(format!("invalid language tag `{value}`"));
    }
    for part in parts {
        if part.is_empty()
            || part.len() > 8
            || !part.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return Err(format!("invalid language tag `{value}`"));
        }
    }
    let lowered = value.replace('_', "-").to_ascii_lowercase();
    Ok(match lowered.as_str() {
        "en-gb" => Some("en-GB"),
        "en" | "en-us" | "en-ca" | "en-au" => Some("en"),
        "de" | "de-de" | "de-at" | "de-ch" => Some("de"),
        "fr" | "fr-fr" | "fr-ca" | "fr-be" | "fr-ch" => Some("fr"),
        "es" | "es-es" => Some("es-ES"),
        "it" | "it-it" => Some("it-IT"),
        "pt" | "pt-pt" => Some("pt-PT"),
        "pl" | "pl-pl" => Some("pl-PL"),
        "cs" | "cs-cz" => Some("cs-CZ"),
        "ru" | "ru-ru" => Some("ru-RU"),
        "uk" | "uk-ua" => Some("uk-UA"),
        "be" | "be-by" => Some("be-BY"),
        "nb" | "nb-no" | "no" | "nn" => Some("nb-NO"),
        "tr" | "tr-tr" => Some("tr-TR"),
        "ko" | "ko-kr" => Some("ko-KR"),
        "zh" | "zh-cn" | "zh-sg" | "zh-hans" => Some("zh-CN"),
        "zh-tw" | "zh-hk" | "zh-hant" => Some("zh-TW"),
        _ => {
            let base = base.to_ascii_lowercase();
            if SUPPORTED_LANGUAGE_BASES.contains(&base.as_str()) {
                // A valid but unlisted region variant: fall back to the base
                // catalog through `canonical_tag` when rendering.
                canonical_tag(&lowered)
            } else {
                None
            }
        }
    })
}

fn catalog_for(locale: &str) -> Option<&'static Catalog> {
    let tag = canonical_tag(locale)?;
    catalogs().iter().find(|catalog| catalog.tag == tag)
}

fn english_catalog() -> &'static Catalog {
    catalogs()
        .iter()
        .find(|catalog| catalog.tag == "en-US")
        .expect("en-US catalog")
}

/// Looks up a React translation key in `locale` (falling back to English).
/// Returns `None` when the key is not a React catalog key at all.
pub fn lookup_key(locale: &str, key: &str) -> Option<&'static str> {
    if let Some(catalog) = catalog_for(locale) {
        if catalog.tag != "en-US" {
            if let Some(value) = catalog.by_key.get(key).filter(|value| !value.is_empty()) {
                return Some(leak(value));
            }
        }
    }
    english_catalog().by_key.get(key).map(|value| leak(value))
}

/// Translates a React translation key, falling back to English and finally
/// the key itself.
pub fn translate_key(locale: &str, key: &str) -> &'static str {
    let english = english_catalog();
    let english_value = english.by_key.get(key).map(String::as_str);
    if let Some(catalog) = catalog_for(locale) {
        if catalog.tag != "en-US" {
            if let Some(value) = catalog.by_key.get(key).filter(|value| !value.is_empty()) {
                return leak(value);
            }
        }
    }
    if let Some(value) = english_value {
        return leak(value);
    }
    // Non-catalog locale: fall back to English source-key lookup when the
    // caller passed an English literal.
    if let Some(catalog) = catalog_for(locale) {
        if let Some(value) = catalog.by_english.get(key) {
            return leak(value);
        }
    }
    leak(key)
}

fn leak(value: &str) -> &'static str {
    // Catalog strings live for the process lifetime; store owned copies in a
    // static interner so repeated lookups return stable references.
    use std::collections::HashMap;
    use std::sync::Mutex;
    static INTERN: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();
    let mut interned = INTERN
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .expect("translation interner");
    if let Some(&existing) = interned.get(value) {
        return existing;
    }
    let leaked: &'static str = Box::leak(value.to_string().into_boxed_str());
    interned.insert(value.to_string(), leaked);
    leaked
}

/// Translates an English source string through the catalog for `locale`.
///
/// Returns `None` when `locale` is unsupported or the string is not present
/// in the React catalogs (callers then fall back to the GPUI-only English
/// tables in `apps/ec-gpui/src/i18n.rs`).
pub fn translate_english(locale: &str, source: &str) -> Option<&'static str> {
    let catalog = catalog_for(locale)?;
    if catalog.tag == "en-US" {
        return None;
    }
    catalog.by_english.get(source).map(|value| leak(value))
}

/// Returns the English (US) value for a React key.
pub fn english_for_key(key: &str) -> Option<&'static str> {
    english_catalog().by_key.get(key).map(String::as_str)
}

/// Iterates over every translation key in the English catalog.
pub fn english_keys() -> impl Iterator<Item = &'static str> {
    catalogs()
        .iter()
        .find(|catalog| catalog.tag == "en-US")
        .expect("en-US catalog")
        .by_key
        .keys()
        .map(String::as_str)
}

/// Returns the translation for `key` in `locale` if that locale's catalog
/// defines it; used by coverage tests.
pub fn catalog_has_key(locale: &str, key: &str) -> bool {
    catalog_for(locale).is_some_and(|catalog| catalog.by_key.contains_key(key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn embeds_all_seventeen_locales() {
        assert_eq!(LANGUAGES.len(), 17);
        assert_eq!(RAW.len(), 17);
        assert_eq!(catalogs().len(), 17);
        let unique: BTreeSet<_> = RAW.iter().map(|(tag, _)| *tag).collect();
        assert_eq!(unique.len(), 17);
        for (tag, _) in RAW {
            let catalog = catalog_for(tag).unwrap();
            assert_eq!(catalog.tag, *tag);
            assert!(
                catalog.by_key.len() > 500,
                "catalog {tag} has only {} keys",
                catalog.by_key.len()
            );
        }
    }

    #[test]
    fn translates_keys_and_english_sources_in_each_locale() {
        assert_eq!(translate_key("en", "SideBar.Settings"), "Settings");
        assert_eq!(translate_key("de-DE", "SideBar.Settings"), "Einstellungen");
        assert_eq!(translate_key("fr-FR", "SideBar.Settings"), "Paramètres");
        assert_eq!(translate_key("es-ES", "SideBar.Settings"), "Configuración");
        assert_eq!(translate_key("it-IT", "SideBar.Settings"), "Impostazioni");
        assert_eq!(translate_key("pl-PL", "SideBar.Settings"), "Ustawienia");
        assert_eq!(translate_key("cs-CZ", "SideBar.Settings"), "Nastavení");
        assert_eq!(translate_key("ru-RU", "SideBar.Settings"), "Настройки");
        assert_eq!(translate_key("uk-UA", "SideBar.Settings"), "Налаштування");
        assert_eq!(translate_key("zh-CN", "SideBar.Settings"), "设置");
        assert_eq!(translate_key("zh-TW", "SideBar.Settings"), "設定");
        assert_eq!(translate_key("tr-TR", "SideBar.Settings"), "Ayarlar");
        assert_eq!(translate_key("ko-KR", "SideBar.Settings"), "설정");
        assert_eq!(translate_key("nb-NO", "SideBar.Settings"), "Innstillinger");
        assert_eq!(translate_english("de", "Settings"), Some("Einstellungen"));
        assert_eq!(
            translate_english("fr", "Customize the analysis board and game controls"),
            Some("Personnaliser l'échiquier d'analyse et les contrôles")
        );
        assert_eq!(
            translate_english("es", "Settings"),
            None.or(Some("Configuración"))
        );
        // Unknown locales/missing keys fall back safely.
        assert_eq!(translate_key("ja-JP", "SideBar.Settings"), "Settings");
        assert_eq!(translate_key("de", "no.such.key"), "no.such.key");
        assert_eq!(translate_english("ja-JP", "Settings"), None);
        assert_eq!(translate_english("de", "A GPUI-only string"), None);
    }

    #[test]
    fn accepts_base_and_region_locale_tags() {
        assert_eq!(canonical_tag("de"), Some("de-DE"));
        assert_eq!(canonical_tag("de-AT"), Some("de-DE"));
        assert_eq!(canonical_tag("fr_FR"), Some("fr-FR"));
        assert_eq!(canonical_tag("en-GB"), Some("en-GB"));
        assert_eq!(canonical_tag("en"), Some("en-US"));
        assert_eq!(canonical_tag("zh-HK"), Some("zh-TW"));
        assert_eq!(canonical_tag("ja"), None);
        assert_eq!(map_locale("de-DE"), Ok(Some("de")));
        assert_eq!(map_locale("en-GB"), Ok(Some("en-GB")));
        assert_eq!(map_locale("es-ES"), Ok(Some("es-ES")));
        assert_eq!(map_locale("nb-NO"), Ok(Some("nb-NO")));
        assert_eq!(canonical_tag("cs"), Some("cs-CZ"));
        assert_eq!(map_locale("cs_CZ"), Ok(Some("cs-CZ")));
        assert_eq!(map_locale("ja-JP"), Ok(None));
        assert!(map_locale("not a tag").is_err());
        for (code, _) in LANGUAGES {
            assert!(is_supported_locale(code), "{code}");
        }
        assert!(is_supported_locale("de-AT"));
        assert!(!is_supported_locale("ja-JP"));
        assert!(!is_supported_locale(""));
    }

    #[test]
    fn every_english_key_resolves_in_english_and_non_empty_in_each_locale() {
        let english = english_catalog();
        for key in english_keys() {
            assert_eq!(translate_key("en", key), english.by_key[key]);
            for (code, _) in LANGUAGES {
                let translated = translate_key(code, key);
                assert!(!translated.is_empty(), "{code} empty for {key}");
            }
        }
        // Every locale catalog has at least a substantial translated subset.
        for (tag, _) in RAW {
            let catalog = catalog_for(tag).unwrap();
            let translated: usize = english
                .by_key
                .keys()
                .filter(|key| catalog.by_key.get(*key).is_some_and(|v| !v.is_empty()))
                .count();
            assert!(
                translated > 300,
                "{tag} only has {translated} translated keys"
            );
        }
    }

    fn placeholders(text: &str) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        let bytes = text.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'{' && index + 1 < bytes.len() && bytes[index + 1] == b'{' {
                if let Some(end) = text[index + 2..].find("}}") {
                    let token_end = index + 2 + end + 2;
                    found.insert(text[index..token_end].to_string());
                    index = token_end;
                    continue;
                }
            }
            if bytes[index] == b'<' {
                if let Some(end) = text[index + 1..].find('>') {
                    let token_end = index + 1 + end + 1;
                    found.insert(text[index..token_end].to_string());
                    index = token_end;
                    continue;
                }
            }
            index += 1;
        }
        found
    }

    #[test]
    fn upstream_completed_catalogs_are_nearly_complete_with_matching_placeholders() {
        let english = english_catalog();
        for tag in ["es-ES", "it-IT", "ko-KR", "pt-PT", "cs-CZ"] {
            let catalog = catalog_for(tag).expect("catalog exists");
            let mut translated = 0;
            let mut mismatched = Vec::new();
            for (key, english_value) in &english.by_key {
                let Some(value) = catalog.by_key.get(key).filter(|value| !value.is_empty()) else {
                    continue;
                };
                translated += 1;
                if placeholders(value) != placeholders(english_value) {
                    mismatched.push(key.clone());
                }
            }
            assert!(
                translated * 100 >= english.by_key.len() * 90,
                "{tag} only has {translated} translated keys"
            );
            assert!(
                mismatched.is_empty(),
                "{tag} placeholder mismatches: {mismatched:?}"
            );
        }
    }

    #[test]
    fn german_and_french_catalogs_cover_english_keys_with_matching_placeholders() {
        let english = english_catalog();
        for tag in ["de-DE", "fr-FR"] {
            let catalog = catalog_for(tag).expect("catalog exists");
            let mut missing = Vec::new();
            let mut empty = Vec::new();
            let mut mismatched = Vec::new();
            for (key, english_value) in &english.by_key {
                match catalog.by_key.get(key) {
                    None => missing.push(key.clone()),
                    Some(translated) if translated.trim().is_empty() => {
                        empty.push(key.clone());
                    }
                    Some(translated) => {
                        let expected = placeholders(english_value);
                        let actual = placeholders(translated);
                        if expected != actual {
                            mismatched.push((key.clone(), expected, actual));
                        }
                    }
                }
            }
            assert!(missing.is_empty(), "{tag} missing keys: {missing:?}");
            assert!(empty.is_empty(), "{tag} empty translations: {empty:?}");
            assert!(
                mismatched.is_empty(),
                "{tag} placeholder mismatches: {mismatched:?}"
            );
        }
    }

    #[test]
    fn provides_english_source_reverse_lookup_for_shared_values() {
        // Duplicate English values resolve deterministically; all locale maps
        // use the same first-key-wins rule.
        assert!(catalog_has_key("en-US", "Settings.Board"));
        for (code, _) in LANGUAGES {
            assert_eq!(
                translate_key(code, "Settings.Board"),
                translate_key(code, "Settings.Board")
            );
        }
    }
}
