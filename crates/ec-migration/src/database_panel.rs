//! Lichess/Masters explorer options imported into GPUI's
//! `database-panel.json` (React `lichess-all-options` and
//! `lichess-master-options` localStorage keys).

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const LICHESS_VARIANTS: &[&str] = &[
    "standard",
    "chess960",
    "crazyhouse",
    "antichess",
    "atomic",
    "horde",
    "kingOfTheHill",
    "racingKings",
    "threeCheck",
    "fromPosition",
];
const LICHESS_SPEEDS: &[&str] = &[
    "ultraBullet",
    "bullet",
    "blitz",
    "rapid",
    "classical",
    "correspondence",
];
const LICHESS_RATINGS: &[u32] = &[0, 1000, 1200, 1400, 1600, 1800, 2000, 2200, 2500];

/// React `LichessGamesOptions` (see `src/utils/lichess/explorer.ts`) validated
/// and normalized to the GPUI `database-panel.json` shape.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LichessPanelOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speeds: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratings: Option<Vec<u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moves: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_games: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_games: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub player: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

/// React `MasterGamesOptions` (`lichess-master-options`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MastersPanelOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moves: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_games: Option<i64>,
}

/// Database-panel explorer options carried in the import plan.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DatabasePanelPatch {
    pub lichess: Option<LichessPanelOptions>,
    pub masters: Option<MastersPanelOptions>,
}

impl DatabasePanelPatch {
    pub fn is_empty(&self) -> bool {
        self.lichess.is_none() && self.masters.is_none()
    }
}

fn parse_json_object(raw: &str) -> Result<serde_json::Map<String, Value>, String> {
    let value: Value =
        serde_json::from_str(raw).map_err(|error| format!("invalid JSON: {error}"))?;
    match value {
        Value::Object(object) => Ok(object),
        _ => Err("explorer options must be a JSON object".into()),
    }
}

fn parse_date(text: &str) -> Result<NaiveDate, String> {
    let trimmed = text.trim();
    if let Ok(date_time) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Ok(date_time.date_naive());
    }
    for format in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%Y-%m",
    ] {
        if let Ok(date_time) = chrono::NaiveDateTime::parse_from_str(trimmed, format) {
            return Ok(date_time.date());
        }
        if let Ok(date) = NaiveDate::parse_from_str(trimmed, format) {
            return Ok(date);
        }
    }
    if trimmed.len() == 4 && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        if let Ok(year) = trimmed.parse::<i32>() {
            if let Some(date) = NaiveDate::from_ymd_opt(year, 1, 1) {
                return Ok(date);
            }
        }
    }
    Err(format!("invalid date `{text}`"))
}

fn parse_date_value(value: &Value) -> Result<NaiveDate, String> {
    match value {
        Value::String(text) => parse_date(text),
        Value::Number(number) => {
            if let Some(year) = number.as_i64().filter(|year| (1000..=9999).contains(year)) {
                return NaiveDate::from_ymd_opt(year as i32, 1, 1)
                    .ok_or_else(|| format!("invalid date year `{year}`"));
            }
            let millis = number
                .as_i64()
                .ok_or_else(|| "date timestamp must be an integer".to_string())?;
            chrono::DateTime::from_timestamp_millis(millis)
                .map(|date_time| date_time.date_naive())
                .ok_or_else(|| format!("invalid date timestamp `{millis}`"))
        }
        _ => Err("date must be a string or timestamp".into()),
    }
}

fn optional_date(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<NaiveDate>, String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => parse_date_value(value).map(Some),
    }
}

fn parse_non_negative_i64(value: &Value, key: &str) -> Result<i64, String> {
    let number = value
        .as_i64()
        .or_else(|| {
            value
                .as_f64()
                .filter(|value| value.is_finite() && value.fract() == 0.0)
                .and_then(|value| {
                    (value >= 0.0 && value <= i64::MAX as f64).then_some(value as i64)
                })
        })
        .ok_or_else(|| format!("{key} must be an integer"))?;
    if number < 0 {
        return Err(format!("{key} must be non-negative"));
    }
    Ok(number)
}

fn optional_count(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<i64>, String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => parse_non_negative_i64(value, key).map(Some),
    }
}

fn optional_string(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<String>, String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("{key} must be a string")),
    }
}

impl LichessPanelOptions {
    /// Parses React's JSON-encoded `lichess-all-options` value. Mirrors
    /// `lichessGamesOptionsSchema`: unknown fields are ignored, `color` is
    /// required, and each known field is validated independently.
    pub fn from_react_json(raw: &str) -> Result<Self, String> {
        let object = parse_json_object(raw)?;
        let color = match object.get("color") {
            Some(Value::String(color)) if color == "white" || color == "black" => {
                Some(color.clone())
            }
            Some(Value::String(color)) => return Err(format!("unknown player color `{color}`")),
            Some(_) => return Err("color must be a string".into()),
            None => return Err("lichess options are missing `color`".into()),
        };
        let variant = match optional_string(&object, "variant")? {
            Some(value) if LICHESS_VARIANTS.contains(&value.as_str()) => Some(value),
            Some(value) => return Err(format!("unknown lichess variant `{value}`")),
            None => None,
        };
        let speeds = match object.get("speeds") {
            None | Some(Value::Null) => None,
            Some(Value::Array(items)) => {
                let mut speeds = Vec::with_capacity(items.len());
                for item in items {
                    let Some(speed) = item.as_str() else {
                        return Err("lichess speeds must be strings".into());
                    };
                    if !LICHESS_SPEEDS.contains(&speed) {
                        return Err(format!("unknown lichess speed `{speed}`"));
                    }
                    speeds.push(speed.to_string());
                }
                Some(speeds)
            }
            Some(_) => return Err("lichess speeds must be an array".into()),
        };
        let ratings = match object.get("ratings") {
            None | Some(Value::Null) => None,
            Some(Value::Array(items)) => {
                let mut ratings = Vec::with_capacity(items.len());
                for item in items {
                    let Some(rating) = item
                        .as_u64()
                        .and_then(|value| u32::try_from(value).ok())
                        .filter(|value| LICHESS_RATINGS.contains(value))
                    else {
                        return Err("lichess ratings must use the supported rating buckets".into());
                    };
                    ratings.push(rating);
                }
                Some(ratings)
            }
            Some(_) => return Err("lichess ratings must be an array".into()),
        };
        Ok(Self {
            variant,
            speeds,
            ratings,
            since: optional_date(&object, "since")?,
            until: optional_date(&object, "until")?,
            moves: optional_count(&object, "moves")?,
            top_games: optional_count(&object, "topGames")?,
            recent_games: optional_count(&object, "recentGames")?,
            player: optional_string(&object, "player")?,
            color,
        })
    }
}

impl MastersPanelOptions {
    /// Parses React's JSON-encoded `lichess-master-options` value
    /// (`masterOptionsSchema`).
    pub fn from_react_json(raw: &str) -> Result<Self, String> {
        let object = parse_json_object(raw)?;
        Ok(Self {
            since: optional_date(&object, "since")?,
            until: optional_date(&object, "until")?,
            moves: optional_count(&object, "moves")?,
            top_games: optional_count(&object, "topGames")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lichess_options_parse_iso_dates_and_validate_schema() {
        let options = LichessPanelOptions::from_react_json(
            r#"{"ratings":[1600,1800],"speeds":["blitz"],"since":"2020-01-01T00:00:00.000Z","until":"2024-06-01","color":"white","extra":1}"#,
        )
        .unwrap();
        assert_eq!(options.ratings, Some(vec![1600, 1800]));
        assert_eq!(options.speeds, Some(vec!["blitz".to_string()]));
        assert_eq!(options.since, NaiveDate::from_ymd_opt(2020, 1, 1));
        assert_eq!(options.until, NaiveDate::from_ymd_opt(2024, 6, 1));
        assert_eq!(options.color.as_deref(), Some("white"));
        assert!(LichessPanelOptions::from_react_json(r#"{"color":"green"}"#).is_err());
        assert!(
            LichessPanelOptions::from_react_json(r#"{"ratings":[1500],"color":"white"}"#).is_err()
        );
        assert!(LichessPanelOptions::from_react_json(r#"{"color":"white","moves":-1}"#).is_err());
    }

    #[test]
    fn master_options_parse_year_dates_and_counts() {
        let options =
            MastersPanelOptions::from_react_json(r#"{"since":2020,"topGames":5}"#).unwrap();
        assert_eq!(options.since, NaiveDate::from_ymd_opt(2020, 1, 1));
        assert_eq!(options.top_games, Some(5));
        assert!(MastersPanelOptions::from_react_json(r#"{"moves":-1}"#).is_err());
        assert!(MastersPanelOptions::from_react_json(r#"[]"#).is_err());
    }
}
