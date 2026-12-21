//! Play-page preference value types shared by the native preferences model.
//!
//! The serde shapes match the existing `preferences.json` fields exactly, so
//! existing preview profiles continue to load unchanged after the type move.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// React `GameInputColor` (`src/state/atoms/game.ts`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum GameInputColor {
    #[default]
    White,
    Random,
    Black,
}

/// React `TimeInput` units (`src/components/common/TimeInput.tsx`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum PlayTimeUnit {
    Ms,
    S,
    M,
    H,
}

/// React `TimeControlField` (`src/domain/time/timeControl.ts`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PlayTimeControl {
    pub(crate) milliseconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) increment: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) moves: Option<u32>,
}

impl PlayTimeControl {
    pub(crate) fn default_time_control() -> Self {
        Self {
            milliseconds: 180_000,
            increment: Some(2_000),
            moves: None,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.moves == Some(0) {
            return Err("time control moves must be at least 1".into());
        }
        Ok(())
    }
}

/// React `GoMode` persisted inside engine opponent settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub(crate) enum PlayGoMode {
    Depth { c: u64 },
    Time { c: u64 },
    Nodes { c: u64 },
    Infinite,
    PlayersTime { c: serde_json::Value },
}

impl Default for PlayGoMode {
    fn default() -> Self {
        Self::Depth { c: 24 }
    }
}

impl PlayGoMode {
    pub(crate) fn validate(&self) -> Result<(), String> {
        match self {
            Self::Depth { c } | Self::Time { c } | Self::Nodes { c }
                if *c > u64::from(u32::MAX) =>
            {
                Err("engine go value is out of range".into())
            }
            Self::PlayersTime { c } if !c.is_object() => {
                Err("players time control must be an object".into())
            }
            _ => Ok(()),
        }
    }
}

/// React `LocalEngine` object stored in engine opponent settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct PlayEngine {
    #[serde(rename = "type", default = "default_engine_kind")]
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) version: String,
    pub(crate) path: String,
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, serde_json::Value>,
}

fn default_engine_kind() -> String {
    "local".into()
}

impl PlayEngine {
    pub(crate) fn from_path(path: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            kind: default_engine_kind(),
            id: String::new(),
            name: name.into(),
            version: String::new(),
            path: path.into(),
            extra: BTreeMap::new(),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.kind != "local" {
            return Err(format!("engine type `{}` is not local", self.kind));
        }
        crate::preferences::validate_path(Path::new(&self.path))?;
        if self.name.trim().is_empty() {
            return Err("engine name must not be empty".into());
        }
        if self.version.chars().any(|ch| ch.is_control())
            || self.name.chars().any(|ch| ch.is_control())
        {
            return Err("engine name/version must not contain control characters".into());
        }
        Ok(())
    }
}

/// React `OpponentSettings` (`src/state/atoms/game.ts`), persisted for
/// `game-player1-settings` and `game-player2-settings`.
// The engine variant is larger, but boxing would change the serde shape and
// every match/construction site; the existing preview JSON model is kept as-is.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub(crate) enum PlayOpponentSettings {
    #[serde(rename = "human")]
    Human {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(
            rename = "timeControl",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        time_control: Option<PlayTimeControl>,
        #[serde(rename = "timeUnit", default, skip_serializing_if = "Option::is_none")]
        time_unit: Option<PlayTimeUnit>,
        #[serde(
            rename = "incrementUnit",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        increment_unit: Option<PlayTimeUnit>,
    },
    #[serde(rename = "engine")]
    Engine {
        #[serde(
            rename = "timeControl",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        time_control: Option<PlayTimeControl>,
        #[serde(rename = "timeUnit", default, skip_serializing_if = "Option::is_none")]
        time_unit: Option<PlayTimeUnit>,
        #[serde(
            rename = "incrementUnit",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        increment_unit: Option<PlayTimeUnit>,
        #[serde(default)]
        engine: Option<PlayEngine>,
        #[serde(default)]
        go: PlayGoMode,
        #[serde(
            rename = "engineSettings",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        engine_settings: Option<Vec<serde_json::Value>>,
    },
}

impl Default for PlayOpponentSettings {
    fn default() -> Self {
        Self::default_human()
    }
}

impl PlayOpponentSettings {
    pub(crate) fn default_human() -> Self {
        Self::Human {
            name: Some("Player".into()),
            time_control: Some(PlayTimeControl::default_time_control()),
            time_unit: Some(PlayTimeUnit::M),
            increment_unit: Some(PlayTimeUnit::S),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        match self {
            Self::Human {
                name, time_control, ..
            } => {
                if let Some(name) = name
                    && (name.len() > 256 || name.chars().any(char::is_control))
                {
                    return Err("player name is invalid".into());
                }
                if let Some(time_control) = time_control {
                    time_control.validate()?;
                }
                Ok(())
            }
            Self::Engine {
                time_control,
                engine,
                go,
                engine_settings,
                ..
            } => {
                if let Some(time_control) = time_control {
                    time_control.validate()?;
                }
                if let Some(engine) = engine {
                    engine.validate()?;
                }
                go.validate()?;
                if let Some(settings) = engine_settings {
                    for option in settings {
                        let Some(object) = option.as_object() else {
                            return Err("engine settings entries must be objects".into());
                        };
                        if !object.get("name").is_some_and(|value| value.is_string()) {
                            return Err("engine settings entries need a string `name`".into());
                        }
                        match object.get("value") {
                            Some(serde_json::Value::String(_))
                            | Some(serde_json::Value::Number(_))
                            | Some(serde_json::Value::Bool(_))
                            | Some(serde_json::Value::Null)
                            | None => {}
                            Some(_) => {
                                return Err("engine setting value must be a scalar or null".into());
                            }
                        }
                    }
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_play_preference_json_roundtrips_unchanged() {
        let raw = r#"{
            "game_input_color": "black",
            "game_player1_settings": {
                "type": "human",
                "name": "Alice",
                "timeControl": {"milliseconds": 300000, "increment": 3000},
                "timeUnit": "m",
                "incrementUnit": "s"
            },
            "game_player2_settings": {
                "type": "engine",
                "timeControl": {"milliseconds": 180000, "increment": 2000},
                "timeUnit": "m",
                "incrementUnit": "s",
                "engine": {"type": "local", "id": "", "name": "Stockfish", "version": "", "path": "/opt/sf"},
                "go": {"t": "Time", "c": 500}
            }
        }"#;
        let value: serde_json::Value = serde_json::from_str(raw).unwrap();
        let color: GameInputColor =
            serde_json::from_value(value["game_input_color"].clone()).unwrap();
        assert_eq!(color, GameInputColor::Black);
        let human: PlayOpponentSettings =
            serde_json::from_value(value["game_player1_settings"].clone()).unwrap();
        assert_eq!(
            human,
            PlayOpponentSettings::Human {
                name: Some("Alice".into()),
                time_control: Some(PlayTimeControl {
                    milliseconds: 300_000,
                    increment: Some(3_000),
                    moves: None
                }),
                time_unit: Some(PlayTimeUnit::M),
                increment_unit: Some(PlayTimeUnit::S),
            }
        );
        let engine: PlayOpponentSettings =
            serde_json::from_value(value["game_player2_settings"].clone()).unwrap();
        assert_eq!(
            engine,
            PlayOpponentSettings::Engine {
                time_control: Some(PlayTimeControl {
                    milliseconds: 180_000,
                    increment: Some(2_000),
                    moves: None
                }),
                time_unit: Some(PlayTimeUnit::M),
                increment_unit: Some(PlayTimeUnit::S),
                engine: Some(PlayEngine::from_path("/opt/sf", "Stockfish")),
                go: PlayGoMode::Time { c: 500 },
                engine_settings: None,
            }
        );
        assert_eq!(
            serde_json::to_value(&human).unwrap()["timeControl"]["milliseconds"],
            300000
        );
        assert_eq!(serde_json::to_value(&engine).unwrap()["go"]["t"], "Time");
    }
}
