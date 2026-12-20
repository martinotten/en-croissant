//! Maps Tauri keybindings (`src/state/keybinds.ts`) to GPUI action ids and
//! GPUI keystroke syntax (`apps/ec-gpui/src/shortcuts.rs`).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::keys::find_credential_path;
use crate::preferences::{validate_action, validate_binding};
use crate::report::{ImportReport, SkipReason, UnsupportedKind};

/// Disposition of a Tauri keymap action in the GPUI app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TauriAction {
    Mapped(&'static str),
    Unsupported(&'static str),
    Unknown,
}

const fn map(action: &'static str) -> TauriAction {
    TauriAction::Mapped(action)
}

const fn unsupported(reason: &'static str) -> TauriAction {
    TauriAction::Unsupported(reason)
}

/// Maps `KeyMap` action names from `src/state/keybinds.ts` onto stable GPUI
/// shortcut action ids from `apps/ec-gpui/src/shortcuts.rs`.
pub fn tauri_action(action: &str) -> TauriAction {
    match action {
        "NEW_TAB" => map("new"),
        "CLOSE_TAB" => map("close"),
        "OPEN_FILE" => map("open"),
        "SAVE_FILE" => map("save"),
        "SWAP_ORIENTATION" => map("flip"),
        "NEXT_MOVE" => map("forward"),
        "PREVIOUS_MOVE" => map("back"),
        "GO_TO_START" => map("go-start"),
        "GO_TO_END" => map("go-end"),
        "DELETE_MOVE" => map("delete-move"),
        "CYCLE_TABS" => map("next-tab"),
        "REVERSE_CYCLE_TABS" => map("previous-tab"),
        "GENERATE_REPORT" => map("report"),

        "COPY_PGN" => unsupported("GPUI has no copy-PGN action (only copy FEN)"),
        "CLEAR_SHAPES" => unsupported("GPUI has no clear-shapes shortcut action"),
        "GO_TO_BRANCH_START" => unsupported("GPUI navigates game start/end, not branch start"),
        "GO_TO_BRANCH_END" => unsupported("GPUI navigates game start/end, not branch end"),
        "NEXT_BRANCH" => unsupported("GPUI has no next-branch action"),
        "PREVIOUS_BRANCH" => unsupported("GPUI has no previous-branch action"),
        "NEXT_BRANCHING" => unsupported("GPUI has no branching-point navigation action"),
        "PREVIOUS_BRANCHING" => unsupported("GPUI has no branching-point navigation action"),
        "TOGGLE_EVAL_BAR" => unsupported("GPUI has no eval bar toggle action"),
        "PRACTICE_TAB" => unsupported("GPUI has no practice page/tab shortcut"),
        "ANALYSIS_TAB" => unsupported("GPUI has no analysis tab shortcut"),
        "DATABASE_TAB" => unsupported("GPUI has no database tab shortcut"),
        "ANNOTATE_TAB" => unsupported("GPUI has no annotate tab shortcut"),
        "INFO_TAB" => unsupported("GPUI has no info tab shortcut"),
        "ANNOTATION_BRILLIANT" => unsupported("GPUI has no annotation shortcut actions"),
        "ANNOTATION_GOOD" => unsupported("GPUI has no annotation shortcut actions"),
        "ANNOTATION_INTERESTING" => unsupported("GPUI has no annotation shortcut actions"),
        "ANNOTATION_DUBIOUS" => unsupported("GPUI has no annotation shortcut actions"),
        "ANNOTATION_MISTAKE" => unsupported("GPUI has no annotation shortcut actions"),
        "ANNOTATION_BLUNDER" => unsupported("GPUI has no annotation shortcut actions"),
        "TOGGLE_ALL_ENGINES" => unsupported("GPUI has no toggle-all-engines action"),
        "TOGGLE_BLUR" => unsupported("GPUI has no blur toggle action"),
        "PREVIOUS_GAME" => unsupported("GPUI has no previous/next game shortcut"),
        "NEXT_GAME" => unsupported("GPUI has no previous/next game shortcut"),
        "TOGGLE_SIDEBAR" => unsupported("GPUI sidebar visibility is not configurable"),
        "TOGGLE_TAB_BAR" => unsupported("GPUI tab bar visibility is not configurable"),
        _ => TauriAction::Unknown,
    }
}

/// Converts Tauri's `mod+t` / `shift+arrowup` / `ctrl+shift+tab` syntax into
/// GPUI's canonical `cmd-t` / `shift-up` / `ctrl-shift-tab` keystroke syntax.
pub fn convert_tauri_keystroke(input: &str) -> Result<String, String> {
    if input.is_empty() {
        return Err("keystroke must not be empty".into());
    }
    if input.trim() != input || input.len() > 128 {
        return Err("keystroke must be short printable ASCII without spaces".into());
    }
    let parts: Vec<&str> = input.split('+').collect();
    if parts.iter().any(|part| part.is_empty()) {
        return Err("keystroke has an empty modifier or key".into());
    }
    let (key_part, modifier_parts) = parts
        .split_last()
        .ok_or_else(|| "keystroke must not be empty".to_string())?;

    let mut ctrl = false;
    let mut alt = false;
    let mut cmd = false;
    let mut shift = false;
    let mut function = false;
    for modifier in modifier_parts {
        match modifier.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => {
                if ctrl {
                    return Err("duplicate ctrl modifier".into());
                }
                ctrl = true;
            }
            "alt" | "option" => {
                if alt {
                    return Err("duplicate alt modifier".into());
                }
                alt = true;
            }
            "shift" => {
                if shift {
                    return Err("duplicate shift modifier".into());
                }
                shift = true;
            }
            "mod" | "meta" | "cmd" | "command" | "super" | "win" => {
                if cmd {
                    return Err("duplicate platform modifier".into());
                }
                cmd = true;
            }
            "fn" | "function" => {
                if function {
                    return Err("duplicate fn modifier".into());
                }
                function = true;
            }
            other => return Err(format!("unknown modifier `{other}`")),
        }
    }

    let lower = key_part.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "ctrl"
            | "control"
            | "alt"
            | "option"
            | "shift"
            | "mod"
            | "meta"
            | "cmd"
            | "command"
            | "super"
            | "win"
            | "fn"
            | "function"
    ) {
        return Err("keystroke must end with a non-modifier key".into());
    }
    let key = match lower.as_str() {
        "arrowright" | "right" => "right",
        "arrowleft" | "left" => "left",
        "arrowup" | "up" => "up",
        "arrowdown" | "down" => "down",
        "escape" | "esc" => "escape",
        "return" | "enter" => "enter",
        "delete" | "del" => "delete",
        "space" | "spacebar" => "space",
        other => other,
    };
    if key.is_empty() || key.len() > 32 || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err("keystroke key must be printable ASCII without spaces".into());
    }

    let mut binding = String::new();
    if function {
        binding.push_str("fn-");
    }
    if ctrl {
        binding.push_str("ctrl-");
    }
    if alt {
        binding.push_str("alt-");
    }
    if cmd {
        binding.push_str("cmd-");
    }
    if shift {
        binding.push_str("shift-");
    }
    binding.push_str(key);
    validate_binding(&binding)?;
    Ok(binding)
}

/// Parses the exported `keybinds` storage JSON and returns GPUI shortcut
/// overrides. Invalid entries are skipped individually and reported; conflicts
/// are resolved first-come in sorted Tauri action order.
pub fn plan_keybinds(
    raw: &str,
    report: &mut ImportReport,
    base_key: &str,
) -> Option<BTreeMap<String, String>> {
    let value: Value = match serde_json::from_str(raw) {
        Ok(value) => value,
        Err(error) => {
            report.push_skipped(
                base_key,
                SkipReason::InvalidValue(format!("invalid keybinds JSON: {error}")),
            );
            return None;
        }
    };
    let Value::Object(map) = value else {
        report.push_skipped(
            base_key,
            SkipReason::InvalidValue("keybinds must be a JSON object".into()),
        );
        return None;
    };

    let mut shortcuts: BTreeMap<String, String> = BTreeMap::new();
    let mut binding_owner: BTreeMap<String, String> = BTreeMap::new();
    for (tauri_action_name, entry) in map {
        let entry_key = format!("{base_key}.{tauri_action_name}");
        if find_credential_path(&entry, "$").is_some() {
            report.push_skipped(entry_key, SkipReason::CredentialRejected);
            continue;
        }
        let Some(object) = entry.as_object() else {
            report.push_skipped(
                entry_key,
                SkipReason::InvalidValue("keybind entry must be an object".into()),
            );
            continue;
        };
        if object
            .keys()
            .any(|field| field != "name" && field != "keys")
        {
            // Unknown fields are rejected; credential fields were already
            // detected above and never reach this branch.
            report.push_skipped(
                entry_key,
                SkipReason::InvalidValue("keybind entry has unknown fields".into()),
            );
            continue;
        }
        let Some(keys) = object.get("keys").and_then(Value::as_str) else {
            report.push_skipped(
                entry_key,
                SkipReason::InvalidValue("keybind `keys` must be a string".into()),
            );
            continue;
        };
        if let Some(name) = object.get("name") {
            if !name.is_string() {
                report.push_skipped(
                    entry_key,
                    SkipReason::InvalidValue("keybind `name` must be a string".into()),
                );
                continue;
            }
        }

        let binding = match convert_tauri_keystroke(keys) {
            Ok(binding) => binding,
            Err(reason) => {
                report.push_skipped(entry_key, SkipReason::InvalidValue(reason));
                continue;
            }
        };
        let disposition = tauri_action(&tauri_action_name);
        let gpui_action = match disposition {
            TauriAction::Mapped(action) => action,
            TauriAction::Unsupported(reason) => {
                report.push_unsupported(entry_key, UnsupportedKind::NotYetSupported, reason);
                continue;
            }
            TauriAction::Unknown => {
                report.push_skipped(entry_key, SkipReason::UnknownAction(tauri_action_name));
                continue;
            }
        };
        if validate_action(gpui_action).is_err() {
            report.push_skipped(
                entry_key,
                SkipReason::InvalidValue("mapped GPUI action id is invalid".into()),
            );
            continue;
        }
        let normalized = binding.to_ascii_lowercase();
        if let Some(owner) = binding_owner.get(&normalized) {
            report.push_skipped(
                entry_key,
                SkipReason::Conflict {
                    binding: binding.clone(),
                    with: format!("`{owner}`"),
                },
            );
            continue;
        }
        binding_owner.insert(normalized, gpui_action.to_string());
        shortcuts.insert(gpui_action.to_string(), binding.clone());
        report.push_imported(
            entry_key,
            format!("preferences.shortcuts.{gpui_action} = {binding}"),
        );
    }
    Some(shortcuts)
}
