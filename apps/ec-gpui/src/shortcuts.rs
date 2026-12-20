//! Configurable keyboard shortcuts for the GPUI workspace.
//!
//! User overrides live in `Preferences::shortcuts` as a map from a stable
//! action id to a single GPUI keystroke. Bindings are parsed defensively so
//! that a malformed or conflicting preferences file falls back to a default
//! instead of panicking inside GPUI. Changes are persisted immediately and
//! take effect after restarting the preview.

use crate::Workspace;
use crate::theme;
use std::collections::BTreeMap;
use std::rc::Rc;

use gpui::{
    App, Context, EntityId, Global, KeyBinding, KeyBindingContextPredicate, Keystroke,
    KeystrokeEvent, Modifiers, OperatingSystem, Subscription, WeakEntity, div, prelude::*, px,
};

use crate::preferences::Preferences;

const KEY_CONTEXT: &str = "Board";

/// A user-customizable shortcut action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActionSpec {
    id: &'static str,
    label: &'static str,
    defaults: &'static [&'static str],
}

/// The actions exposed in Settings. Ids are persisted in `preferences.json`
/// and must remain stable; unknown ids from newer or hand-edited files are
/// ignored during binding.
const ACTIONS: &[ActionSpec] = &[
    ActionSpec {
        id: "back",
        label: "Previous move",
        defaults: &["left"],
    },
    ActionSpec {
        id: "forward",
        label: "Next move",
        defaults: &["right"],
    },
    ActionSpec {
        id: "go-start",
        label: "Go to start",
        defaults: &["home"],
    },
    ActionSpec {
        id: "go-end",
        label: "Go to end",
        defaults: &["end"],
    },
    ActionSpec {
        id: "cycle-focus",
        label: "Cycle focus",
        defaults: &["tab", "shift-tab"],
    },
    ActionSpec {
        id: "board-setup",
        label: "Board setup",
        defaults: &[shortcut!("shift-b")],
    },
    ActionSpec {
        id: "report",
        label: "Game report",
        defaults: &[shortcut!("shift-r")],
    },
    ActionSpec {
        id: "compare",
        label: "Split / compare",
        defaults: &[shortcut!("shift-l")],
    },
    ActionSpec {
        id: "escape",
        label: "Back / cancel",
        defaults: &["escape"],
    },
    ActionSpec {
        id: "open",
        label: "Open file",
        defaults: &[shortcut!("o")],
    },
    ActionSpec {
        id: "new",
        label: "New game",
        defaults: &[shortcut!("n")],
    },
    ActionSpec {
        id: "save",
        label: "Save As",
        defaults: &[shortcut!("s"), shortcut!("shift-s")],
    },
    ActionSpec {
        id: "close",
        label: "Close tab",
        defaults: &[shortcut!("w")],
    },
    ActionSpec {
        id: "quit",
        label: "Quit",
        defaults: &[shortcut!("q")],
    },
    ActionSpec {
        id: "undo",
        label: "Undo",
        defaults: &[shortcut!("z")],
    },
    ActionSpec {
        id: "redo",
        label: "Redo",
        defaults: &[shortcut!("shift-z")],
    },
    ActionSpec {
        id: "next-tab",
        label: "Next tab",
        defaults: &["ctrl-tab"],
    },
    ActionSpec {
        id: "previous-tab",
        label: "Previous tab",
        defaults: &["ctrl-shift-tab"],
    },
    ActionSpec {
        id: "settings",
        label: "Settings",
        defaults: &[shortcut!(",")],
    },
    ActionSpec {
        id: "setup",
        label: "New from clipboard FEN",
        defaults: &[shortcut!("shift-v")],
    },
    ActionSpec {
        id: "copy-fen",
        label: "Copy FEN",
        defaults: &[shortcut!("shift-c")],
    },
    ActionSpec {
        id: "promote",
        label: "Promote variation",
        defaults: &[shortcut!("shift-p")],
    },
    ActionSpec {
        id: "delete-move",
        label: "Delete move",
        defaults: &[shortcut!("shift-d")],
    },
    ActionSpec {
        id: "export-image",
        label: "Export SVG",
        defaults: &[shortcut!("shift-i")],
    },
    ActionSpec {
        id: "flip",
        label: "Flip board",
        defaults: &[shortcut!("f")],
    },
];

/// A resolved action after validating overrides and removing conflicts.
#[derive(Clone, Debug)]
struct ResolvedAction {
    spec: ActionSpec,
    bindings: Vec<String>,
    overridden: bool,
    warning: Option<String>,
}

#[derive(Clone, Debug)]
enum Notice {
    Info(String),
    Error(String),
}

/// Per-application shortcut settings UI state.
#[derive(Default)]
struct ShortcutUi {
    recording: Option<String>,
    notice: Option<Notice>,
    hook_owner: Option<EntityId>,
    hook: Option<Subscription>,
}

impl Global for ShortcutUi {}

fn action_spec(id: &str) -> Option<ActionSpec> {
    ACTIONS.iter().copied().find(|spec| spec.id == id)
}

fn action_for(id: &str) -> Option<Box<dyn gpui::Action>> {
    Some(match id {
        "back" => Box::new(crate::Back),
        "forward" => Box::new(crate::Forward),
        "go-start" => Box::new(crate::GoStart),
        "go-end" => Box::new(crate::GoEnd),
        "cycle-focus" => Box::new(crate::CycleFocus),
        "board-setup" => Box::new(crate::BoardSetup),
        "report" => Box::new(crate::ShowReport),
        "compare" => Box::new(crate::Compare),
        "escape" => Box::new(crate::Escape),
        "open" => Box::new(crate::Open),
        "new" => Box::new(crate::New),
        "save" => Box::new(crate::SaveAs),
        "close" => Box::new(crate::Close),
        "quit" => Box::new(crate::Quit),
        "undo" => Box::new(crate::Undo),
        "redo" => Box::new(crate::Redo),
        "next-tab" => Box::new(crate::NextTab),
        "previous-tab" => Box::new(crate::PreviousTab),
        "settings" => Box::new(crate::Settings),
        "setup" => Box::new(crate::Setup),
        "copy-fen" => Box::new(crate::CopyFen),
        "promote" => Box::new(crate::Promote),
        "delete-move" => Box::new(crate::DeleteMove),
        "export-image" => Box::new(crate::ExportImage),
        "flip" => Box::new(crate::Flip),
        _ => return None,
    })
}

/// Registers the workspace shortcuts with GPUI.
///
/// The caller registers comment bindings separately via `comment::init`.
/// Invalid or conflicting entries in `prefs.shortcuts` are ignored safely;
/// their actions retain default bindings whenever those are available.
pub fn init(cx: &mut App, prefs: &Preferences) {
    if !cx.has_global::<ShortcutUi>() {
        cx.set_global(ShortcutUi::default());
    }
    let os = cx.platform_info().os;
    let context = KeyBindingContextPredicate::parse(KEY_CONTEXT)
        .ok()
        .map(Rc::new);
    let mut bindings = Vec::new();
    for item in resolve(prefs, os) {
        for binding in item.bindings {
            let Some(action) = action_for(item.spec.id) else {
                continue;
            };
            let Ok(binding) = KeyBinding::load(&binding, action, context.clone(), false, None, cx)
            else {
                continue;
            };
            bindings.push(binding);
        }
    }
    cx.bind_keys(bindings);
}

/// Renders the keyboard shortcut customization section for the Settings page.
pub fn panel(view: &Workspace, cx: &mut Context<Workspace>) -> gpui::Stateful<gpui::Div> {
    let os = cx.platform_info().os;
    let resolved = resolve(&view.preferences, os);
    let recording = cx.default_global::<ShortcutUi>().recording.clone();
    let notice = cx.default_global::<ShortcutUi>().notice.clone();
    let has_overrides = !view.preferences.shortcuts.is_empty();

    let mut rows = div()
        .id("shortcut-list")
        .flex()
        .flex_col()
        .gap(px(2.))
        .max_w(px(820.));
    for (index, item) in resolved.iter().enumerate() {
        let id = item.spec.id;
        let is_recording = recording.as_deref() == Some(id);
        let has_override = view.preferences.shortcuts.contains_key(id);
        let binding_text = if is_recording {
            "Press shortcut…".to_string()
        } else if item.bindings.is_empty() {
            "Unassigned".to_string()
        } else {
            item.bindings.join(" / ")
        };
        let binding_color = if is_recording {
            theme::success()
        } else if item.bindings.is_empty() {
            theme::danger()
        } else {
            theme::text()
        };

        let mut actions = div().flex().gap_1().items_center();
        if is_recording {
            actions = actions.child(
                div()
                    .id(("shortcut-cancel", index))
                    .debug_selector(move || format!("shortcut-cancel-{id}"))
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .bg(theme::danger().opacity(0.3))
                    .hover(|style| style.bg(theme::danger().opacity(0.5)))
                    .cursor_pointer()
                    .text_sm()
                    .child("Cancel")
                    .on_click(cx.listener(|_, _, _, cx| cancel_capture(cx))),
            );
        } else {
            actions = actions.child(
                div()
                    .id(("shortcut-change", index))
                    .debug_selector(move || format!("shortcut-change-{id}"))
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .bg(theme::surface())
                    .hover(|style| style.bg(theme::surface_hover()))
                    .cursor_pointer()
                    .text_sm()
                    .child("Change")
                    .on_click(cx.listener(move |_, _, _, cx| begin_capture(cx, id))),
            );
        }
        if (has_override || item.overridden) && !is_recording {
            actions = actions.child(
                div()
                    .id(("shortcut-reset", index))
                    .debug_selector(move || format!("shortcut-reset-{id}"))
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .bg(theme::surface())
                    .hover(|style| style.bg(theme::surface_hover()))
                    .cursor_pointer()
                    .text_sm()
                    .child("Reset")
                    .on_click(cx.listener(move |view, _, _, cx| reset_action(view, id, cx))),
            );
        }

        let mut row = div()
            .id(("shortcut-row", index))
            .debug_selector(move || format!("shortcut-row-{id}"))
            .flex()
            .items_center()
            .gap_3()
            .py(px(8.))
            .border_b_1()
            .border_color(theme::border())
            .child(
                div()
                    .w(px(220.))
                    .flex_none()
                    .text_sm()
                    .child(crate::i18n::text(item.spec.label)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_sm()
                    .text_color(binding_color)
                    .child(binding_text),
            )
            .child(actions);
        if let Some(warning) = &item.warning {
            row = row.child(
                div()
                    .text_xs()
                    .text_color(theme::danger())
                    .child(warning.clone()),
            );
        }
        rows = rows.child(div().flex().flex_col().child(row));
    }

    let mut header = div().flex().items_center().gap_3();
    header = header
        .child(
            div()
                .text_size(px(theme::FONT_LG))
                .font_weight(theme::WEIGHT_MEDIUM)
                .child("Keyboard shortcuts"),
        )
        .child(
            div()
                .id("shortcut-reset-all")
                .debug_selector(|| "shortcut-reset-all".into())
                .px_2()
                .py_1()
                .rounded_md()
                .bg(if has_overrides {
                    theme::surface()
                } else {
                    theme::surface().opacity(0.6)
                })
                .when(has_overrides, |button| {
                    button
                        .hover(|style| style.bg(theme::surface_hover()))
                        .cursor_pointer()
                        .on_click(cx.listener(|view, _, _, cx| reset_all(view, cx)))
                })
                .text_sm()
                .child("Reset all"),
        );

    div()
        .id("shortcuts-panel")
        .debug_selector(|| "shortcuts-panel".into())
        .flex()
        .flex_col()
        .gap_2()
        .py_3()
        .child(header)
        .child(
            div()
                .text_xs()
                .text_color(theme::dimmed())
                .child("Click Change, then press a key combination. Esc cancels capture. Shortcut changes apply after restarting."),
        )
        .when_some(notice, |panel, notice| {
            let color = match notice {
                Notice::Info(_) => theme::success(),
                Notice::Error(_) => theme::danger(),
            };
            let text = match notice {
                Notice::Info(text) | Notice::Error(text) => text,
            };
            panel.child(
                div()
                    .id("shortcut-notice")
                    .debug_selector(|| "shortcut-notice".into())
                    .text_sm()
                    .text_color(color)
                    .child(text),
            )
        })
        .child(rows)
}

/// Resolves preferences into effective bindings without ever allowing two
/// actions to claim the same keystroke.
fn resolve(prefs: &Preferences, os: OperatingSystem) -> Vec<ResolvedAction> {
    let count = ACTIONS.len();
    let mut defaults: Vec<Vec<String>> = vec![Vec::new(); count];
    for (index, spec) in ACTIONS.iter().enumerate() {
        defaults[index] = spec
            .defaults
            .iter()
            .filter_map(|binding| canonical_binding(binding, os).ok())
            .collect();
    }

    let mut accepted_overrides: Vec<Option<String>> = vec![None; count];
    let mut warnings: Vec<Option<String>> = vec![None; count];
    let mut override_owner: BTreeMap<String, (usize, &'static str)> = BTreeMap::new();
    for index in 0..count {
        let spec = ACTIONS[index];
        let Some(raw) = prefs.shortcuts.get(spec.id) else {
            continue;
        };
        match canonical_binding(raw, os) {
            Ok(normalized) => {
                if let Some(&(_, owner_label)) = override_owner.get(&normalized) {
                    warnings[index] = Some(format!(
                        "Saved shortcut `{}` conflicts with {}; using default.",
                        truncate(raw, 64),
                        owner_label
                    ));
                } else {
                    override_owner.insert(normalized.clone(), (index, spec.label));
                    accepted_overrides[index] = Some(normalized);
                }
            }
            Err(error) => {
                warnings[index] = Some(format!(
                    "Saved shortcut `{}` is invalid ({error}); using default.",
                    truncate(raw, 64)
                ));
            }
        }
    }

    let mut used = override_owner.clone();
    let mut resolved = Vec::with_capacity(count);
    for index in 0..count {
        let spec = ACTIONS[index];
        let mut binding_warning = warnings[index].clone();
        if let Some(binding) = accepted_overrides[index].clone() {
            resolved.push(ResolvedAction {
                spec,
                bindings: vec![binding],
                overridden: true,
                warning: binding_warning,
            });
            continue;
        }

        let mut kept = Vec::new();
        for binding in &defaults[index] {
            if let Some(&(owner, owner_label)) = used.get(binding) {
                if owner != index {
                    append_warning(
                        &mut binding_warning,
                        format!(
                            "Default shortcut `{binding}` conflicts with {owner_label}; skipped."
                        ),
                    );
                }
            } else {
                used.insert(binding.clone(), (index, spec.label));
                kept.push(binding.clone());
            }
        }
        resolved.push(ResolvedAction {
            spec,
            bindings: kept,
            overridden: false,
            warning: binding_warning,
        });
    }
    resolved
}

fn append_warning(slot: &mut Option<String>, warning: String) {
    match slot {
        Some(existing) => {
            existing.push(' ');
            existing.push_str(&warning);
        }
        None => *slot = Some(warning),
    }
}

fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_string();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

/// Formats a raw keystroke in a canonical, persistence-safe form.
fn canonical_binding(raw: &str, os: OperatingSystem) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 64 {
        return Err("shortcut must be 1..=64 printable characters".into());
    }
    if !raw.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err("shortcut must contain printable ASCII without spaces".into());
    }
    let stroke = Keystroke::parse_with_os(raw, os)
        .map_err(|_| "unrecognized key combination".to_string())?;
    keystroke_to_binding(&stroke)
}

fn keystroke_to_binding(stroke: &Keystroke) -> Result<String, String> {
    let key = stroke.key.to_ascii_lowercase();
    if key.is_empty() {
        return Err("press a key together with any modifiers".into());
    }
    if matches!(
        key.as_str(),
        "shift" | "control" | "alt" | "platform" | "function"
    ) {
        return Err("press a key together with any modifiers".into());
    }
    if !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err("that key cannot be saved as a shortcut".into());
    }
    let binding = format_binding_parts(&stroke.modifiers, &key);
    if binding.is_empty() || binding.len() > 64 {
        return Err("that key combination is too long".into());
    }
    Ok(binding)
}

fn format_binding_parts(modifiers: &Modifiers, key: &str) -> String {
    let mut binding = String::new();
    if modifiers.function {
        binding.push_str("fn-");
    }
    if modifiers.control {
        binding.push_str("ctrl-");
    }
    if modifiers.alt {
        binding.push_str("alt-");
    }
    if modifiers.platform {
        binding.push_str("cmd-");
    }
    if modifiers.shift {
        binding.push_str("shift-");
    }
    binding.push_str(key);
    binding
}

/// Applies a validated shortcut override, rejecting conflicts without
/// modifying `prefs`.
fn set_override(
    prefs: &mut Preferences,
    action_id: &str,
    raw: &str,
    os: OperatingSystem,
) -> Result<String, String> {
    let Some(spec) = action_spec(action_id) else {
        return Err("Unknown shortcut action.".into());
    };
    let normalized = canonical_binding(raw, os)?;

    for item in resolve(prefs, os) {
        if item.spec.id == action_id {
            continue;
        }
        if item.bindings.iter().any(|binding| binding == &normalized) {
            return Err(format!(
                "`{normalized}` is already assigned to {}. Choose another combination.",
                item.spec.label
            ));
        }
    }

    let is_default = spec
        .defaults
        .iter()
        .filter_map(|binding| canonical_binding(binding, os).ok())
        .any(|binding| binding == normalized);
    if is_default {
        prefs.shortcuts.remove(action_id);
        Ok("Default shortcut kept. Restart to apply changes.".into())
    } else {
        prefs.shortcuts.insert(action_id.to_string(), normalized);
        Ok("Shortcut saved. Restart to apply changes.".into())
    }
}

fn begin_capture(cx: &mut Context<Workspace>, action_id: &'static str) {
    if action_spec(action_id).is_none() {
        return;
    }
    let owner = cx.entity_id();
    let needs_hook = cx.default_global::<ShortcutUi>().hook_owner != Some(owner);
    if needs_hook {
        let weak = cx.weak_entity();
        let subscription = cx.intercept_keystrokes(move |event, _, cx| {
            intercept_key(&weak, event, cx);
        });
        let ui = cx.default_global::<ShortcutUi>();
        ui.hook_owner = Some(owner);
        ui.hook = Some(subscription);
    }
    let ui = cx.default_global::<ShortcutUi>();
    ui.recording = Some(action_id.to_string());
    ui.notice = None;
    cx.notify();
}

fn cancel_capture(cx: &mut Context<Workspace>) {
    let ui = cx.default_global::<ShortcutUi>();
    ui.recording = None;
    ui.notice = None;
    cx.notify();
}

fn intercept_key(weak: &WeakEntity<Workspace>, event: &KeystrokeEvent, cx: &mut App) {
    let Some(action_id) = cx
        .try_global::<ShortcutUi>()
        .and_then(|ui| ui.recording.clone())
    else {
        return;
    };
    let on_settings = weak
        .read_with(&*cx, |view, _| view.page == crate::Page::Settings)
        .unwrap_or(false);
    if !on_settings {
        let ui = cx.default_global::<ShortcutUi>();
        ui.recording = None;
        ui.notice = None;
        return;
    }
    let stroke = &event.keystroke;
    cx.stop_propagation();
    if stroke.is_modifier_key() {
        return;
    }

    if stroke.key.eq_ignore_ascii_case("escape") && !stroke.modifiers.modified() {
        let ui = cx.default_global::<ShortcutUi>();
        ui.recording = None;
        ui.notice = None;
        let _ = weak.update(cx, |_, cx| cx.notify());
        return;
    }

    match keystroke_to_binding(stroke) {
        Ok(binding) => {
            let updated = weak.update(cx, |view, cx| {
                save_capture(view, &action_id, &binding, cx);
            });
            if updated.is_err() {
                let ui = cx.default_global::<ShortcutUi>();
                ui.recording = None;
                ui.notice = None;
            }
        }
        Err(error) => {
            let ui = cx.default_global::<ShortcutUi>();
            ui.notice = Some(Notice::Error(error));
            let _ = weak.update(cx, |_, cx| cx.notify());
        }
    }
}

fn save_capture(view: &mut Workspace, action_id: &str, binding: &str, cx: &mut Context<Workspace>) {
    let os = cx.platform_info().os;
    match set_override(&mut view.preferences, action_id, binding, os) {
        Ok(message) => {
            {
                let ui = cx.default_global::<ShortcutUi>();
                ui.recording = None;
                ui.notice = Some(Notice::Info(message));
            }
            view.persist(cx);
            cx.notify();
        }
        Err(error) => {
            let ui = cx.default_global::<ShortcutUi>();
            ui.notice = Some(Notice::Error(error));
            cx.notify();
        }
    }
}

fn reset_action(view: &mut Workspace, action_id: &str, cx: &mut Context<Workspace>) {
    let changed = view.preferences.shortcuts.remove(action_id).is_some();
    let ui = cx.default_global::<ShortcutUi>();
    if ui.recording.as_deref() == Some(action_id) {
        ui.recording = None;
    }
    ui.notice = Some(Notice::Info(
        if changed {
            "Shortcut reset to default. Restart to apply changes."
        } else {
            "Shortcut is already the default."
        }
        .into(),
    ));
    if changed {
        view.persist(cx);
    }
    cx.notify();
}

fn reset_all(view: &mut Workspace, cx: &mut Context<Workspace>) {
    let changed = !view.preferences.shortcuts.is_empty();
    view.preferences.shortcuts.clear();
    let ui = cx.default_global::<ShortcutUi>();
    ui.recording = None;
    ui.notice = Some(Notice::Info(
        if changed {
            "All shortcuts reset to defaults. Restart to apply changes."
        } else {
            "Shortcuts are already at their defaults."
        }
        .into(),
    ));
    if changed {
        view.persist(cx);
    }
    cx.notify();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn canonicalizes_and_rejects_bad_bindings() {
        let linux = OperatingSystem::Linux;
        assert_eq!(canonical_binding("ctrl-o", linux).unwrap(), "ctrl-o");
        assert_eq!(
            canonical_binding("shift-ctrl-O", linux).unwrap(),
            "ctrl-shift-o"
        );
        assert_eq!(canonical_binding("super-o", linux).unwrap(), "cmd-o");
        assert_eq!(canonical_binding("win-o", linux).unwrap(), "cmd-o");
        assert_eq!(canonical_binding("cmd-o", linux).unwrap(), "cmd-o");
        assert_eq!(canonical_binding("ctrl--", linux).unwrap(), "ctrl--");

        let long = "a".repeat(65);
        for bad in [
            "",
            " ",
            "ctrl o",
            "ctrl-ß",
            "ctrl-shift",
            "ctrl-",
            "two keys",
            "ctrl-o-extra",
            long.as_str(),
        ] {
            assert!(
                canonical_binding(bad, linux).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn default_configuration_is_complete_and_conflict_free() {
        let prefs = Preferences::default();
        let resolved = resolve(&prefs, OperatingSystem::Linux);
        assert_eq!(resolved.len(), ACTIONS.len());
        assert!(resolved.iter().all(|item| !item.overridden));
        let mut seen = BTreeSet::new();
        for item in &resolved {
            assert!(
                item.warning.is_none(),
                "unexpected warning for {}: {:?}",
                item.spec.id,
                item.warning
            );
            assert!(
                !item.bindings.is_empty(),
                "default action {} should be bound",
                item.spec.id
            );
            for binding in &item.bindings {
                assert!(
                    seen.insert(binding.clone()),
                    "duplicate default binding {binding} on {}",
                    item.spec.id
                );
            }
        }
        assert!(seen.contains(shortcut!("o")));
        assert!(seen.contains(shortcut!("shift-b")));
        assert!(seen.contains("tab"));
        assert!(seen.contains("shift-tab"));
    }

    #[test]
    fn resolves_overrides_and_reports_conflicts() {
        let linux = OperatingSystem::Linux;
        let mut prefs = Preferences::default();
        prefs.shortcuts.insert("open".into(), "ctrl-alt-o".into());
        prefs.shortcuts.insert("new".into(), "ctrl-alt-o".into());
        prefs.shortcuts.insert("quit".into(), "not a key".into());
        let resolved = resolve(&prefs, linux);

        let open = resolved.iter().find(|item| item.spec.id == "open").unwrap();
        assert!(open.overridden);
        assert_eq!(open.bindings, ["ctrl-alt-o"]);
        assert!(open.warning.is_none());

        let new = resolved.iter().find(|item| item.spec.id == "new").unwrap();
        assert!(!new.overridden);
        assert_eq!(new.bindings, [shortcut!("n")]);
        assert!(
            new.warning
                .as_deref()
                .unwrap()
                .contains("conflicts with Open")
        );

        let quit = resolved.iter().find(|item| item.spec.id == "quit").unwrap();
        assert!(!quit.overridden);
        assert_eq!(quit.bindings, [shortcut!("q")]);
        assert!(quit.warning.as_deref().unwrap().contains("invalid"));

        let mut seen = BTreeSet::new();
        for item in &resolved {
            for binding in &item.bindings {
                assert!(
                    seen.insert(binding.clone()),
                    "conflicting binding {binding} survived on {}",
                    item.spec.id
                );
            }
        }
    }

    #[test]
    fn override_wins_over_conflicting_default_without_duplicates() {
        let linux = OperatingSystem::Linux;
        let open_default = shortcut!("o");
        let mut prefs = Preferences::default();
        prefs.shortcuts.insert("new".into(), open_default.into());
        let resolved = resolve(&prefs, linux);
        let new = resolved.iter().find(|item| item.spec.id == "new").unwrap();
        assert_eq!(new.bindings, [open_default]);
        let open = resolved.iter().find(|item| item.spec.id == "open").unwrap();
        assert!(open.bindings.is_empty());
        assert!(
            open.warning
                .as_deref()
                .unwrap()
                .contains("conflicts with New game")
        );
    }

    #[test]
    fn set_override_detects_conflicts_and_resets_to_default() {
        let linux = OperatingSystem::Linux;
        let mut prefs = Preferences::default();
        let message = set_override(&mut prefs, "open", "ctrl-alt-o", linux).unwrap();
        assert!(message.contains("saved"));
        assert_eq!(
            prefs.shortcuts.get("open").map(String::as_str),
            Some("ctrl-alt-o")
        );

        let error = set_override(&mut prefs, "new", "ctrl-alt-o", linux).unwrap_err();
        assert!(error.contains("Open file"));
        assert!(!prefs.shortcuts.contains_key("new"));

        let error = set_override(&mut prefs, "new", "ctrl-tab", linux).unwrap_err();
        assert!(error.contains("Next tab"));
        assert!(!prefs.shortcuts.contains_key("new"));

        // Assigning the default removes the override instead of persisting it.
        let save_default = shortcut!("shift-s");
        let message = set_override(&mut prefs, "save", save_default, linux).unwrap();
        assert!(message.starts_with("Default shortcut kept"), "{message}");
        assert!(!prefs.shortcuts.contains_key("save"));

        // The same action may change its own binding without self-conflict.
        set_override(&mut prefs, "save", "ctrl-alt-s", linux).unwrap();
        set_override(&mut prefs, "save", "ctrl-alt-shift-s", linux).unwrap();
        assert_eq!(
            prefs.shortcuts.get("save").map(String::as_str),
            Some("ctrl-alt-shift-s")
        );

        assert!(set_override(&mut prefs, "unknown", "ctrl-u", linux).is_err());
        assert!(set_override(&mut prefs, "open", "bad binding", linux).is_err());
    }

    #[test]
    fn reset_helpers_clear_overrides() {
        let linux = OperatingSystem::Linux;
        let mut prefs = Preferences::default();
        set_override(&mut prefs, "open", "ctrl-alt-o", linux).unwrap();
        set_override(&mut prefs, "new", "ctrl-alt-n", linux).unwrap();
        assert_eq!(prefs.shortcuts.len(), 2);
        prefs.shortcuts.remove("open");
        assert_eq!(prefs.shortcuts.len(), 1);
        prefs.shortcuts.clear();
        assert!(prefs.shortcuts.is_empty());
        let resolved = resolve(&prefs, linux);
        assert!(resolved.iter().all(|item| !item.overridden));
    }
}
