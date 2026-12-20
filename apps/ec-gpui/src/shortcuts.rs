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

pub(crate) const KEY_CONTEXT: &str = "Board";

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
        defaults: &["home", "shift-up"],
    },
    ActionSpec {
        id: "go-end",
        label: "Go to end",
        defaults: &["end", "shift-down"],
    },
    ActionSpec {
        id: "cycle-focus",
        label: "Cycle focus",
        defaults: &["tab", "shift-tab"],
    },
    ActionSpec {
        id: "board-setup",
        label: "Board setup",
        defaults: &[shortcut!("shift-e")],
    },
    ActionSpec {
        id: "report",
        label: "Game report",
        defaults: &["f12", shortcut!("shift-r")],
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
        label: "New tab",
        defaults: &[shortcut!("t"), shortcut!("n")],
    },
    ActionSpec {
        id: "save",
        label: "Save File",
        defaults: &[shortcut!("s")],
    },
    ActionSpec {
        id: "save-as",
        label: "Save As…",
        defaults: &[shortcut!("shift-s")],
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
        label: "Cycle tabs",
        defaults: &["ctrl-tab"],
    },
    ActionSpec {
        id: "previous-tab",
        label: "Reverse cycle tabs",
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
        id: "copy-pgn",
        label: "Copy PGN",
        defaults: &[shortcut!("k")],
    },
    ActionSpec {
        id: "clear-shapes",
        label: "Clear shapes",
        defaults: &["ctrl-l"],
    },
    ActionSpec {
        id: "promote",
        label: "Promote variation",
        defaults: &[shortcut!("shift-p")],
    },
    ActionSpec {
        id: "delete-move",
        label: "Delete move",
        defaults: &["delete", shortcut!("shift-d")],
    },
    ActionSpec {
        id: "export-image",
        label: "Export SVG",
        defaults: &[shortcut!("shift-i")],
    },
    ActionSpec {
        id: "flip",
        label: "Swap orientation",
        defaults: &["f"],
    },
    ActionSpec {
        id: "go-branch-start",
        label: "Go to start of branch",
        defaults: &["up"],
    },
    ActionSpec {
        id: "go-branch-end",
        label: "Go to end of branch",
        defaults: &["down"],
    },
    ActionSpec {
        id: "next-branch",
        label: "Next branch",
        defaults: &["c"],
    },
    ActionSpec {
        id: "previous-branch",
        label: "Previous branch",
        defaults: &["x"],
    },
    ActionSpec {
        id: "next-branching",
        label: "Next branching point",
        defaults: &["shift-right"],
    },
    ActionSpec {
        id: "previous-branching",
        label: "Previous branching point",
        defaults: &["shift-left"],
    },
    ActionSpec {
        id: "toggle-eval-bar",
        label: "Toggle Eval Bar and Arrows",
        defaults: &["z"],
    },
    ActionSpec {
        id: "toggle-all-engines",
        label: "Toggle all engines",
        defaults: &["ctrl-a"],
    },
    ActionSpec {
        id: "toggle-blur",
        label: "Toggle blur",
        defaults: &["ctrl-b"],
    },
    ActionSpec {
        id: "previous-game",
        label: "Previous game",
        defaults: &["pageup"],
    },
    ActionSpec {
        id: "next-game",
        label: "Next game",
        defaults: &["pagedown"],
    },
    ActionSpec {
        id: "toggle-sidebar",
        label: "Toggle Sidebar",
        defaults: &[shortcut!("shift-b")],
    },
    ActionSpec {
        id: "toggle-tab-bar",
        label: "Toggle Tab Bar",
        defaults: &[shortcut!("shift-t")],
    },
    ActionSpec {
        id: "practice-tab",
        label: "Go to practice tab",
        defaults: &["p"],
    },
    ActionSpec {
        id: "analysis-tab",
        label: "Go to analysis tab",
        defaults: &["a"],
    },
    ActionSpec {
        id: "database-tab",
        label: "Go to database tab",
        defaults: &["b"],
    },
    ActionSpec {
        id: "annotate-tab",
        label: "Go to annotate tab",
        defaults: &["d"],
    },
    ActionSpec {
        id: "info-tab",
        label: "Go to info tab",
        defaults: &["i"],
    },
    ActionSpec {
        id: "annotation-brilliant",
        label: "Toggle brilliant move annotation",
        defaults: &["1"],
    },
    ActionSpec {
        id: "annotation-good",
        label: "Toggle good move annotation",
        defaults: &["2"],
    },
    ActionSpec {
        id: "annotation-interesting",
        label: "Toggle interesting move annotation",
        defaults: &["3"],
    },
    ActionSpec {
        id: "annotation-dubious",
        label: "Toggle dubious move annotation",
        defaults: &["4"],
    },
    ActionSpec {
        id: "annotation-mistake",
        label: "Toggle mistake move annotation",
        defaults: &["5"],
    },
    ActionSpec {
        id: "annotation-blunder",
        label: "Toggle blunder move annotation",
        defaults: &["6"],
    },
];

/// Tauri keymap action ids that map to the same GPUI action. Migration writes
/// canonical ids, but accepting these aliases keeps hand-edited or older
/// profiles working.
pub(crate) fn tauri_alias(id: &str) -> Option<&'static str> {
    Some(match id {
        "new" => "NEW_TAB",
        "close" => "CLOSE_TAB",
        "open" => "OPEN_FILE",
        "save" => "SAVE_FILE",
        "copy-pgn" => "COPY_PGN",
        "flip" => "SWAP_ORIENTATION",
        "clear-shapes" => "CLEAR_SHAPES",
        "forward" => "NEXT_MOVE",
        "back" => "PREVIOUS_MOVE",
        "go-branch-start" => "GO_TO_BRANCH_START",
        "go-branch-end" => "GO_TO_BRANCH_END",
        "go-start" => "GO_TO_START",
        "go-end" => "GO_TO_END",
        "next-branch" => "NEXT_BRANCH",
        "previous-branch" => "PREVIOUS_BRANCH",
        "next-branching" => "NEXT_BRANCHING",
        "previous-branching" => "PREVIOUS_BRANCHING",
        "delete-move" => "DELETE_MOVE",
        "next-tab" => "CYCLE_TABS",
        "previous-tab" => "REVERSE_CYCLE_TABS",
        "toggle-eval-bar" => "TOGGLE_EVAL_BAR",
        "practice-tab" => "PRACTICE_TAB",
        "analysis-tab" => "ANALYSIS_TAB",
        "database-tab" => "DATABASE_TAB",
        "annotate-tab" => "ANNOTATE_TAB",
        "info-tab" => "INFO_TAB",
        "annotation-brilliant" => "ANNOTATION_BRILLIANT",
        "annotation-good" => "ANNOTATION_GOOD",
        "annotation-interesting" => "ANNOTATION_INTERESTING",
        "annotation-dubious" => "ANNOTATION_DUBIOUS",
        "annotation-mistake" => "ANNOTATION_MISTAKE",
        "annotation-blunder" => "ANNOTATION_BLUNDER",
        "toggle-all-engines" => "TOGGLE_ALL_ENGINES",
        "toggle-blur" => "TOGGLE_BLUR",
        "report" => "GENERATE_REPORT",
        "previous-game" => "PREVIOUS_GAME",
        "next-game" => "NEXT_GAME",
        "toggle-sidebar" => "TOGGLE_SIDEBAR",
        "toggle-tab-bar" => "TOGGLE_TAB_BAR",
        _ => return None,
    })
}

/// Formats a persisted GPUI binding (`ctrl-alt-o`, `cmd-shift-b`) in the
/// Tauri keymap syntax (`ctrl+alt+o`, `cmd+shift+b`) for migration export.
pub(crate) fn to_tauri_binding(binding: &str) -> Option<String> {
    if binding.is_empty() || binding.len() > 64 {
        return None;
    }
    let mut parts = Vec::new();
    for part in binding.split('-') {
        if part.is_empty() {
            return None;
        }
        let lower = part.to_ascii_lowercase();
        let mapped = match lower.as_str() {
            "up" => "arrowup",
            "down" => "arrowdown",
            "left" => "arrowleft",
            "right" => "arrowright",
            "secondary" => {
                if cfg!(target_os = "macos") {
                    "cmd"
                } else {
                    "ctrl"
                }
            }
            other => other,
        };
        parts.push(mapped.to_string());
    }
    Some(parts.join("+"))
}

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
        "save" => Box::new(crate::Save),
        "save-as" => Box::new(crate::SaveAs),
        "close" => Box::new(crate::Close),
        "quit" => Box::new(crate::Quit),
        "undo" => Box::new(crate::Undo),
        "redo" => Box::new(crate::Redo),
        "next-tab" => Box::new(crate::NextTab),
        "previous-tab" => Box::new(crate::PreviousTab),
        "settings" => Box::new(crate::Settings),
        "setup" => Box::new(crate::Setup),
        "copy-fen" => Box::new(crate::CopyFen),
        "copy-pgn" => Box::new(crate::CopyPgn),
        "clear-shapes" => Box::new(crate::ClearShapes),
        "promote" => Box::new(crate::Promote),
        "delete-move" => Box::new(crate::DeleteMove),
        "export-image" => Box::new(crate::ExportImage),
        "flip" => Box::new(crate::Flip),
        "go-branch-start" => Box::new(crate::GoBranchStart),
        "go-branch-end" => Box::new(crate::GoBranchEnd),
        "next-branch" => Box::new(crate::NextBranch),
        "previous-branch" => Box::new(crate::PreviousBranch),
        "next-branching" => Box::new(crate::NextBranching),
        "previous-branching" => Box::new(crate::PreviousBranching),
        "toggle-eval-bar" => Box::new(crate::ToggleEvalBar),
        "toggle-all-engines" => Box::new(crate::ToggleAllEngines),
        "toggle-blur" => Box::new(crate::ToggleBlur),
        "previous-game" => Box::new(crate::PreviousGame),
        "next-game" => Box::new(crate::NextGame),
        "toggle-sidebar" => Box::new(crate::ToggleSidebar),
        "toggle-tab-bar" => Box::new(crate::ToggleTabBar),
        "practice-tab" => Box::new(crate::PracticeTabAction),
        "analysis-tab" => Box::new(crate::AnalysisTabAction),
        "database-tab" => Box::new(crate::DatabaseTabAction),
        "annotate-tab" => Box::new(crate::AnnotateTabAction),
        "info-tab" => Box::new(crate::InfoTabAction),
        "annotation-brilliant" => Box::new(crate::AnnotationBrilliant),
        "annotation-good" => Box::new(crate::AnnotationGood),
        "annotation-interesting" => Box::new(crate::AnnotationInteresting),
        "annotation-dubious" => Box::new(crate::AnnotationDubious),
        "annotation-mistake" => Box::new(crate::AnnotationMistake),
        "annotation-blunder" => Box::new(crate::AnnotationBlunder),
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
    let text_input_context = KeyBindingContextPredicate::parse("TextInput")
        .ok()
        .map(Rc::new);
    let comment_context = KeyBindingContextPredicate::parse("Comment")
        .ok()
        .map(Rc::new);
    let mut bindings = Vec::new();
    let mut suppress = Vec::new();
    for item in resolve(prefs, os) {
        for binding in item.bindings {
            let Some(action) = action_for(item.spec.id) else {
                continue;
            };
            let Ok(key_binding) =
                KeyBinding::load(&binding, action, context.clone(), false, None, cx)
            else {
                continue;
            };
            bindings.push(key_binding);
            // Tab remains focus traversal inside text fields/comments.
            if item.spec.id != "cycle-focus" {
                suppress.push(binding);
            }
        }
    }
    // While a text field or the comment editor is focused, global single-key
    // shortcuts must not fire; typing and text-input actions take precedence.
    for binding in suppress {
        for scope in [&text_input_context, &comment_context] {
            if let Ok(no_action) = KeyBinding::load(
                &binding,
                Box::new(gpui::NoAction),
                scope.clone(),
                false,
                None,
                cx,
            ) {
                bindings.push(no_action);
            }
        }
    }
    if let Ok(f2) = KeyBinding::load(
        "f2",
        Box::new(crate::RenameTab),
        context.clone(),
        false,
        None,
        cx,
    ) {
        bindings.push(f2);
        for scope in [&text_input_context, &comment_context] {
            if let Ok(no_action) = KeyBinding::load(
                "f2",
                Box::new(gpui::NoAction),
                scope.clone(),
                false,
                None,
                cx,
            ) {
                bindings.push(no_action);
            }
        }
    }
    cx.bind_keys(bindings);
}

/// Replaces the global key bindings in the live application so shortcut
/// edits apply immediately (no restart). Keeps the text-input, comment and
/// menu scoped bindings intact by re-registering every scope.
pub fn refresh(cx: &mut App, prefs: &Preferences) {
    cx.clear_key_bindings();
    init(cx, prefs);
    crate::menus::init(cx);
    crate::comment::init(cx);
    crate::text_input::init(cx);
}

/// Returns the primary configured shortcut for an action id formatted for
/// display in the in-app menu (for example `Ctrl+Shift+B`).
pub(crate) fn display_binding(
    prefs: &Preferences,
    os: OperatingSystem,
    id: &str,
) -> Option<String> {
    let resolved = resolve(prefs, os);
    let item = resolved.iter().find(|item| item.spec.id == id)?;
    let binding = item.bindings.first()?;
    Some(format_binding(binding))
}

pub(crate) fn format_binding(binding: &str) -> String {
    let mut parts: Vec<String> = binding
        .split('-')
        .map(|part| match part.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => "Ctrl".to_string(),
            "cmd" | "meta" | "super" => "Cmd".to_string(),
            "alt" | "option" => "Alt".to_string(),
            "shift" => "Shift".to_string(),
            "enter" | "return" => "Enter".to_string(),
            "escape" | "esc" => "Esc".to_string(),
            "space" => "Space".to_string(),
            "tab" => "Tab".to_string(),
            "backspace" => "Backspace".to_string(),
            "delete" => "Del".to_string(),
            "up" => "↑".to_string(),
            "down" => "↓".to_string(),
            "left" => "←".to_string(),
            "right" => "→".to_string(),
            other if other.len() == 1 => other.to_ascii_uppercase(),
            other => other.to_string(),
        })
        .collect();
    if parts.len() == 1 {
        return parts.pop().unwrap_or_default();
    }
    // Keep the key last (bindings are written modifiers-first).
    parts.join("+")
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
        let has_override = view.preferences.shortcuts.contains_key(id)
            || tauri_alias(id).is_some_and(|alias| view.preferences.shortcuts.contains_key(alias));
        let binding_text = if is_recording {
            crate::i18n::text("Press shortcut…").to_string()
        } else if item.bindings.is_empty() {
            crate::i18n::text("Unassigned").to_string()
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
                    .child(crate::i18n::text("Cancel"))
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
                    .child(crate::i18n::text("Change"))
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
                    .child(crate::i18n::text("Reset"))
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
                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .child(crate::i18n::text("Keyboard shortcuts")),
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
                .child(crate::i18n::text("Reset all")),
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
                .child(crate::i18n::text("Click Change, then press a key combination. Esc cancels capture. Shortcut changes apply immediately.")),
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
        let Some(raw) = prefs
            .shortcuts
            .get(spec.id)
            .or_else(|| tauri_alias(spec.id).and_then(|alias| prefs.shortcuts.get(alias)))
        else {
            continue;
        };
        match canonical_binding(raw, os) {
            Ok(normalized) => {
                if let Some(&(_, owner_label)) = override_owner.get(&normalized) {
                    warnings[index] = Some(
                        crate::i18n::text("Saved shortcut `{}` conflicts with {}; using default.")
                            .replacen("{}", &truncate(raw, 64), 1)
                            .replacen("{}", crate::i18n::text(owner_label), 1),
                    );
                } else {
                    override_owner.insert(normalized.clone(), (index, spec.label));
                    accepted_overrides[index] = Some(normalized);
                }
            }
            Err(error) => {
                warnings[index] = Some(
                    crate::i18n::text("Saved shortcut `{}` is invalid ({error}); using default.")
                        .replacen("{}", &truncate(raw, 64), 1)
                        .replace("{error}", &error),
                );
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
                        crate::i18n::text(
                            "Default shortcut `{binding}` conflicts with {owner_label}; skipped.",
                        )
                        .replace("{binding}", binding)
                        .replace("{owner_label}", crate::i18n::text(owner_label)),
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
        return Err(crate::i18n::text("shortcut must be 1..=64 printable characters").to_string());
    }
    if !raw.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(
            crate::i18n::text("shortcut must contain printable ASCII without spaces").to_string(),
        );
    }
    let stroke = Keystroke::parse_with_os(raw, os)
        .map_err(|_| crate::i18n::text("unrecognized key combination").to_string())?;
    keystroke_to_binding(&stroke)
}

fn keystroke_to_binding(stroke: &Keystroke) -> Result<String, String> {
    let key = stroke.key.to_ascii_lowercase();
    if key.is_empty() {
        return Err(crate::i18n::text("press a key together with any modifiers").to_string());
    }
    if matches!(
        key.as_str(),
        "shift" | "control" | "alt" | "platform" | "function"
    ) {
        return Err("press a key together with any modifiers".into());
    }
    if !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(crate::i18n::text("that key cannot be saved as a shortcut").to_string());
    }
    let binding = format_binding_parts(&stroke.modifiers, &key);
    if binding.is_empty() || binding.len() > 64 {
        return Err(crate::i18n::text("that key combination is too long").to_string());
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
        return Err(crate::i18n::text("Unknown shortcut action.").to_string());
    };
    let normalized = canonical_binding(raw, os)?;

    for item in resolve(prefs, os) {
        if item.spec.id == action_id {
            continue;
        }
        if item.bindings.iter().any(|binding| binding == &normalized) {
            return Err(crate::i18n::text(
                "`{normalized}` is already assigned to {action}. Choose another combination.",
            )
            .replace("{normalized}", &normalized)
            .replace("{action}", crate::i18n::text(item.spec.label)));
        }
    }

    let is_default = spec
        .defaults
        .iter()
        .filter_map(|binding| canonical_binding(binding, os).ok())
        .any(|binding| binding == normalized);
    if is_default {
        prefs.shortcuts.remove(action_id);
        Ok(crate::i18n::text("Default shortcut kept.").to_string())
    } else {
        prefs.shortcuts.insert(action_id.to_string(), normalized);
        Ok(crate::i18n::text("Shortcut saved.").to_string())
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
                ui.notice = Some(Notice::Info(message.clone()));
            }
            refresh(cx, &view.preferences);
            view.persist(cx);
            view.toast_success(message, cx);
            cx.notify();
        }
        Err(error) => {
            {
                let ui = cx.default_global::<ShortcutUi>();
                ui.notice = Some(Notice::Error(error.clone()));
            }
            view.toast_error(error, cx);
            cx.notify();
        }
    }
}

fn reset_action(view: &mut Workspace, action_id: &str, cx: &mut Context<Workspace>) {
    let mut changed = view.preferences.shortcuts.remove(action_id).is_some();
    if let Some(alias) = tauri_alias(action_id) {
        changed |= view.preferences.shortcuts.remove(alias).is_some();
    }
    let ui = cx.default_global::<ShortcutUi>();
    if ui.recording.as_deref() == Some(action_id) {
        ui.recording = None;
    }
    let message = if changed {
        crate::i18n::text("Shortcut reset to default.")
    } else {
        crate::i18n::text("Shortcut is already the default.")
    };
    ui.notice = Some(Notice::Info(message.into()));
    if changed {
        refresh(cx, &view.preferences);
        view.persist(cx);
        view.toast_info(message, cx);
    }
    cx.notify();
}

fn reset_all(view: &mut Workspace, cx: &mut Context<Workspace>) {
    let changed = !view.preferences.shortcuts.is_empty();
    view.preferences.shortcuts.clear();
    let ui = cx.default_global::<ShortcutUi>();
    ui.recording = None;
    let message = if changed {
        crate::i18n::text("All shortcuts reset to defaults.")
    } else {
        crate::i18n::text("Shortcuts are already at their defaults.")
    };
    ui.notice = Some(Notice::Info(message.into()));
    if changed {
        refresh(cx, &view.preferences);
        view.persist(cx);
        view.toast_info(message, cx);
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
        assert!(seen.contains(shortcut!("shift-t")));
        assert!(seen.contains("tab"));
        assert!(seen.contains("shift-tab"));
        for expected in [
            "ctrl-tab",
            "ctrl-shift-tab",
            "f12",
            "pageup",
            "pagedown",
            "ctrl-l",
            "ctrl-a",
            "ctrl-b",
            "up",
            "down",
            "c",
            "x",
            "shift-left",
            "shift-right",
        ] {
            assert!(
                seen.contains(expected),
                "missing default binding {expected}"
            );
        }
        for digit in ["1", "2", "3", "4", "5", "6"] {
            assert!(seen.contains(digit), "missing annotation binding {digit}");
        }
    }

    #[test]
    fn imported_secondary_bindings_follow_the_platform() {
        // ec-migration writes Tauri's `mod+k` as `secondary-k`.
        let mut prefs = Preferences::default();
        prefs
            .shortcuts
            .insert("copy-pgn".into(), "secondary-k".into());
        for (os, expected) in [
            (OperatingSystem::Linux, "ctrl-k"),
            (OperatingSystem::Windows, "ctrl-k"),
            (OperatingSystem::Mac, "cmd-k"),
        ] {
            let resolved = resolve(&prefs, os);
            let copy = resolved
                .iter()
                .find(|item| item.spec.id == "copy-pgn")
                .unwrap();
            assert!(copy.warning.is_none(), "{:?}", copy.warning);
            assert_eq!(copy.bindings, [expected], "{os:?}");
        }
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
        assert_eq!(new.bindings, [shortcut!("t"), shortcut!("n")]);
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
                .contains("conflicts with New tab")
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
        assert!(error.contains("Cycle tabs"));
        assert!(!prefs.shortcuts.contains_key("new"));

        // Assigning the default removes the override instead of persisting it.
        let save_default = shortcut!("s");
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
    fn accepts_tauri_action_aliases_from_saved_profiles() {
        let linux = OperatingSystem::Linux;
        let mut prefs = Preferences::default();
        prefs
            .shortcuts
            .insert("TOGGLE_SIDEBAR".into(), "ctrl-alt-b".into());
        let resolved = resolve(&prefs, linux);
        let sidebar = resolved
            .iter()
            .find(|item| item.spec.id == "toggle-sidebar")
            .unwrap();
        assert!(sidebar.overridden);
        assert_eq!(sidebar.bindings, ["ctrl-alt-b"]);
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
    #[gpui::test]
    fn custom_preferences_override_defaults_and_text_inputs_suppress_shortcuts(
        cx: &mut gpui::TestAppContext,
    ) {
        let mut prefs = Preferences::default();
        prefs
            .shortcuts
            .insert("toggle-sidebar".into(), "ctrl-alt-b".into());
        cx.update(|cx| {
            init(cx, &prefs);
            crate::comment::init(cx);
            crate::text_input::init(cx);
        });
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("sidebar-home").is_some());
        cx.simulate_keystrokes("ctrl-alt-b");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(!view.preferences.show_sidebar));
        assert!(cx.debug_bounds("sidebar-home").is_none());
        // The old default binding is replaced by the configured one.
        cx.simulate_keystrokes("ctrl-shift-b");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(!view.preferences.show_sidebar));
        cx.simulate_keystrokes("ctrl-alt-b");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(view.preferences.show_sidebar));

        // Focus a text field: global shortcuts must not fire while typing.
        cx.simulate_keystrokes("ctrl-,");
        cx.run_until_parked();
        let search = cx.debug_bounds("settings-search").unwrap().center();
        cx.simulate_click(search, Default::default());
        cx.run_until_parked();
        cx.simulate_input("z");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(view.settings_search.read(cx).text().contains('z'));
            assert!(view.documents[view.game].read(cx).eval_open);
            assert!(!view.documents[view.game].read(cx).notation_blurred);
            assert!(view.tree(cx).nodes()[0].nags.is_empty());
        });
        cx.simulate_keystrokes("ctrl-b");
        cx.run_until_parked();
        cx.simulate_keystrokes("1");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.documents[view.game].read(cx).notation_blurred);
            assert!(view.tree(cx).nodes()[0].nags.is_empty());
        });
    }

    #[gpui::test]
    fn refresh_applies_shortcut_changes_without_restart(cx: &mut gpui::TestAppContext) {
        let mut prefs = Preferences::default();
        cx.update(|cx| init(cx, &prefs));
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        // Default toggle-sidebar is Ctrl/Cmd+Shift+B; Ctrl+Alt+B is unbound.
        cx.simulate_keystrokes("ctrl-alt-b");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(view.preferences.show_sidebar));

        prefs
            .shortcuts
            .insert("toggle-sidebar".into(), "ctrl-alt-b".into());
        let prefs_for_refresh = prefs.clone();
        workspace.update(cx, |_, cx| refresh(cx, &prefs_for_refresh));
        cx.simulate_keystrokes("ctrl-alt-b");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(!view.preferences.show_sidebar));
        // The old default no longer toggles after the refresh.
        cx.simulate_keystrokes("ctrl-shift-b");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(!view.preferences.show_sidebar));
        // Scoped text-input bindings still work after clear+reinit.
        let text_ok = workspace.update(cx, |_, cx| {
            cx.key_bindings().borrow().bindings().any(|binding| {
                binding
                    .predicate()
                    .is_some_and(|predicate| predicate.to_string() == "TextInput")
            })
        });
        assert!(text_ok);
        // Reset back to defaults also applies immediately.
        prefs.shortcuts.clear();
        let prefs_for_refresh = prefs.clone();
        workspace.update(cx, |_, cx| refresh(cx, &prefs_for_refresh));
        cx.simulate_keystrokes("ctrl-alt-b");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(!view.preferences.show_sidebar));
        cx.simulate_keystrokes("ctrl-shift-b");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(view.preferences.show_sidebar));
    }
}
