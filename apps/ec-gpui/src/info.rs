//! Editable game info panel (React `src/components/common/GameInfo.tsx` and
//! `src/components/panels/info/`), including the FIDE player lookup.

use crate::Workspace;
use crate::i18n::text as t;
use crate::text_input::TextField;
use crate::theme;
use crate::ui::{activate_with_key, card, checkbox, icon, icon_button, tooltip_owned};
use ec_accounts::{CancelToken, FidePlayer};
use ec_domain::Tree;
use gpui::{
    AnyElement, Context, Div, Entity, MouseButton, PathPromptOptions, Stateful, TextAlign,
    WeakEntity, Window, div, prelude::*, px,
};
use std::path::PathBuf;
use std::sync::Arc;

struct FieldSpec {
    key: &'static str,
    placeholder: &'static str,
    aria: &'static str,
    debug: &'static str,
    align: TextAlign,
    small: bool,
}

const FIELD_SPECS: [FieldSpec; 9] = [
    FieldSpec {
        key: "White",
        placeholder: "Unknown",
        aria: "White",
        debug: "info-white",
        align: TextAlign::Left,
        small: false,
    },
    FieldSpec {
        key: "WhiteElo",
        placeholder: "Unknown ELO",
        aria: "White Elo",
        debug: "info-white-elo",
        align: TextAlign::Left,
        small: true,
    },
    FieldSpec {
        key: "Event",
        placeholder: "Unknown Event",
        aria: "Event",
        debug: "info-event",
        align: TextAlign::Center,
        small: false,
    },
    FieldSpec {
        key: "Round",
        placeholder: "?",
        aria: "Round",
        debug: "info-round",
        align: TextAlign::Center,
        small: true,
    },
    FieldSpec {
        key: "Site",
        placeholder: "Unknown Site",
        aria: "Site",
        debug: "info-site",
        align: TextAlign::Center,
        small: true,
    },
    FieldSpec {
        key: "Date",
        placeholder: "????.??.??",
        aria: "Date",
        debug: "info-date",
        align: TextAlign::Center,
        small: true,
    },
    FieldSpec {
        key: "Black",
        placeholder: "Unknown",
        aria: "Black",
        debug: "info-black",
        align: TextAlign::Right,
        small: false,
    },
    FieldSpec {
        key: "BlackElo",
        placeholder: "Unknown ELO",
        aria: "Black Elo",
        debug: "info-black-elo",
        align: TextAlign::Right,
        small: true,
    },
    FieldSpec {
        key: "TimeControl",
        placeholder: "TimeControl",
        aria: "Time control",
        debug: "info-time-control",
        align: TextAlign::Left,
        small: true,
    },
];

pub(crate) struct InfoField {
    pub(crate) key: &'static str,
    pub(crate) field: Entity<TextField>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct FideSummary {
    pub(crate) name: String,
    pub(crate) id: Option<String>,
    pub(crate) federation: Option<String>,
    pub(crate) title: Option<String>,
    pub(crate) year: Option<u32>,
    pub(crate) photo: Option<String>,
    pub(crate) standard: Option<u32>,
    pub(crate) rapid: Option<u32>,
    pub(crate) blitz: Option<u32>,
}

impl FideSummary {
    pub(crate) fn from_player(player: &FidePlayer) -> Self {
        let string = |key: &str| {
            player
                .extra
                .get(key)
                .and_then(|value| match value {
                    serde_json::Value::String(text) => Some(text.clone()),
                    serde_json::Value::Number(number) => Some(number.to_string()),
                    _ => None,
                })
                .filter(|text| !text.trim().is_empty())
        };
        let rating = |key: &str| {
            player.extra.get(key).and_then(|value| match value {
                serde_json::Value::Number(number) => number.as_u64().map(|n| n as u32),
                serde_json::Value::String(text) => text.trim().parse::<u32>().ok(),
                _ => None,
            })
        };
        let year = player.extra.get("year").and_then(|value| match value {
            serde_json::Value::Number(number) => number.as_u64().map(|n| n as u32),
            serde_json::Value::String(text) => text.trim().parse::<u32>().ok(),
            _ => None,
        });
        let photo = player
            .extra
            .get("photo")
            .and_then(|value| value.get("small"))
            .and_then(|value| value.as_str())
            .filter(|text| !text.is_empty())
            .map(str::to_owned);
        Self {
            name: player.name.clone(),
            id: string("id"),
            federation: string("federation"),
            title: string("title"),
            year,
            photo,
            standard: rating("standard"),
            rapid: rating("rapid"),
            blitz: rating("blitz"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum FideLookup {
    Loading,
    Loaded(FideSummary),
    NotFound,
    Error(String),
}

pub(crate) struct FideDialog {
    pub(crate) color: &'static str,
    pub(crate) query: String,
    pub(crate) lookup: FideLookup,
    pub(crate) cancel: CancelToken,
}

pub(crate) struct InfoState {
    pub(crate) fields: Vec<InfoField>,
    pub(crate) fen: Entity<TextField>,
    pub(crate) result_open: bool,
    pub(crate) fide: Option<FideDialog>,
}

impl InfoState {
    pub(crate) fn new(cx: &mut Context<Workspace>, weak: WeakEntity<Workspace>) -> Self {
        let mut fields = Vec::new();
        for (index, spec) in FIELD_SPECS.iter().enumerate() {
            let enter_weak = weak.clone();
            let escape_weak = weak.clone();
            let tab_weak = weak.clone();
            let key = spec.key;
            let field = cx.new(|cx| {
                let mut field = TextField::new(cx, t(spec.placeholder))
                    .with_identity(spec.debug, t(spec.aria))
                    .without_icon()
                    .with_info_input()
                    .with_inline()
                    .with_text_align(spec.align)
                    .with_role(gpui::Role::TextInput);
                if spec.small {
                    field = field.with_font_size(theme::FONT_XS);
                }
                field
                    .with_on_enter(move |window, cx| {
                        let weak = enter_weak.clone();
                        window.defer(cx, move |window, cx| {
                            let _ = weak.update(cx, |view, cx| {
                                view.commit_info_field(key, window, cx);
                            });
                        });
                    })
                    .with_on_escape(move |window, cx| {
                        let weak = escape_weak.clone();
                        window.defer(cx, move |window, cx| {
                            let _ = weak.update(cx, |view, cx| {
                                view.revert_info_field(key, window, cx);
                            });
                        });
                    })
                    .with_on_tab(move |forward, window, cx| {
                        let weak = tab_weak.clone();
                        window.defer(cx, move |window, cx| {
                            let _ = weak.update(cx, |view, cx| {
                                view.tab_info_field(index, forward, window, cx);
                            });
                        });
                    })
            });
            fields.push(InfoField { key, field });
        }
        let fen_weak = weak.clone();
        let fen_escape_weak = weak.clone();
        let fen = cx.new(|cx| {
            TextField::new(cx, "Enter FEN")
                .with_identity("info-fen-input", "FEN search")
                .without_icon()
                .with_info_input()
                .with_inline()
                .with_font_size(theme::FONT_XS)
                .with_role(gpui::Role::TextInput)
                .with_on_enter(move |window, cx| {
                    let weak = fen_weak.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.apply_info_fen(window, cx);
                        });
                    });
                })
                .with_on_escape(move |window, cx| {
                    let weak = fen_escape_weak.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.reset_info_fen(window, cx);
                        });
                    });
                })
        });
        Self {
            fields,
            fen,
            result_open: false,
            fide: None,
        }
    }

    pub(crate) fn field(&self, key: &str) -> Option<Entity<TextField>> {
        self.fields
            .iter()
            .find(|field| field.key == key)
            .map(|field| field.field.clone())
    }

    pub(crate) fn sync(&mut self, tree: &Tree, cx: &mut Context<Workspace>) {
        for info_field in &self.fields {
            let text = display_value(tree, info_field.key);
            let current = info_field.field.read(cx).text();
            if current != text {
                info_field
                    .field
                    .update(cx, |field, cx| field.set_text(text, cx));
            }
        }
        let fen = tree.fen();
        if self.fen.read(cx).text() != fen {
            self.fen.update(cx, |field, cx| field.set_text(fen, cx));
        }
    }
}

fn detail(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().all(|ch| ch == '?' || ch == '.') {
        String::new()
    } else {
        trimmed.to_owned()
    }
}

pub(crate) fn tag_value(tree: &Tree, key: &str) -> Option<String> {
    tree.tags()
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.clone())
}

pub(crate) fn display_value(tree: &Tree, key: &str) -> String {
    let Some(value) = tag_value(tree, key) else {
        return String::new();
    };
    match key {
        "WhiteElo" | "BlackElo" => {
            let trimmed = value.trim();
            let trimmed = trimmed.trim_start_matches('+');
            if trimmed == "0" || trimmed == "-" || trimmed.eq_ignore_ascii_case("unrated") {
                "Unrated".into()
            } else {
                trimmed.to_owned()
            }
        }
        "Date" => {
            let value = detail(&value);
            if value.contains('?') {
                String::new()
            } else {
                value
            }
        }
        "Round" => {
            let value = detail(&value);
            if value.chars().all(|ch| matches!(ch, '-' | '–' | '—')) {
                String::new()
            } else {
                value
            }
        }
        _ => detail(&value),
    }
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Parses and normalizes a PGN date (`YYYY.MM.DD`, also accepting `-`/`/`
/// separators, one-digit months/days and the `??` unknown markers). Returns
/// `Ok(None)` when the whole date is unknown (the tag is removed).
pub(crate) fn normalize_date(raw: &str) -> Result<Option<String>, ()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let unified: String = trimmed
        .chars()
        .map(|ch| match ch {
            '-' | '/' | '.' => '.',
            other => other,
        })
        .collect();
    let parts: Vec<&str> = unified.split('.').collect();
    if parts.len() != 3 {
        return Err(());
    }
    let (year_part, month_part, day_part) = (parts[0], parts[1], parts[2]);
    if year_part.len() != 4
        || !year_part.chars().all(|ch| ch.is_ascii_digit() || ch == '?')
        || (year_part.contains('?') && !year_part.chars().all(|ch| ch == '?'))
    {
        return Err(());
    }
    let year = if year_part == "????" {
        None
    } else {
        Some(year_part.parse::<u32>().map_err(|_| ())?)
    };
    let parse_component = |part: &str, max: u32| -> Result<Option<u32>, ()> {
        if part == "??" || part == "?" {
            return Ok(None);
        }
        if part.is_empty() || part.len() > 2 || !part.chars().all(|ch| ch.is_ascii_digit()) {
            return Err(());
        }
        let value = part.parse::<u32>().map_err(|_| ())?;
        if value == 0 || value > max {
            return Err(());
        }
        Ok(Some(value))
    };
    let month = parse_component(month_part, 12)?;
    let day = parse_component(day_part, 31)?;
    if let (Some(day), Some(month)) = (day, month) {
        let max_day = days_in_month(year.unwrap_or(2000), month);
        if day > max_day {
            return Err(());
        }
    }
    let year_text = year
        .map(|year| format!("{year:04}"))
        .unwrap_or_else(|| "????".into());
    let month_text = month
        .map(|month| format!("{month:02}"))
        .unwrap_or_else(|| "??".into());
    let day_text = day
        .map(|day| format!("{day:02}"))
        .unwrap_or_else(|| "??".into());
    let normalized = format!("{year_text}.{month_text}.{day_text}");
    if normalized == "????.??.??" {
        Ok(None)
    } else {
        Ok(Some(normalized))
    }
}

pub(crate) fn normalize_tag_input(key: &str, raw: &str) -> Result<Option<String>, &'static str> {
    let trimmed = raw.trim();
    match key {
        "WhiteElo" | "BlackElo" => {
            if trimmed.is_empty() {
                return Ok(None);
            }
            if trimmed.eq_ignore_ascii_case("unrated") || trimmed == "-" {
                return Ok(Some("0".into()));
            }
            let digits = trimmed.trim_start_matches('+');
            if !digits.is_empty() && digits.chars().all(|ch| ch.is_ascii_digit()) {
                let value = digits.trim_start_matches('0');
                Ok(Some(if value.is_empty() { "0" } else { value }.into()))
            } else {
                Ok(None)
            }
        }
        "Date" => match normalize_date(raw) {
            Ok(value) => Ok(value),
            Err(()) => Err("Invalid date — use YYYY.MM.DD"),
        },
        "Round" => {
            if trimmed.is_empty() || trimmed.chars().all(|ch| matches!(ch, '-' | '–' | '—')) {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        _ => {
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TreeStats {
    leafs: usize,
    depth: usize,
    total: usize,
}

fn tree_stats(tree: &Tree) -> TreeStats {
    let nodes = tree.nodes();
    let mut leafs = 0;
    let mut depth = 0;
    let mut stack = vec![(0usize, 0usize)];
    let mut visited: usize = 0;
    while let Some((id, ply)) = stack.pop() {
        visited += 1;
        if nodes[id].children.is_empty() {
            leafs += 1;
        }
        depth = depth.max(ply);
        for &child in &nodes[id].children {
            stack.push((child, ply + 1));
        }
    }
    TreeStats {
        leafs,
        depth,
        total: visited.saturating_sub(1),
    }
}

fn result_label(result: &str) -> &'static str {
    match result {
        "1-0" => "1–0",
        "0-1" => "0–1",
        "1/2-1/2" => "½–½",
        _ => "*",
    }
}

impl Workspace {
    pub(crate) fn sync_info(&mut self, cx: &mut Context<Self>) {
        let tree = self.documents[self.game].read(cx).tree.clone();
        self.info.sync(&tree, cx);
    }

    fn info_tree_mut<F>(
        &mut self,
        update_title: bool,
        edit: F,
        cx: &mut Context<Self>,
    ) -> Result<(), String>
    where
        F: FnOnce(&mut Tree) -> Result<(), ec_domain::TreeError>,
    {
        if self.documents[self.game].read(cx).is_play() {
            return Ok(());
        }
        let mut error = None;
        self.documents[self.game].update(cx, |doc, _| {
            let old_title = crate::game_title(&doc.tree);
            let auto_title =
                doc.custom_title.is_none() || doc.custom_title.as_deref() == old_title.as_deref();
            match doc.edit(|tree| edit(tree)) {
                Ok(()) => {
                    if update_title && auto_title {
                        doc.custom_title = crate::game_title(&doc.tree);
                    }
                }
                Err(err) => error = Some(err.to_string()),
            }
        });
        if let Some(error) = error {
            Err(error)
        } else {
            Ok(())
        }
    }

    fn field_visible(&self, key: &str, tree: &Tree) -> bool {
        match key {
            "Round" => !display_value(tree, "Round").is_empty(),
            "TimeControl" => !display_value(tree, "TimeControl").is_empty(),
            _ => true,
        }
    }

    pub(crate) fn commit_info_field(
        &mut self,
        key: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(field) = self.info.field(key) else {
            return false;
        };
        let raw = field.read(cx).text();
        let normalized = match normalize_tag_input(key, &raw) {
            Ok(value) => value,
            Err(message) => {
                self.message = t(message).into();
                self.sync_info(cx);
                cx.notify();
                return false;
            }
        };
        let current = tag_value(self.tree(cx), key);
        let value = normalized.unwrap_or_default();
        if current.as_deref().unwrap_or("") == value {
            self.sync_info(cx);
            return true;
        }
        if self.documents[self.game].read(cx).is_play() || !self.remember_note(cx) {
            return false;
        }
        let value_for_edit = value.clone();
        let update_title = matches!(key, "White" | "Black" | "Event");
        let result = self.info_tree_mut(
            update_title,
            move |tree| tree.set_tag(key, &value_for_edit),
            cx,
        );
        match result {
            Ok(()) => {
                let _ = window;
                self.refresh(true, cx);
                true
            }
            Err(error) => {
                self.message = format!("{}: {error}", t("Could not update game info"));
                self.sync_info(cx);
                cx.notify();
                false
            }
        }
    }

    pub(crate) fn revert_info_field(
        &mut self,
        _key: &'static str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.sync_info(cx);
        cx.notify();
    }

    pub(crate) fn tab_info_field(
        &mut self,
        index: usize,
        forward: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = self.info.fields[index].key;
        let committed = self.commit_info_field(key, window, cx);
        if !committed {
            return;
        }
        let len = self.info.fields.len();
        if len == 0 {
            return;
        }
        let tree = self.tree(cx).clone();
        let mut next = index;
        for _ in 0..len {
            next = if forward {
                (next + 1) % len
            } else {
                (next + len - 1) % len
            };
            if self.field_visible(self.info.fields[next].key, &tree) {
                break;
            }
        }
        let field = self.info.fields[next].field.clone();
        field.update(cx, |field, cx| field.focus(window, cx));
        cx.notify();
    }

    pub(crate) fn set_info_result(&mut self, result: &str, cx: &mut Context<Self>) {
        if !matches!(result, "1-0" | "0-1" | "1/2-1/2" | "*") {
            return;
        }
        self.info.result_open = false;
        if self.documents[self.game].read(cx).is_play() || !self.remember_note(cx) {
            cx.notify();
            return;
        }
        let value = result.to_owned();
        let result = self.info_tree_mut(false, move |tree| tree.set_tag("Result", &value), cx);
        match result {
            Ok(()) => self.refresh(true, cx),
            Err(error) => {
                self.message = format!("{}: {error}", t("Could not update game info"));
                cx.notify();
            }
        }
    }

    pub(crate) fn set_info_orientation(&mut self, color: &str, cx: &mut Context<Self>) {
        let value = if color == "black" { "black" } else { "white" };
        if self.documents[self.game].read(cx).is_play() || !self.remember_note(cx) {
            return;
        }
        let tag = value.to_owned();
        let result = self.info_tree_mut(false, move |tree| tree.set_tag("Orientation", &tag), cx);
        if result.is_ok() {
            self.documents[self.game].update(cx, |doc, _| doc.flipped = value == "black");
            self.refresh(true, cx);
        } else if let Err(error) = result {
            self.message = error;
            cx.notify();
        }
    }

    fn apply_info_fen_value(&mut self, fen: String, cx: &mut Context<Self>) -> bool {
        if self.documents[self.game].read(cx).is_play() || !self.remember_note(cx) {
            return false;
        }
        let fen_for_edit = fen.clone();
        let result = self.info_tree_mut(
            false,
            move |tree| {
                let old_tags = tree.tags().to_vec();
                let old_result = tree.result().to_owned();
                let mut next = Tree::from_fen(&fen_for_edit)?;
                for (key, value) in old_tags {
                    if matches!(key.as_str(), "SetUp" | "FEN" | "Result") {
                        continue;
                    }
                    next.set_tag(&key, &value)?;
                }
                next.set_tag("Result", &old_result)?;
                *tree = next;
                Ok(())
            },
            cx,
        );
        match result {
            Ok(()) => {
                self.refresh(true, cx);
                true
            }
            Err(error) => {
                self.message = format!("{}: {error}", t("Invalid FEN"));
                cx.notify();
                false
            }
        }
    }

    pub(crate) fn apply_info_fen(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.info.fen.read(cx).text();
        let fen = raw.trim().to_owned();
        if self.documents[self.game].read(cx).is_play() {
            return;
        }
        if fen.is_empty() {
            self.reset_info_fen(window, cx);
            return;
        }
        if let Err(error) = Tree::from_fen(&fen) {
            self.message = format!("{}: {error}", t("Invalid FEN"));
            self.reset_info_fen(window, cx);
            return;
        }
        if self.apply_info_fen_value(fen, cx) {
            window.focus(&self.focus, cx);
        } else {
            self.reset_info_fen(window, cx);
        }
    }

    pub(crate) fn reset_info_fen(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let fen = self.tree(cx).fen();
        self.info
            .fen
            .update(cx, |field, cx| field.set_text(fen, cx));
        cx.notify();
    }

    pub(crate) fn prompt_info_image(&mut self, cx: &mut Context<Self>) {
        let paths = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(t("Import from image").into()),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(mut paths))) = paths.await
                && let Some(path) = paths.pop()
            {
                this.update(cx, |view, cx| view.import_info_diagram(path, cx))
                    .ok();
            }
        })
        .detach();
    }

    pub(crate) fn import_info_diagram(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.message = t("Recognizing board image…").into();
        cx.notify();
        let job = cx.background_spawn(async move {
            let weights = crate::diagram::model_path()?;
            let path = path
                .to_str()
                .ok_or("Image path is not valid UTF-8")?
                .to_owned();
            ec_services::vision::recognize(&path, &weights)
        });
        self.load = Some(cx.spawn(async move |this, cx| {
            let result = job.await;
            this.update(cx, |view, cx| match result {
                Ok(placement) => {
                    let fen = crate::diagram::position(&placement);
                    view.info
                        .fen
                        .update(cx, |field, cx| field.set_text(fen.clone(), cx));
                    view.apply_info_fen_value(fen, cx);
                }
                Err(error) => {
                    view.message = error;
                    cx.notify();
                }
            })
            .ok();
        }));
    }

    pub(crate) fn toggle_info_pgn_option(&mut self, which: &'static str, cx: &mut Context<Self>) {
        let doc = self.documents[self.game].clone();
        doc.update(cx, |doc, _| match which {
            "comments" => doc.pgn_options.comments = !doc.pgn_options.comments,
            "glyphs" => doc.pgn_options.glyphs = !doc.pgn_options.glyphs,
            "variations" => doc.pgn_options.variations = !doc.pgn_options.variations,
            "extra" => doc.pgn_options.extra_markups = !doc.pgn_options.extra_markups,
            _ => {}
        });
        cx.notify();
    }

    pub(crate) fn reload_info_file(&mut self, cx: &mut Context<Self>) {
        let (path, dirty) = {
            let doc = self.documents[self.game].read(cx);
            (doc.path.clone(), self.dirty(self.game, cx))
        };
        let Some(path) = path else {
            return;
        };
        if dirty {
            self.message = t("Save or discard changes before reloading the file.").into();
            cx.notify();
            return;
        }
        match crate::collection::Collection::open(path.clone()) {
            Ok(collection) => {
                let fingerprint = collection.fingerprint().cloned();
                self.documents[self.game].update(cx, |doc, _| {
                    doc.source = Some(Arc::new(collection));
                    doc.file_state = fingerprint;
                });
                self.message = t("Reloaded {path}").replace("{path}", &path.display().to_string());
                self.refresh(true, cx);
            }
            Err(error) => {
                self.message = error;
                cx.notify();
            }
        }
    }

    pub(crate) fn open_fide(&mut self, color: &'static str, cx: &mut Context<Self>) {
        let tree = self.tree(cx);
        let query = tag_value(tree, color).unwrap_or_default().trim().to_owned();
        if let Some(old) = self.info.fide.take() {
            old.cancel.cancel();
        }
        let cancel = CancelToken::new();
        self.info.fide = Some(FideDialog {
            color,
            query: query.clone(),
            lookup: FideLookup::Loading,
            cancel: cancel.clone(),
        });
        cx.notify();
        if query.is_empty() {
            if let Some(dialog) = self.info.fide.as_mut() {
                dialog.lookup = FideLookup::NotFound;
            }
            cx.notify();
            return;
        }
        let http = self.fide_http.clone();
        let agent = ec_accounts::api_user_agent(Some(env!("CARGO_PKG_VERSION")));
        let request_query = query.clone();
        let request_cancel = cancel.clone();
        let task = cx.background_spawn(async move {
            ec_accounts::get_fide_player(http.as_ref(), &agent, &request_query, &request_cancel)
                .await
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            this.update(cx, |view, cx| {
                let Some(dialog) = view.info.fide.as_mut() else {
                    return;
                };
                if dialog.color != color || dialog.query != query || dialog.cancel.is_cancelled() {
                    return;
                }
                dialog.lookup = match result {
                    Ok(player) => FideLookup::Loaded(FideSummary::from_player(&player)),
                    Err(ec_accounts::AccountsError::PlayerNotFound) => FideLookup::NotFound,
                    Err(ec_accounts::AccountsError::Cancelled) => return,
                    Err(error) => FideLookup::Error(error.to_string()),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn close_fide(&mut self, cx: &mut Context<Self>) {
        if let Some(dialog) = self.info.fide.take() {
            dialog.cancel.cancel();
        }
        cx.notify();
    }

    pub(crate) fn fide_dialog_overlay(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let dialog = self.info.fide.as_ref()?;
        let title = t("FIDE Player Info");
        let body: AnyElement = match &dialog.lookup {
            FideLookup::Loading => div()
                .debug_selector(|| "fide-loading".into())
                .text_size(px(theme::FONT_SM))
                .text_color(theme::dimmed())
                .child(t("Loading…"))
                .into_any_element(),
            FideLookup::NotFound => div()
                .debug_selector(|| "fide-not-found".into())
                .text_size(px(theme::FONT_SM))
                .text_color(theme::text())
                .child(t("Player not found"))
                .into_any_element(),
            FideLookup::Error(message) => div()
                .debug_selector(|| "fide-error".into())
                .flex()
                .flex_col()
                .gap(px(4.))
                .text_size(px(theme::FONT_SM))
                .text_color(theme::danger())
                .child(
                    t("There was an error searching for {name}").replace("{name}", &dialog.query),
                )
                .child(
                    div()
                        .text_size(px(theme::FONT_XS))
                        .text_color(theme::dimmed())
                        .child(message.clone()),
                )
                .into_any_element(),
            FideLookup::Loaded(player) => {
                let rating = |label: &'static str, value: Option<u32>| {
                    let text = match value {
                        Some(value) if value > 0 => value.to_string(),
                        _ => t("Not Rated").to_owned(),
                    };
                    card()
                        .flex_1()
                        .p(px(theme::SPACE_SM))
                        .gap(px(2.))
                        .child(
                            div()
                                .text_size(px(theme::FONT_XS))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(theme::text_bright())
                                .child(t(label)),
                        )
                        .child(
                            div()
                                .text_size(px(theme::FONT_SM))
                                .text_color(theme::text())
                                .child(text),
                        )
                };
                let mut header = div().flex().items_center().gap(px(8.)).flex_wrap().child(
                    div()
                        .debug_selector(|| "fide-player-name".into())
                        .text_size(px(theme::FONT_XL))
                        .font_weight(theme::WEIGHT_BOLD)
                        .text_color(theme::text_bright())
                        .child(player.name.clone()),
                );
                if let Some(title) = &player.title {
                    header = header.child(
                        div()
                            .px(px(6.))
                            .py(px(1.))
                            .rounded(px(theme::RADIUS_SM))
                            .bg(theme::primary_light())
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::primary_light_text())
                            .child(title.clone()),
                    );
                }
                if let Some(id) = &player.id {
                    let url = format!("https://ratings.fide.com/profile/{id}");
                    header = header.child(
                        div()
                            .id("fide-profile-link")
                            .debug_selector(|| "fide-profile-link".into())
                            .role(gpui::Role::Link)
                            .aria_label(format!("{} {id}", t("FIDE profile")))
                            .tab_index(0)
                            .focus(|s| s.border_1().border_color(theme::focus_ring()))
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::primary_light_text())
                            .cursor_pointer()
                            .child(icon("external-link", 12., theme::primary_light_text()))
                            .child(id.clone())
                            .on_click(cx.listener(move |_, _, _, cx| cx.open_url(&url))),
                    );
                }
                let mut details = div()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .text_size(px(theme::FONT_SM))
                    .text_color(theme::dimmed());
                if let Some(federation) = &player.federation {
                    details = details.child(federation.clone());
                }
                if let Some(year) = player.year {
                    details = details.child(t("Born {year}").replace("{year}", &year.to_string()));
                }
                if player.name != dialog.query {
                    details = details.child(div().text_size(px(theme::FONT_XS)).child(format!(
                        "{} {}",
                        t("Closest match to"),
                        dialog.query
                    )));
                }
                let _ = &player.photo;
                div()
                    .debug_selector(|| "fide-loaded".into())
                    .flex()
                    .flex_col()
                    .gap(px(theme::SPACE_SM))
                    .child(header)
                    .child(details)
                    .child(
                        div()
                            .flex()
                            .gap(px(8.))
                            .child(rating("Standard", player.standard))
                            .child(rating("Rapid", player.rapid))
                            .child(rating("Blitz", player.blitz)),
                    )
                    .into_any_element()
            }
        };
        Some(
            div()
                .id("fide-dialog")
                .debug_selector(|| "fide-dialog".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme::dim_black())
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|view, _, _, cx| view.close_fide(cx)),
                )
                .child(
                    card()
                        .w(px(420.))
                        .max_w_full()
                        .overflow_hidden()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .p(px(theme::SPACE_MD))
                                .border_b_1()
                                .border_color(theme::border())
                                .child(
                                    div()
                                        .text_size(px(theme::FONT_LG))
                                        .font_weight(theme::WEIGHT_BOLD)
                                        .text_color(theme::text_bright())
                                        .child(title),
                                )
                                .child(
                                    icon_button("fide-close", "x", "Close", false, 26.)
                                        .debug_selector(|| "fide-close".into())
                                        .on_click(
                                            cx.listener(|view, _, _, cx| view.close_fide(cx)),
                                        ),
                                ),
                        )
                        .child(div().p(px(theme::SPACE_MD)).child(body)),
                ),
        )
    }

    pub(crate) fn info_panel(&self, cx: &mut Context<Self>) -> Div {
        let tree = self.tree(cx);
        let (games, source, active_game, path, pgn_options) = {
            let doc = self.documents[self.game].read(cx);
            (
                doc.source.as_ref().map_or(0, |file| file.len()),
                doc.source.clone(),
                doc.index,
                doc.path.clone(),
                doc.pgn_options,
            )
        };
        let tree_snapshot = tree.clone();
        let current_title = crate::game_title(&tree_snapshot);
        let result = tree.result().to_owned();
        let stats = tree_stats(tree);
        let repertoire = self.practice_is_repertoire_active(cx);
        let mut panel = div()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .w_full()
            .min_w_0()
            .flex_none();

        if let Some(source) = source.as_ref() {
            let filename = path
                .as_deref()
                .and_then(|path| path.file_name())
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let count_text = if games == 1 {
                t("1 game").to_owned()
            } else {
                format!("{games} {}", t("games"))
            };
            let file_row = div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .min_w_0()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .min_w_0()
                        .child(
                            div()
                                .flex_none()
                                .text_size(px(theme::FONT_XS))
                                .text_color(theme::dimmed())
                                .child(count_text),
                        )
                        .child(
                            div()
                                .id("info-filename")
                                .debug_selector(|| "info-filename".into())
                                .min_w_0()
                                .truncate()
                                .px(px(5.))
                                .rounded(px(theme::RADIUS_XS))
                                .bg(theme::surface())
                                .text_size(px(theme::FONT_XS))
                                .text_color(theme::text())
                                .tooltip(tooltip_owned(
                                    path.as_deref()
                                        .map(|p| p.display().to_string())
                                        .unwrap_or_default(),
                                ))
                                .child(filename),
                        ),
                )
                .child(
                    icon_button("info-reload", "refresh", "Reload file", false, 24.)
                        .debug_selector(|| "info-reload".into())
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.reload_info_file(cx);
                        })),
                );
            let _ = source;
            panel = panel.child(file_row);
        }

        if games > 1 {
            let labels: Vec<String> = (0..games)
                .map(|index| {
                    if index == active_game {
                        match &current_title {
                            Some(title) => format!("{}. {title}", index + 1),
                            None => format!("{}. {}", index + 1, t("Untitled")),
                        }
                    } else if let Some(source) = source.as_ref() {
                        source.label(index)
                    } else {
                        format!("{}. {}", index + 1, t("Untitled"))
                    }
                })
                .collect();
            let mut list = div()
                .id("games-list")
                .debug_selector(|| "games-list".into())
                .flex()
                .flex_none()
                .flex_col()
                .gap(px(2.))
                .max_h(px(88.))
                .overflow_y_scroll();
            for (index, label) in labels.into_iter().enumerate() {
                list = list.child(
                    div()
                        .id(("game", index))
                        .debug_selector(move || format!("game-{index}"))
                        .role(gpui::Role::Button)
                        .tab_index(0)
                        .aria_label(label.clone())
                        .flex_none()
                        .h(px(22.))
                        .px(px(8.))
                        .rounded(px(theme::RADIUS_SM))
                        .flex()
                        .items_center()
                        .truncate()
                        .cursor_pointer()
                        .text_size(px(theme::FONT_XS))
                        .hover(|d| d.bg(theme::surface_hover()))
                        .when(index == active_game, |d| d.bg(theme::primary_light()))
                        .child(label)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            let tab = view.game;
                            view.request_switch_game_at(tab, index, cx);
                        })),
                );
            }
            panel = panel.child(list);
        }

        if let Some(origin) = self.documents[self.game].read(cx).database.clone() {
            panel = panel.child(
                card().p(px(theme::SPACE_SM)).child(
                    div().flex().flex_col().gap(px(2.)).min_w_0().child(
                        div()
                            .text_size(px(theme::FONT_XS))
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_color(theme::dimmed())
                            .child(format!(
                                "{} · {}",
                                origin.title,
                                if origin.managed {
                                    t("editable")
                                } else {
                                    t("read-only")
                                }
                            )),
                    ),
                ),
            );
        }

        // GameInfo: WHITE | Event (+ Round) | BLACK; names + Site/Date; ELOs + Result.
        let has_round = self.field_visible("Round", &tree_snapshot);
        let has_time_control = self.field_visible("TimeControl", &tree_snapshot);
        let white_label = div()
            .id("info-white-label")
            .debug_selector(|| "info-white-label".into())
            .role(gpui::Role::Button)
            .aria_label(format!("{} {}", t("White"), t("FIDE info")))
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .cursor_pointer()
            .text_size(px(theme::FONT_XS))
            .font_weight(theme::WEIGHT_BOLD)
            .text_color(theme::dimmed())
            .hover(|s| s.text_color(theme::text_bright()))
            .child(t("White").to_uppercase())
            .on_click(cx.listener(|view, _, _, cx| view.open_fide("White", cx)));
        let white_label = activate_with_key(white_label, cx, |view, _, cx| {
            view.open_fide("White", cx);
        });
        let black_label = div()
            .id("info-black-label")
            .debug_selector(|| "info-black-label".into())
            .role(gpui::Role::Button)
            .aria_label(format!("{} {}", t("Black"), t("FIDE info")))
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .cursor_pointer()
            .text_size(px(theme::FONT_XS))
            .font_weight(theme::WEIGHT_BOLD)
            .text_color(theme::dimmed())
            .hover(|s| s.text_color(theme::text_bright()))
            .child(t("Black").to_uppercase())
            .on_click(cx.listener(|view, _, _, cx| view.open_fide("Black", cx)));
        let black_label = activate_with_key(black_label, cx, |view, _, cx| {
            view.open_fide("Black", cx);
        });

        let white_name = self.info.field("White").unwrap();
        let white_elo = self.info.field("WhiteElo").unwrap();
        let black_name = self.info.field("Black").unwrap();
        let black_elo = self.info.field("BlackElo").unwrap();
        let event_field = self.info.field("Event").unwrap();
        let round_field = self.info.field("Round").unwrap();
        let site_field = self.info.field("Site").unwrap();
        let date_field = self.info.field("Date").unwrap();

        let left_col = div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .flex_grow(1.)
            .flex_basis(px(0.))
            .min_w_0()
            .child(div().h(px(18.)).flex().items_center().child(white_label))
            .child(white_name)
            .child(white_elo);
        let right_col = div()
            .flex()
            .flex_col()
            .items_end()
            .gap(px(4.))
            .flex_grow(1.)
            .flex_basis(px(0.))
            .min_w_0()
            .child(
                div()
                    .h(px(18.))
                    .flex()
                    .items_center()
                    .justify_end()
                    .child(black_label),
            )
            .child(black_name)
            .child(black_elo);

        let mut event_row = div()
            .h(px(18.))
            .flex()
            .items_center()
            .justify_center()
            .gap(px(6.))
            .min_w_0();
        if has_round {
            event_row = event_row
                .child(div().flex_1().min_w_0().child(event_field))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .flex_none()
                        .gap(px(3.))
                        .child(
                            div()
                                .text_size(px(theme::FONT_XS))
                                .text_color(theme::dimmed())
                                .child(t("Round")),
                        )
                        .child(div().w(px(34.)).child(round_field)),
                );
        } else {
            event_row = event_row.child(div().flex_1().min_w_0().child(event_field));
        }

        let site_date_row = div()
            .flex()
            .items_center()
            .justify_center()
            .gap(px(6.))
            .min_w_0()
            .child(div().w(px(112.)).flex_none().child(site_field))
            .child(div().w(px(82.)).flex_none().child(date_field));

        let result_open = self.info.result_open;
        let result_trigger = div()
            .id("info-result-trigger")
            .debug_selector(|| "info-result-trigger".into())
            .role(gpui::Role::Button)
            .aria_label(t("Result"))
            .aria_expanded(result_open)
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .justify_center()
            .h(px(24.))
            .w_full()
            .rounded(px(theme::RADIUS_SM))
            .cursor_pointer()
            .text_size(px(theme::FONT_SM))
            .font_weight(theme::WEIGHT_MEDIUM)
            .text_color(theme::text())
            .hover(|s| s.bg(theme::surface_hover()))
            .child(result_label(&result))
            .on_click(cx.listener(|view, _, window, cx| {
                view.focus.focus(window, cx);
                view.info.result_open = !view.info.result_open;
                cx.notify();
            }));
        let result_trigger = activate_with_key(result_trigger, cx, |view, _, cx| {
            view.info.result_open = !view.info.result_open;
            cx.notify();
        });
        let mut center_col = div()
            .flex()
            .flex_col()
            .items_stretch()
            .gap(px(4.))
            .flex_grow(2.)
            .flex_basis(px(0.))
            .min_w_0()
            .child(event_row)
            .child(site_date_row)
            .child(result_trigger);
        if result_open {
            let mut options = div()
                .id("info-result-options")
                .debug_selector(|| "info-result-options".into())
                .role(gpui::Role::Menu)
                .flex()
                .flex_col()
                .gap(px(2.))
                .p(px(4.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::surface());
            for value in ["1-0", "0-1", "1/2-1/2", "*"] {
                let selected = result == value;
                let label = result_label(value);
                let option = div()
                    .id(value)
                    .debug_selector(move || format!("info-result-{value}"))
                    .role(gpui::Role::MenuItem)
                    .aria_label(label)
                    .aria_selected(selected)
                    .tab_index(0)
                    .focus(|s| s.bg(theme::surface_hover()))
                    .flex()
                    .items_center()
                    .justify_center()
                    .h(px(26.))
                    .rounded(px(theme::RADIUS_XS))
                    .cursor_pointer()
                    .text_size(px(theme::FONT_SM))
                    .text_color(theme::text())
                    .when(selected, |d| d.bg(theme::primary_light()))
                    .hover(|s| s.bg(theme::surface_hover()))
                    .child(label)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.set_info_result(value, cx);
                    }));
                options = options.child(option);
            }
            center_col = center_col.child(options);
        }

        let grid = div()
            .flex()
            .items_start()
            .gap(px(8.))
            .min_w_0()
            .child(left_col)
            .child(center_col)
            .child(right_col);
        panel = panel.child(div().flex().flex_col().gap(px(6.)).min_w_0().child(grid));

        if has_time_control {
            let time_control = self.info.field("TimeControl").unwrap();
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .min_w_0()
                    .child(
                        div()
                            .w(px(78.))
                            .flex_none()
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::dimmed())
                            .child(t("Time control")),
                    )
                    .child(div().flex_1().min_w_0().child(time_control)),
            );
        }

        if repertoire {
            let orientation = tag_value(&tree_snapshot, "Orientation").unwrap_or_default();
            let orientation = if orientation == "black" {
                "black"
            } else {
                "white"
            };
            let orientation_button = div()
                .id("info-orientation-trigger")
                .debug_selector(|| "info-orientation-trigger".into())
                .role(gpui::Role::Button)
                .aria_label(t("Orientation"))
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .px(px(6.))
                .py(px(2.))
                .rounded(px(theme::RADIUS_XS))
                .border_1()
                .border_color(theme::border())
                .bg(theme::surface())
                .cursor_pointer()
                .text_size(px(theme::FONT_XS))
                .text_color(theme::text())
                .child(if orientation == "black" {
                    t("Black")
                } else {
                    t("White")
                })
                .on_click(cx.listener(move |view, _, _, cx| {
                    let next = if orientation == "black" {
                        "white"
                    } else {
                        "black"
                    };
                    view.set_info_orientation(next, cx);
                }));
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .min_w_0()
                    .child(
                        div()
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::dimmed())
                            .child(t("Opening for")),
                    )
                    .child(orientation_button),
            );
        }

        // FEN field with image import button, matching React's FenSearch.
        let fen_box = div()
            .flex()
            .items_center()
            .gap(px(4.))
            .min_w_0()
            .h(px(36.))
            .px(px(8.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface())
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(theme::FONT_XS))
                    .child(self.info.fen.clone()),
            )
            .child(
                icon_button(
                    "info-import-image",
                    "photo-plus",
                    "Import from image",
                    false,
                    26.,
                )
                .debug_selector(|| "info-import-image".into())
                .on_click(cx.listener(|view, _, _, cx| {
                    view.prompt_info_image(cx);
                })),
            );
        panel = panel.child(fen_box);

        // PGN export options and read-only preview.
        let pgn_text = tree_snapshot.to_pgn_with(pgn_options);
        let option_box = |id: &'static str,
                          label: &'static str,
                          key: &'static str,
                          checked: bool,
                          cx: &mut Context<Self>| {
            let row = div()
                .id(key)
                .debug_selector(move || id.into())
                .role(gpui::Role::CheckBox)
                .aria_label(t(label))
                .aria_toggled(if checked {
                    gpui::Toggled::True
                } else {
                    gpui::Toggled::False
                })
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .gap(px(5.))
                .cursor_pointer()
                .text_size(px(theme::FONT_XS))
                .text_color(theme::text())
                .child(
                    checkbox(
                        match key {
                            "comments" => "info-pgn-box-comments",
                            "glyphs" => "info-pgn-box-glyphs",
                            "variations" => "info-pgn-box-variations",
                            _ => "info-pgn-box-extra",
                        },
                        t(label),
                        checked,
                    )
                    .size(px(15.)),
                )
                .child(t(label))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.toggle_info_pgn_option(key, cx);
                }));
            activate_with_key(row, cx, move |view, _, cx| {
                view.toggle_info_pgn_option(key, cx);
            })
        };
        let copy_value = pgn_text.clone();
        let pgn_preview = div()
            .relative()
            .min_w_0()
            .child(
                div()
                    .id("info-pgn-scroll")
                    .debug_selector(|| "info-pgn-scroll".into())
                    .h(px(170.))
                    .overflow_y_scroll()
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .p(px(8.))
                    .pr(px(34.))
                    .text_size(px(theme::FONT_XS))
                    .line_height(px(18.))
                    .font_family("monospace")
                    .text_color(theme::text())
                    .child(pgn_text),
            )
            .child(
                div().absolute().top(px(5.)).right(px(5.)).child(
                    icon_button("info-pgn-copy", "copy", "Copy PGN", false, 24.)
                        .debug_selector(|| "info-pgn-copy".into())
                        .on_click(cx.listener(move |view, _, _, cx| {
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                copy_value.clone(),
                            ));
                            view.message = t("PGN copied to clipboard.").into();
                            cx.notify();
                        })),
                ),
            );
        panel = panel
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .min_w_0()
                    .child(
                        div()
                            .text_size(px(theme::FONT_SM))
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_color(theme::text_bright())
                            .child("PGN"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(10.))
                            .child(option_box(
                                "info-pgn-comments",
                                "Comments",
                                "comments",
                                pgn_options.comments,
                                cx,
                            ))
                            .child(option_box(
                                "info-pgn-glyphs",
                                "Glyphs",
                                "glyphs",
                                pgn_options.glyphs,
                                cx,
                            ))
                            .child(option_box(
                                "info-pgn-variations",
                                "Variations",
                                "variations",
                                pgn_options.variations,
                                cx,
                            ))
                            .child(option_box(
                                "info-pgn-extra",
                                "Extra Markups",
                                "extra",
                                pgn_options.extra_markups,
                                cx,
                            )),
                    )
                    .child(pgn_preview),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(10.))
                    .text_size(px(theme::FONT_XS))
                    .text_color(theme::dimmed())
                    .child(format!("{}: {}", t("Variations"), stats.leafs))
                    .child(format!("{}: {}", t("Max Depth"), stats.depth))
                    .child(format!("{}: {}", t("Total Moves"), stats.total)),
            );
        panel
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PanelTab;
    use ec_accounts::{FidePlayer, HttpClient, HttpError, HttpRequest, HttpResponse};
    use ec_domain::PgnOptions;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[test]
    fn date_formats_are_normalized_and_validated() {
        assert_eq!(
            normalize_date("2024.05.01").unwrap().as_deref(),
            Some("2024.05.01")
        );
        assert_eq!(
            normalize_date("2024-5-1").unwrap().as_deref(),
            Some("2024.05.01")
        );
        assert_eq!(
            normalize_date("2024/12/31").unwrap().as_deref(),
            Some("2024.12.31")
        );
        assert_eq!(
            normalize_date("2024.??.??").unwrap().as_deref(),
            Some("2024.??.??")
        );
        assert_eq!(normalize_date("????.??.??").unwrap(), None);
        assert_eq!(normalize_date("").unwrap(), None);
        assert!(normalize_date("2024.02.30").is_err());
        assert!(normalize_date("2023.02.29").is_err());
        assert!(normalize_date("2024.02.29").is_ok());
        assert!(normalize_date("2024.13.01").is_err());
        assert!(normalize_date("24.05.01").is_err());
        assert!(normalize_date("yesterday").is_err());
    }

    #[test]
    fn tag_inputs_normalize_ratings_rounds_and_escaping() {
        assert_eq!(
            normalize_tag_input("WhiteElo", "unrated")
                .unwrap()
                .as_deref(),
            Some("0")
        );
        assert_eq!(
            normalize_tag_input("WhiteElo", "-").unwrap().as_deref(),
            Some("0")
        );
        assert_eq!(
            normalize_tag_input("BlackElo", "+2100").unwrap().as_deref(),
            Some("2100")
        );
        assert_eq!(normalize_tag_input("BlackElo", "").unwrap(), None);
        assert_eq!(normalize_tag_input("BlackElo", "abc").unwrap(), None);
        assert_eq!(normalize_tag_input("Round", "—").unwrap(), None);
        assert_eq!(
            normalize_tag_input("Round", " 3 ").unwrap().as_deref(),
            Some("3")
        );
        assert_eq!(
            normalize_tag_input("White", " A \"quoted\" \\ name ")
                .unwrap()
                .as_deref(),
            Some("A \"quoted\" \\ name")
        );
        let tree = Tree::parse("[White \"Alice\"]\n\n1. e4 *").unwrap();
        assert_eq!(display_value(&tree, "White"), "Alice");
        let tree =
            Tree::parse("[White \"?\"]\n[Date \"????.??.??\"]\n[WhiteElo \"0\"]\n\n*").unwrap();
        assert_eq!(display_value(&tree, "White"), "");
        assert_eq!(display_value(&tree, "Date"), "");
        assert_eq!(display_value(&tree, "WhiteElo"), "Unrated");
    }

    #[test]
    fn fide_summary_reads_extra_fields() {
        let mut extra = BTreeMap::new();
        extra.insert("id".into(), serde_json::json!(123));
        extra.insert("federation".into(), serde_json::json!("NOR"));
        extra.insert("title".into(), serde_json::json!("GM"));
        extra.insert("year".into(), serde_json::json!(1990));
        extra.insert("standard".into(), serde_json::json!(2837));
        extra.insert("rapid".into(), serde_json::json!(2818));
        extra.insert("blitz".into(), serde_json::json!(2854));
        extra.insert("photo".into(), serde_json::json!({"small": "/photo.jpg"}));
        let player = FidePlayer {
            name: "Magnus Carlsen".into(),
            extra,
        };
        let summary = FideSummary::from_player(&player);
        assert_eq!(summary.name, "Magnus Carlsen");
        assert_eq!(summary.id.as_deref(), Some("123"));
        assert_eq!(summary.federation.as_deref(), Some("NOR"));
        assert_eq!(summary.title.as_deref(), Some("GM"));
        assert_eq!(summary.year, Some(1990));
        assert_eq!(summary.standard, Some(2837));
        assert_eq!(summary.rapid, Some(2818));
        assert_eq!(summary.blitz, Some(2854));
        assert_eq!(summary.photo.as_deref(), Some("/photo.jpg"));
    }

    #[test]
    fn pgn_export_uses_react_options_and_statistics() {
        let tree = Tree::parse(
            "[Event \"Test\"]\n[Result \"*\"]\n\n1. e4 {best} $1 e5 (1... c5 2. Nf3) 2. Nf3 { [%eval 0.3] good } *",
        )
        .unwrap();
        let full = tree.to_pgn_with(PgnOptions::default());
        assert!(full.contains("1. e4 $1 {best} e5"));
        assert!(full.contains("(1... c5 2. Nf3)"));
        assert!(full.contains("{[%eval 0.3] good}"));
        let plain = tree.to_pgn_with(PgnOptions {
            comments: false,
            glyphs: false,
            variations: false,
            extra_markups: false,
        });
        assert!(plain.contains("1. e4 e5 2. Nf3"));
        assert!(!plain.contains("{best}"));
        assert!(!plain.contains("$1"));
        assert!(!plain.contains("(1... c5"));
        let markup_only = tree.to_pgn_with(PgnOptions {
            comments: false,
            glyphs: true,
            variations: true,
            extra_markups: true,
        });
        assert!(markup_only.contains("[%eval 0.3]"));
        assert!(!markup_only.contains("good"));
        let stats = tree_stats(&tree);
        assert_eq!(stats.total, 5);
        assert_eq!(stats.leafs, 2);
        assert_eq!(stats.depth, 3);
    }

    #[gpui::test]
    fn info_tags_edit_undo_dirty_title_escape_and_tab(cx: &mut gpui::TestAppContext) {
        cx.update(crate::bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                let mut tree = doc.tree.clone();
                tree.set_tag("White", "Alice").unwrap();
                tree.set_tag("Black", "Bob").unwrap();
                tree.set_tag("Event", "Baseline").unwrap();
                tree.set_tag("Date", "2024.01.02").unwrap();
                tree.set_tag("WhiteElo", "1800").unwrap();
                doc.tree = tree;
                doc.custom_title = Some("Alice - Bob".into());
            });
            view.panel_tab = PanelTab::Info;
            view.refresh(true, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("info-white").is_some());
        assert!(cx.debug_bounds("info-white-label").is_some());
        assert!(cx.debug_bounds("info-import-image").is_some());
        assert!(cx.debug_bounds("info-pgn-comments").is_some());
        assert!(cx.debug_bounds("info-pgn-copy").is_some());

        // Edit White, Enter commits, undo restores, title follows the tags.
        let white = cx.debug_bounds("info-white").unwrap().center();
        cx.simulate_click(white, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("Carol");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(tag_value(view.tree(cx), "White").as_deref(), Some("Carol"));
            assert!(view.dirty(0, cx));
            assert_eq!(view.documents[0].read(cx).title(cx), "Carol - Bob");
        });
        let board_square = cx.debug_bounds("e4").unwrap().center();
        cx.simulate_click(board_square, Default::default());
        cx.run_until_parked();
        cx.simulate_keystrokes(shortcut!("z"));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(tag_value(view.tree(cx), "White").as_deref(), Some("Alice"));
            assert_eq!(view.info.field("White").unwrap().read(cx).text(), "Alice");
            assert!(!view.dirty(0, cx));
        });

        // Escape reverts an in-progress edit.
        let white = cx.debug_bounds("info-white").unwrap().center();
        cx.simulate_click(white, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("Wrong");
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.info.field("White").unwrap().read(cx).text(), "Alice");
            assert_eq!(tag_value(view.tree(cx), "White").as_deref(), Some("Alice"));
        });

        // Invalid date is rejected and reverted.
        let date = cx.debug_bounds("info-date").unwrap().center();
        cx.simulate_click(date, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("2024.02.30");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(
                tag_value(view.tree(cx), "Date").as_deref(),
                Some("2024.01.02")
            );
            assert_eq!(
                view.info.field("Date").unwrap().read(cx).text(),
                "2024.01.02"
            );
            assert!(!view.message.is_empty());
        });

        // Tab commits and moves focus to the next visible field (Site, since
        // Round is hidden when the tag is absent).
        let event = cx.debug_bounds("info-event").unwrap().center();
        cx.simulate_click(event, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("Club Night");
        cx.simulate_keystrokes("tab");
        cx.run_until_parked();
        cx.simulate_input("Paris");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(
                tag_value(view.tree(cx), "Event").as_deref(),
                Some("Club Night")
            );
            assert_eq!(tag_value(view.tree(cx), "Site").as_deref(), Some("Paris"));
        });

        // Quotes and backslashes survive PGN escaping.
        let site = cx.debug_bounds("info-site").unwrap().center();
        cx.simulate_click(site, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("A \"quoted\" \\ site");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(
                tag_value(view.tree(cx), "Site").as_deref(),
                Some("A \"quoted\" \\ site")
            );
            assert!(
                view.tree(cx)
                    .to_pgn()
                    .contains("A \\\"quoted\\\" \\\\ site")
            );
        });

        // Result select updates the Result tag.
        let trigger = cx.debug_bounds("info-result-trigger").unwrap().center();
        cx.simulate_click(trigger, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("info-result-options").is_some());
        let option = cx.debug_bounds("info-result-1-0").unwrap().center();
        cx.simulate_click(option, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).result(), "1-0");
            assert_eq!(tag_value(view.tree(cx), "Result").as_deref(), Some("1-0"));
        });

        // PGN option checkboxes are persisted per tab (React tab-scoped atom).
        let comments = cx.debug_bounds("info-pgn-comments").unwrap().center();
        cx.simulate_click(comments, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.documents[view.game].read(cx).pgn_options.comments);
        });
        workspace.update(cx, |view, cx| {
            view.add_tab(crate::Document::new(Tree::default(), None, 0, None), cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(view.documents[view.game].read(cx).pgn_options.comments);
            view.switch(0, cx);
            view.panel_tab = PanelTab::Info;
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.documents[0].read(cx).pgn_options.comments);
            // FEN applies a new starting position.
            let fen = "8/8/8/8/8/8/4K3/7k w - - 0 1".to_string();
            assert!(view.apply_info_fen_value(fen.clone(), cx));
            assert_eq!(view.tree(cx).fen(), fen);
        });
    }

    #[gpui::test]
    fn fide_modal_fetches_with_mock_http_and_closes(cx: &mut gpui::TestAppContext) {
        struct MockHttp {
            requests: Mutex<Vec<HttpRequest>>,
        }
        #[async_trait::async_trait]
        impl HttpClient for MockHttp {
            async fn send(
                &self,
                request: HttpRequest,
                _cancel: &CancelToken,
            ) -> Result<HttpResponse, HttpError> {
                self.requests.lock().unwrap().push(request);
                Ok(HttpResponse {
                    status: 200,
                    status_text: "OK".into(),
                    url: "https://lichess.org/api/fide/player".into(),
                    headers: Default::default(),
                    body: br#"[{"id":123,"name":"Carlsen, Magnus","federation":"NOR","title":"GM","year":1990,"standard":2837,"rapid":2818,"blitz":2854}]"#.to_vec(),
                })
            }
        }
        cx.update(crate::bind_keys);
        let http = Arc::new(MockHttp {
            requests: Mutex::new(Vec::new()),
        });
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.fide_http = http.clone();
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree.set_tag("White", "Carlsen").unwrap();
            });
            view.panel_tab = PanelTab::Info;
            view.refresh(true, cx);
        });
        cx.run_until_parked();
        let label = cx.debug_bounds("info-white-label").unwrap().center();
        cx.simulate_click(label, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert!(
                matches!(
                    view.info.fide.as_ref().map(|dialog| &dialog.lookup),
                    Some(FideLookup::Loaded(_))
                ),
                "lookup state: {:?}",
                view.info.fide.as_ref().map(|dialog| &dialog.lookup)
            );
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("fide-dialog").is_some());
        assert!(cx.debug_bounds("fide-loaded").is_some());
        let close = cx.debug_bounds("fide-close").unwrap().center();
        cx.simulate_click(close, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(view.info.fide.is_none()));
    }
}
