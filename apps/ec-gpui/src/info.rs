//! Editable game info panel (React `src/components/common/GameInfo.tsx` and
//! `src/components/panels/info/`), including the FIDE player lookup.

use crate::Workspace;
use crate::fide::FideDialog;
use crate::i18n::text as t;
use crate::pages::accounts::accounts_import::PgnInput;
use crate::pages::databases::fen_editor::{self, FenSearchState};
use crate::text_input::TextField;
use crate::theme;
use crate::ui::{
    activate_with_key, button, button_as, card, checkbox, icon_button, primary_button,
    tooltip_owned,
};
use ec_db::opening::OutOpening;
use ec_domain::Tree;
use gpui::{
    Context, Div, Entity, PathPromptOptions, Stateful, TextAlign, WeakEntity, Window, canvas, div,
    prelude::*, px,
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
    pub(crate) key: String,
    pub(crate) field: Entity<TextField>,
}

const STANDARD_TAGS: [&str; 10] = [
    "White",
    "WhiteElo",
    "Black",
    "BlackElo",
    "Event",
    "Round",
    "Site",
    "Date",
    "Result",
    "TimeControl",
];

fn is_custom_tag(key: &str) -> bool {
    !STANDARD_TAGS.contains(&key) && !matches!(key, "SetUp" | "FEN")
}

fn valid_tag_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|ch| ch.is_ascii_alphabetic())
        && chars
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '+' | '#' | '=' | ':' | '-'))
}

fn is_board_square(bytes: &[u8]) -> bool {
    bytes.len() == 2 && (b'a'..=b'h').contains(&bytes[0]) && (b'1'..=b'8').contains(&bytes[1])
}

fn is_san_token(token: &str) -> bool {
    let token = token.trim_end_matches(['!', '?']);
    if token.is_empty() {
        return true;
    }
    let mut body = token;
    while body.ends_with('+') || body.ends_with('#') {
        body = &body[..body.len() - 1];
    }
    if matches!(body, "O-O" | "O-O-O" | "0-0" | "0-0-0") {
        return true;
    }
    if let Some((before, after)) = body.split_once('=') {
        if !matches!(after, "Q" | "R" | "B" | "N") {
            return false;
        }
        body = before;
    }
    let bytes = body.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if matches!(bytes[0], b'K' | b'Q' | b'R' | b'B' | b'N') {
        let rest = &bytes[1..];
        if rest.len() < 2 {
            return false;
        }
        let (prefix, dest) = rest.split_at(rest.len() - 2);
        if !is_board_square(dest) {
            return false;
        }
        let prefix = prefix.strip_suffix(b"x").unwrap_or(prefix);
        if prefix.len() > 2 {
            return false;
        }
        prefix
            .iter()
            .all(|byte| (b'a'..=b'h').contains(byte) || (b'1'..=b'8').contains(byte))
    } else if bytes.len() == 2 {
        is_board_square(bytes)
    } else if bytes.len() == 4 && bytes[1] == b'x' && (b'a'..=b'h').contains(&bytes[0]) {
        is_board_square(&bytes[2..])
    } else {
        false
    }
}

/// Rejects tokens the tolerant `pgn-reader` parser would silently skip (for
/// example `not a pgn` or an out-of-board square such as `e9`). Valid tags,
/// comments, variations, NAGs and SAN tokens pass through to `Tree::parse`.
fn validate_pgn_text(text: &str) -> Result<(), String> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'{' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'}' {
                    index += 1;
                }
                if index >= bytes.len() {
                    return Err("unterminated comment".into());
                }
                index += 1;
            }
            b'}' => return Err("unexpected `}`".into()),
            b';' => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'%' => {
                let line_start = text[..index].rfind('\n').map(|p| p + 1).unwrap_or(0);
                if text[line_start..index].trim().is_empty() {
                    while index < bytes.len() && bytes[index] != b'\n' {
                        index += 1;
                    }
                } else {
                    return Err("unexpected `%`".into());
                }
            }
            b'[' => {
                let line_start = text[..index].rfind('\n').map(|p| p + 1).unwrap_or(0);
                if !text[line_start..index].trim().is_empty() {
                    return Err("unexpected `[` in movetext".into());
                }
                index += 1;
                let mut escaped = false;
                let mut closed = false;
                while index < bytes.len() {
                    let byte = bytes[index];
                    index += 1;
                    if escaped {
                        escaped = false;
                        continue;
                    }
                    if byte == b'\\' {
                        escaped = true;
                        continue;
                    }
                    if byte == b']' {
                        closed = true;
                        break;
                    }
                    if byte == b'\n' {
                        break;
                    }
                }
                if !closed {
                    return Err("unterminated tag".into());
                }
            }
            b']' => return Err("unexpected `]`".into()),
            b'(' | b')' => index += 1,
            b'$' => {
                index += 1;
                let start = index;
                while index < bytes.len() && bytes[index].is_ascii_digit() {
                    index += 1;
                }
                if start == index {
                    return Err("invalid NAG".into());
                }
            }
            byte if byte.is_ascii_whitespace() => index += 1,
            _ => {
                let start = index;
                while index < bytes.len()
                    && !bytes[index].is_ascii_whitespace()
                    && !matches!(bytes[index], b'{' | b'}' | b';' | b'[' | b']' | b'(' | b')')
                {
                    index += 1;
                }
                let mut token = &text[start..index];
                if let Some(dot) = token.find('.') {
                    let prefix = &token[..dot];
                    if !prefix.is_empty() && prefix.bytes().all(|byte| byte.is_ascii_digit()) {
                        token = token[dot..].trim_start_matches('.');
                    } else if token.bytes().all(|byte| byte == b'.') {
                        token = "";
                    }
                }
                if let Some(stripped) = token.strip_suffix('*') {
                    token = stripped;
                }
                if token.is_empty()
                    || matches!(token, "1-0" | "0-1" | "1/2-1/2" | "*")
                    || token.chars().all(|ch| ch == '!' || ch == '?')
                {
                    continue;
                }
                if !is_san_token(token) {
                    return Err(format!("unrecognized PGN token `{token}`"));
                }
            }
        }
    }
    Ok(())
}

pub(crate) struct InfoState {
    pub(crate) fields: Vec<InfoField>,
    pub(crate) custom_fields: Vec<InfoField>,
    pub(crate) add_key: Entity<TextField>,
    pub(crate) add_value: Entity<TextField>,
    pub(crate) fen: Entity<TextField>,
    pub(crate) fen_search: FenSearchState,
    pub(crate) result_open: bool,
    pub(crate) fide: Option<FideDialog>,
    pub(crate) pgn_editing: bool,
    pub(crate) pgn_error: String,
    pub(crate) pgn_editor: Entity<PgnInput>,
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
            fields.push(InfoField {
                key: spec.key.to_string(),
                field,
            });
        }
        let add_key_weak = weak.clone();
        let add_key_escape_weak = weak.clone();
        let add_value_weak = weak.clone();
        let add_value_escape_weak = weak.clone();
        let add_key = cx.new(|cx| {
            TextField::new(cx, t("Tag name"))
                .with_identity("info-custom-key", t("Tag name"))
                .without_icon()
                .with_info_input()
                .with_font_size(theme::FONT_XS)
                .with_role(gpui::Role::TextInput)
                .with_on_enter(move |window, cx| {
                    let weak = add_key_weak.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.add_info_tag(window, cx);
                        });
                    });
                })
                .with_on_escape(move |window, cx| {
                    let weak = add_key_escape_weak.clone();
                    window.defer(cx, move |_window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.cancel_info_add_tag(cx);
                        });
                    });
                })
        });
        let add_value = cx.new(|cx| {
            TextField::new(cx, t("Tag value"))
                .with_identity("info-custom-value", t("Tag value"))
                .without_icon()
                .with_info_input()
                .with_font_size(theme::FONT_XS)
                .with_role(gpui::Role::TextInput)
                .with_on_enter(move |window, cx| {
                    let weak = add_value_weak.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.add_info_tag(window, cx);
                        });
                    });
                })
                .with_on_escape(move |window, cx| {
                    let weak = add_value_escape_weak.clone();
                    window.defer(cx, move |_window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.cancel_info_add_tag(cx);
                        });
                    });
                })
        });
        let fen_weak = weak.clone();
        let fen_escape_weak = weak.clone();
        let fen_change_weak = weak.clone();
        let fen_nav_weak = weak.clone();
        let fen = cx.new(|cx| {
            TextField::new(cx, "Enter FEN")
                .with_identity("info-fen-input", "FEN search")
                .without_icon()
                .with_info_input()
                .with_fen_input()
                .with_inline()
                .with_font_size(theme::FONT_XS)
                .with_role(gpui::Role::TextInput)
                .with_on_change(move |text, cx| {
                    let weak = fen_change_weak.clone();
                    let _ = weak.update(cx, |view, cx| {
                        view.info_fen_changed(text, cx);
                    });
                })
                .with_on_nav(move |delta, cx| {
                    let weak = fen_nav_weak.clone();
                    let _ = weak.update(cx, |view, cx| {
                        view.info_fen_navigate(delta, cx);
                    });
                })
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
                            view.info_fen_escape(window, cx);
                        });
                    });
                })
        });
        let pgn_editor = cx.new(|cx| {
            PgnInput::new(cx, "PGN")
                .with_identity("info-pgn-editor", "PGN")
                .with_height(170.)
                .with_monospace()
        });
        Self {
            fields,
            custom_fields: Vec::new(),
            add_key,
            add_value,
            fen,
            fen_search: FenSearchState::default(),
            result_open: false,
            fide: None,
            pgn_editing: false,
            pgn_error: String::new(),
            pgn_editor,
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
            let text = display_value(tree, &info_field.key);
            if info_field.field.read(cx).text() != text {
                info_field
                    .field
                    .update(cx, |field, cx| field.set_text_quiet(text, cx));
            }
        }
        let fen = tree.fen();
        if self.fen.read(cx).text() != fen {
            self.fen
                .update(cx, |field, cx| field.set_text_quiet(fen, cx));
            self.fen_search.reset();
        }
        let custom_tags: Vec<(String, String)> = tree
            .tags()
            .iter()
            .filter(|(key, _)| is_custom_tag(key))
            .cloned()
            .collect();
        self.custom_fields
            .retain(|row| custom_tags.iter().any(|(key, _)| key == &row.key));
        for (key, value) in &custom_tags {
            if let Some(row) = self.custom_fields.iter().find(|row| &row.key == key) {
                if row.field.read(cx).text() != *value {
                    row.field
                        .update(cx, |field, cx| field.set_text_quiet(value.clone(), cx));
                }
            } else {
                let field = self.custom_tag_field(key, cx);
                field.update(cx, |field, cx| field.set_text_quiet(value.clone(), cx));
                self.custom_fields.push(InfoField {
                    key: key.clone(),
                    field,
                });
            }
        }
        let order: Vec<String> = custom_tags.into_iter().map(|(key, _)| key).collect();
        self.custom_fields.sort_by_key(|row| {
            order
                .iter()
                .position(|key| key == &row.key)
                .unwrap_or(usize::MAX)
        });
    }

    fn custom_tag_field(&self, key: &str, cx: &mut Context<Workspace>) -> Entity<TextField> {
        let weak = cx.weak_entity();
        let key_owned = key.to_string();
        let debug = format!("info-custom-value-{key}");
        let aria = format!("{key} value");
        let enter_key = key_owned.clone();
        let enter_weak = weak.clone();
        let escape_weak = weak;
        cx.new(|cx| {
            TextField::new(cx, "")
                .with_identity(debug, aria)
                .without_icon()
                .with_info_input()
                .with_inline()
                .with_font_size(theme::FONT_XS)
                .with_role(gpui::Role::TextInput)
                .with_on_enter(move |window, cx| {
                    let weak = enter_weak.clone();
                    let key = enter_key.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.commit_custom_tag_value(&key, window, cx);
                        });
                    });
                })
                .with_on_escape(move |window, cx| {
                    let weak = escape_weak.clone();
                    window.defer(cx, move |_window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.sync_info(cx);
                            cx.notify();
                        });
                    });
                })
        })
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
        "Date" => detail(&value),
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
        key: &str,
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

    pub(crate) fn commit_custom_tag_value(
        &mut self,
        key: &str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(row) = self.info.custom_fields.iter().find(|row| row.key == key) else {
            return false;
        };
        let raw = row.field.read(cx).text();
        let normalized = match normalize_tag_input(key, &raw) {
            Ok(value) => value,
            Err(message) => {
                self.message = t(message).into();
                self.sync_info(cx);
                cx.notify();
                return false;
            }
        };
        let value = normalized.unwrap_or_default();
        if tag_value(self.tree(cx), key).as_deref().unwrap_or("") == value {
            self.sync_info(cx);
            return true;
        }
        if self.documents[self.game].read(cx).is_play() || !self.remember_note(cx) {
            return false;
        }
        let key_owned = key.to_string();
        let result = self.info_tree_mut(false, move |tree| tree.set_tag(&key_owned, &value), cx);
        match result {
            Ok(()) => {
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

    pub(crate) fn remove_info_tag(
        &mut self,
        key: &str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.documents[self.game].read(cx).is_play() || !self.remember_note(cx) {
            return;
        }
        let key_owned = key.to_string();
        let result = self.info_tree_mut(false, move |tree| tree.set_tag(&key_owned, ""), cx);
        match result {
            Ok(()) => self.refresh(true, cx),
            Err(error) => {
                self.message = format!("{}: {error}", t("Could not update game info"));
                cx.notify();
            }
        }
    }

    pub(crate) fn add_info_tag(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let key = self.info.add_key.read(cx).text().trim().to_string();
        let value = self.info.add_value.read(cx).text().trim().to_string();
        if key.is_empty() {
            self.message = t("Tag name is required").into();
            cx.notify();
            return;
        }
        if !valid_tag_name(&key) || matches!(key.as_str(), "SetUp" | "FEN") {
            self.message = t("Invalid tag name").into();
            cx.notify();
            return;
        }
        if value.is_empty() {
            self.message = t("Tag value is required").into();
            cx.notify();
            return;
        }
        if tag_value(self.tree(cx), &key).is_some() {
            self.message = t("Tag already exists").into();
            cx.notify();
            return;
        }
        if self.documents[self.game].read(cx).is_play() || !self.remember_note(cx) {
            return;
        }
        let key_for_edit = key.clone();
        let value_for_edit = value;
        let result = self.info_tree_mut(
            false,
            move |tree| tree.set_tag(&key_for_edit, &value_for_edit),
            cx,
        );
        match result {
            Ok(()) => {
                self.info
                    .add_key
                    .update(cx, |field, cx| field.set_text_quiet(String::new(), cx));
                self.info
                    .add_value
                    .update(cx, |field, cx| field.set_text_quiet(String::new(), cx));
                self.refresh(true, cx);
            }
            Err(error) => {
                self.message = format!("{}: {error}", t("Could not update game info"));
                cx.notify();
            }
        }
    }

    pub(crate) fn cancel_info_add_tag(&mut self, cx: &mut Context<Self>) {
        self.info
            .add_key
            .update(cx, |field, cx| field.set_text_quiet(String::new(), cx));
        self.info
            .add_value
            .update(cx, |field, cx| field.set_text_quiet(String::new(), cx));
        cx.notify();
    }

    pub(crate) fn revert_info_field(
        &mut self,
        _key: &str,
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
        let key = self.info.fields[index].key.clone();
        let committed = self.commit_info_field(&key, window, cx);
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
            if self.field_visible(&self.info.fields[next].key, &tree) {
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
                self.info.fen_search.reset();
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

    pub(crate) fn info_fen_changed(&mut self, text: String, cx: &mut Context<Self>) {
        self.info
            .fen_search
            .schedule(text, cx, |view, generation, query, results, cx| {
                view.info_fen_results(generation, query, results, cx);
            });
        cx.notify();
    }

    fn info_fen_results(
        &mut self,
        generation: u64,
        query: String,
        results: Vec<OutOpening>,
        cx: &mut Context<Self>,
    ) {
        if self
            .info
            .fen_search
            .apply_results(generation, &query, results)
        {
            cx.notify();
        }
    }

    pub(crate) fn info_fen_navigate(&mut self, delta: i8, cx: &mut Context<Self>) {
        self.info.fen_search.navigate(delta);
        cx.notify();
    }

    pub(crate) fn info_fen_select(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(opening) = self.info.fen_search.results.get(index).cloned() else {
            return;
        };
        if self.apply_info_fen_value(opening.fen, cx) {
            self.info.fen_search.reset();
        }
        cx.notify();
    }

    pub(crate) fn apply_info_fen(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.documents[self.game].read(cx).is_play() {
            return;
        }
        if let Some(opening) = self.info.fen_search.selected_result().cloned() {
            if self.apply_info_fen_value(opening.fen, cx) {
                window.focus(&self.focus, cx);
            } else {
                self.reset_info_fen(window, cx);
            }
            return;
        }
        let raw = self.info.fen.read(cx).text();
        let fen = raw.trim().to_owned();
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

    pub(crate) fn info_fen_escape(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.info.fen_search.open {
            self.close_info_fen(cx);
        } else {
            self.reset_info_fen(window, cx);
        }
    }

    pub(crate) fn close_info_fen(&mut self, cx: &mut Context<Self>) {
        self.info.fen_search.close();
        cx.notify();
    }

    pub(crate) fn reset_info_fen(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let fen = self.tree(cx).fen();
        self.info
            .fen
            .update(cx, |field, cx| field.set_text_quiet(fen, cx));
        self.info.fen_search.reset();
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
                this.update_in(cx, |view, window, cx| {
                    view.import_info_diagram_with_window(path, Some(window), cx);
                })
                .ok();
            }
        })
        .detach();
    }

    #[allow(dead_code)]
    pub(crate) fn import_info_diagram(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.import_info_diagram_with_window(path, None, cx);
    }

    fn import_info_diagram_with_window(
        &mut self,
        path: PathBuf,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let request = crate::vision_model_state::VisionRequest::Info(path.clone());
        let Some(weights) = self.ensure_vision_model(request, window, cx) else {
            return;
        };
        self.recognize_info_diagram(path, weights, cx);
    }

    pub(crate) fn recognize_info_diagram(
        &mut self,
        path: PathBuf,
        weights: PathBuf,
        cx: &mut Context<Self>,
    ) {
        self.message = t("Recognizing board image…").into();
        cx.notify();
        let job = cx.background_spawn(async move {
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
                        .update(cx, |field, cx| field.set_text_quiet(fen.clone(), cx));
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

    pub(crate) fn toggle_info_pgn_edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.info.pgn_editing = !self.info.pgn_editing;
        self.info.pgn_error.clear();
        if self.info.pgn_editing {
            let tree = self.tree(cx);
            let options = self.documents[self.game].read(cx).pgn_options;
            let text = tree.to_pgn_with(options);
            self.info
                .pgn_editor
                .update(cx, |editor, cx| editor.set_text(text, cx));
            self.info
                .pgn_editor
                .update(cx, |editor, cx| editor.focus(window, cx));
        } else {
            self.focus.focus(window, cx);
        }
        cx.notify();
    }

    pub(crate) fn update_info_pgn(&mut self, cx: &mut Context<Self>) {
        let text = self.info.pgn_editor.read(cx).text();
        match self.info_tree_mut(
            true,
            |tree| {
                validate_pgn_text(&text).map_err(ec_domain::TreeError::Pgn)?;
                let parsed = Tree::parse(&text)?;
                *tree = parsed;
                Ok(())
            },
            cx,
        ) {
            Ok(()) => {
                self.info.pgn_error.clear();
                let tree = self.tree(cx);
                let options = self.documents[self.game].read(cx).pgn_options;
                let canonical = tree.to_pgn_with(options);
                self.info
                    .pgn_editor
                    .update(cx, |editor, cx| editor.set_text(canonical, cx));
            }
            Err(error) => {
                self.info.pgn_error = format!("{}: {error}", t("Invalid PGN"));
            }
        }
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
        let query = tag_value(self.tree(cx), color)
            .unwrap_or_default()
            .trim()
            .to_owned();
        let http = self.fide_http.clone();
        self.open_fide_lookup_in(|view| &mut view.info.fide, &query, color, http, cx);
    }

    pub(crate) fn close_fide(&mut self, cx: &mut Context<Self>) {
        self.close_fide_lookup_in(|view| &mut view.info.fide);
        cx.notify();
    }

    pub(crate) fn fide_dialog_overlay(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let dialog = self.info.fide.as_ref()?;
        Some(crate::fide::fide_dialog_overlay(
            dialog,
            |view, cx| view.close_fide(cx),
            cx,
        ))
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
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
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
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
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
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .hover(|d| d.bg(theme::surface_hover()))
                        .when(index == active_game, |d| d.bg(theme::primary_light()))
                        .child(label)
                        .on_click(cx.listener(move |view, _, window, cx| {
                            let tab = view.game;
                            view.request_switch_game_at(tab, index, window, cx);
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
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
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
            .text_size(px(theme::scaled_font(theme::FONT_XS)))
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
            .text_size(px(theme::scaled_font(theme::FONT_XS)))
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
        let event_text = display_value(&tree_snapshot, "Event");
        let site_text = display_value(&tree_snapshot, "Site");
        let round_text = display_value(&tree_snapshot, "Round");
        let date_text = display_value(&tree_snapshot, "Date");

        let left_col = div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .flex_grow(1.)
            .flex_basis(px(0.))
            .min_w_0()
            .child(
                div()
                    .h(px(theme::scaled_font(18.)))
                    .flex()
                    .items_center()
                    .child(white_label),
            )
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
                    .h(px(theme::scaled_font(18.)))
                    .flex()
                    .items_center()
                    .justify_end()
                    .child(black_label),
            )
            .child(black_name)
            .child(black_elo);

        // The centre column keeps Event and Site on their own flexible lines
        // so long names ellipsize (with a tooltip) rather than collide with
        // Round or Date, even in a narrow split panel.
        let event_row = div().w_full().min_w_0().flex().child(
            div()
                .id("info-event-wrap")
                .flex_1()
                .min_w_0()
                .when(!event_text.is_empty(), |d| {
                    d.tooltip(tooltip_owned(event_text.clone()))
                })
                .child(event_field),
        );
        let round_row = div()
            .flex()
            .items_center()
            .justify_end()
            .gap(px(4.))
            .min_w_0()
            .child(
                div()
                    .flex_none()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t("Round")),
            );
        let round_input = div()
            .id("info-round-wrap")
            .w(px(theme::scaled_font(44.)))
            .flex_none()
            .when(!round_text.is_empty(), |d| {
                d.tooltip(tooltip_owned(round_text.clone()))
            })
            .child(round_field);
        let round_row = round_row.child(round_input);

        let site_date_row = div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_center()
            .gap(px(6.))
            .min_w_0()
            .child(
                div()
                    .id("info-site-wrap")
                    .flex_1()
                    .min_w(px(theme::scaled_font(90.)))
                    .when(!site_text.is_empty(), |d| {
                        d.tooltip(tooltip_owned(site_text.clone()))
                    })
                    .child(site_field),
            )
            .child(
                div()
                    .id("info-date-wrap")
                    .w(px(theme::scaled_font(90.)))
                    .flex_none()
                    .when(!date_text.is_empty(), |d| {
                        d.tooltip(tooltip_owned(date_text.clone()))
                    })
                    .child(date_field),
            );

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
            .min_h(px(theme::scaled_font(24.)))
            .w_full()
            .rounded(px(theme::RADIUS_SM))
            .cursor_pointer()
            .text_size(px(theme::scaled_font(theme::FONT_SM)))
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
            .flex_grow(2.5)
            .flex_basis(px(0.))
            .min_w_0()
            .child(event_row)
            .when(has_round, |d| d.child(round_row))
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
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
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
            .gap(px(theme::scaled_font(8.)))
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
                            .w(px(theme::scaled_font(78.)))
                            .flex_none()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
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
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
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
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t("Opening for")),
                    )
                    .child(orientation_button),
            );
        }

        // Custom PGN tags: edit values inline, remove, or add a new pair.
        let mut custom_section = div().flex().flex_col().gap(px(4.)).min_w_0().child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(theme::dimmed())
                .child(t("Additional tags")),
        );
        for (index, row) in self.info.custom_fields.iter().enumerate() {
            let key = row.key.clone();
            let key_for_row = key.clone();
            let key_for_remove = key.clone();
            custom_section = custom_section.child(
                div()
                    .id(("info-custom-row", index))
                    .debug_selector(move || format!("info-custom-row-{key_for_row}"))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .min_w_0()
                    .child(
                        div()
                            .w(px(theme::scaled_font(110.)))
                            .flex_none()
                            .truncate()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::text())
                            .child(key.clone()),
                    )
                    .child(div().flex_1().min_w_0().child(row.field.clone()))
                    .child(
                        icon_button(
                            format!("info-custom-remove-{key_for_remove}"),
                            "trash",
                            "Remove tag",
                            false,
                            22.,
                        )
                        .debug_selector({
                            let debug = format!("info-custom-remove-{key_for_remove}");
                            move || debug.clone()
                        })
                        .on_click(cx.listener(
                            move |view, _, window, cx| {
                                view.remove_info_tag(&key_for_remove, window, cx);
                            },
                        )),
                    ),
            );
        }
        let add_button = button("Add")
            .debug_selector(|| "info-custom-add".into())
            .on_click(cx.listener(|view, _, window, cx| {
                view.add_info_tag(window, cx);
            }));
        custom_section = custom_section.child(
            div()
                .flex()
                .items_center()
                .gap(px(6.))
                .min_w_0()
                .child(
                    div()
                        .flex_1()
                        .min_w(px(100.))
                        .child(self.info.add_key.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(120.))
                        .child(self.info.add_value.clone()),
                )
                .child(add_button),
        );
        panel = panel.child(custom_section);

        // FEN field with opening-name autocomplete and image import button,
        // matching React's FenSearch.
        let fen_anchor = self.info.fen_search.anchor_store();
        let fen_box = div()
            .relative()
            .flex()
            .items_center()
            .gap(px(4.))
            .min_w_0()
            .h(px(36.))
            .px(px(8.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(if self.info.fen_search.open {
                theme::primary()
            } else {
                theme::border()
            })
            .bg(theme::surface())
            .child(
                canvas(
                    move |bounds, _, _| {
                        fen_anchor.set(Some(bounds));
                    },
                    |_, _, _, _| {},
                )
                .absolute()
                .inset_0(),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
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
        let fen_area = div().flex().flex_col().gap(px(4.)).min_w_0().child(fen_box);
        panel = panel.child(fen_area);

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
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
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
        let copy_value = if self.info.pgn_editing {
            self.info.pgn_editor.read(cx).text()
        } else {
            pgn_text.clone()
        };
        let copy_button = div().absolute().top(px(5.)).right(px(5.)).child(
            icon_button("info-pgn-copy", "copy", "Copy PGN", false, 24.)
                .debug_selector(|| "info-pgn-copy".into())
                .on_click(cx.listener(move |view, _, _, cx| {
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(copy_value.clone()));
                    view.message = t("PGN copied to clipboard.").into();
                    cx.notify();
                })),
        );
        let pgn_preview = if self.info.pgn_editing {
            let mut edit = div()
                .relative()
                .min_w_0()
                .child(self.info.pgn_editor.clone())
                .child(copy_button);
            let update = primary_button("info-pgn-update", "Update", "Update PGN")
                .debug_selector(|| "info-pgn-update".into())
                .on_click(cx.listener(|view, _, _, cx| view.update_info_pgn(cx)));
            let update = activate_with_key(update, cx, |view, _, cx| view.update_info_pgn(cx));
            edit = edit.child(
                div()
                    .mt(px(6.))
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap(px(8.))
                    .child(update),
            );
            if !self.info.pgn_error.is_empty() {
                edit = edit.child(
                    div()
                        .debug_selector(|| "info-pgn-error".into())
                        .mt(px(4.))
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::danger())
                        .child(self.info.pgn_error.clone()),
                );
            }
            edit
        } else {
            div()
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
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .line_height(px(theme::scaled_font(18.)))
                        .font_family("monospace")
                        .text_color(theme::text())
                        .child(pgn_text),
                )
                .child(copy_button)
        };
        let edit_toggle = button_as("info-pgn-edit", "Edit", "Edit PGN")
            .debug_selector(|| "info-pgn-edit".into())
            .when(self.info.pgn_editing, |d| {
                d.bg(theme::primary_light())
                    .border_color(theme::primary())
                    .text_color(theme::primary_light_text())
            })
            .on_click(cx.listener(|view, _, window, cx| {
                view.toggle_info_pgn_edit(window, cx);
            }));
        let edit_toggle = activate_with_key(edit_toggle, cx, |view, window, cx| {
            view.toggle_info_pgn_edit(window, cx);
        });
        panel = panel
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .min_w(px(0.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.))
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child("PGN"),
                            )
                            .child(edit_toggle),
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
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(format!("{}: {}", t("Variations"), stats.leafs))
                    .child(format!("{}: {}", t("Max Depth"), stats.depth))
                    .child(format!("{}: {}", t("Total Moves"), stats.total)),
            );
        if let Some(overlay) = fen_editor::fen_autocomplete_popover(
            "info",
            &self.info.fen_search,
            cx,
            |view, index, cx| view.info_fen_select(index, cx),
            |view, cx| view.close_info_fen(cx),
        ) {
            panel = panel.child(overlay);
        }
        panel
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PanelTab;
    use crate::fide::{FideLookup, FideSummary};
    use crate::pages::databases::fen_editor as fen_editor_test;
    use ec_accounts::{CancelToken, FidePlayer, HttpClient, HttpError, HttpRequest, HttpResponse};
    use ec_domain::PgnOptions;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    fn scroll_into_view(
        cx: &mut gpui::VisualTestContext,
        container: &'static str,
        target: &'static str,
    ) {
        for _ in 0..30 {
            let Some(area) = cx.debug_bounds(container) else {
                return;
            };
            let Some(bounds) = cx.debug_bounds(target) else {
                return;
            };
            if bounds.center().y >= area.top() && bounds.center().y <= area.bottom() {
                return;
            }
            let delta = if bounds.center().y > area.bottom() {
                -1.
            } else {
                1.
            };
            cx.simulate_event(gpui::ScrollEvent {
                position: area.center(),
                delta: gpui::ScrollDelta::Lines(gpui::point(0., delta)),
                modifiers: Default::default(),
                touch_phase: Default::default(),
                source: Default::default(),
            });
            cx.run_until_parked();
        }
    }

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
    fn info_pgn_editor_updates_tree_undo_and_rejects_invalid(cx: &mut gpui::TestAppContext) {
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
                doc.tree = tree;
                doc.custom_title = Some("Alice - Bob".into());
            });
            view.panel_tab = PanelTab::Info;
            view.refresh(true, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("info-pgn-scroll").is_some());
        assert!(cx.debug_bounds("info-pgn-edit").is_some());
        assert!(cx.debug_bounds("info-pgn-editor").is_none());

        // Enter edit mode: the textarea starts with the filtered PGN.
        let edit = cx.debug_bounds("info-pgn-edit").unwrap().center();
        cx.simulate_click(edit, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("info-pgn-editor").is_some());
        assert!(cx.debug_bounds("info-pgn-update").is_some());
        assert!(cx.debug_bounds("info-pgn-scroll").is_none());
        workspace.read_with(cx, |view, cx| {
            let text = view.info.pgn_editor.read(cx).text();
            assert!(!text.contains("1. e4"));
            assert!(text.contains("Alice"));
            assert!(text.contains("Bob"));
        });

        // Update replaces the tree as one undoable dirty edit.
        workspace.update(cx, |view, cx| {
            view.info.pgn_editor.update(cx, |editor, cx| {
                editor.set_text(
                    "[White \"Carol\"]\n[Black \"Dan\"]\n\n1. d4 d5 2. c4 *".into(),
                    cx,
                );
            });
        });
        cx.run_until_parked();
        scroll_into_view(cx, "top-panel-body", "info-pgn-update");
        let update = cx.debug_bounds("info-pgn-update").unwrap().center();
        cx.simulate_click(update, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            assert_eq!(tag_value(view.tree(cx), "White").as_deref(), Some("Carol"));
            assert_eq!(tag_value(view.tree(cx), "Black").as_deref(), Some("Dan"));
            assert_eq!(view.tree(cx).nodes()[1].san, "d4");
            assert_eq!(view.tree(cx).nodes()[3].san, "c4");
            assert!(view.dirty(0, cx));
            assert_eq!(view.documents[0].read(cx).title(cx), "Carol - Dan");
            assert!(view.info.pgn_error.is_empty());
        });

        // Undo restores the previous tree and clean savepoint.
        let board = cx.debug_bounds("e4").unwrap().center();
        cx.simulate_click(board, Default::default());
        cx.run_until_parked();
        cx.simulate_keystrokes(shortcut!("z"));
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            assert_eq!(tag_value(view.tree(cx), "White").as_deref(), Some("Alice"));
            assert_eq!(view.tree(cx).nodes().len(), 1);
            assert!(!view.dirty(0, cx));
        });

        // Invalid PGN reports an inline error and changes nothing.
        workspace.update(cx, |view, cx| {
            view.info.pgn_editor.update(cx, |editor, cx| {
                editor.set_text("1. e4 e9 *".into(), cx);
            });
        });
        cx.run_until_parked();
        scroll_into_view(cx, "top-panel-body", "info-pgn-update");
        let update = cx.debug_bounds("info-pgn-update").unwrap().center();
        cx.simulate_click(update, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            assert!(view.info.pgn_error.contains("Invalid PGN"));
            assert_eq!(tag_value(view.tree(cx), "White").as_deref(), Some("Alice"));
            assert_eq!(view.tree(cx).nodes().len(), 1);
            assert!(!view.dirty(0, cx));
        });
        assert!(cx.debug_bounds("info-pgn-error").is_some());

        // Toggle back to the read-only preview.
        let edit = cx.debug_bounds("info-pgn-edit").unwrap().center();
        cx.simulate_click(edit, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("info-pgn-scroll").is_some());
        assert!(cx.debug_bounds("info-pgn-editor").is_none());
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

    #[gpui::test]
    fn info_fen_autocomplete_is_debounced_keyboard_navigable_and_selects(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(crate::bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].clone();
            doc.update(cx, |doc, _| doc.new_tab = false);
            view.panel_tab = PanelTab::Info;
            view.refresh(true, cx);
        });
        cx.run_until_parked();
        let field = cx.debug_bounds("info-fen-input").unwrap().center();
        cx.simulate_click(field, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("bongcloud");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            cx.executor()
                .advance_clock(std::time::Duration::from_millis(25));
            cx.run_until_parked();
            let done = workspace.read_with(cx, |view, _| {
                !view.info.fen_search.loading && !view.info.fen_search.results.is_empty()
            });
            if done {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "opening search timed out"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let expected = workspace.read_with(cx, |view, _| {
            assert!(view.info.fen_search.open);
            assert!(view.info.fen_search.results.len() <= fen_editor_test::MAX_OPENING_RESULTS);
            assert!(
                view.info
                    .fen_search
                    .results
                    .iter()
                    .any(|opening| opening.name == "Bongcloud Attack")
            );
            view.info.fen_search.results[0].fen.clone()
        });
        let options_bounds = cx
            .debug_bounds("info-fen-options")
            .expect("floating autocomplete popover");
        let field_bounds = cx.debug_bounds("info-fen-input").unwrap();
        assert!(
            options_bounds.origin.y >= field_bounds.bottom() - px(1.),
            "popover should anchor below the FEN field: {options_bounds:?} vs {field_bounds:?}"
        );
        assert!(cx.debug_bounds("info-fen-option-0").is_some());

        // ArrowDown highlights the first result and Enter loads its position.
        cx.simulate_keystrokes("down");
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert_eq!(view.info.fen_search.selected, Some(0));
        });
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).fen(), expected);
            assert!(!view.info.fen_search.open);
            assert_eq!(view.info.fen.read(cx).text(), expected);
            assert!(view.dirty(0, cx));
        });

        // Escape closes the suggestion list without changing the position.
        let field = cx.debug_bounds("info-fen-input").unwrap().center();
        cx.simulate_click(field, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("bongcloud");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            cx.executor()
                .advance_clock(std::time::Duration::from_millis(25));
            cx.run_until_parked();
            let done = workspace.read_with(cx, |view, _| {
                !view.info.fen_search.loading && !view.info.fen_search.results.is_empty()
            });
            if done {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "opening search timed out"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.info.fen_search.open);
            assert_eq!(view.tree(cx).fen(), expected);
        });

        // Clicking outside the floating popover closes it.
        let field = cx.debug_bounds("info-fen-input").unwrap().center();
        cx.simulate_click(field, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("bongcloud");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            cx.executor()
                .advance_clock(std::time::Duration::from_millis(25));
            cx.run_until_parked();
            let done = workspace.read_with(cx, |view, _| {
                !view.info.fen_search.loading && !view.info.fen_search.results.is_empty()
            });
            if done {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "opening search timed out"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let custom_key = cx.debug_bounds("info-custom-key").unwrap().center();
        cx.simulate_click(custom_key, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.info.fen_search.open);
            assert_eq!(view.tree(cx).fen(), expected);
        });

        // Typing a FEN directly and pressing Enter applies it without a
        // selection; invalid FENs are rejected and the field reverts.
        let field = cx.debug_bounds("info-fen-input").unwrap().center();
        cx.simulate_click(field, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        let custom = "8/8/8/8/8/8/4K3/7k w - - 0 1";
        cx.simulate_input(custom);
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).fen(), custom);
        });
        let field = cx.debug_bounds("info-fen-input").unwrap().center();
        cx.simulate_click(field, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("not a fen");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).fen(), custom);
            assert_eq!(view.info.fen.read(cx).text(), custom);
            assert!(!view.message.is_empty());
        });
    }

    #[gpui::test]
    fn info_header_wraps_round_and_ellipsizes_long_event_site_in_narrow_150(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(crate::bind_keys);
        theme::apply_appearance("dark", "blue", 150);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.new_tab = false;
                let mut tree = doc.tree.clone();
                tree.set_tag("Event", "World Corporate Chess Championship 2026 Finals")
                    .unwrap();
                tree.set_tag("Site", "Some Extremely Long Tournament Venue Name Hall B")
                    .unwrap();
                tree.set_tag("Date", "2024.05.??").unwrap();
                tree.set_tag("Round", "12").unwrap();
                tree.set_tag("White", "Alexandra Longname-Player").unwrap();
                tree.set_tag("Black", "Bartholomew Longname-Player")
                    .unwrap();
                doc.tree = tree;
            });
            view.preferences.board_split_ratio = 0.74;
            view.panel_tab = PanelTab::Info;
            view.refresh(true, cx);
        });
        cx.run_until_parked();
        let trigger = cx
            .debug_bounds("info-result-trigger")
            .expect("result trigger");
        let event = cx.debug_bounds("info-event").expect("event field");
        let round = cx.debug_bounds("info-round").expect("round field");
        let site = cx.debug_bounds("info-site").expect("site field");
        let date = cx.debug_bounds("info-date").expect("date field");
        // Round sits on its own line below the event field.
        assert!(
            round.origin.y >= event.bottom() - px(1.),
            "round should not collide with event: {round:?} vs {event:?}"
        );
        // Event and site fields fit inside the centre column and do not
        // overlap adjacent controls.
        assert!(event.left() >= trigger.left() && event.right() <= trigger.right());
        assert!(site.left() >= trigger.left() && site.right() <= trigger.right());
        assert!(date.left() >= trigger.left() && date.right() <= trigger.right());
        let overlap =
            site.right() > date.left() && site.bottom() > date.top() && date.bottom() > site.top();
        assert!(!overlap, "site and date overlap: {site:?} {date:?}");
        theme::apply_appearance("dark", "blue", 100);
    }

    #[gpui::test]
    fn info_custom_tags_partial_dates_and_result_sync(cx: &mut gpui::TestAppContext) {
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
                tree.set_tag("Date", "2024.??.??").unwrap();
                doc.tree = tree;
                doc.custom_title = Some("Alice - Bob".into());
            });
            view.panel_tab = PanelTab::Info;
            view.refresh(true, cx);
        });
        cx.run_until_parked();
        // Partial PGN dates stay visible instead of being hidden as unknown.
        workspace.update(cx, |view, cx| {
            assert_eq!(
                view.info.field("Date").unwrap().read(cx).text(),
                "2024.??.??"
            );
        });
        let date = cx.debug_bounds("info-date").unwrap().center();
        cx.simulate_click(date, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("2024.05.??");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(
                tag_value(view.tree(cx), "Date").as_deref(),
                Some("2024.05.??")
            );
            assert_eq!(
                view.info.field("Date").unwrap().read(cx).text(),
                "2024.05.??"
            );
        });

        // Add a custom tag through the key/value row.
        let key = cx.debug_bounds("info-custom-key").unwrap().center();
        cx.simulate_click(key, Default::default());
        cx.simulate_input("Annotator");
        let value = cx.debug_bounds("info-custom-value").unwrap().center();
        cx.simulate_click(value, Default::default());
        cx.simulate_input("Martin");
        let add = cx.debug_bounds("info-custom-add").unwrap().center();
        cx.simulate_click(add, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(
                tag_value(view.tree(cx), "Annotator").as_deref(),
                Some("Martin")
            );
            assert!(view.dirty(0, cx));
            assert_eq!(
                view.info.add_key.read(cx).text(),
                "",
                "add form resets after adding"
            );
        });
        assert!(cx.debug_bounds("info-custom-row-Annotator").is_some());
        assert!(cx.debug_bounds("info-custom-value-Annotator").is_some());
        workspace.update(cx, |view, cx| {
            assert_eq!(view.info.custom_fields[0].field.read(cx).text(), "Martin");
        });

        // Inline edit + Enter commits the new value; Escape reverts.
        let custom_value = cx
            .debug_bounds("info-custom-value-Annotator")
            .unwrap()
            .center();
        cx.simulate_click(custom_value, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("Annotator One");
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(
                tag_value(view.tree(cx), "Annotator").as_deref(),
                Some("Martin")
            );
        });
        let custom_value = cx
            .debug_bounds("info-custom-value-Annotator")
            .unwrap()
            .center();
        cx.simulate_click(custom_value, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("Annotator One");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(
                tag_value(view.tree(cx), "Annotator").as_deref(),
                Some("Annotator One")
            );
        });

        // Remove the custom tag, then undo restores it.
        let remove = cx
            .debug_bounds("info-custom-remove-Annotator")
            .unwrap()
            .center();
        cx.simulate_click(remove, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(tag_value(view.tree(cx), "Annotator").is_none());
            assert!(view.dirty(0, cx));
        });
        assert!(cx.debug_bounds("info-custom-row-Annotator").is_none());
        let board_square = cx.debug_bounds("e4").unwrap().center();
        cx.simulate_click(board_square, Default::default());
        cx.run_until_parked();
        cx.simulate_keystrokes(shortcut!("z"));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(
                tag_value(view.tree(cx), "Annotator").as_deref(),
                Some("Annotator One")
            );
        });

        // Invalid tag names and empty values are rejected with a message.
        let key = cx.debug_bounds("info-custom-key").unwrap().center();
        cx.simulate_click(key, Default::default());
        cx.simulate_input("Bad Tag");
        let value = cx.debug_bounds("info-custom-value").unwrap().center();
        cx.simulate_click(value, Default::default());
        cx.simulate_input("x");
        let add = cx.debug_bounds("info-custom-add").unwrap().center();
        cx.simulate_click(add, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(tag_value(view.tree(cx), "Bad Tag").is_none());
            assert!(!view.message.is_empty());
            view.info
                .add_key
                .update(cx, |field, cx| field.set_text_quiet(String::new(), cx));
            view.info
                .add_value
                .update(cx, |field, cx| field.set_text_quiet(String::new(), cx));
        });

        // Result edits keep the tag and the movetext outcome in sync.
        let trigger = cx.debug_bounds("info-result-trigger").unwrap().center();
        cx.simulate_click(trigger, Default::default());
        cx.run_until_parked();
        let option = cx.debug_bounds("info-result-0-1").unwrap().center();
        cx.simulate_click(option, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).result(), "0-1");
            assert_eq!(tag_value(view.tree(cx), "Result").as_deref(), Some("0-1"));
            assert!(view.tree(cx).to_pgn().ends_with("0-1"));
        });
    }
}
