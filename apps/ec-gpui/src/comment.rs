// Adapted from GPUI `examples/input.rs` (Apache-2.0, Copyright Zed Industries, Inc.).

use std::ops::Range;

use crate::i18n::text as t;
use crate::theme;
use crate::ui::{activate_with_key, icon_button, tooltip};
use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, ElementId, ElementInputHandler, Entity,
    EntityInputHandler, FocusHandle, Focusable, FontStyle, FontWeight, GlobalElementId, Hsla,
    KeyBinding, LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad,
    Pixels, Point, SharedString, Stateful, Style, StyledText, TextLayout, TextRun, TextStyle,
    UTF16Selection, UnderlineStyle, Window, actions, div, fill, point, prelude::*, px, relative,
    size,
};
use unicode_segmentation::UnicodeSegmentation;

actions!(
    comment,
    [
        Backspace,
        Delete,
        Left,
        Right,
        Up,
        Down,
        SelectLeft,
        SelectRight,
        SelectUp,
        SelectDown,
        SelectAll,
        Home,
        End,
        Enter,
        ToggleBold,
        ToggleItalic,
        ShowCharacterPalette,
        Paste,
        Cut,
        Copy,
        Undo,
        Redo,
        ToggleLink,
    ]
);

const KEY_CONTEXT: &str = "Comment";

/// Registers scoped keybindings for the comment input.
pub fn init(cx: &mut App) {
    let scope = Some(KEY_CONTEXT);
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, scope),
        KeyBinding::new("delete", Delete, scope),
        KeyBinding::new("left", Left, scope),
        KeyBinding::new("right", Right, scope),
        KeyBinding::new("up", Up, scope),
        KeyBinding::new("down", Down, scope),
        KeyBinding::new("shift-left", SelectLeft, scope),
        KeyBinding::new("shift-right", SelectRight, scope),
        KeyBinding::new("shift-up", SelectUp, scope),
        KeyBinding::new("shift-down", SelectDown, scope),
        KeyBinding::new(shortcut!("a"), SelectAll, scope),
        KeyBinding::new(shortcut!("v"), Paste, scope),
        KeyBinding::new(shortcut!("c"), Copy, scope),
        KeyBinding::new(shortcut!("x"), Cut, scope),
        KeyBinding::new(shortcut!("z"), Undo, scope),
        KeyBinding::new(shortcut!("shift-z"), Redo, scope),
        KeyBinding::new("ctrl-y", Redo, scope),
        KeyBinding::new(shortcut!("b"), ToggleBold, scope),
        KeyBinding::new(shortcut!("i"), ToggleItalic, scope),
        KeyBinding::new(shortcut!("k"), ToggleLink, scope),
        KeyBinding::new("home", Home, scope),
        KeyBinding::new("end", End, scope),
        KeyBinding::new("enter", Enter, scope),
        KeyBinding::new("shift-enter", Enter, scope),
        KeyBinding::new("ctrl-cmd-space", ShowCharacterPalette, scope),
    ]);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SpanStyle {
    bold: bool,
    italic: bool,
    link: bool,
    underline: bool,
    marker: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StyledSpan {
    range: Range<usize>,
    style: SpanStyle,
}

fn push_span(spans: &mut Vec<StyledSpan>, range: Range<usize>, style: SpanStyle) {
    if range.is_empty() {
        return;
    }
    if let Some(last) = spans.last_mut()
        && last.range.end == range.start
        && last.style == style
    {
        last.range.end = range.end;
        return;
    }
    spans.push(StyledSpan { range, style });
}

fn find_marker_closer(text: &str, from: usize, end: usize, marker: &str) -> Option<usize> {
    if from >= end {
        return None;
    }
    text[from..end].find(marker).map(|offset| from + offset)
}

fn find_italic_closer(text: &str, from: usize, end: usize) -> Option<usize> {
    let mut i = from;
    while i < end {
        if text[i..end].starts_with("**") {
            i += 2;
            continue;
        }
        if text[i..end].starts_with('*') {
            return Some(i);
        }
        let ch = text[i..end].chars().next()?;
        i += ch.len_utf8();
    }
    None
}

/// Finds a Markdown link `[label](url)` starting at `start`. Returns
/// `(label_start, label_end, link_end)` byte offsets.
fn link_parts(text: &str, start: usize, end: usize) -> Option<(usize, usize, usize)> {
    if !text[start..end].starts_with('[') {
        return None;
    }
    let label_start = start + 1;
    let close_label = text[label_start..end].find("](")? + label_start;
    if close_label == label_start {
        return None;
    }
    let url_start = close_label + 2;
    let close_paren = text[url_start..end].find(')')? + url_start;
    if close_paren == url_start {
        return None;
    }
    Some((label_start, close_label, close_paren + 1))
}

fn parse_spans(
    text: &str,
    start: usize,
    end: usize,
    style: SpanStyle,
    spans: &mut Vec<StyledSpan>,
) {
    let mut i = start;
    let mut plain_start = start;
    while i < end {
        let rest = &text[i..end];
        if rest.starts_with('[')
            && let Some((label_start, close_label, link_end)) = link_parts(text, i, end)
        {
            push_span(spans, plain_start..i, style);
            let marker_style = SpanStyle {
                marker: true,
                ..SpanStyle::default()
            };
            push_span(spans, i..label_start, marker_style);
            parse_spans(
                text,
                label_start,
                close_label,
                SpanStyle {
                    bold: style.bold,
                    italic: style.italic,
                    link: true,
                    underline: true,
                    marker: false,
                },
                spans,
            );
            push_span(spans, close_label..link_end, marker_style);
            i = link_end;
            plain_start = i;
            continue;
        }
        if rest.starts_with("++")
            && let Some(close) = find_marker_closer(text, i + 2, end, "++")
            && close > i + 2
        {
            push_span(spans, plain_start..i, style);
            let marker_style = SpanStyle {
                marker: true,
                ..SpanStyle::default()
            };
            push_span(spans, i..i + 2, marker_style);
            parse_spans(
                text,
                i + 2,
                close,
                SpanStyle {
                    bold: style.bold,
                    italic: style.italic,
                    link: style.link,
                    underline: true,
                    marker: false,
                },
                spans,
            );
            push_span(spans, close..close + 2, marker_style);
            i = close + 2;
            plain_start = i;
            continue;
        }
        let opener = if rest.starts_with("***") {
            find_marker_closer(text, i + 3, end, "***").map(|close| {
                (
                    3,
                    close,
                    SpanStyle {
                        bold: true,
                        italic: true,
                        link: false,
                        underline: false,
                        marker: false,
                    },
                )
            })
        } else if rest.starts_with("**") {
            find_marker_closer(text, i + 2, end, "**").map(|close| {
                (
                    2,
                    close,
                    SpanStyle {
                        bold: true,
                        italic: false,
                        link: false,
                        underline: false,
                        marker: false,
                    },
                )
            })
        } else if rest.starts_with('*') {
            find_italic_closer(text, i + 1, end).map(|close| {
                (
                    1,
                    close,
                    SpanStyle {
                        bold: false,
                        italic: true,
                        link: false,
                        underline: false,
                        marker: false,
                    },
                )
            })
        } else {
            None
        };

        if let Some((open_len, close, inner_style)) = opener
            && close > i + open_len
        {
            push_span(spans, plain_start..i, style);
            let marker_style = SpanStyle {
                marker: true,
                ..SpanStyle::default()
            };
            push_span(spans, i..i + open_len, marker_style);
            parse_spans(
                text,
                i + open_len,
                close,
                SpanStyle {
                    bold: style.bold || inner_style.bold,
                    italic: style.italic || inner_style.italic,
                    link: style.link,
                    underline: style.underline,
                    marker: false,
                },
                spans,
            );
            push_span(spans, close..close + open_len, marker_style);
            i = close + open_len;
            plain_start = i;
            continue;
        }

        let ch = text[i..end].chars().next().unwrap();
        i += ch.len_utf8();
    }

    push_span(spans, plain_start..end, style);
}

fn styled_spans(text: &str) -> Vec<StyledSpan> {
    let mut spans = Vec::new();
    parse_spans(text, 0, text.len(), SpanStyle::default(), &mut spans);
    spans
}

fn normalize_newlines(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_owned();
    }
    let mut normalized = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            normalized.push('\n');
        } else {
            normalized.push(ch);
        }
    }
    normalized
}

fn adjacent_stars_before(text: &str, pos: usize) -> usize {
    text.as_bytes()[..pos]
        .iter()
        .rev()
        .take_while(|&&byte| byte == b'*')
        .count()
}

fn adjacent_stars_after(text: &str, pos: usize) -> usize {
    text.as_bytes()[pos..]
        .iter()
        .take_while(|&&byte| byte == b'*')
        .count()
}

fn toggle_markers(text: &str, selected: Range<usize>, bold: bool) -> (String, Range<usize>) {
    let start = selected.start.min(text.len());
    let end = selected.end.max(start).min(text.len());
    let marker = if bold { "**" } else { "*" };
    let marker_len = marker.len();

    if start == end {
        let mut updated = String::with_capacity(text.len() + marker_len * 2);
        updated.push_str(&text[..start]);
        updated.push_str(marker);
        updated.push_str(marker);
        updated.push_str(&text[start..]);
        let cursor = start + marker_len;
        return (updated, cursor..cursor);
    }

    let before = &text[..start];
    let selected_text = &text[start..end];
    let after = &text[end..];

    let has_outside = if bold {
        adjacent_stars_before(text, start) >= 2 && adjacent_stars_after(text, end) >= 2
    } else {
        let before_count = adjacent_stars_before(text, start);
        let after_count = adjacent_stars_after(text, end);
        (before_count == 1 && after_count == 1) || (before_count == 3 && after_count == 3)
    };

    if has_outside {
        let mut updated = String::with_capacity(text.len().saturating_sub(marker_len * 2));
        updated.push_str(&text[..start - marker_len]);
        updated.push_str(selected_text);
        updated.push_str(&text[end + marker_len..]);
        return (updated, (start - marker_len)..(end - marker_len));
    }

    let selected_wrapped = selected_text.len() >= marker_len * 2
        && selected_text.starts_with(marker)
        && selected_text.ends_with(marker)
        && (bold || (!selected_text.starts_with("**") && !selected_text.ends_with("**")));
    if selected_wrapped {
        let mut updated = String::with_capacity(text.len().saturating_sub(marker_len * 2));
        updated.push_str(before);
        updated.push_str(&selected_text[marker_len..selected_text.len() - marker_len]);
        updated.push_str(after);
        return (updated, start..end - marker_len * 2);
    }

    let mut updated = String::with_capacity(text.len() + marker_len * 2);
    updated.push_str(before);
    updated.push_str(marker);
    updated.push_str(selected_text);
    updated.push_str(marker);
    updated.push_str(after);
    (updated, (start + marker_len)..(end + marker_len))
}

fn toggle_link_markdown(text: &str, selected: Range<usize>, url: &str) -> (String, Range<usize>) {
    let start = selected.start.min(text.len());
    let end = selected.end.max(start).min(text.len());
    let before = &text[..start];
    let selected_text = &text[start..end];
    let after = &text[end..];
    let url = {
        let url = url.trim();
        if url.starts_with("http://") || url.starts_with("https://") {
            url
        } else {
            "https://example.com"
        }
    };

    if start == end {
        let insertion = format!("[text]({url})");
        let mut updated = String::with_capacity(text.len() + insertion.len());
        updated.push_str(before);
        updated.push_str(&insertion);
        updated.push_str(after);
        return (updated, start + 1..start + 5);
    }

    if let Some((label_start, label_end, link_end)) =
        link_parts(selected_text, 0, selected_text.len())
        && link_end == selected_text.len()
    {
        let label = &selected_text[label_start..label_end];
        let mut updated =
            String::with_capacity(text.len().saturating_sub(selected_text.len() - label.len()));
        updated.push_str(before);
        updated.push_str(label);
        updated.push_str(after);
        return (updated, start..start + label.len());
    }

    let insertion = format!("[{selected_text}]({url})");
    let mut updated = String::with_capacity(text.len() + insertion.len());
    updated.push_str(before);
    updated.push_str(&insertion);
    updated.push_str(after);
    let url_start = start + selected_text.len() + 3;
    (updated, url_start..url_start + url.len())
}

fn visible_markdown(text: &str) -> (String, Vec<StyledSpan>, Vec<usize>) {
    let spans = styled_spans(text);
    let mut visible = String::new();
    let mut visible_spans = Vec::new();
    let mut source_offsets = Vec::new();
    for span in spans {
        if span.style.marker {
            continue;
        }
        if source_offsets.is_empty() {
            source_offsets.push(span.range.start);
        } else if let Some(last) = source_offsets.last_mut() {
            *last = span.range.start;
        }
        let source = &text[span.range.clone()];
        let visible_start = visible.len();
        visible.push_str(source);
        let visible_end = visible.len();
        push_span(&mut visible_spans, visible_start..visible_end, span.style);
        for byte in 1..=source.len() {
            source_offsets.push(span.range.start + byte);
        }
    }
    if source_offsets.is_empty() {
        source_offsets.push(0);
    } else if let Some(last) = source_offsets.last_mut() {
        *last = text.len();
    }
    (visible, visible_spans, source_offsets)
}

fn build_runs_for_spans(
    display_text: &str,
    spans: &[StyledSpan],
    style: &TextStyle,
    base_color: Hsla,
    marked_range: Option<&Range<usize>>,
    font_family: &SharedString,
) -> Vec<TextRun> {
    let marked = marked_range.filter(|range| !range.is_empty());
    let mut runs = Vec::new();
    for span in spans {
        let mut cuts = vec![span.range.start, span.range.end];
        if let Some(marked) = marked {
            let start = marked.start.clamp(span.range.start, span.range.end);
            let end = marked.end.clamp(span.range.start, span.range.end);
            if start < end {
                cuts.push(start);
                cuts.push(end);
            }
        }
        cuts.sort_unstable();
        cuts.dedup();

        for cut in cuts.windows(2) {
            let range = cut[0]..cut[1];
            if range.is_empty() {
                continue;
            }
            let marked_piece =
                marked.is_some_and(|marked| marked.start <= range.start && range.end <= marked.end);
            let color = if span.style.marker {
                Hsla::from(theme::dimmed().opacity(0.45))
            } else if span.style.link {
                Hsla::from(theme::primary_light_text())
            } else {
                base_color
            };
            let mut font = style.font();
            font.family = font_family.clone();
            if span.style.bold {
                font.weight = FontWeight::BOLD;
            }
            if span.style.italic {
                font.style = FontStyle::Italic;
            }
            runs.push(TextRun {
                len: range.end - range.start,
                font,
                color,
                background_color: None,
                underline: (!span.style.marker
                    && (marked_piece || span.style.link || span.style.underline))
                    .then_some(UnderlineStyle {
                        color: Some(color),
                        thickness: px(1.0),
                        wavy: false,
                    }),
                strikethrough: None,
            });
        }
    }
    let _ = display_text;
    runs
}

fn build_runs(
    source_text: &str,
    style: &TextStyle,
    base_color: Hsla,
    marked_range: Option<&Range<usize>>,
    is_placeholder: bool,
    show_markers: bool,
    font_family: &SharedString,
) -> (String, Vec<TextRun>, Option<Vec<usize>>) {
    if is_placeholder {
        let span = StyledSpan {
            range: 0..source_text.len(),
            style: SpanStyle::default(),
        };
        let runs = build_runs_for_spans(source_text, &[span], style, base_color, None, font_family);
        return (source_text.to_string(), runs, None);
    }
    if show_markers {
        let spans = styled_spans(source_text);
        let runs = build_runs_for_spans(
            source_text,
            &spans,
            style,
            base_color,
            marked_range,
            font_family,
        );
        (source_text.to_string(), runs, None)
    } else {
        let (visible, spans, offsets) = visible_markdown(source_text);
        let runs = build_runs_for_spans(&visible, &spans, style, base_color, None, font_family);
        (visible, runs, Some(offsets))
    }
}

#[derive(Clone)]
struct CommentSnapshot {
    content: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditGroup {
    Insert,
    Delete,
    Ime,
}

#[derive(Clone)]
struct CachedLayout {
    text: SharedString,
    placeholder: bool,
    bounds: Bounds<Pixels>,
    layout: TextLayout,
    /// When the editor is unfocused, display text omits markdown markers;
    /// these byte offsets map the visible preview back to the stored text.
    source_offsets: Option<Vec<usize>>,
}

pub struct Comment {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<CachedLayout>,
    is_selecting: bool,
    undo_stack: Vec<CommentSnapshot>,
    redo_stack: Vec<CommentSnapshot>,
    last_edit: Option<EditGroup>,
}

impl Comment {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self {
            focus_handle: cx.focus_handle().tab_stop(true),
            content: "".into(),
            placeholder: crate::i18n::text_owned("Add a comment...").into(),
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            is_selecting: false,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            last_edit: None,
        }
    }

    pub fn set_text(&mut self, text: String, cx: &mut Context<Self>) {
        self.content = text.into();
        self.selected_range = self.content.len()..self.content.len();
        self.selection_reversed = false;
        self.marked_range = None;
        self.last_layout = None;
        self.is_selecting = false;
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.last_edit = None;
        cx.notify();
    }

    fn snapshot(&self) -> CommentSnapshot {
        CommentSnapshot {
            content: self.content.clone(),
            selected_range: self.selected_range.clone(),
            selection_reversed: self.selection_reversed,
        }
    }

    fn restore_snapshot(
        &mut self,
        snapshot: CommentSnapshot,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.content = snapshot.content;
        self.selected_range = snapshot.selected_range;
        self.selection_reversed = snapshot.selection_reversed;
        self.marked_range = None;
        self.last_edit = None;
        window.notify_text_input_changed(&self.focus_handle);
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn record_undo(&mut self, group: Option<EditGroup>) {
        let coalesce = group.is_some() && group == self.last_edit && !self.undo_stack.is_empty();
        if !coalesce {
            if self.undo_stack.len() >= 128 {
                self.undo_stack.remove(0);
            }
            self.undo_stack.push(self.snapshot());
        }
        self.redo_stack.clear();
        self.last_edit = group;
    }

    pub fn text(&self) -> String {
        self.content.to_string()
    }

    pub fn focus(&self, window: &mut Window, cx: &mut App) {
        window.focus(&self.focus_handle, cx);
    }

    fn left(&mut self, _: &Left, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.start, window, cx);
        }
    }

    fn right(&mut self, _: &Right, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), window, cx);
        } else {
            self.move_to(self.selected_range.end, window, cx);
        }
    }

    fn vertical_index(&self, direction: i32) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let fallback = if direction < 0 { 0 } else { self.content.len() };
        let Some(cache) = self.last_layout.as_ref() else {
            return fallback;
        };
        if cache.placeholder || cache.text != self.content {
            return fallback;
        }
        let cursor = self.cursor_offset().min(self.content.len());
        let Some(position) = cache.layout.position_for_index(cursor) else {
            return fallback;
        };
        let bounds = cache.bounds;
        let min_y = bounds.top();
        let max_y = (bounds.bottom() - px(1.)).max(min_y);
        let raw_y = position.y + cache.layout.line_height() * direction as f32;
        let target_y = if raw_y < min_y {
            min_y
        } else if raw_y > max_y {
            max_y
        } else {
            raw_y
        };
        let target = point(position.x, target_y);
        match cache.layout.index_for_position(target) {
            Ok(index) | Err(index) => index.min(self.content.len()),
        }
    }

    fn up(&mut self, _: &Up, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.vertical_index(-1);
        self.move_to(offset, window, cx);
    }

    fn down(&mut self, _: &Down, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.vertical_index(1);
        self.move_to(offset, window, cx);
    }

    fn select_up(&mut self, _: &SelectUp, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.vertical_index(-1);
        self.select_to(offset, window, cx);
    }

    fn select_down(&mut self, _: &SelectDown, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.vertical_index(1);
        self.select_to(offset, window, cx);
    }

    fn select_left(&mut self, _: &SelectLeft, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        self.select_to(self.previous_boundary(self.cursor_offset()), window, cx);
    }

    fn select_right(&mut self, _: &SelectRight, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        self.select_to(self.next_boundary(self.cursor_offset()), window, cx);
    }

    fn select_all(&mut self, _: &SelectAll, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        self.move_to(0, window, cx);
        self.select_to(self.content.len(), window, cx);
    }

    fn line_start(&self, offset: usize) -> usize {
        self.content[..offset.min(self.content.len())]
            .rfind('\n')
            .map(|index| index + 1)
            .unwrap_or(0)
    }

    fn line_end(&self, offset: usize) -> usize {
        let offset = offset.min(self.content.len());
        self.content[offset..]
            .find('\n')
            .map(|index| offset + index)
            .unwrap_or(self.content.len())
    }

    fn home(&mut self, _: &Home, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.line_start(self.cursor_offset());
        self.move_to(offset, window, cx);
    }

    fn end(&mut self, _: &End, window: &mut Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        let offset = self.line_end(self.cursor_offset());
        self.move_to(offset, window, cx);
    }

    fn enter(&mut self, _: &Enter, window: &mut Window, cx: &mut Context<Self>) {
        self.replace_text_in_range(None, "\n", window, cx);
    }

    fn apply_toggle(&mut self, bold: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.record_undo(None);
        let (text, selection) = toggle_markers(&self.content, self.selected_range.clone(), bold);
        self.content = text.into();
        self.selected_range = selection;
        self.selection_reversed = false;
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn apply_link(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let url = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .unwrap_or_default();
        self.record_undo(None);
        let (text, selection) =
            toggle_link_markdown(&self.content, self.selected_range.clone(), &url);
        self.content = text.into();
        self.selected_range = selection;
        self.selection_reversed = false;
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn toggle_link(&mut self, _: &ToggleLink, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_link(window, cx);
    }

    fn undo(&mut self, _: &Undo, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(previous) = self.undo_stack.pop() {
            let current = self.snapshot();
            self.redo_stack.push(current);
            self.restore_snapshot(previous, window, cx);
        }
    }

    fn redo(&mut self, _: &Redo, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(next) = self.redo_stack.pop() {
            let current = self.snapshot();
            self.undo_stack.push(current);
            self.restore_snapshot(next, window, cx);
        }
    }

    fn toggle_bold(&mut self, _: &ToggleBold, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_toggle(true, window, cx);
    }

    fn toggle_italic(&mut self, _: &ToggleItalic, window: &mut Window, cx: &mut Context<Self>) {
        self.apply_toggle(false, window, cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let prev = self.previous_boundary(self.cursor_offset());
            if self.cursor_offset() == prev {
                window.play_system_bell();
                return;
            }
            self.select_to(prev, window, cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let next = self.next_boundary(self.cursor_offset());
            if self.cursor_offset() == next {
                window.play_system_bell();
                return;
            }
            self.select_to(next, window, cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus(window, cx);
        self.last_edit = None;
        self.is_selecting = true;
        window.request_virtual_keyboard();
        if event.modifiers.shift {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        } else {
            self.move_to(self.index_for_mouse_position(event.position), window, cx);
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        }
    }

    fn show_character_palette(
        &mut self,
        _: &ShowCharacterPalette,
        window: &mut Window,
        _: &mut Context<Self>,
    ) {
        window.show_character_palette();
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.replace_text_in_range(None, &text, window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn move_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        self.last_edit = None;
        self.selected_range = offset..offset;
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let Some(cache) = self.last_layout.as_ref() else {
            return 0;
        };
        if cache.placeholder {
            return 0;
        }
        if cache.text != self.content && cache.source_offsets.is_none() {
            return 0;
        }
        if position.y < cache.bounds.top() {
            return 0;
        }
        if position.y > cache.bounds.bottom() {
            return self.content.len();
        }
        let visible_index = match cache.layout.index_for_position(position) {
            Ok(index) | Err(index) => index.min(cache.text.len()),
        };
        if let Some(offsets) = &cache.source_offsets {
            offsets
                .get(visible_index)
                .copied()
                .unwrap_or(self.content.len())
                .min(self.content.len())
        } else {
            visible_index.min(self.content.len())
        }
    }

    fn select_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        if self.selection_reversed {
            self.selected_range.start = offset;
        } else {
            self.selected_range.end = offset;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;
        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }
        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;
        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }
        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }
}

#[allow(clippy::too_many_arguments)]
fn selection_rect_for_row(
    rects: &mut Vec<Bounds<Pixels>>,
    wrapped: &gpui::WrappedLineLayout,
    line_start: usize,
    row_start: usize,
    row_end: usize,
    y: Pixels,
    range: &Range<usize>,
    bounds: Bounds<Pixels>,
    line_height: Pixels,
) {
    let global_start = line_start + row_start;
    let global_end = line_start + row_end;
    let from = global_start.max(range.start);
    let to = global_end.min(range.end);
    if from >= to {
        return;
    }
    let local_from = from - line_start;
    let local_to = to - line_start;
    let row_start_x = wrapped.unwrapped_layout.x_for_index(row_start);
    let x1 = bounds.left() + wrapped.unwrapped_layout.x_for_index(local_from) - row_start_x;
    let x2 = bounds.left() + wrapped.unwrapped_layout.x_for_index(local_to) - row_start_x;
    rects.push(Bounds::new(
        point(x1, y),
        size((x2 - x1).max(px(2.)), line_height),
    ));
}

fn selection_rects(
    layout: &TextLayout,
    text: &str,
    range: Range<usize>,
    bounds: Bounds<Pixels>,
    line_height: Pixels,
) -> Vec<Bounds<Pixels>> {
    let mut rects = Vec::new();
    if range.is_empty() || text.is_empty() {
        return rects;
    }
    let mut line_start = 0usize;
    let mut y = bounds.top();
    let line_layouts = layout.line_layouts();
    let mut line_texts = text.split('\n');
    for wrapped in line_layouts.iter() {
        let line_text = line_texts.next().unwrap_or("");
        let line_len = line_text.len();
        let line_end = line_start + line_len;

        let mut row_start = 0usize;
        for boundary in wrapped.wrap_boundaries.iter() {
            let boundary_index = wrapped
                .unwrapped_layout
                .runs
                .get(boundary.run_ix)
                .and_then(|run| run.glyphs.get(boundary.glyph_ix))
                .map(|glyph| glyph.index.min(line_len))
                .unwrap_or(line_len);
            if boundary_index > row_start {
                selection_rect_for_row(
                    &mut rects,
                    wrapped,
                    line_start,
                    row_start,
                    boundary_index,
                    y,
                    &range,
                    bounds,
                    line_height,
                );
                row_start = boundary_index;
                y += line_height;
            }
        }
        selection_rect_for_row(
            &mut rects,
            wrapped,
            line_start,
            row_start,
            line_len,
            y,
            &range,
            bounds,
            line_height,
        );
        y += line_height;
        line_start = line_end + 1;
    }
    rects
}

impl EntityInputHandler for Comment {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_range = self.range_from_utf16(&range_utf16);
        self.selection_reversed = false;
        self.last_edit = None;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.content.encode_utf16().count())
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.marked_range = None;
        self.last_edit = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        let new_text = normalize_newlines(new_text);
        let group = if self.marked_range.is_some() {
            Some(EditGroup::Ime)
        } else if new_text.is_empty() {
            Some(EditGroup::Delete)
        } else if new_text.chars().count() == 1 && !new_text.contains('\n') {
            Some(EditGroup::Insert)
        } else {
            None
        };
        self.record_undo(group);

        self.content =
            (self.content[0..range.start].to_owned() + &new_text + &self.content[range.end..])
                .into();
        let cursor = range.start + new_text.len();
        self.selected_range = cursor..cursor;
        self.selection_reversed = false;
        self.marked_range.take();
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        let new_text = normalize_newlines(new_text);
        self.record_undo(Some(EditGroup::Ime));

        self.content =
            (self.content[0..range.start].to_owned() + &new_text + &self.content[range.end..])
                .into();
        if !new_text.is_empty() {
            self.marked_range = Some(range.start..range.start + new_text.len());
        } else {
            self.marked_range = None;
        }
        let insertion_start_utf16 = self.offset_to_utf16(range.start);
        let inserted_length_utf16 = new_text.encode_utf16().count();
        self.selected_range = new_selected_range_utf16
            .map(|selected| {
                self.range_from_utf16(
                    &(insertion_start_utf16 + selected.start.min(inserted_length_utf16)
                        ..insertion_start_utf16 + selected.end.min(inserted_length_utf16)),
                )
            })
            .unwrap_or_else(|| {
                let cursor = range.start + new_text.len();
                cursor..cursor
            });
        self.selection_reversed = false;

        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        _bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let cache = self.last_layout.as_ref()?;
        if !cache.placeholder && cache.text != self.content {
            return None;
        }
        let range = self.range_from_utf16(&range_utf16);
        let start = cache
            .layout
            .position_for_index(range.start.min(self.content.len()))?;
        let end = cache
            .layout
            .position_for_index(range.end.min(self.content.len()))?;
        let line_height = cache.layout.line_height();
        let top = start.y.min(end.y);
        let bottom = start.y.max(end.y) + line_height;
        if start.y == end.y {
            Some(Bounds::from_corners(
                point(start.x, top),
                point(end.x, bottom),
            ))
        } else {
            Some(Bounds::new(
                point(cache.bounds.left(), top),
                size(cache.bounds.size.width, bottom - top),
            ))
        }
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        _bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        let Some(cache) = self.last_layout.as_ref() else {
            return Vec::new();
        };
        if !cache.placeholder && cache.text != self.content {
            return Vec::new();
        }
        let range = self.range_from_utf16(&range_utf16);
        selection_rects(
            &cache.layout,
            cache.text.as_ref(),
            range,
            cache.bounds,
            cache.layout.line_height(),
        )
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let cache = self.last_layout.as_ref()?;
        if !cache.placeholder && cache.text != self.content {
            return None;
        }
        if self.content.is_empty() {
            return Some(0);
        }
        let utf8_index = match cache.layout.index_for_position(point) {
            Ok(index) | Err(index) => index.min(self.content.len()),
        };
        Some(self.offset_to_utf16(utf8_index))
    }
}

struct CommentElement {
    input: Entity<Comment>,
}

struct CommentRequestLayout {
    styled: StyledText,
    display_text: SharedString,
    is_placeholder: bool,
    focused: bool,
    source_offsets: Option<Vec<usize>>,
}

struct PrepaintState {
    cursor: Option<PaintQuad>,
    selection: Vec<PaintQuad>,
}

impl Element for CommentElement {
    type RequestLayoutState = CommentRequestLayout;
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let input = self.input.read(cx);
        let style = window.text_style();
        let is_placeholder = input.content.is_empty();
        let focused = input.focus_handle.is_focused(window);
        let source = if is_placeholder {
            input.placeholder.as_ref()
        } else {
            input.content.as_ref()
        };
        let base_color = if is_placeholder {
            Hsla::from(theme::placeholder())
        } else {
            style.color
        };
        let font_family = crate::fonts::ui_font_family(cx);
        let (display_text, runs, source_offsets) = build_runs(
            source,
            &style,
            base_color,
            input.marked_range.as_ref(),
            is_placeholder,
            focused,
            &font_family,
        );
        let display_text: SharedString = display_text.into();
        let mut styled = StyledText::new(display_text.clone()).with_runs(runs);
        let (styled_layout_id, _) =
            <StyledText as Element>::request_layout(&mut styled, None, None, window, cx);

        let mut container_style = Style::default();
        container_style.size.width = relative(1.).into();
        let layout_id = window.request_layout(container_style, [styled_layout_id], cx);
        (
            layout_id,
            CommentRequestLayout {
                styled,
                display_text,
                is_placeholder,
                focused,
                source_offsets,
            },
        )
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let mut styled_state = ();
        <StyledText as Element>::prepaint(
            &mut request_layout.styled,
            None,
            None,
            bounds,
            &mut styled_state,
            window,
            cx,
        );
        let input = self.input.read(cx);
        let selected_range = input.selected_range.clone();
        let cursor = input.cursor_offset();
        let is_placeholder = request_layout.is_placeholder;
        let display_text = request_layout.display_text.clone();
        let layout = request_layout.styled.layout().clone();
        let line_height = layout.line_height();

        let focused = request_layout.focused;
        let cursor = if !focused {
            None
        } else if is_placeholder {
            Some(fill(
                Bounds::new(
                    point(bounds.left(), bounds.top()),
                    size(px(2.), line_height),
                ),
                gpui::blue(),
            ))
        } else if selected_range.is_empty() {
            let position = layout
                .position_for_index(cursor.min(input.content.len()))
                .unwrap_or(bounds.origin);
            Some(fill(
                Bounds::new(position, size(px(2.), line_height)),
                gpui::blue(),
            ))
        } else {
            None
        };
        let selection = if !focused || selected_range.is_empty() || is_placeholder {
            Vec::new()
        } else {
            selection_rects(
                &layout,
                display_text.as_ref(),
                selected_range,
                bounds,
                line_height,
            )
            .into_iter()
            .map(|rect| fill(rect, theme::selection()))
            .collect()
        };

        PrepaintState { cursor, selection }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        for selection in prepaint.selection.drain(..) {
            window.paint_quad(selection);
        }
        let mut styled_state = ();
        let mut styled_prepaint = ();
        <StyledText as Element>::paint(
            &mut request_layout.styled,
            None,
            None,
            bounds,
            &mut styled_state,
            &mut styled_prepaint,
            window,
            cx,
        );

        if focus_handle.is_focused(window)
            && let Some(cursor) = prepaint.cursor.take()
        {
            window.paint_quad(cursor);
        }

        let layout = request_layout.styled.layout().clone();
        let display_text = request_layout.display_text.clone();
        let placeholder = request_layout.is_placeholder;
        let source_offsets = request_layout.source_offsets.clone();
        self.input.update(cx, |input, _cx| {
            input.last_layout = Some(CachedLayout {
                text: display_text,
                placeholder,
                bounds,
                layout,
                source_offsets,
            });
        });
    }
}

pub(crate) struct MarkdownText {
    text: SharedString,
}

impl MarkdownText {
    pub(crate) fn new(text: impl Into<SharedString>) -> Self {
        Self { text: text.into() }
    }
}

pub(crate) struct MarkdownRequestLayout {
    styled: StyledText,
}

impl Element for MarkdownText {
    type RequestLayoutState = MarkdownRequestLayout;
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let style = window.text_style();
        let font_family = crate::fonts::ui_font_family(cx);
        let (display_text, runs, _) = build_runs(
            self.text.as_ref(),
            &style,
            style.color,
            None,
            false,
            false,
            &font_family,
        );
        let mut styled = StyledText::new(SharedString::from(display_text)).with_runs(runs);
        let (styled_layout_id, _) =
            <StyledText as Element>::request_layout(&mut styled, None, None, window, cx);
        let mut container_style = Style::default();
        container_style.size.width = relative(1.).into();
        let layout_id = window.request_layout(container_style, [styled_layout_id], cx);
        (layout_id, MarkdownRequestLayout { styled })
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let mut styled_state = ();
        <StyledText as Element>::prepaint(
            &mut request_layout.styled,
            None,
            None,
            bounds,
            &mut styled_state,
            window,
            cx,
        );
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        request_layout: &mut Self::RequestLayoutState,
        _prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let mut styled_state = ();
        let mut styled_prepaint = ();
        <StyledText as Element>::paint(
            &mut request_layout.styled,
            None,
            None,
            bounds,
            &mut styled_state,
            &mut styled_prepaint,
            window,
            cx,
        );
    }
}

fn comment_toolbar_button(
    id: &'static str,
    label: &'static str,
    spoken: &'static str,
) -> Stateful<gpui::Div> {
    div()
        .id(id)
        .debug_selector(move || id.into())
        .role(gpui::Role::Button)
        .aria_label(t(spoken))
        .tab_index(0)
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .px_1()
        .rounded_md()
        .border_1()
        .border_color(theme::border().opacity(0.0))
        .bg(theme::surface_hover())
        .cursor(CursorStyle::PointingHand)
        .text_xs()
        .line_height(px(theme::scaled_font(18.)))
        .child(t(label))
        .tooltip(tooltip(spoken))
}

impl Render for Comment {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .id("comment-field")
            .key_context(KEY_CONTEXT)
            .role(gpui::Role::MultilineTextInput)
            .aria_label(t("Comment"))
            .tab_index(0)
            .focus(|s| s.border_color(theme::focus_ring()))
            .flex()
            .w_full()
            .items_start()
            .gap_1()
            .overflow_hidden()
            .bg(theme::surface())
            .border_1()
            .border_color(theme::border())
            .rounded(px(theme::RADIUS_SM))
            .track_focus(&self.focus_handle(cx))
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::up))
            .on_action(cx.listener(Self::down))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_up))
            .on_action(cx.listener(Self::select_down))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::enter))
            .on_action(cx.listener(Self::toggle_bold))
            .on_action(cx.listener(Self::toggle_italic))
            .on_action(cx.listener(Self::toggle_link))
            .on_action(cx.listener(Self::undo))
            .on_action(cx.listener(Self::redo))
            .on_action(cx.listener(Self::show_character_palette))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .line_height(px(theme::scaled_font(22.)))
            .text_size(px(theme::scaled_font(14.)))
            .child(
                div()
                    .debug_selector(|| "comment".into())
                    .flex_1()
                    .min_w_0()
                    .cursor(CursorStyle::IBeam)
                    .p(px(4.))
                    .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
                    .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
                    .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
                    .on_mouse_move(cx.listener(Self::on_mouse_move))
                    .child(CommentElement { input: cx.entity() }),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_end()
                    .gap_1()
                    .pt(px(4.))
                    .pr(px(4.))
                    .child({
                        let button =
                            icon_button("comment-undo", "arrow-back-up", "Undo", false, 22.)
                                .debug_selector(|| "comment-undo".into())
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.focus(window, cx);
                                    view.undo(&Undo, window, cx);
                                }));
                        activate_with_key(button, cx, |view, window, cx| {
                            view.focus(window, cx);
                            view.undo(&Undo, window, cx);
                        })
                    })
                    .child({
                        let button =
                            icon_button("comment-redo", "arrow-forward-up", "Redo", false, 22.)
                                .debug_selector(|| "comment-redo".into())
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.focus(window, cx);
                                    view.redo(&Redo, window, cx);
                                }));
                        activate_with_key(button, cx, |view, window, cx| {
                            view.focus(window, cx);
                            view.redo(&Redo, window, cx);
                        })
                    })
                    .child({
                        let button = comment_toolbar_button("comment-bold", "B", "Bold")
                            .font_weight(FontWeight::BOLD)
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus(window, cx);
                                view.apply_toggle(true, window, cx);
                            }));
                        activate_with_key(button, cx, |view, window, cx| {
                            view.focus(window, cx);
                            view.apply_toggle(true, window, cx);
                        })
                    })
                    .child({
                        let button = comment_toolbar_button("comment-italic", "I", "Italic")
                            .italic()
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus(window, cx);
                                view.apply_toggle(false, window, cx);
                            }));
                        activate_with_key(button, cx, |view, window, cx| {
                            view.focus(window, cx);
                            view.apply_toggle(false, window, cx);
                        })
                    })
                    .child({
                        let button = comment_toolbar_button("comment-link", "Link", "Link")
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus(window, cx);
                                view.apply_link(window, cx);
                            }));
                        activate_with_key(button, cx, |view, window, cx| {
                            view.focus(window, cx);
                            view.apply_link(window, cx);
                        })
                    }),
            )
    }
}

impl Focusable for Comment {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span_text<'a>(text: &'a str, span: &StyledSpan) -> &'a str {
        &text[span.range.clone()]
    }

    #[test]
    fn markdown_spans_parse_bold_italic_and_markers() {
        let text = "**bold** and *italic*";
        let spans = styled_spans(text);
        let combined: String = spans.iter().map(|span| span_text(text, span)).collect();
        assert_eq!(combined, text);
        let bold_marker = spans
            .iter()
            .find(|span| span_text(text, span) == "**")
            .unwrap();
        assert!(bold_marker.style.marker);
        let bold = spans
            .iter()
            .find(|span| span_text(text, span) == "bold")
            .unwrap();
        assert!(bold.style.bold && !bold.style.italic && !bold.style.marker);
        let italic = spans
            .iter()
            .find(|span| span_text(text, span) == "italic")
            .unwrap();
        assert!(italic.style.italic && !italic.style.bold && !italic.style.marker);
        let plain = spans
            .iter()
            .find(|span| span_text(text, span) == " and ")
            .unwrap();
        assert!(!plain.style.bold && !plain.style.italic && !plain.style.marker);
    }

    #[test]
    fn markdown_spans_handle_nested_and_unicode() {
        let text = "棋 ***both*** ♟ *斜体*";
        let spans = styled_spans(text);
        let combined: String = spans.iter().map(|span| span_text(text, span)).collect();
        assert_eq!(combined, text);
        let both = spans
            .iter()
            .find(|span| span_text(text, span) == "both")
            .unwrap();
        assert!(both.style.bold && both.style.italic && !both.style.marker);
        let italic = spans
            .iter()
            .find(|span| span_text(text, span) == "斜体")
            .unwrap();
        assert!(italic.style.italic && !italic.style.bold);
        let unbalanced = styled_spans("unclosed *star");
        assert_eq!(unbalanced.len(), 1);
        assert_eq!(
            span_text("unclosed *star", &unbalanced[0]),
            "unclosed *star"
        );
        assert!(!unbalanced[0].style.marker);
    }

    #[test]
    fn toggle_markers_round_trips_plain_unicode_selection() {
        let text = "棋 ♟";
        let len = text.len();
        let (bold, selected) = toggle_markers(text, 0..len, true);
        assert_eq!(bold, "**棋 ♟**");
        assert_eq!(&bold[selected.clone()], "棋 ♟");
        let (plain, selected) = toggle_markers(&bold, selected, true);
        assert_eq!(plain, text);
        assert_eq!(&plain[selected], text);

        let (italic, selected) = toggle_markers(text, 0..len, false);
        assert_eq!(italic, "*棋 ♟*");
        assert_eq!(&italic[selected.clone()], "棋 ♟");
        let (plain, _) = toggle_markers(&italic, selected, false);
        assert_eq!(plain, text);
    }

    #[test]
    fn toggle_markers_mixes_and_unwraps_existing_syntax() {
        let italic_inside_bold = toggle_markers("**bold**", 2..6, false).0;
        assert_eq!(italic_inside_bold, "***bold***");
        let (bold_removed, selection) = toggle_markers(&italic_inside_bold, 3..7, true);
        assert_eq!(bold_removed, "*bold*");
        assert_eq!(&bold_removed[selection], "bold");
        let (plain, selection) = toggle_markers(&bold_removed, 1..5, false);
        assert_eq!(plain, "bold");
        assert_eq!(&plain[selection], "bold");

        let (selected_with_markers, selection) = toggle_markers("**bold**", 0..8, true);
        assert_eq!(selected_with_markers, "bold");
        assert_eq!(&selected_with_markers[selection], "bold");

        let (empty_insert, selection) = toggle_markers("棋♟", 3..3, true);
        assert_eq!(empty_insert, "棋****♟");
        assert_eq!(selection, 5..5);
    }

    #[test]
    fn newlines_are_normalized_for_multiline_input() {
        assert_eq!(normalize_newlines("a\r\nb\rc\nd"), "a\nb\nc\nd");
        assert_eq!(normalize_newlines("plain\n棋♟"), "plain\n棋♟");
    }

    #[gpui::test]
    fn keyboard_formatting_multiline_and_unicode(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let view = Comment::new(cx);
            view.focus(window, cx);
            view
        });

        cx.simulate_input("hello");
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_keystrokes(shortcut!("b"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "**hello**");
            assert_eq!(view.selected_range, 2..7);
        });
        cx.simulate_keystrokes(shortcut!("b"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "hello");
            assert_eq!(view.selected_range, 0..5);
        });
        cx.simulate_keystrokes(shortcut!("i"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "*hello*");
            assert_eq!(view.selected_range, 1..6);
        });
        cx.simulate_keystrokes("right right");
        cx.simulate_keystrokes("enter");
        cx.simulate_input("棋♟");
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "*hello*\n棋♟");
            assert_eq!(
                view.selected_range,
                "*hello*\n棋♟".len().."*hello*\n棋♟".len()
            );
        });

        cx.simulate_keystrokes("left backspace");
        view.update(cx, |view, _| assert_eq!(view.text(), "*hello*\n♟"));
        cx.simulate_keystrokes("home");
        view.update(cx, |view, _| {
            assert_eq!(view.selected_range, "*hello*\n".len().."*hello*\n".len());
        });
    }

    #[test]
    fn markdown_runs_style_text_and_hide_markers_when_unfocused() {
        let style = TextStyle::default();
        let base = gpui::hsla(0., 0., 1., 1.);
        let family: SharedString = "DejaVu Sans".into();
        let source = "**Bold** *Italic* ++Under++ [Link](https://ec.app)";

        let (focused, runs, offsets) = build_runs(source, &style, base, None, false, true, &family);
        assert_eq!(focused, source);
        assert!(offsets.is_none());
        let mut start = 0;
        let mut bold = false;
        let mut italic = false;
        let mut underline = false;
        let mut marker = false;
        for run in &runs {
            let piece = &focused[start..start + run.len];
            if piece == "Bold" {
                assert_eq!(run.font.weight, FontWeight::BOLD);
                bold = true;
            }
            if piece == "Italic" {
                assert_eq!(run.font.style, FontStyle::Italic);
                italic = true;
            }
            if piece == "Under" {
                assert!(run.underline.is_some());
                underline = true;
            }
            if piece == "Link" {
                assert!(run.underline.is_some());
                assert_eq!(run.color, Hsla::from(theme::primary_light_text()));
            }
            if piece.starts_with("**") || piece.starts_with("++") || piece.starts_with('[') {
                assert!(run.color.a < 1.0, "markers are dimmed: {piece:?}");
                marker = true;
            }
            start += run.len;
        }
        assert!(bold && italic && underline && marker);

        let (preview, runs, offsets) =
            build_runs(source, &style, base, None, false, false, &family);
        assert_eq!(preview, "Bold Italic Under Link");
        assert!(!preview.contains("**") && !preview.contains('[') && !preview.contains("++"));
        let offsets = offsets.expect("unfocused preview maps clicks to source bytes");
        assert_eq!(offsets.len(), preview.len() + 1);
        assert_eq!(offsets[0], 2);
        assert_eq!(offsets[preview.len()], source.len());
        let mut start = 0;
        let mut preview_bold = false;
        let mut preview_italic = false;
        for run in &runs {
            let piece = &preview[start..start + run.len];
            if piece == "Bold" {
                assert_eq!(run.font.weight, FontWeight::BOLD);
                preview_bold = true;
            }
            if piece == "Italic" {
                assert_eq!(run.font.style, FontStyle::Italic);
                preview_italic = true;
            }
            start += run.len;
        }
        assert!(preview_bold && preview_italic);
    }

    #[test]
    fn markdown_links_and_underlines_style_labels_without_showing_markers() {
        let text = "see [docs](https://example.test/a) and ++this++";
        let spans = styled_spans(text);
        let combined: String = spans.iter().map(|span| span_text(text, span)).collect();
        assert_eq!(combined, text);
        let link = spans
            .iter()
            .find(|span| span_text(text, span) == "docs")
            .unwrap();
        assert!(link.style.link && link.style.underline && !link.style.marker);
        for delimiter in ["[", "](https://example.test/a)"] {
            let marker = spans
                .iter()
                .find(|span| span_text(text, span) == delimiter)
                .unwrap();
            assert!(marker.style.marker, "delimiter {delimiter:?}");
        }
        let underlined = spans
            .iter()
            .find(|span| span_text(text, span) == "this")
            .unwrap();
        assert!(underlined.style.underline && !underlined.style.marker);
        assert_eq!(
            toggle_link_markdown("text", 0..4, "https://x.test").0,
            "[text](https://x.test)"
        );
        let (linked, selection) = toggle_link_markdown("text", 0..4, "https://x.test");
        assert_eq!(&linked[selection], "https://x.test");
        let (unlinked, selection) = toggle_link_markdown(&linked, 0..linked.len(), "");
        assert_eq!(unlinked, "text");
        assert_eq!(selection, 0..4);
        assert_eq!(
            toggle_link_markdown("note", 2..2, "not a url").0,
            "no[text](https://example.com)te"
        );
    }

    #[gpui::test]
    fn undo_redo_stays_inside_comment_field(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let view = Comment::new(cx);
            view.focus(window, cx);
            view
        });
        cx.simulate_input("hello");
        view.update(cx, |view, _| assert_eq!(view.text(), "hello"));
        cx.simulate_keystrokes(shortcut!("z"));
        view.update(cx, |view, _| assert_eq!(view.text(), ""));
        cx.simulate_keystrokes(shortcut!("shift-z"));
        view.update(cx, |view, _| assert_eq!(view.text(), "hello"));

        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_keystrokes(shortcut!("b"));
        view.update(cx, |view, _| assert_eq!(view.text(), "**hello**"));
        cx.simulate_keystrokes(shortcut!("z"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "hello");
            assert_eq!(view.selected_range, 0..5);
        });
        cx.simulate_keystrokes(shortcut!("z"));
        view.update(cx, |view, _| assert_eq!(view.text(), ""));
        cx.simulate_keystrokes(shortcut!("shift-z"));
        cx.simulate_keystrokes(shortcut!("shift-z"));
        view.update(cx, |view, _| assert_eq!(view.text(), "**hello**"));
        // A fresh edit clears redo.
        cx.simulate_keystrokes("right");
        cx.simulate_input("!");
        cx.simulate_keystrokes(shortcut!("shift-z"));
        view.update(cx, |view, _| assert_eq!(view.text(), "**hello!**"));
    }

    #[gpui::test]
    fn copy_cut_paste_and_link_actions_work_with_unicode(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let view = Comment::new(cx);
            view.focus(window, cx);
            view
        });
        cx.simulate_input("棋♟");
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_keystrokes(shortcut!("c"));
        let copied = cx.read_from_clipboard().and_then(|item| item.text());
        assert_eq!(copied.as_deref(), Some("棋♟"));
        cx.simulate_keystrokes(shortcut!("x"));
        view.update(cx, |view, _| assert_eq!(view.text(), ""));
        cx.simulate_keystrokes(shortcut!("v"));
        view.update(cx, |view, _| assert_eq!(view.text(), "棋♟"));

        // Link action uses a URL from the clipboard and wraps the selection.
        cx.write_to_clipboard(ClipboardItem::new_string("https://example.test/棋".into()));
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_keystrokes(shortcut!("k"));
        view.update(cx, |view, _| {
            assert_eq!(view.text(), "[棋♟](https://example.test/棋)");
            assert_eq!(
                &view.text()[view.selected_range.clone()],
                "https://example.test/棋"
            );
        });
        cx.simulate_keystrokes(shortcut!("z"));
        view.update(cx, |view, _| assert_eq!(view.text(), "棋♟"));
    }

    #[gpui::test]
    fn comment_edits_preserve_hidden_shape_markup_roundtrip(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let mut tree =
            ec_domain::Tree::parse("1. e4 {[%cal Ge2e4] [%eval 0.25] strong note} *").unwrap();
        tree.select(1);
        let note = ec_domain::comment_text(&tree.nodes()[1].comments.join(" "));
        assert_eq!(note, "strong note");
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut view = Comment::new(cx);
            view.set_text(note, cx);
            view.focus(window, cx);
            view
        });
        cx.simulate_input("!");
        view.update(cx, |view, cx| {
            let mut edited = ec_domain::Tree::parse(&tree.to_pgn()).unwrap();
            edited.select(1);
            edited.set_comment(view.text()).unwrap();
            assert_eq!(
                edited.nodes()[1].comments,
                ["[%cal Ge2e4] [%eval 0.25] strong note!"]
            );
            // Bold/italic markdown round-trips in the PGN comment like React.
            view.set_text("**bold** *italic* [docs](https://example.test)".into(), cx);
            edited.set_comment(view.text()).unwrap();
            assert_eq!(
                edited.nodes()[1].comments,
                ["[%cal Ge2e4] [%eval 0.25] **bold** *italic* [docs](https://example.test)"]
            );
        });
    }

    #[gpui::test]
    fn debug_selector_and_click_still_focus_input(cx: &mut gpui::TestAppContext) {
        cx.update(init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let view = Comment::new(cx);
            window.focus(&view.focus_handle, cx);
            view
        });
        let bounds = cx
            .debug_bounds("comment")
            .expect("comment selector remains");
        cx.simulate_click(bounds.center(), Default::default());
        cx.simulate_input("ok");
        view.update(cx, |view, _| assert_eq!(view.text(), "ok"));
        assert!(cx.debug_bounds("comment-bold").is_some());
        assert!(cx.debug_bounds("comment-italic").is_some());
    }
}
