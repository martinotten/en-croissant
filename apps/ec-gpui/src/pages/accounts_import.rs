//! Multiline PGN paste textarea for the Home Import Game dialog.
//!
//! Adapted from the GPUI comment editor prototype (Apache-2.0, Copyright Zed
//! Industries, Inc.) with plain-text runs and no markdown toolbar.

use crate::theme;
use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, Element, ElementId, ElementInputHandler,
    Entity, EntityInputHandler, FocusHandle, Focusable, GlobalElementId, KeyBinding, LayoutId,
    MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point,
    SharedString, Style, StyledText, TextLayout, TextRun, UTF16Selection, UnderlineStyle, Window,
    actions, div, fill, hsla, point, prelude::*, px, relative, size,
};
use std::ops::Range;
use unicode_segmentation::UnicodeSegmentation;

actions!(
    accounts_import,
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
        Paste,
        Cut,
        Copy,
    ]
);

const KEY_CONTEXT: &str = "PgnImport";

/// Registers scoped keybindings for the PGN textarea.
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
        KeyBinding::new("ctrl-a", SelectAll, scope),
        KeyBinding::new("cmd-a", SelectAll, scope),
        KeyBinding::new("ctrl-v", Paste, scope),
        KeyBinding::new("cmd-v", Paste, scope),
        KeyBinding::new("ctrl-c", Copy, scope),
        KeyBinding::new("cmd-c", Copy, scope),
        KeyBinding::new("ctrl-x", Cut, scope),
        KeyBinding::new("cmd-x", Cut, scope),
        KeyBinding::new("home", Home, scope),
        KeyBinding::new("end", End, scope),
        KeyBinding::new("enter", Enter, scope),
        KeyBinding::new("shift-enter", Enter, scope),
    ]);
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

#[derive(Clone)]
struct CachedLayout {
    text: SharedString,
    placeholder: bool,
    bounds: Bounds<Pixels>,
    layout: TextLayout,
}

pub struct PgnInput {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<CachedLayout>,
    is_selecting: bool,
    disabled: bool,
    debug_selector: SharedString,
    aria_label: SharedString,
    height: f32,
    monospace: bool,
}

impl PgnInput {
    pub fn new(cx: &mut Context<Self>, placeholder: impl Into<SharedString>) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            content: "".into(),
            placeholder: placeholder.into(),
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            is_selecting: false,
            disabled: false,
            debug_selector: "home-import-pgn".into(),
            aria_label: "PGN".into(),
            height: 120.,
            monospace: false,
        }
    }

    pub fn with_height(mut self, height: f32) -> Self {
        self.height = height;
        self
    }

    pub fn with_monospace(mut self) -> Self {
        self.monospace = true;
        self
    }

    pub fn with_identity(
        mut self,
        debug_selector: impl Into<SharedString>,
        aria_label: impl Into<SharedString>,
    ) -> Self {
        self.debug_selector = debug_selector.into();
        self.aria_label = aria_label.into();
        self
    }

    pub fn set_text(&mut self, text: String, cx: &mut Context<Self>) {
        self.content = normalize_newlines(&text).into();
        self.selected_range = self.content.len()..self.content.len();
        self.selection_reversed = false;
        self.marked_range = None;
        self.last_layout = None;
        cx.notify();
    }

    pub fn set_disabled(&mut self, disabled: bool, cx: &mut Context<Self>) {
        self.disabled = disabled;
        if disabled {
            self.focus_handle = cx.focus_handle();
        }
        cx.notify();
    }

    pub fn text(&self) -> String {
        self.content.to_string()
    }

    pub fn focus(&self, window: &mut Window, cx: &mut App) {
        if !self.disabled {
            window.focus(&self.focus_handle, cx);
        }
    }

    fn left(&mut self, _: &Left, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.start, window, cx);
        }
    }

    fn right(&mut self, _: &Right, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), window, cx);
        } else {
            self.move_to(self.selected_range.end, window, cx);
        }
    }

    fn select_left(&mut self, _: &SelectLeft, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), window, cx);
    }

    fn select_right(&mut self, _: &SelectRight, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), window, cx);
    }

    fn select_all(&mut self, _: &SelectAll, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, window, cx);
        self.select_to(self.content.len(), window, cx);
    }

    fn home(&mut self, _: &Home, window: &mut Window, cx: &mut Context<Self>) {
        let offset = self.line_start(self.cursor_offset());
        self.move_to(offset, window, cx);
    }

    fn end(&mut self, _: &End, window: &mut Window, cx: &mut Context<Self>) {
        let offset = self.line_end(self.cursor_offset());
        self.move_to(offset, window, cx);
    }

    fn enter(&mut self, _: &Enter, window: &mut Window, cx: &mut Context<Self>) {
        self.replace_text_in_range(None, "\n", window, cx);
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
        let offset = self.vertical_index(-1);
        self.move_to(offset, window, cx);
    }

    fn down(&mut self, _: &Down, window: &mut Window, cx: &mut Context<Self>) {
        let offset = self.vertical_index(1);
        self.move_to(offset, window, cx);
    }

    fn select_up(&mut self, _: &SelectUp, window: &mut Window, cx: &mut Context<Self>) {
        let offset = self.vertical_index(-1);
        self.select_to(offset, window, cx);
    }

    fn select_down(&mut self, _: &SelectDown, window: &mut Window, cx: &mut Context<Self>) {
        let offset = self.vertical_index(1);
        self.select_to(offset, window, cx);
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
        if self.disabled {
            return;
        }
        self.focus(window, cx);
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
        if cache.placeholder || cache.text != self.content {
            return 0;
        }
        if position.y < cache.bounds.top() {
            return 0;
        }
        if position.y > cache.bounds.bottom() {
            return self.content.len();
        }
        match cache.layout.index_for_position(position) {
            Ok(index) | Err(index) => index.min(self.content.len()),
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

impl EntityInputHandler for PgnInput {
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
        if self.disabled {
            return;
        }
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        let new_text = normalize_newlines(new_text);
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
        if self.disabled {
            return;
        }
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        let new_text = normalize_newlines(new_text);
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

struct PgnElement {
    input: Entity<PgnInput>,
}

struct PgnRequestLayout {
    styled: StyledText,
    display_text: SharedString,
    is_placeholder: bool,
}

struct PrepaintState {
    cursor: Option<PaintQuad>,
    selection: Vec<PaintQuad>,
}

impl Element for PgnElement {
    type RequestLayoutState = PgnRequestLayout;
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
        let display_text = if is_placeholder {
            input.placeholder.clone()
        } else {
            input.content.clone()
        };
        let base_color = if is_placeholder {
            hsla(0., 0., 1., 0.55)
        } else {
            style.color
        };
        let marked = input.marked_range.clone().filter(|range| !range.is_empty());
        let mut runs = Vec::new();
        let mut cursor = 0usize;
        let mut push_run = |len: usize, color, marked: bool| {
            if len == 0 {
                return;
            }
            runs.push(TextRun {
                len,
                font: style.font(),
                color,
                background_color: None,
                underline: marked.then_some(UnderlineStyle {
                    color: Some(color),
                    thickness: px(1.0),
                    wavy: false,
                }),
                strikethrough: None,
            });
        };
        if let Some(marked) = marked {
            let start = marked.start.min(display_text.len());
            let end = marked.end.min(display_text.len());
            push_run(start - cursor, base_color, false);
            push_run(end - start, base_color, true);
            cursor = end;
        }
        push_run(display_text.len() - cursor, base_color, false);
        let mut styled = StyledText::new(display_text.clone()).with_runs(runs);
        let (styled_layout_id, _) =
            <StyledText as Element>::request_layout(&mut styled, None, None, window, cx);
        let mut container_style = Style::default();
        container_style.size.width = relative(1.).into();
        let layout_id = window.request_layout(container_style, [styled_layout_id], cx);
        (
            layout_id,
            PgnRequestLayout {
                styled,
                display_text,
                is_placeholder,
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
        let cursor = if is_placeholder {
            Some(fill(
                Bounds::new(
                    point(bounds.left(), bounds.top()),
                    size(px(2.), line_height),
                ),
                theme::primary(),
            ))
        } else if selected_range.is_empty() {
            let position = layout
                .position_for_index(cursor.min(input.content.len()))
                .unwrap_or(bounds.origin);
            Some(fill(
                Bounds::new(position, size(px(2.), line_height)),
                theme::primary(),
            ))
        } else {
            None
        };
        let selection = if selected_range.is_empty() || is_placeholder {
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
        self.input.update(cx, |input, _cx| {
            input.last_layout = Some(CachedLayout {
                text: display_text,
                placeholder,
                bounds,
                layout,
            });
        });
    }
}

impl Render for PgnInput {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let debug = self.debug_selector.clone();
        let root_id = SharedString::from(format!("{debug}-root"));
        let aria = self.aria_label.clone();
        let disabled = self.disabled;
        let height = self.height;
        let monospace = self.monospace;
        div()
            .id(root_id)
            .key_context(KEY_CONTEXT)
            .role(gpui::Role::TextInput)
            .aria_label(aria)
            .flex()
            .w_full()
            .h(px(height))
            .when(monospace, |d| d.font_family("monospace"))
            .overflow_hidden()
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface_deep())
            .opacity(if disabled { 0.55 } else { 1.0 })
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
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .line_height(px(theme::scaled_font(20.)))
            .text_size(px(theme::scaled_font(13.)))
            .child(
                div()
                    .debug_selector(move || debug.to_string())
                    .w_full()
                    .cursor(CursorStyle::IBeam)
                    .p(px(8.))
                    .overflow_hidden()
                    .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
                    .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
                    .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
                    .on_mouse_move(cx.listener(Self::on_mouse_move))
                    .child(PgnElement { input: cx.entity() }),
            )
    }
}

impl Focusable for PgnInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}
