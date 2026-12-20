//! Single-line text field used by settings search.
//!
//! Adapted from GPUI `examples/input.rs` (Apache-2.0, Copyright Zed
//! Industries, Inc.), trimmed to a single line with no rich formatting.

use std::ops::Range;

use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, ElementId, ElementInputHandler, Entity,
    EntityInputHandler, FocusHandle, Focusable, GlobalElementId, Hsla, KeyBinding, LayoutId,
    MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point, Role,
    SharedString, Style, StyledText, TextAlign, TextLayout, TextRun, UTF16Selection, Window,
    actions, div, fill, point, prelude::*, px, relative, size,
};
use unicode_segmentation::UnicodeSegmentation;

use crate::theme;

actions!(
    text_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        SelectLeft,
        SelectRight,
        SelectAll,
        Home,
        End,
        Enter,
        Paste,
        Cut,
        Copy,
        Escape,
        InfoNext,
        InfoPrev,
        FenNext,
        FenPrev,
    ]
);

const KEY_CONTEXT: &str = "TextInput";

type WindowCallback = std::rc::Rc<dyn Fn(&mut Window, &mut App)>;
type ChangeCallback = std::rc::Rc<dyn Fn(String, &mut App)>;
type TabCallback = std::rc::Rc<dyn Fn(bool, &mut Window, &mut App)>;
type NavCallback = std::rc::Rc<dyn Fn(i8, &mut App)>;

pub fn init(cx: &mut App) {
    let scope = Some(KEY_CONTEXT);
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, scope),
        KeyBinding::new("delete", Delete, scope),
        KeyBinding::new("left", Left, scope),
        KeyBinding::new("right", Right, scope),
        KeyBinding::new("shift-left", SelectLeft, scope),
        KeyBinding::new("shift-right", SelectRight, scope),
        KeyBinding::new("home", Home, scope),
        KeyBinding::new("end", End, scope),
        KeyBinding::new("enter", Enter, scope),
        KeyBinding::new("escape", Escape, scope),
        KeyBinding::new(shortcut!("a"), SelectAll, scope),
        KeyBinding::new(shortcut!("v"), Paste, scope),
        KeyBinding::new(shortcut!("c"), Copy, scope),
        KeyBinding::new(shortcut!("x"), Cut, scope),
    ]);
    let info_scope = Some("InfoInput");
    cx.bind_keys([
        KeyBinding::new("tab", InfoNext, info_scope),
        KeyBinding::new("shift-tab", InfoPrev, info_scope),
    ]);
    let fen_scope = Some("FenInput");
    cx.bind_keys([
        KeyBinding::new("down", FenNext, fen_scope),
        KeyBinding::new("up", FenPrev, fen_scope),
    ]);
}

fn normalize(text: &str) -> String {
    text.chars()
        .filter(|ch| !ch.is_control())
        .collect::<String>()
}

#[derive(Clone)]
struct CachedLayout {
    text: SharedString,
    placeholder: bool,
    layout: TextLayout,
}

pub struct TextField {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<CachedLayout>,
    is_selecting: bool,
    debug_selector: SharedString,
    aria_label: SharedString,
    search_icon: bool,
    on_enter: Option<WindowCallback>,
    on_escape: Option<WindowCallback>,
    on_change: Option<ChangeCallback>,
    on_tab: Option<TabCallback>,
    on_nav: Option<NavCallback>,
    info_input: bool,
    fen_input: bool,
    compact: bool,
    inline: bool,
    align: TextAlign,
    role: Role,
    font_size: f32,
}

impl TextField {
    pub fn new(cx: &mut Context<Self>, placeholder: impl Into<SharedString>) -> Self {
        Self {
            focus_handle: cx.focus_handle().tab_stop(true),
            content: "".into(),
            placeholder: placeholder.into(),
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            is_selecting: false,
            debug_selector: "settings-search".into(),
            aria_label: "Search settings".into(),
            search_icon: true,
            on_enter: None,
            on_escape: None,
            on_change: None,
            on_tab: None,
            on_nav: None,
            info_input: false,
            fen_input: false,
            compact: false,
            inline: false,
            align: TextAlign::Left,
            role: Role::SearchInput,
            font_size: theme::FONT_SM,
        }
    }

    pub fn with_on_change(mut self, callback: impl Fn(String, &mut App) + 'static) -> Self {
        self.on_change = Some(std::rc::Rc::new(callback));
        self
    }

    pub fn with_on_enter(mut self, callback: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_enter = Some(std::rc::Rc::new(callback));
        self
    }

    pub fn with_on_escape(mut self, callback: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_escape = Some(std::rc::Rc::new(callback));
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

    pub fn without_icon(mut self) -> Self {
        self.search_icon = false;
        self
    }

    pub fn with_on_tab(mut self, callback: impl Fn(bool, &mut Window, &mut App) + 'static) -> Self {
        self.on_tab = Some(std::rc::Rc::new(callback));
        self
    }

    /// Adds the `InfoInput` key context so Tab/Shift+Tab move between the
    /// editable game-info fields instead of triggering focus traversal.
    pub fn with_info_input(mut self) -> Self {
        self.info_input = true;
        self
    }

    /// Adds the `FenInput` key context so Up/Down navigate opening-name
    /// suggestions instead of moving the caret.
    pub fn with_fen_input(mut self) -> Self {
        self.fen_input = true;
        self
    }

    /// Callback for Up (-1) / Down (+1) suggestion navigation.
    pub fn with_on_nav(mut self, callback: impl Fn(i8, &mut App) + 'static) -> Self {
        self.on_nav = Some(std::rc::Rc::new(callback));
        self
    }

    /// Replaces the text without firing the `on_change` callback (used when
    /// the document syncs the field after an external change).
    pub fn set_text_quiet(&mut self, text: String, cx: &mut Context<Self>) {
        let normalized = normalize(&text).into();
        if self.content == normalized {
            return;
        }
        self.content = normalized;
        self.selected_range = self.content.len()..self.content.len();
        self.selection_reversed = false;
        self.marked_range = None;
        self.last_layout = None;
        self.is_selecting = false;
        cx.notify();
    }

    /// Borderless inline editor (React `.input` in `GameInfo`) used by the
    /// Info panel metadata grid.
    pub fn with_inline(mut self) -> Self {
        self.inline = true;
        self.compact = true;
        self
    }

    pub fn with_text_align(mut self, align: TextAlign) -> Self {
        self.align = align;
        self
    }

    pub fn with_role(mut self, role: Role) -> Self {
        self.role = role;
        self
    }

    pub fn with_font_size(mut self, size: f32) -> Self {
        self.font_size = size;
        self
    }

    #[allow(dead_code)]
    pub fn set_text(&mut self, text: String, cx: &mut Context<Self>) {
        self.content = normalize(&text).into();
        self.selected_range = self.content.len()..self.content.len();
        self.selection_reversed = false;
        self.marked_range = None;
        self.last_layout = None;
        self.is_selecting = false;
        if let Some(callback) = self.on_change.clone() {
            callback(self.content.to_string(), cx);
        }
        cx.notify();
    }

    pub fn text(&self) -> String {
        self.content.to_string()
    }

    pub fn focus(&self, window: &mut Window, cx: &mut App) {
        window.focus(&self.focus_handle, cx);
    }

    /// Focuses the field and selects all text (used by inline tab rename).
    pub fn focus_select_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus_handle, cx);
        self.selected_range = 0..self.content.len();
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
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
        self.move_to(0, window, cx);
    }

    fn end(&mut self, _: &End, window: &mut Window, cx: &mut Context<Self>) {
        let len = self.content.len();
        self.move_to(len, window, cx);
    }

    fn enter(&mut self, _: &Enter, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(callback) = self.on_enter.clone() {
            callback(window, cx);
        }
    }

    fn escape(&mut self, _: &Escape, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(callback) = self.on_escape.clone() {
            callback(window, cx);
            return;
        }
        self.content = "".into();
        self.selected_range = 0..0;
        self.selection_reversed = false;
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn info_next(&mut self, _: &InfoNext, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(callback) = self.on_tab.clone() {
            callback(true, window, cx);
        }
    }

    fn info_prev(&mut self, _: &InfoPrev, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(callback) = self.on_tab.clone() {
            callback(false, window, cx);
        }
    }

    fn fen_next(&mut self, _: &FenNext, _window: &mut Window, cx: &mut Context<Self>) {
        if let Some(callback) = self.on_nav.clone() {
            callback(1, cx);
        }
    }

    fn fen_prev(&mut self, _: &FenPrev, _window: &mut Window, cx: &mut Context<Self>) {
        if let Some(callback) = self.on_nav.clone() {
            callback(-1, cx);
        }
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

impl EntityInputHandler for TextField {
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
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        let new_text = normalize(new_text);

        self.content =
            (self.content[0..range.start].to_owned() + &new_text + &self.content[range.end..])
                .into();
        let cursor = range.start + new_text.len();
        self.selected_range = cursor..cursor;
        self.selection_reversed = false;
        self.marked_range.take();
        window.notify_text_input_changed(&self.focus_handle);
        if let Some(callback) = self.on_change.clone() {
            callback(self.content.to_string(), cx);
        }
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
        let new_text = normalize(new_text);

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
        if cache.placeholder || cache.text != self.content {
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
        Some(Bounds::from_corners(
            point(start.x, start.y),
            point(end.x, start.y + line_height),
        ))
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
        if cache.placeholder || cache.text != self.content {
            return Vec::new();
        }
        let range = self.range_from_utf16(&range_utf16);
        let Some(start) = cache.layout.position_for_index(range.start) else {
            return Vec::new();
        };
        let Some(end) = cache.layout.position_for_index(range.end) else {
            return Vec::new();
        };
        vec![Bounds::new(
            point(start.x, start.y),
            size((end.x - start.x).max(px(2.)), cache.layout.line_height()),
        )]
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let cache = self.last_layout.as_ref()?;
        if cache.placeholder || cache.text != self.content {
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

struct TextFieldElement {
    input: Entity<TextField>,
}

struct TextFieldRequestLayout {
    styled: StyledText,
    display_text: SharedString,
    is_placeholder: bool,
}

struct TextFieldPrepaint {
    cursor: Option<PaintQuad>,
    selection: Vec<PaintQuad>,
}

impl Element for TextFieldElement {
    type RequestLayoutState = TextFieldRequestLayout;
    type PrepaintState = TextFieldPrepaint;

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
        let color: Hsla = if is_placeholder {
            theme::placeholder().into()
        } else {
            theme::text().into()
        };
        let mut font = style.font();
        font.weight = theme::WEIGHT_REGULAR;
        let runs = if display_text.is_empty() {
            Vec::new()
        } else {
            vec![TextRun {
                len: display_text.len(),
                font,
                color,
                background_color: None,
                underline: None,
                strikethrough: None,
            }]
        };
        let mut styled = StyledText::new(display_text.clone()).with_runs(runs);
        let (styled_layout_id, _) =
            <StyledText as Element>::request_layout(&mut styled, None, None, window, cx);

        let mut container_style = Style::default();
        container_style.size.width = relative(1.).into();
        let layout_id = window.request_layout(container_style, [styled_layout_id], cx);
        (
            layout_id,
            TextFieldRequestLayout {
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
        let layout = request_layout.styled.layout().clone();
        let line_height = layout.line_height();
        let cursor_color: Hsla = theme::text_bright().into();

        let cursor = if is_placeholder {
            None
        } else if selected_range.is_empty() {
            let position = layout
                .position_for_index(cursor.min(input.content.len()))
                .unwrap_or(bounds.origin);
            Some(fill(
                Bounds::new(position, size(px(1.), line_height)),
                cursor_color,
            ))
        } else {
            None
        };
        let selection = if selected_range.is_empty() || is_placeholder {
            Vec::new()
        } else {
            if let (Some(start), Some(end)) = (
                layout.position_for_index(selected_range.start),
                layout.position_for_index(selected_range.end),
            ) {
                vec![fill(
                    Bounds::new(
                        point(start.x, start.y),
                        size((end.x - start.x).max(px(2.)), line_height),
                    ),
                    Hsla::from(theme::with_alpha(theme::BLUE_5, 0.35)),
                )]
            } else {
                Vec::new()
            }
        };
        TextFieldPrepaint { cursor, selection }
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
                layout,
            });
        });
    }
}

impl Render for TextField {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let debug = self.debug_selector.clone();
        let aria = self.aria_label.clone();
        let search_icon = self.search_icon;
        let info_input = self.info_input;
        let fen_input = self.fen_input;
        let compact = self.compact;
        let inline = self.inline;
        let align = self.align;
        let role = self.role;
        let font_size = theme::scaled_font(self.font_size);
        let height = if inline {
            24.
        } else if compact {
            28.
        } else {
            theme::CONTROL_HEIGHT
        };
        div()
            .id(debug.clone())
            .debug_selector(move || debug.to_string())
            .role(role)
            .aria_label(crate::i18n::text_owned(&aria))
            .tab_index(0)
            .key_context(if fen_input && info_input {
                "TextInput InfoInput FenInput"
            } else if fen_input {
                "TextInput FenInput"
            } else if info_input {
                "TextInput InfoInput"
            } else {
                KEY_CONTEXT
            })
            .flex()
            .items_center()
            .w_full()
            .h(px(theme::scaled_font(height)))
            .overflow_hidden()
            .whitespace_nowrap()
            .text_ellipsis()
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(if inline {
                theme::background().opacity(0.0)
            } else {
                theme::border()
            })
            .focus(|s| s.border_color(theme::focus_ring()))
            .bg(if inline {
                theme::background().opacity(0.0)
            } else {
                theme::surface()
            })
            .text_size(px(font_size))
            .text_align(align)
            .text_color(theme::text())
            .track_focus(&self.focus_handle(cx))
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::enter))
            .on_action(cx.listener(Self::escape))
            .on_action(cx.listener(Self::info_next))
            .on_action(cx.listener(Self::info_prev))
            .on_action(cx.listener(Self::fen_next))
            .on_action(cx.listener(Self::fen_prev))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .cursor(CursorStyle::IBeam)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .px(px(if inline {
                        2.
                    } else if compact {
                        6.
                    } else {
                        theme::SPACE_SM
                    }))
                    .flex_1()
                    .min_w_0()
                    .when(search_icon, |row| {
                        row.child(crate::ui::icon(
                            "search",
                            theme::scaled_font(16.),
                            theme::dimmed(),
                        ))
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .cursor(CursorStyle::IBeam)
                            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
                            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
                            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
                            .on_mouse_move(cx.listener(Self::on_mouse_move))
                            .child(TextFieldElement { input: cx.entity() }),
                    ),
            )
    }
}

impl Focusable for TextField {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}
