//! Persisted React Mosaic layout (`windowsState` / `compactWindowsState`).
//!
//! React's `BoardsPage.tsx` renders a plain `react-mosaic-component` Mosaic
//! over three fixed leaves (`left`, `topRight`, `bottomRight`). It supports
//! resizing split percentages and arbitrary persisted split trees, but no
//! pane add/remove controls or tab-edge drag splitting. The compact layout is
//! used below the same 850px container breakpoint and persisted separately.

use super::*;
pub(crate) use crate::layout_state::{LayoutDirection, LayoutNode, LayoutState, PaneId};
use crate::theme;
use crate::ui::tooltip;
use gpui::{
    AnyElement, Context, CursorStyle, Div, IntoElement, MouseButton, Stateful, Window, div,
    prelude::*, px,
};
use std::collections::HashMap;

pub(crate) const SPLITTER_WIDTH: f32 = 14.0;
pub(crate) const COMPACT_BREAKPOINT: f32 = 850.0;

pub(crate) fn is_compact_layout_width(width: f32) -> bool {
    width > 0.0 && width < COMPACT_BREAKPOINT
}

/// GPUI's legacy `preferences.board_split_ratio` is used only for the default
/// wide tree before a layout has been customized or migrated.
pub(crate) fn default_wide_node(board_split_ratio: f32) -> LayoutNode {
    LayoutNode::split(
        LayoutDirection::Row,
        LayoutNode::leaf(PaneId::Left),
        LayoutNode::split(
            LayoutDirection::Column,
            LayoutNode::leaf(PaneId::TopRight),
            LayoutNode::leaf(PaneId::BottomRight),
            50.0,
        ),
        (board_split_ratio * 100.0).clamp(0.0, 100.0),
    )
}

pub(crate) fn default_compact_node() -> LayoutNode {
    LayoutNode::default_compact()
}

pub(crate) struct SplitDrag {
    pub compact: bool,
    pub path: String,
    pub direction: LayoutDirection,
    pub start_ratio: f32,
    pub start_x: f32,
    pub start_y: f32,
    pub span: f32,
    pub syncs_preference: bool,
}

pub(crate) struct LayoutPanes {
    left: Option<AnyElement>,
    top_right: Option<AnyElement>,
    bottom_right: Option<AnyElement>,
}

impl LayoutPanes {
    pub(crate) fn new(left: AnyElement, top_right: AnyElement, bottom_right: AnyElement) -> Self {
        Self {
            left: Some(left),
            top_right: Some(top_right),
            bottom_right: Some(bottom_right),
        }
    }

    fn take(&mut self, pane: PaneId) -> AnyElement {
        let element = match pane {
            PaneId::Left => self.left.take(),
            PaneId::TopRight => self.top_right.take(),
            PaneId::BottomRight => self.bottom_right.take(),
        };
        element.unwrap_or_else(|| div().into_any_element())
    }
}

/// Computes pixel size for each leaf by walking the split tree with the
/// available page area. Used for board sizing (the rendered flex tree uses
/// the same percentages).
pub(crate) fn pane_sizes(
    node: &LayoutNode,
    width: f32,
    height: f32,
) -> HashMap<PaneId, (f32, f32)> {
    let mut sizes = HashMap::new();
    collect_pane_sizes(node, width.max(1.0), height.max(1.0), &mut sizes);
    sizes
}

fn collect_pane_sizes(
    node: &LayoutNode,
    width: f32,
    height: f32,
    sizes: &mut HashMap<PaneId, (f32, f32)>,
) {
    match node {
        LayoutNode::Leaf(pane) => {
            sizes.insert(*pane, (width, height));
        }
        LayoutNode::Split {
            direction,
            first,
            second,
            split_percentage,
        } => {
            let pct = split_percentage.clamp(0.0, 100.0) / 100.0;
            match direction {
                LayoutDirection::Row => {
                    let usable = (width - SPLITTER_WIDTH).max(1.0);
                    let first_width = usable * pct;
                    let second_width = (usable - first_width).max(1.0);
                    collect_pane_sizes(first, first_width, height, sizes);
                    collect_pane_sizes(second, second_width, height, sizes);
                }
                LayoutDirection::Column => {
                    let usable = (height - SPLITTER_WIDTH).max(1.0);
                    let first_height = usable * pct;
                    let second_height = (usable - first_height).max(1.0);
                    collect_pane_sizes(first, width, first_height, sizes);
                    collect_pane_sizes(second, width, second_height, sizes);
                }
            }
        }
    }
}

fn child_path(path: &str, branch: &str) -> String {
    if path.is_empty() {
        branch.to_string()
    } else {
        format!("{path}.{branch}")
    }
}

fn split_paths(node: &LayoutNode, path: &str, out: &mut Vec<String>) {
    if let LayoutNode::Split { first, second, .. } = node {
        out.push(path.to_string());
        split_paths(first, &child_path(path, "first"), out);
        split_paths(second, &child_path(path, "second"), out);
    }
}

fn split_span(node: &LayoutNode, target: &str, width: f32, height: f32) -> Option<f32> {
    match node {
        LayoutNode::Leaf(_) => None,
        LayoutNode::Split {
            direction,
            first,
            second,
            split_percentage,
        } => {
            if target.is_empty() {
                return Some(
                    match direction {
                        LayoutDirection::Row => width,
                        LayoutDirection::Column => height,
                    }
                    .max(1.0),
                );
            }
            let pct = split_percentage.clamp(0.0, 100.0) / 100.0;
            let (first_span, second_span) = match direction {
                LayoutDirection::Row => {
                    let usable = (width - SPLITTER_WIDTH).max(1.0);
                    let first_span = usable * pct;
                    (first_span, (usable - first_span).max(1.0))
                }
                LayoutDirection::Column => {
                    let usable = (height - SPLITTER_WIDTH).max(1.0);
                    let first_span = usable * pct;
                    (first_span, (usable - first_span).max(1.0))
                }
            };
            if let Some(rest) = target.strip_prefix("first") {
                let rest = rest.strip_prefix('.').unwrap_or(rest);
                match direction {
                    LayoutDirection::Row => split_span(first, rest, first_span, height),
                    LayoutDirection::Column => split_span(first, rest, width, first_span),
                }
            } else if let Some(rest) = target.strip_prefix("second") {
                let rest = rest.strip_prefix('.').unwrap_or(rest);
                match direction {
                    LayoutDirection::Row => split_span(second, rest, second_span, height),
                    LayoutDirection::Column => split_span(second, rest, width, second_span),
                }
            } else {
                None
            }
        }
    }
}

impl Workspace {
    pub(crate) fn current_layout_node(&self, compact: bool) -> LayoutNode {
        if compact {
            self.compact_layout
                .current_node
                .clone()
                .unwrap_or_else(default_compact_node)
        } else {
            self.wide_layout
                .current_node
                .clone()
                .unwrap_or_else(|| default_wide_node(self.preferences.board_split_ratio))
        }
    }

    pub(crate) fn layout_compact_for_window(&self, window: &Window) -> bool {
        let sidebar = if self.preferences.show_sidebar {
            SIDEBAR_WIDTH
        } else {
            0.0
        };
        let content_width = (f32::from(window.viewport_size().width) - sidebar).max(1.0);
        is_compact_layout_width(content_width)
    }

    fn layout_available_size(&self, window: &Window) -> (f32, f32) {
        let sidebar = if self.preferences.show_sidebar {
            SIDEBAR_WIDTH
        } else {
            0.0
        };
        let width = (f32::from(window.viewport_size().width) - sidebar - 24.0).max(1.0);
        let height = (f32::from(window.viewport_size().height) - 165.0).max(140.0);
        (width, height)
    }

    fn layout_split_span(&self, compact: bool, path: &str, window: &Window) -> Option<f32> {
        let node = self.current_layout_node(compact);
        let (width, height) = self.layout_available_size(window);
        split_span(&node, path, width, height)
    }

    pub(crate) fn begin_layout_resize(
        &mut self,
        compact: bool,
        path: &str,
        start: gpui::Point<gpui::Pixels>,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let node = self.current_layout_node(compact);
        let Some((direction, percentage)) = node.split_at(path) else {
            return;
        };
        let span = self.layout_split_span(compact, path, window).unwrap_or(1.0);
        self.resizing = true;
        self.resize_drag = Some(SplitDrag {
            compact,
            path: path.to_string(),
            direction,
            start_ratio: percentage / 100.0,
            start_x: f32::from(start.x),
            start_y: f32::from(start.y),
            span: span.max(1.0),
            syncs_preference: !compact && path.is_empty() && direction == LayoutDirection::Row,
        });
        cx.notify();
    }

    pub(crate) fn update_layout_resize(
        &mut self,
        position: gpui::Point<gpui::Pixels>,
        cx: &mut Context<Self>,
    ) {
        let Some(drag) = self.resize_drag.as_ref() else {
            return;
        };
        let delta = match drag.direction {
            LayoutDirection::Row => f32::from(position.x) - drag.start_x,
            LayoutDirection::Column => f32::from(position.y) - drag.start_y,
        };
        let ratio = (drag.start_ratio + delta / drag.span).clamp(0.0, 1.0);
        let compact = drag.compact;
        let path = drag.path.clone();
        self.set_layout_split_percentage(compact, &path, ratio * 100.0, false, cx);
    }

    pub(crate) fn finish_layout_resize(&mut self, cx: &mut Context<Self>) {
        if !self.resizing {
            return;
        }
        let sync = self
            .resize_drag
            .as_ref()
            .is_some_and(|drag| drag.syncs_preference);
        self.resizing = false;
        self.resize_drag = None;
        self.mark_session_dirty(cx);
        if sync {
            self.persist(cx);
        }
        cx.notify();
    }

    pub(crate) fn set_layout_split_percentage(
        &mut self,
        compact: bool,
        path: &str,
        percentage: f32,
        persist_preference: bool,
        cx: &mut Context<Self>,
    ) {
        let mut node = self.current_layout_node(compact);
        if !node.set_split_at(path, percentage) {
            return;
        }
        let mut sync_preference = false;
        if compact {
            self.compact_layout.current_node = Some(node.clone());
        } else {
            self.wide_layout.current_node = Some(node.clone());
            if path.is_empty()
                && let Some((LayoutDirection::Row, pct)) = node.split_at("")
            {
                self.preferences.board_split_ratio = (pct / 100.0).clamp(
                    crate::preferences::MIN_BOARD_SPLIT_RATIO,
                    crate::preferences::MAX_BOARD_SPLIT_RATIO,
                );
                sync_preference = true;
            }
        }
        self.mark_session_dirty(cx);
        if persist_preference && sync_preference {
            self.persist(cx);
        } else {
            cx.notify();
        }
    }

    pub(crate) fn reset_layout_split(&mut self, compact: bool, path: &str, cx: &mut Context<Self>) {
        self.resizing = false;
        self.resize_drag = None;
        if !compact && path.is_empty() {
            self.wide_layout.current_node = None;
            self.preferences.board_split_ratio = crate::preferences::DEFAULT_BOARD_SPLIT_RATIO;
            self.mark_session_dirty(cx);
            self.persist(cx);
            cx.notify();
            return;
        }
        let default_node = if compact {
            default_compact_node()
        } else {
            default_wide_node(self.preferences.board_split_ratio)
        };
        let percentage = default_node
            .split_at(path)
            .map(|(_, pct)| pct)
            .unwrap_or(50.0);
        self.set_layout_split_percentage(compact, path, percentage, false, cx);
        self.mark_session_dirty(cx);
        cx.notify();
    }

    pub(crate) fn focused_layout_split(
        &self,
        window: &Window,
    ) -> Option<(bool, String, LayoutDirection)> {
        if !matches!(self.page, Page::Board | Page::Play | Page::Puzzles) {
            return None;
        }
        let compact = self.layout_compact_for_window(window);
        let node = self.current_layout_node(compact);
        let mut paths = Vec::new();
        split_paths(&node, "", &mut paths);
        if self.split_focus.is_focused(window) {
            let path = paths.first().cloned().unwrap_or_default();
            node.split_at(&path)
                .map(|(direction, _)| (compact, path, direction))
        } else if self.split_focus_secondary.is_focused(window) {
            paths.get(1).and_then(|path| {
                node.split_at(path)
                    .map(|(direction, _)| (compact, path.clone(), direction))
            })
        } else {
            None
        }
    }

    pub(crate) fn adjust_layout_split_key(
        &mut self,
        compact: bool,
        path: &str,
        direction: LayoutDirection,
        key: &str,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some((_, current)) = self.current_layout_node(compact).split_at(path) else {
            return false;
        };
        let next = match (direction, key) {
            (LayoutDirection::Row, "left") => Some(current - 3.0),
            (LayoutDirection::Row, "right") => Some(current + 3.0),
            (LayoutDirection::Column, "up") => Some(current - 3.0),
            (LayoutDirection::Column, "down") => Some(current + 3.0),
            (_, "home") => Some(0.0),
            (_, "end") => Some(100.0),
            _ => None,
        };
        if let Some(next) = next {
            self.set_layout_split_percentage(compact, path, next, true, cx);
            return true;
        }
        if matches!(key, "enter" | "space") {
            self.reset_layout_split(compact, path, cx);
            return true;
        }
        false
    }

    fn layout_splitter(
        &self,
        path: &str,
        direction: LayoutDirection,
        percentage: f32,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let ratio = percentage.clamp(0.0, 100.0) / 100.0;
        let percent = percentage.round() as i32;
        let row = direction == LayoutDirection::Row;
        let is_root = path.is_empty();
        let resizing = self.resizing
            && self
                .resize_drag
                .as_ref()
                .is_some_and(|drag| drag.compact == compact && drag.path == path);
        let debug_id = if is_root {
            "analysis-splitter".to_string()
        } else {
            format!("analysis-splitter-{path}")
        };
        let focus = if is_root {
            self.split_focus.clone()
        } else {
            self.split_focus_secondary.clone()
        };
        let path_down = path.to_string();
        let focus_down = focus.clone();
        let path_key = path.to_string();
        let mut splitter = div()
            .id(format!("layout-splitter-{path}-{compact}"))
            .debug_selector(move || debug_id.clone())
            .role(gpui::Role::Splitter)
            .aria_label(t("Resize analysis panels"))
            .aria_numeric_value(f64::from(ratio) * 100.0)
            .aria_min_numeric_value(0.0)
            .aria_max_numeric_value(100.0)
            .aria_numeric_value_step(3.0)
            .aria_value(format!("{percent}%"))
            .track_focus(&focus)
            .tab_index(0)
            .focus(|style| {
                style
                    .bg(theme::surface_hover())
                    .border_color(theme::focus_ring())
            })
            .hover(|style| style.bg(theme::surface_hover()))
            .when(resizing, |style| style.bg(theme::surface_hover()))
            .flex_none()
            .flex()
            .items_center()
            .justify_center()
            .border_color(theme::border_subtle())
            .cursor(if row {
                CursorStyle::ResizeColumn
            } else {
                CursorStyle::ResizeRow
            })
            .tooltip(tooltip("Resize analysis panels"))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |view, event: &gpui::MouseDownEvent, window, cx| {
                    focus_down.focus(window, cx);
                    if event.click_count >= 2 {
                        view.reset_layout_split(compact, &path_down, cx);
                    } else {
                        view.begin_layout_resize(compact, &path_down, event.position, window, cx);
                    }
                }),
            )
            .on_key_down(cx.listener(move |view, event: &gpui::KeyDownEvent, _, cx| {
                let key = event.keystroke.key.as_str();
                if view.adjust_layout_split_key(compact, &path_key, direction, key, cx) {
                    cx.stop_propagation();
                }
            }));
        splitter = if row {
            splitter
                .w(px(SPLITTER_WIDTH))
                .h_full()
                .border_l_1()
                .border_r_1()
        } else {
            splitter
                .h(px(SPLITTER_WIDTH))
                .w_full()
                .border_t_1()
                .border_b_1()
        };
        splitter.child(if row {
            div()
                .w(px(4.))
                .h(px(44.))
                .rounded_full()
                .when(resizing, |d| d.bg(theme::primary()))
                .when(!resizing, |d| d.bg(theme::dimmed().opacity(0.7)))
        } else {
            div()
                .h(px(4.))
                .w(px(44.))
                .rounded_full()
                .when(resizing, |d| d.bg(theme::primary()))
                .when(!resizing, |d| d.bg(theme::dimmed().opacity(0.7)))
        })
    }

    pub(crate) fn render_layout_tree(
        &self,
        node: &LayoutNode,
        compact: bool,
        mut panes: LayoutPanes,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        self.render_layout_node(node, "", compact, &mut panes, cx)
    }

    fn render_layout_node(
        &self,
        node: &LayoutNode,
        path: &str,
        compact: bool,
        panes: &mut LayoutPanes,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match node {
            LayoutNode::Leaf(pane) => {
                let debug = match pane {
                    PaneId::Left => "layout-pane-left",
                    PaneId::TopRight => "layout-pane-topRight",
                    PaneId::BottomRight => "layout-pane-bottomRight",
                };
                div()
                    .debug_selector(move || debug.into())
                    .flex()
                    .flex_col()
                    .size_full()
                    .min_h_0()
                    .min_w_0()
                    .overflow_hidden()
                    .child(panes.take(*pane))
                    .into_any_element()
            }
            LayoutNode::Split {
                direction,
                first,
                second,
                split_percentage,
            } => {
                let first_path = child_path(path, "first");
                let second_path = child_path(path, "second");
                let first_element = self.render_layout_node(first, &first_path, compact, panes, cx);
                let second_element =
                    self.render_layout_node(second, &second_path, compact, panes, cx);
                let splitter =
                    self.layout_splitter(path, *direction, *split_percentage, compact, cx);
                let pct = split_percentage.clamp(0.0, 100.0);
                let row = *direction == LayoutDirection::Row;
                let first_wrap = div()
                    .flex()
                    .flex_col()
                    .flex_basis(px(0.))
                    .flex_grow(pct)
                    .flex_shrink(1.)
                    .min_w_0()
                    .min_h_0()
                    .overflow_hidden()
                    .child(first_element);
                let second_wrap = div()
                    .flex()
                    .flex_col()
                    .flex_basis(px(0.))
                    .flex_grow(100.0 - pct)
                    .flex_shrink(1.)
                    .min_w_0()
                    .min_h_0()
                    .overflow_hidden()
                    .child(second_element);
                div()
                    .flex()
                    .when(row, |d| d.flex_row())
                    .when(!row, |d| d.flex_col())
                    .size_full()
                    .min_w_0()
                    .min_h_0()
                    .child(first_wrap)
                    .child(splitter)
                    .child(second_wrap)
                    .into_any_element()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Workspace, bind_keys};
    use gpui::{MouseButton, TestAppContext, px, size};
    use std::time::Duration;

    fn open_analysis_workspace(
        cx: &mut TestAppContext,
        profile_dir: std::path::PathBuf,
    ) -> (gpui::Entity<Workspace>, &mut gpui::VisualTestContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        (workspace, cx)
    }

    fn persist_and_wait(cx: &mut gpui::VisualTestContext) {
        cx.executor().advance_clock(Duration::from_millis(400));
        cx.run_until_parked();
    }

    #[test]
    fn compact_breakpoint_matches_react_container_rule() {
        assert!(!is_compact_layout_width(0.0));
        assert!(is_compact_layout_width(1.0));
        assert!(is_compact_layout_width(849.0));
        assert!(!is_compact_layout_width(850.0));
        assert!(!is_compact_layout_width(1200.0));
    }

    #[test]
    fn default_layouts_and_pane_metrics_match_mosaic_tree() {
        let wide = LayoutNode::default_wide();
        assert_eq!(
            wide.leaves(),
            vec![PaneId::Left, PaneId::TopRight, PaneId::BottomRight]
        );
        let sizes = pane_sizes(&wide, 1000.0, 600.0);
        let (left_w, left_h) = sizes[&PaneId::Left];
        assert!((left_w - (1000.0 - SPLITTER_WIDTH) / 2.0).abs() < 0.01);
        assert!((left_h - 600.0).abs() < 0.01);
        let (top_w, top_h) = sizes[&PaneId::TopRight];
        let (bottom_w, bottom_h) = sizes[&PaneId::BottomRight];
        assert!((top_w - (1000.0 - SPLITTER_WIDTH) / 2.0).abs() < 0.01);
        assert!((top_w - bottom_w).abs() < 0.01);
        assert!((top_h + bottom_h + SPLITTER_WIDTH - 600.0).abs() < 0.01);

        let compact = LayoutNode::default_compact();
        assert_eq!(compact.leaves(), vec![PaneId::Left, PaneId::TopRight]);
        let sizes = pane_sizes(&compact, 800.0, 500.0);
        let (_, top_h) = sizes[&PaneId::Left];
        let (_, bottom_h) = sizes[&PaneId::TopRight];
        assert!((top_h + bottom_h + SPLITTER_WIDTH - 500.0).abs() < 0.01);
        assert!((top_h - bottom_h).abs() < 0.01);
    }

    #[test]
    fn split_paths_and_span_follow_nested_tree() {
        let node = LayoutNode::default_wide();
        let mut paths = Vec::new();
        split_paths(&node, "", &mut paths);
        assert_eq!(paths, vec!["".to_string(), "second".to_string()]);
        let root_span = split_span(&node, "", 1000.0, 600.0).unwrap();
        assert!((root_span - 1000.0).abs() < 0.01);
        let nested_span = split_span(&node, "second", 1000.0, 600.0).unwrap();
        assert!((nested_span - 600.0).abs() < 0.01);
    }

    #[gpui::test]
    fn mosaic_splitters_drag_keyboard_persist_and_restore_wide_and_compact(
        cx: &mut TestAppContext,
    ) {
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = open_analysis_workspace(cx, profile_dir.clone());
        assert!(cx.debug_bounds("layout-pane-left").is_some());
        assert!(cx.debug_bounds("layout-pane-topRight").is_some());
        assert!(cx.debug_bounds("layout-pane-bottomRight").is_some());
        assert!(cx.debug_bounds("panel-tab-moves").is_none());

        // Drag the root wide splitter right and persist to tabs.json.
        let root = cx.debug_bounds("analysis-splitter").expect("root splitter");
        let before_wide = workspace.read_with(cx, |view, _| {
            view.wide_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at(""))
                .map(|(_, pct)| pct)
                .unwrap_or(46.0)
        });
        let center = root.center();
        cx.simulate_mouse_down(center, MouseButton::Left, Default::default());
        cx.run_until_parked();
        cx.simulate_mouse_move(
            gpui::point(center.x + px(90.), center.y),
            MouseButton::Left,
            Default::default(),
        );
        cx.run_until_parked();
        cx.simulate_mouse_up(
            gpui::point(center.x + px(90.), center.y),
            MouseButton::Left,
            Default::default(),
        );
        cx.run_until_parked();
        let after_wide = workspace.read_with(cx, |view, _| {
            view.wide_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at(""))
                .map(|(_, pct)| pct)
                .unwrap()
        });
        assert!(
            after_wide > before_wide + 2.0,
            "wide drag {before_wide} -> {after_wide}"
        );
        persist_and_wait(cx);
        let stored = crate::session_store::read_saved_tabs(profile.path()).unwrap();
        assert_eq!(stored.version, crate::session_store::TABS_SCHEMA_VERSION);
        let stored_wide = stored
            .windows_state
            .as_ref()
            .unwrap()
            .current_node
            .as_ref()
            .unwrap();
        assert!((stored_wide.split_at("").unwrap().1 - after_wide).abs() < 0.01);

        // Nested column splitter: keyboard down/up resizes only the nested
        // split, Home/End clamp, Enter resets.
        let nested = cx
            .debug_bounds("analysis-splitter-second")
            .expect("nested splitter");
        cx.simulate_click(nested.center(), Default::default());
        cx.run_until_parked();
        let before_nested = workspace.read_with(cx, |view, _| {
            view.wide_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at("second"))
                .map(|(_, pct)| pct)
                .unwrap()
        });
        cx.simulate_keystrokes("down");
        cx.run_until_parked();
        let after_down = workspace.read_with(cx, |view, _| {
            view.wide_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at("second"))
                .map(|(_, pct)| pct)
                .unwrap()
        });
        assert!(after_down > before_nested + 2.0);
        cx.simulate_keystrokes("up");
        cx.run_until_parked();
        let after_up = workspace.read_with(cx, |view, _| {
            view.wide_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at("second"))
                .map(|(_, pct)| pct)
                .unwrap()
        });
        assert!(after_up < after_down - 1.0);
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        let reset_nested = workspace.read_with(cx, |view, _| {
            view.wide_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at("second"))
                .map(|(_, pct)| pct)
                .unwrap()
        });
        assert!((reset_nested - 50.0).abs() < 0.01);
        persist_and_wait(cx);

        // Below the 850px breakpoint the compact default has no bottomRight
        // pane and exposes Moves as a top panel tab.
        cx.simulate_resize(size(px(800.), px(900.)));
        cx.run_until_parked();
        assert!(cx.debug_bounds("layout-pane-left").is_some());
        assert!(cx.debug_bounds("layout-pane-topRight").is_some());
        assert!(cx.debug_bounds("layout-pane-bottomRight").is_none());
        assert!(cx.debug_bounds("panel-tab-moves").is_some());
        let moves_tab = cx.debug_bounds("panel-tab-moves").unwrap().center();
        cx.simulate_click(moves_tab, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("moves-panel").is_some());
        assert_eq!(
            workspace.read_with(cx, |view, _| view.panel_tab),
            crate::PanelTab::Moves
        );

        // Compact splitter is vertical and writes compactWindowsState only.
        let wide_before_compact = workspace.read_with(cx, |view, _| {
            view.wide_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at(""))
                .map(|(_, pct)| pct)
                .unwrap()
        });
        let compact_splitter = cx.debug_bounds("analysis-splitter").unwrap();
        let compact_center = compact_splitter.center();
        let before_compact = workspace.read_with(cx, |view, _| {
            view.compact_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at(""))
                .map(|(_, pct)| pct)
                .unwrap_or(50.0)
        });
        cx.simulate_mouse_down(compact_center, MouseButton::Left, Default::default());
        cx.run_until_parked();
        cx.simulate_mouse_move(
            gpui::point(compact_center.x, compact_center.y + px(60.)),
            MouseButton::Left,
            Default::default(),
        );
        cx.run_until_parked();
        cx.simulate_mouse_up(
            gpui::point(compact_center.x, compact_center.y + px(60.)),
            MouseButton::Left,
            Default::default(),
        );
        cx.run_until_parked();
        let after_compact = workspace.read_with(cx, |view, _| {
            view.compact_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at(""))
                .map(|(_, pct)| pct)
                .unwrap()
        });
        assert!(
            after_compact > before_compact + 2.0,
            "compact drag {before_compact} -> {after_compact}"
        );
        workspace.read_with(cx, |view, _| {
            let wide = view
                .wide_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at(""))
                .map(|(_, pct)| pct)
                .unwrap();
            assert!((wide - wide_before_compact).abs() < 0.01);
        });
        cx.simulate_keystrokes("up");
        cx.run_until_parked();
        let after_up = workspace.read_with(cx, |view, _| {
            view.compact_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at(""))
                .map(|(_, pct)| pct)
                .unwrap()
        });
        assert!(after_up < after_compact - 1.0);
        cx.simulate_keystrokes("down");
        cx.run_until_parked();
        let after_compact = workspace.read_with(cx, |view, _| {
            view.compact_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at(""))
                .map(|(_, pct)| pct)
                .unwrap()
        });
        persist_and_wait(cx);
        let stored = crate::session_store::read_saved_tabs(profile.path()).unwrap();
        let stored_compact = stored
            .compact_windows_state
            .as_ref()
            .unwrap()
            .current_node
            .as_ref()
            .unwrap();
        assert!((stored_compact.split_at("").unwrap().1 - after_compact).abs() < 0.01);

        // Restart restores both layouts separately.
        let (restarted, cx2) = open_analysis_workspace(cx, profile_dir);
        restarted.read_with(cx2, |view, _| {
            let wide = view
                .wide_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at(""))
                .map(|(_, pct)| pct)
                .unwrap();
            assert!((wide - after_wide).abs() < 0.01);
            let compact = view
                .compact_layout
                .current_node
                .as_ref()
                .and_then(|node| node.split_at(""))
                .map(|(_, pct)| pct)
                .unwrap();
            assert!((compact - after_compact).abs() < 0.01);
            assert_eq!(view.panel_tab, crate::PanelTab::Moves);
        });
    }

    #[gpui::test]
    fn old_or_damaged_layouts_load_and_repair_without_quarantine(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let damaged = r#"{
            "version": 2,
            "tabs": [{
                "id": "tab-a",
                "name": "Game",
                "kind": "analysis",
                "origin": "none",
                "pgn": "[White \"Alice\"]\n\n1. e4 *"
            }],
            "active": "missing-tab",
            "windowsState": {
                "currentNode": {
                    "direction": "row",
                    "first": "left",
                    "second": {
                        "direction": "column",
                        "first": "topRight",
                        "second": "gone-pane",
                        "splitPercentage": 500
                    },
                    "splitPercentage": 40
                }
            },
            "compactWindowsState": {
                "currentNode": {
                    "direction": "column",
                    "first": "left",
                    "second": "left"
                }
            }
        }"#;
        std::fs::write(profile.path().join("tabs.json"), damaged).unwrap();
        let (workspace, cx) = open_analysis_workspace(cx, profile.path().to_path_buf());
        workspace.read_with(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.game, 0);
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
            // Unknown leaf collapsed away, duplicate leaf kept once.
            let wide = view.wide_layout.current_node.as_ref().unwrap();
            assert_eq!(wide.leaves(), vec![PaneId::Left, PaneId::TopRight]);
            let compact = view.compact_layout.current_node.as_ref().unwrap();
            assert_eq!(compact.leaves(), vec![PaneId::Left]);
        });
        assert!(cx.debug_bounds("layout-pane-topRight").is_some());
        let entries: Vec<String> = std::fs::read_dir(profile.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!entries.iter().any(|name| name.contains("corrupt")));

        // Version-1 files without layout fields still load with defaults.
        let old_profile = tempfile::tempdir().unwrap();
        std::fs::write(
            old_profile.path().join("tabs.json"),
            r#"{"version":1,"tabs":[{"id":"old","name":"Old","kind":"new","origin":"none"}],"active":"old"}"#,
        )
        .unwrap();
        let (old, cx2) = open_analysis_workspace(cx, old_profile.path().to_path_buf());
        old.read_with(cx2, |view, _| {
            assert!(view.wide_layout.current_node.is_none());
            assert!(view.compact_layout.current_node.is_none());
            assert_eq!(view.current_layout_node(false).leaves().len(), 3);
            assert_eq!(view.current_layout_node(true).leaves().len(), 2);
        });
    }
}
