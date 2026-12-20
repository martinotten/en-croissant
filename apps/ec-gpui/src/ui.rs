//! Shared controls used by the shell and pages.
//!
//! Controls follow the Mantine dark theme tokens in [`crate::theme`] so pages
//! only compose them and never hard-code colors.

use crate::i18n::text as t;
use crate::theme;
use gpui::{
    AnyView, App, Bounds, Context, Div, ElementId, FocusHandle, IntoElement, MouseButton, Pixels,
    Render, Rgba, SharedString, Stateful, Toggled, Window, canvas, div, prelude::*, px, relative,
    svg,
};
use std::cell::RefCell;
use std::rc::Rc;

type SliderCallback = Rc<dyn Fn(f32, &mut Window, &mut App)>;
type StartCardActivation<V> = Rc<dyn Fn(&mut V, &mut Window, &mut Context<V>)>;

/// Kind/colour of a Mantine-style notification toast.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Warning,
    Error,
}

impl ToastKind {
    pub fn icon(self) -> &'static str {
        match self {
            Self::Info => "info-circle",
            Self::Success => "circle-check",
            Self::Warning => "alert-triangle",
            Self::Error => "alert-triangle",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Toast {
    pub id: u64,
    pub kind: ToastKind,
    pub message: String,
}

/// Queue of notifications shown by the shell. Pages can push toasts through
/// `Workspace::toast` / `toast_success` / `toast_error`.
#[derive(Default)]
pub struct ToastQueue {
    next_id: u64,
    items: Vec<Toast>,
}

impl ToastQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, kind: ToastKind, message: impl Into<String>) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.items.push(Toast {
            id,
            kind,
            message: message.into(),
        });
        id
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|toast| toast.id != id);
        self.items.len() != before
    }

    pub fn items(&self) -> &[Toast] {
        &self.items
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Renders the stacked Mantine-style notification overlay (top right).
pub fn toast_overlay(queue: &ToastQueue) -> Stateful<Div> {
    let mut stack = div()
        .id("toast-stack")
        .debug_selector(|| "toast-stack".into())
        .absolute()
        .top(px(46.))
        .right(px(16.))
        .flex()
        .flex_col()
        .items_end()
        .gap(px(8.))
        .max_w(px(360.))
        .min_w(px(220.));
    for (index, toast) in queue.items().iter().enumerate() {
        let color = match toast.kind {
            ToastKind::Info => theme::primary_light_text(),
            ToastKind::Success => theme::success(),
            ToastKind::Warning => theme::warning(),
            ToastKind::Error => theme::danger(),
        };
        stack = stack.child(
            div()
                .id(("toast", index))
                .debug_selector(move || format!("toast-{}", toast.id))
                .flex()
                .items_center()
                .gap(px(8.))
                .px(px(theme::SPACE_MD))
                .py(px(10.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .border_l_4()
                .border_color(color)
                .bg(theme::surface())
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(theme::text())
                .child(icon(toast.kind.icon(), 18., color))
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .text_color(theme::text())
                        .child(toast.message.clone()),
                ),
        );
    }
    stack
}

struct TooltipView {
    text: SharedString,
}

impl Render for TooltipView {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(px(8.))
            .py(px(4.))
            .rounded(px(theme::RADIUS_SM))
            .bg(theme::overlay())
            .border_1()
            .border_color(theme::border())
            .text_size(px(theme::scaled_font(theme::FONT_XS)))
            .text_color(theme::text_bright())
            .child(self.text.clone())
    }
}

/// Adds Enter/Space activation to a focusable button-like control.
pub fn activate_with_key<V: 'static>(
    element: Stateful<Div>,
    cx: &mut Context<V>,
    handler: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static,
) -> Stateful<Div> {
    element.on_key_down(
        cx.listener(move |view, event: &gpui::KeyDownEvent, window, cx| {
            if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                handler(view, window, cx);
            }
        }),
    )
}

pub fn tooltip(label: &'static str) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    tooltip_owned(t(label).to_owned())
}

pub fn tooltip_owned(text: String) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    move |_, cx| {
        cx.new(|_| TooltipView {
            text: text.clone().into(),
        })
        .into()
    }
}

pub fn icon(name: &'static str, size: f32, color: Rgba) -> gpui::Svg {
    svg()
        .path(format!("icons/{name}.svg"))
        .size(px(size))
        .text_color(color)
        .flex_none()
}

pub fn button_as(id: &'static str, label: &'static str, spoken: &'static str) -> Stateful<Div> {
    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(t(spoken))
        .tab_index(0)
        .focus(|s| s.border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(6.))
        .h(px(theme::scaled_font(32.)))
        .px(px(theme::SPACE_SM))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .text_color(theme::text_bright())
        .cursor_pointer()
        .hover(|style| style.bg(theme::surface_hover()))
        .child(t(label))
}

pub fn button(label: &'static str) -> Stateful<Div> {
    let spoken = match label {
        "←" | "◀" => "Previous move",
        "→" | "▶" => "Next move",
        "‹" => "Move tab left",
        "›" => "Move tab right",
        "+" => "New game",
        _ => label,
    };
    button_as(label, label, spoken)
}

/// Mantine filled primary button.
pub fn primary_button(
    id: &'static str,
    label: &'static str,
    spoken: &'static str,
) -> Stateful<Div> {
    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(t(spoken))
        .tab_index(0)
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(6.))
        .h(px(theme::scaled_font(theme::CONTROL_HEIGHT)))
        .px(px(theme::SPACE_MD))
        .rounded(px(theme::RADIUS_SM))
        .bg(theme::primary())
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .font_weight(theme::WEIGHT_MEDIUM)
        .text_color(theme::text_bright())
        .cursor_pointer()
        .hover(|style| style.bg(theme::primary_hover()))
        .child(t(label))
}

/// Mantine filled red button for destructive actions.
pub fn danger_button(id: &'static str, label: &'static str, spoken: &'static str) -> Stateful<Div> {
    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(t(spoken))
        .tab_index(0)
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(6.))
        .h(px(theme::scaled_font(32.)))
        .px(px(theme::SPACE_SM))
        .rounded(px(theme::RADIUS_SM))
        .bg(theme::danger().opacity(0.16))
        .border_1()
        .border_color(theme::danger().opacity(0.5))
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .font_weight(theme::WEIGHT_MEDIUM)
        .text_color(theme::danger())
        .cursor_pointer()
        .hover(|style| style.bg(theme::danger().opacity(0.24)))
        .child(t(label))
}

/// Mantine `Button variant="light"` used by the home cards.
pub fn light_button(id: &'static str, label: &'static str, spoken: &'static str) -> Stateful<Div> {
    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(t(spoken))
        .tab_index(0)
        .focus(|s| s.border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_center()
        .w_full()
        .h(px(theme::scaled_font(theme::CONTROL_HEIGHT)))
        .px(px(theme::SPACE_MD))
        .rounded(px(theme::RADIUS_MD))
        .border_1()
        .border_color(theme::primary_light().opacity(0.0))
        .bg(theme::primary_light())
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .font_weight(theme::WEIGHT_MEDIUM)
        .text_color(theme::primary_light_text())
        .cursor_pointer()
        .hover(|style| style.bg(theme::primary_light_hover()))
        .child(t(label))
}

/// Square icon-only ActionIcon button with a tooltip and accessible label.
pub fn icon_button(
    id: impl Into<ElementId>,
    icon_name: &'static str,
    spoken: &'static str,
    active: bool,
    size: f32,
) -> Stateful<Div> {
    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(t(spoken))
        .tab_index(0)
        .flex()
        .items_center()
        .justify_center()
        .size(px(size))
        .rounded(px(theme::RADIUS_SM))
        .cursor_pointer()
        .when(active, |d| d.bg(theme::primary_light()))
        .when(!active, |d| d.hover(|s| s.bg(theme::surface_hover())))
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .tooltip(tooltip(spoken))
        .child(icon(
            icon_name,
            20.,
            if active {
                theme::primary_light_text()
            } else {
                theme::text()
            },
        ))
}

pub fn card() -> Div {
    div()
        .flex()
        .flex_col()
        .rounded(px(theme::RADIUS_MD))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
}

/// Dialog card whose base width scales with Settings -> Font Size and stays
/// within 90% of the viewport so long translations wrap instead of clipping.
pub fn dialog_card(base_width: f32) -> Div {
    card()
        .w(px(theme::scaled_font(base_width)))
        .max_w(relative(0.9))
        .min_w_0()
}

/// Right-aligned dialog action row that wraps translated button labels.
pub fn dialog_buttons() -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_end()
        .gap(px(8.))
}

pub fn panel() -> Div {
    div()
        .flex()
        .flex_col()
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::background())
}

pub fn section_heading(title: &'static str, description: &'static str) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(3.))
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .line_height(px(theme::scaled_font(18.)))
                .text_color(theme::text())
                .child(t(title)),
        )
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(t(description)),
        )
}

pub fn setting_row(
    title: &'static str,
    description: &'static str,
    control: impl IntoElement,
) -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap(px(theme::SPACE_XL))
        .pt(px(theme::SPACE_SM))
        .mt(px(theme::SPACE_SM))
        .border_t_1()
        .border_color(theme::border())
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.))
                .flex_1()
                .min_w(px(theme::scaled_font(220.)))
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_MD)))
                        .text_color(theme::text())
                        .child(t(title)),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t(description)),
                ),
        )
        .child(div().flex_none().child(control))
}

/// Full-width setting row: title/description on top, control below aligned
/// to the left edge. Used by rich grids like the Appearance pickers.
pub fn setting_block(
    title: &'static str,
    description: &'static str,
    control: impl IntoElement,
) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(theme::SPACE_SM))
        .pt(px(theme::SPACE_SM))
        .mt(px(theme::SPACE_SM))
        .border_t_1()
        .border_color(theme::border())
        .w_full()
        .min_w_0()
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.))
                .min_w_0()
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_MD)))
                        .text_color(theme::text())
                        .child(t(title)),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t(description)),
                ),
        )
        .child(div().w_full().min_w_0().child(control))
}

/// Shared Home / New Tab action card (React `NewTabHome`): icon, title,
/// description and action are aligned in one fixed-height top-aligned column.
pub fn start_card<V: 'static>(
    id: &'static str,
    icon_name: &'static str,
    title: &'static str,
    description: &'static str,
    action_label: &'static str,
    cx: &mut Context<V>,
    on_activate: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static,
) -> Stateful<Div> {
    let activate: StartCardActivation<V> = Rc::new(on_activate);
    let click = Rc::clone(&activate);
    let key = Rc::clone(&activate);
    let label = t(title);
    let element = div()
        .id(id)
        .debug_selector(move || id.into())
        .role(gpui::Role::Button)
        .aria_label(label)
        .tab_index(0)
        .focus(|style| style.border_color(theme::focus_ring()))
        .flex()
        .flex_col()
        .items_center()
        .px(px(14.))
        .py(px(theme::SPACE_MD))
        .min_h(px(192.))
        .h_full()
        .w_full()
        .min_w_0()
        .rounded(px(theme::RADIUS_MD))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
        .cursor_pointer()
        .hover(|style| style.border_color(theme::border_subtle()))
        .tooltip(tooltip_owned(format!("{} — {}", t(title), t(description))))
        .child(icon(icon_name, 60., theme::text()))
        .child(
            div()
                .mt(px(theme::SPACE_SM))
                .flex()
                .flex_col()
                .items_center()
                .gap(px(2.))
                .w_full()
                .min_w_0()
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_center()
                        .text_size(px(theme::scaled_font(theme::FONT_MD)))
                        .line_height(px(theme::scaled_font(20.)))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(theme::text_bright())
                        .child(t(title)),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_center()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .line_height(px(theme::scaled_font(16.)))
                        .text_color(theme::dimmed())
                        .child(t(description)),
                ),
        )
        .child(div().flex_1().min_h(px(8.)))
        .child(
            div()
                .debug_selector(move || format!("{id}-action"))
                .flex()
                .items_center()
                .justify_center()
                .w_full()
                .h(px(theme::CONTROL_HEIGHT))
                .px(px(theme::SPACE_MD))
                .rounded(px(theme::RADIUS_MD))
                .bg(theme::primary_light())
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .text_color(theme::primary_light_text())
                .child(t(action_label)),
        )
        .on_click(cx.listener(move |view, _, window, cx| click(view, window, cx)));
    activate_with_key(element, cx, move |view, window, cx| key(view, window, cx))
}

/// Mantine-style switch with the ON/OFF labels shown by the Tauri settings.
pub fn switch(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    checked: bool,
) -> Stateful<Div> {
    let label: SharedString = label.into();
    div()
        .id(id)
        .role(gpui::Role::Switch)
        .aria_label(crate::i18n::text_owned(&label))
        .aria_toggled(if checked {
            Toggled::True
        } else {
            Toggled::False
        })
        .tab_index(0)
        // A permanent transparent border keeps the focus ring from shifting
        // the knob.
        .border_1()
        .border_color(gpui::transparent_black())
        .focus(|s| s.border_color(theme::focus_ring()))
        .flex()
        // The knob sits left when off and right when on, like Mantine.
        .when(!checked, |row| row.flex_row_reverse())
        .items_center()
        .justify_between()
        .w(px(58.))
        .h(px(30.))
        .px(px(4.))
        .rounded_full()
        .bg(if checked {
            theme::primary()
        } else {
            theme::switch_off()
        })
        .cursor_pointer()
        .child(
            div()
                .text_size(px(theme::scaled_font(9.)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(if checked {
                    theme::text_bright()
                } else {
                    theme::dimmed()
                })
                .child(if checked { t("On") } else { t("Off") }),
        )
        .child(div().size(px(22.)).rounded_full().bg(theme::text_bright()))
}

pub fn segment_group(children: impl IntoIterator<Item = Stateful<Div>>) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(2.))
        .h(px(theme::CONTROL_HEIGHT))
        .p(px(3.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
        .children(children)
}

pub fn segment(id: impl Into<ElementId>, label: &'static str, selected: bool) -> Stateful<Div> {
    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(t(label))
        .aria_selected(selected)
        .tab_index(0)
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_center()
        .h_full()
        .px(px(theme::SPACE_SM))
        .rounded(px(theme::RADIUS_XS))
        .cursor_pointer()
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .text_color(if selected {
            theme::text_bright()
        } else {
            theme::text()
        })
        .when(selected, |d| d.bg(theme::primary()))
        .when(!selected, |d| {
            d.hover(|style| style.bg(theme::surface_hover()))
        })
        .child(t(label))
}

/// Mantine-style checkbox with an accessible checked state.
pub fn checkbox(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    checked: bool,
) -> Stateful<Div> {
    let label: SharedString = label.into();
    div()
        .id(id)
        .role(gpui::Role::CheckBox)
        .aria_label(crate::i18n::text_owned(&label))
        .aria_toggled(if checked {
            Toggled::True
        } else {
            Toggled::False
        })
        .tab_index(0)
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_center()
        .flex_none()
        .size(px(18.))
        .rounded(px(theme::RADIUS_XS))
        .border_1()
        .border_color(if checked {
            theme::primary()
        } else {
            theme::border()
        })
        .bg(if checked {
            theme::primary()
        } else {
            theme::surface_deep()
        })
        .cursor_pointer()
        .when(!checked, |d| d.hover(|s| s.bg(theme::surface_hover())))
        .when(checked, |d| {
            d.child(
                div()
                    .text_size(px(theme::scaled_font(12.)))
                    .font_weight(theme::WEIGHT_BOLD)
                    .text_color(theme::text_bright())
                    .child("✓"),
            )
        })
}

/// Dropdown trigger styled like Mantine `Select`.
pub fn select_trigger(
    id: impl Into<ElementId>,
    aria_label: impl Into<SharedString>,
    value: impl Into<SharedString>,
    open: bool,
) -> Stateful<Div> {
    let aria: SharedString = aria_label.into();
    let aria = crate::i18n::text_owned(&aria);
    let value: SharedString = value.into();
    div()
        .id(id)
        .role(gpui::Role::ComboBox)
        .aria_label(aria)
        .aria_expanded(open)
        .tab_index(0)
        .focus(|s| s.border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.))
        .w_full()
        .min_w_0()
        .h(px(theme::CONTROL_HEIGHT))
        .px(px(theme::SPACE_SM))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(if open {
            theme::primary()
        } else {
            theme::border()
        })
        .bg(theme::surface())
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .text_color(theme::text())
        .cursor_pointer()
        .hover(|s| s.border_color(theme::primary()))
        .child(div().flex_1().min_w_0().truncate().child(value))
        .child(icon("chevron-down", 16., theme::dimmed()))
}

/// One option in an open `Select` menu.
pub fn select_option(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    selected: bool,
) -> Stateful<Div> {
    let label: SharedString = label.into();
    div()
        .id(id)
        .role(gpui::Role::ListBoxOption)
        .aria_label(label.clone())
        .aria_selected(selected)
        .tab_index(0)
        .focus(|s| {
            s.bg(theme::surface_hover())
                .border_1()
                .border_color(theme::focus_ring())
        })
        .flex()
        .items_center()
        .gap(px(8.))
        .w_full()
        .min_w_0()
        .h(px(34.))
        .px(px(theme::SPACE_SM))
        .border_1()
        .border_color(gpui::transparent_black())
        .rounded(px(theme::RADIUS_SM))
        .cursor_pointer()
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .text_color(if selected {
            theme::primary_light_text()
        } else {
            theme::text()
        })
        .when(selected, |d| d.bg(theme::primary_light()))
        .when(!selected, |d| d.hover(|s| s.bg(theme::surface_hover())))
        .child(div().flex_1().min_w_0().truncate().child(label))
}

/// Thin Mantine-style progress bar; `fraction` is clamped to 0..=1.
#[allow(dead_code)]
pub fn progress_bar(fraction: f32) -> Div {
    let fraction = if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };
    div()
        .w_full()
        .h(px(6.))
        .rounded_full()
        .bg(theme::switch_off())
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(gpui::relative(fraction))
                .rounded_full()
                .bg(theme::primary()),
        )
}

/// Selectable chip used by settings option grids (sound collections etc.).
pub fn option_chip(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    selected: bool,
) -> Stateful<Div> {
    let label: SharedString = label.into();
    div()
        .id(id)
        .role(gpui::Role::RadioButton)
        .aria_label(label.clone())
        .aria_selected(selected)
        .tab_index(0)
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_center()
        .h(px(30.))
        .min_w(px(68.))
        .px(px(10.))
        .rounded(px(theme::RADIUS_XS))
        .border_1()
        .border_color(if selected {
            theme::primary()
        } else {
            theme::border()
        })
        .bg(if selected {
            theme::primary()
        } else {
            theme::surface()
        })
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .text_color(if selected {
            theme::text_bright()
        } else {
            theme::text()
        })
        .cursor_pointer()
        .when(!selected, |d| {
            d.hover(|style| style.bg(theme::surface_hover()))
        })
        .child(label)
}

/// Accessible 0..=1 slider modelled on Mantine's `VolumeSlider`.
///
/// Mouse down/drag sets a 1% value; Left/Down and Right/Up adjust by 5%,
/// Home/End jump to 0%/100%. The callback is invoked after keyboard or pointer
/// changes, including during drag (the sound player throttles previews).
pub fn slider(
    id: impl Into<ElementId>,
    value: f32,
    aria_label: impl Into<SharedString>,
    focus: &FocusHandle,
    on_change: impl Fn(f32, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    const TRACK_WIDTH: f32 = 220.;
    const THUMB_SIZE: f32 = 16.;
    let percent = (value.clamp(0.0, 1.0) * 100.0).round() as i32;
    let fraction = percent as f32 / 100.0;
    let thumb_left = fraction * (TRACK_WIDTH - THUMB_SIZE);
    let fill_width = fraction * TRACK_WIDTH;
    let bounds: Rc<RefCell<Option<Bounds<Pixels>>>> = Rc::new(RefCell::new(None));
    let callback: SliderCallback = Rc::new(on_change);

    let bounds_for_prepaint = Rc::clone(&bounds);
    let bounds_for_down = Rc::clone(&bounds);
    let callback_down = Rc::clone(&callback);
    let bounds_for_move = Rc::clone(&bounds);
    let callback_move = Rc::clone(&callback);
    let callback_keys = Rc::clone(&callback);
    let focus_down = focus.clone();

    let from_x = move |x: Pixels, bounds: Bounds<Pixels>| -> f32 {
        let width = f32::from(bounds.size.width).max(1.0);
        let relative = f32::from(x - bounds.origin.x) / width;
        ((relative.clamp(0.0, 1.0) * 100.0).round() / 100.0).clamp(0.0, 1.0)
    };

    div()
        .id(id)
        .role(gpui::Role::Slider)
        .aria_label(aria_label)
        .aria_numeric_value(percent as f64)
        .aria_min_numeric_value(0.)
        .aria_max_numeric_value(100.)
        .aria_numeric_value_step(5.)
        .aria_value(format!("{percent}%"))
        .track_focus(focus)
        .tab_index(0)
        .focus(|s| {
            s.border_1()
                .border_color(theme::focus_ring())
                .rounded(px(theme::RADIUS_SM))
        })
        .flex()
        .items_center()
        .flex_none()
        .gap(px(10.))
        .h(px(40.))
        .rounded(px(theme::RADIUS_SM))
        .cursor_pointer()
        .child(
            div()
                .relative()
                .w(px(TRACK_WIDTH))
                .h(px(38.))
                .flex_none()
                .child(
                    canvas(
                        move |bounds, _, _| {
                            *bounds_for_prepaint.borrow_mut() = Some(bounds);
                        },
                        |_, _, _, _| {},
                    )
                    .absolute()
                    .size_full(),
                )
                .child(
                    div()
                        .absolute()
                        .left(px(0.))
                        .top(px(12.))
                        .w(px(TRACK_WIDTH))
                        .h(px(6.))
                        .rounded_full()
                        .bg(theme::switch_off()),
                )
                .child(
                    div()
                        .absolute()
                        .left(px(0.))
                        .top(px(12.))
                        .w(px(fill_width))
                        .h(px(6.))
                        .rounded_full()
                        .bg(theme::primary()),
                )
                .child(
                    div()
                        .absolute()
                        .left(px(thumb_left))
                        .top(px(7.))
                        .size(px(THUMB_SIZE))
                        .rounded_full()
                        .bg(theme::text_bright())
                        .border_2()
                        .border_color(theme::primary()),
                )
                .child(
                    div()
                        .absolute()
                        .left(px(31.))
                        .top(px(23.))
                        .text_size(px(theme::scaled_font(9.)))
                        .text_color(theme::dimmed())
                        .child("20%"),
                )
                .child(
                    div()
                        .absolute()
                        .left(px(97.))
                        .top(px(23.))
                        .text_size(px(theme::scaled_font(9.)))
                        .text_color(theme::dimmed())
                        .child("50%"),
                )
                .child(
                    div()
                        .absolute()
                        .left(px(163.))
                        .top(px(23.))
                        .text_size(px(theme::scaled_font(9.)))
                        .text_color(theme::dimmed())
                        .child("80%"),
                ),
        )
        .child(
            div()
                .flex_none()
                .whitespace_nowrap()
                .min_w(px(theme::scaled_font(36.)))
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::text())
                .child(format!("{percent}%")),
        )
        .on_mouse_down(MouseButton::Left, move |event, window, cx| {
            focus_down.focus(window, cx);
            if let Some(bounds) = *bounds_for_down.borrow() {
                let value = from_x(event.position.x, bounds);
                callback_down(value, window, cx);
            }
        })
        .on_mouse_move(move |event, window, cx| {
            if !event.dragging() {
                return;
            }
            if let Some(bounds) = *bounds_for_move.borrow() {
                let value = from_x(event.position.x, bounds);
                callback_move(value, window, cx);
            }
        })
        .on_key_down(move |event, window, cx| {
            let step = 0.05_f32;
            let current = percent as f32 / 100.0;
            let next = match event.keystroke.key.as_str() {
                "left" | "down" => Some((current - step).clamp(0.0, 1.0)),
                "right" | "up" => Some((current + step).clamp(0.0, 1.0)),
                "home" => Some(0.0),
                "end" => Some(1.0),
                _ => None,
            };
            if let Some(value) = next {
                callback_keys(value, window, cx);
            }
        })
}
