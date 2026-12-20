//! Shared controls used by the shell and pages.
//!
//! Controls follow the Mantine dark theme tokens in [`crate::theme`] so pages
//! only compose them and never hard-code colors.

use crate::i18n::text as t;
use crate::theme;
use gpui::{
    AnyView, App, Context, Div, ElementId, IntoElement, Render, Rgba, SharedString, Stateful,
    Toggled, Window, div, prelude::*, px, svg,
};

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
            .text_size(px(theme::FONT_XS))
            .text_color(theme::text_bright())
            .child(self.text.clone())
    }
}

pub fn tooltip(label: &'static str) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let text = t(label).to_owned();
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
        .h(px(32.))
        .px(px(theme::SPACE_SM))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
        .text_size(px(theme::FONT_SM))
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
        .h(px(theme::CONTROL_HEIGHT))
        .px(px(theme::SPACE_MD))
        .rounded(px(theme::RADIUS_SM))
        .bg(theme::primary())
        .text_size(px(theme::FONT_SM))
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
        .h(px(32.))
        .px(px(theme::SPACE_SM))
        .rounded(px(theme::RADIUS_SM))
        .bg(theme::danger().opacity(0.16))
        .border_1()
        .border_color(theme::danger().opacity(0.5))
        .text_size(px(theme::FONT_SM))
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
        .h(px(theme::CONTROL_HEIGHT))
        .px(px(theme::SPACE_MD))
        .rounded(px(theme::RADIUS_MD))
        .border_1()
        .border_color(theme::primary_light().opacity(0.0))
        .bg(theme::primary_light())
        .text_size(px(theme::FONT_SM))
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
                .text_size(px(theme::FONT_LG))
                .font_weight(theme::WEIGHT_MEDIUM)
                .line_height(px(18.))
                .text_color(theme::text())
                .child(t(title)),
        )
        .child(
            div()
                .text_size(px(theme::FONT_XS))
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
                .min_w_0()
                .child(
                    div()
                        .text_size(px(theme::FONT_MD))
                        .text_color(theme::text())
                        .child(t(title)),
                )
                .child(
                    div()
                        .text_size(px(theme::FONT_XS))
                        .text_color(theme::dimmed())
                        .child(t(description)),
                ),
        )
        .child(div().flex_none().child(control))
}

pub fn home_card(
    icon_name: &'static str,
    title: &'static str,
    description: &'static str,
    action: impl IntoElement,
) -> Div {
    card()
        .items_center()
        .justify_between()
        .gap(px(theme::SPACE_MD))
        .p(px(theme::SPACE_LG))
        .min_h(px(240.))
        .child(icon(icon_name, 60., theme::text()))
        .child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(2.))
                .child(
                    div()
                        .text_size(px(theme::FONT_MD))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(theme::text_bright())
                        .child(t(title)),
                )
                .child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .text_color(theme::dimmed())
                        .child(t(description)),
                ),
        )
        .child(action)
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
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_between()
        .w(px(58.))
        .h(px(30.))
        .px(px(5.))
        .rounded_full()
        .bg(if checked {
            theme::primary()
        } else {
            theme::switch_off()
        })
        .cursor_pointer()
        .child(
            div()
                .text_size(px(9.))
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
        .text_size(px(theme::FONT_SM))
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
