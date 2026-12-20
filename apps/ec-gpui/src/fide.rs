use crate::Workspace;
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{card, icon, icon_button};
use ec_accounts::{CancelToken, FidePlayer, HttpClient};
use gpui::{AnyElement, Context, Div, MouseButton, Stateful, div, prelude::*, px};
use std::sync::Arc;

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

/// Runs a blocking FIDE lookup on a dedicated current-thread Tokio runtime.
/// GPUI's background executor is not a Tokio reactor, so Reqwest's DNS lookup
/// panics unless called within a runtime.
pub(crate) fn blocking_fide_lookup(
    http: Arc<dyn HttpClient>,
    agent: String,
    query: String,
    cancel: CancelToken,
) -> Result<FidePlayer, ec_accounts::AccountsError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to create FIDE lookup runtime");
    runtime.block_on(async move {
        ec_accounts::get_fide_player(http.as_ref(), &agent, &query, &cancel).await
    })
}

impl Workspace {
    /// Starts a FIDE player lookup into the dialog slot returned by `slot`.
    pub(crate) fn open_fide_lookup_in<F>(
        &mut self,
        slot: F,
        query: &str,
        color: &'static str,
        http: Arc<dyn HttpClient>,
        cx: &mut Context<Self>,
    ) where
        F: Fn(&mut Workspace) -> &mut Option<FideDialog> + Copy + 'static,
    {
        let query = query.trim().to_owned();
        if let Some(old) = slot(self).take() {
            old.cancel.cancel();
        }
        let cancel = CancelToken::new();
        *slot(self) = Some(FideDialog {
            color,
            query: query.clone(),
            lookup: FideLookup::Loading,
            cancel: cancel.clone(),
        });
        cx.notify();
        if query.is_empty() {
            if let Some(dialog) = slot(self).as_mut() {
                dialog.lookup = FideLookup::NotFound;
            }
            cx.notify();
            return;
        }
        let agent = ec_accounts::api_user_agent(Some(env!("CARGO_PKG_VERSION")));
        let request_query = query.clone();
        let request_cancel = cancel.clone();
        let task = cx.background_spawn(async move {
            blocking_fide_lookup(http, agent, request_query, request_cancel)
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            this.update(cx, |view, cx| {
                let Some(dialog) = slot(view).as_mut() else {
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

    pub(crate) fn close_fide_lookup_in<F>(&mut self, slot: F)
    where
        F: Fn(&mut Workspace) -> &mut Option<FideDialog> + Copy + 'static,
    {
        if let Some(dialog) = slot(self).take() {
            dialog.cancel.cancel();
        }
    }
}

pub(crate) fn fide_dialog_overlay(
    dialog: &FideDialog,
    close: impl Fn(&mut Workspace, &mut Context<Workspace>) + Clone + 'static,
    cx: &mut Context<Workspace>,
) -> Stateful<Div> {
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
            .child(t("There was an error searching for {name}").replace("{name}", &dialog.query))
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
            cx.listener({
                let close = close.clone();
                move |view, _, _, cx| close(view, cx)
            }),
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
                                .on_click(cx.listener({
                                    let close = close.clone();
                                    move |view, _, _, cx| close(view, cx)
                                })),
                        ),
                )
                .child(div().p(px(theme::SPACE_MD)).child(body)),
        )
}
