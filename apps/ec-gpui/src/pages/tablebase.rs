//! Analysis → Engines Tablebase card (React `TablebaseInfo.tsx`).
//!
//! Endgame positions with at most seven pieces are queried through the shared
//! `ec_accounts::get_tablebase_info` Lichess endpoint. Requests are debounced,
//! cancelled when the position changes, cached by FEN and gated by the
//! Settings → Data → Network access preference.

use crate::i18n::text as t;
use crate::theme;
use crate::ui::{activate_with_key, icon_button};
use crate::{Page, PanelTab, Workspace};
use ec_accounts::{CancelToken, TablebaseCategory, TablebaseData, TablebaseMove};
use gpui::{AnyElement, Context, Div, IntoElement, div, prelude::*, px, rgb};
use std::collections::BTreeMap;
use std::time::Duration;

const TABLEBASE_DEBOUNCE_MS: u64 = 120;
const TABLEBASE_CACHE_LIMIT: usize = 128;
const TABLEBASE_MAX_PIECES: usize = 7;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TablebaseStatus {
    Idle,
    Loading,
    Loaded(TablebaseData),
    Error(String),
}

pub(crate) struct TablebaseState {
    pub fen: String,
    pub status: TablebaseStatus,
    pub cache: BTreeMap<String, Result<TablebaseData, String>>,
    pub generation: u64,
    pub cancel: Option<CancelToken>,
}

impl Default for TablebaseState {
    fn default() -> Self {
        Self {
            fen: String::new(),
            status: TablebaseStatus::Idle,
            cache: BTreeMap::new(),
            generation: 0,
            cancel: None,
        }
    }
}

/// Number of pieces on the board in a FEN's placement field.
pub(crate) fn piece_count(fen: &str) -> usize {
    fen.split_whitespace()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|ch| ch.is_ascii_alphabetic())
        .count()
}

/// Side to move in a FEN (`"white"` or `"black"`).
pub(crate) fn side_to_move(fen: &str) -> &'static str {
    if fen.split_whitespace().nth(1) == Some("b") {
        "black"
    } else {
        "white"
    }
}

/// React `OutcomeBadge` label for a category and the side whose perspective is
/// shown.
pub(crate) fn outcome_label(
    category: TablebaseCategory,
    turn: &str,
    wins: bool,
    dtz: i64,
    dtm: i64,
) -> String {
    let normalized = match category {
        TablebaseCategory::Win => {
            if turn == "white" {
                t("White wins")
            } else {
                t("Black wins")
            }
        }
        TablebaseCategory::Loss => {
            if turn == "white" {
                t("Black wins")
            } else {
                t("White wins")
            }
        }
        TablebaseCategory::Draw | TablebaseCategory::BlessedLoss | TablebaseCategory::CursedWin => {
            t("Draw")
        }
        TablebaseCategory::Unknown | TablebaseCategory::MaybeWin | TablebaseCategory::MaybeLoss => {
            t("Unknown")
        }
    };
    if wins {
        return normalized.to_string();
    }
    match category {
        TablebaseCategory::Draw => t("Draw").to_string(),
        TablebaseCategory::Unknown => t("Unknown").to_string(),
        _ if dtm != 0 => format!("DTM {}", dtm.abs()),
        _ => format!("DTZ {}", dtz.abs()),
    }
}

/// React `sortedMoves`: losses first, then draws/unknown, then wins (stable).
pub(crate) fn sorted_moves(data: &TablebaseData) -> Vec<TablebaseMove> {
    let mut moves = data.moves.clone();
    moves.sort_by_key(
        |mv| match mv.category.unwrap_or(TablebaseCategory::Unknown) {
            TablebaseCategory::Loss => 0,
            TablebaseCategory::Win => 2,
            _ => 1,
        },
    );
    moves
}

fn outcome_badge(
    category: Option<TablebaseCategory>,
    turn: &str,
    wins: bool,
    dtz: i64,
    dtm: i64,
) -> Div {
    let category = category.unwrap_or(TablebaseCategory::Unknown);
    let label = outcome_label(category, turn, wins, dtz, dtm);
    let (bg, fg) = match category {
        TablebaseCategory::Win => {
            if turn == "white" {
                (rgb(theme::DARK_0), rgb(theme::DARK_9))
            } else {
                (rgb(theme::DARK_9), theme::text_bright())
            }
        }
        TablebaseCategory::Loss => {
            if turn == "white" {
                (rgb(theme::DARK_9), theme::text_bright())
            } else {
                (rgb(theme::DARK_0), rgb(theme::DARK_9))
            }
        }
        _ => (rgb(theme::DARK_5), theme::dimmed()),
    };
    let badge = div()
        .px(px(6.))
        .py(px(1.))
        .rounded(px(theme::RADIUS_XS))
        .bg(bg)
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .font_weight(theme::WEIGHT_SEMIBOLD)
        .text_color(fg)
        .child(label);
    let mut group = div().flex().items_center().gap(px(6.)).child(badge);
    if wins
        && matches!(
            category,
            TablebaseCategory::BlessedLoss
                | TablebaseCategory::CursedWin
                | TablebaseCategory::MaybeWin
                | TablebaseCategory::MaybeLoss
        )
    {
        group = group.child(
            div()
                .text_size(px(theme::scaled_font(10.)))
                .text_color(theme::dimmed())
                .child(t("*due to the 50-move rule")),
        );
    }
    group
}

impl Workspace {
    fn cancel_tablebase_request(&mut self) {
        if let Some(cancel) = self.analysis_panel.tablebase.cancel.take() {
            cancel.cancel();
        }
    }

    fn clear_tablebase(&mut self, cx: &mut Context<Self>) {
        self.cancel_tablebase_request();
        let state = &mut self.analysis_panel.tablebase;
        let changed = !state.fen.is_empty() || !matches!(state.status, TablebaseStatus::Idle);
        if changed {
            state.fen.clear();
            state.status = TablebaseStatus::Idle;
            state.generation += 1;
            cx.notify();
        }
    }

    /// Synchronize the tablebase card with the active position. Called from
    /// `analyse` (position/tab changes) and when the Analysis tab is opened.
    pub(crate) fn sync_tablebase(&mut self, cx: &mut Context<Self>) {
        let (fen, play, new_tab) = {
            let doc = self.documents[self.game].read(cx);
            (doc.tree.fen(), doc.is_play(), doc.new_tab)
        };
        let eligible = self.page == Page::Board
            && self.panel_tab == PanelTab::Analysis
            && !play
            && !new_tab
            && piece_count(&fen) <= TABLEBASE_MAX_PIECES;
        if !eligible {
            self.clear_tablebase(cx);
            return;
        }
        if !self.preferences.network_enabled {
            self.cancel_tablebase_request();
            let message = t("Network access is disabled in Settings.").to_string();
            let state = &mut self.analysis_panel.tablebase;
            let changed =
                state.fen != fen || state.status != TablebaseStatus::Error(message.clone());
            if changed {
                state.fen = fen;
                state.status = TablebaseStatus::Error(message);
                state.generation += 1;
                cx.notify();
            }
            return;
        }
        {
            let state = &mut self.analysis_panel.tablebase;
            if state.fen == fen {
                return;
            }
            state.fen = fen.clone();
            if let Some(cached) = state.cache.get(&fen).cloned() {
                state.status = match cached {
                    Ok(data) => TablebaseStatus::Loaded(data),
                    Err(error) => TablebaseStatus::Error(error),
                };
                cx.notify();
                return;
            }
            if let Some(cancel) = state.cancel.take() {
                cancel.cancel();
            }
            state.generation += 1;
            state.status = TablebaseStatus::Loading;
        }
        let generation = self.analysis_panel.tablebase.generation;
        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            executor
                .timer(Duration::from_millis(TABLEBASE_DEBOUNCE_MS))
                .await;
            let request = this.update(cx, |view, _cx| {
                if view.analysis_panel.tablebase.generation != generation
                    || view.analysis_panel.tablebase.fen != fen
                    || !view.preferences.network_enabled
                {
                    return None;
                }
                let cancel = CancelToken::new();
                view.analysis_panel.tablebase.cancel = Some(cancel.clone());
                Some((
                    view.fide_http.clone(),
                    ec_accounts::api_user_agent(Some(env!("CARGO_PKG_VERSION"))),
                    cancel,
                ))
            });
            let Ok(Some((http, agent, cancel))) = request else {
                return;
            };
            let request_fen = fen.clone();
            let task = cx.background_spawn(async move {
                ec_accounts::get_tablebase_info(http.as_ref(), &agent, &request_fen, &cancel).await
            });
            let result = task.await;
            this.update(cx, |view, cx| {
                if view.analysis_panel.tablebase.generation != generation
                    || view.analysis_panel.tablebase.fen != fen
                {
                    return;
                }
                view.analysis_panel.tablebase.cancel = None;
                if !view.preferences.network_enabled {
                    view.analysis_panel.tablebase.status = TablebaseStatus::Error(
                        t("Network access is disabled in Settings.").to_string(),
                    );
                    cx.notify();
                    return;
                }
                let outcome = match result {
                    Ok(data) => Ok(data),
                    Err(ec_accounts::AccountsError::Cancelled) => return,
                    Err(error) => Err(error.to_string()),
                };
                match outcome {
                    Ok(data) => {
                        if view.analysis_panel.tablebase.cache.len() >= TABLEBASE_CACHE_LIMIT
                            && let Some(key) =
                                view.analysis_panel.tablebase.cache.keys().next().cloned()
                        {
                            view.analysis_panel.tablebase.cache.remove(&key);
                        }
                        view.analysis_panel
                            .tablebase
                            .cache
                            .insert(fen.clone(), Ok(data.clone()));
                        view.analysis_panel.tablebase.status = TablebaseStatus::Loaded(data);
                    }
                    Err(error) => {
                        view.analysis_panel
                            .tablebase
                            .cache
                            .insert(fen.clone(), Err(error.clone()));
                        view.analysis_panel.tablebase.status = TablebaseStatus::Error(error);
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn tablebase_retry(&mut self, cx: &mut Context<Self>) {
        let state = &mut self.analysis_panel.tablebase;
        let fen = state.fen.clone();
        if !fen.is_empty() {
            state.cache.remove(&fen);
        }
        state.fen.clear();
        state.status = TablebaseStatus::Idle;
        self.sync_tablebase(cx);
    }

    pub(crate) fn tablebase_section(&self, fen: &str, cx: &mut Context<Self>) -> AnyElement {
        if piece_count(fen) > TABLEBASE_MAX_PIECES {
            return div().into_any_element();
        }
        let turn = side_to_move(fen);
        let network_enabled = self.preferences.network_enabled;
        let state = &self.analysis_panel.tablebase;
        let current = state.fen == fen;
        let status = if !network_enabled {
            TablebaseStatus::Error(t("Network access is disabled in Settings.").to_string())
        } else if current {
            state.status.clone()
        } else {
            TablebaseStatus::Loading
        };
        let mut header = div().flex().items_center().gap(px(8.)).flex_wrap().child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(theme::text_bright())
                .child(t("Tablebase")),
        );
        let retry = activate_with_key(
            icon_button("tablebase-retry", "refresh", "Refresh", false, 26.)
                .debug_selector(|| "tablebase-retry".into()),
            cx,
            |view, _, cx| view.tablebase_retry(cx),
        )
        .on_click(cx.listener(|view, _, _, cx| view.tablebase_retry(cx)));
        header = header.child(retry);
        let mut body: Option<AnyElement> = None;
        match &status {
            TablebaseStatus::Idle => {}
            TablebaseStatus::Loading => {
                header = header.child(
                    div()
                        .px(px(6.))
                        .py(px(1.))
                        .rounded(px(theme::RADIUS_XS))
                        .bg(theme::primary_light())
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::primary_light_text())
                        .child(t("Loading...")),
                );
            }
            TablebaseStatus::Error(error) => {
                header = header.child(
                    div()
                        .min_w_0()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::danger())
                        .child(format!("{}: {error}", t("Error"))),
                );
            }
            TablebaseStatus::Loaded(data) => {
                header = header.child(outcome_badge(data.category, turn, true, data.dtz, data.dtm));
                let moves = sorted_moves(data);
                let move_turn = if turn == "white" { "black" } else { "white" };
                let mut grid = div().flex().flex_wrap().gap(px(6.)).min_w_0().w_full();
                for (index, mv) in moves.iter().enumerate() {
                    let uci = mv.uci.clone();
                    let card = div()
                        .id(("tablebase-move", index))
                        .debug_selector(move || format!("tablebase-move-{index}"))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.))
                        .w(px(112.))
                        .px(px(8.))
                        .py(px(6.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .cursor_pointer()
                        .hover(|s| s.bg(theme::surface_hover()))
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.play(&uci, cx);
                        }))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .font_weight(theme::WEIGHT_SEMIBOLD)
                                .text_color(theme::text())
                                .child(mv.san.clone()),
                        )
                        .child(outcome_badge(mv.category, move_turn, false, mv.dtz, mv.dtm));
                    grid = grid.child(card);
                }
                body = Some(grid.into_any_element());
            }
        }
        let mut card = div()
            .id("tablebase-card")
            .debug_selector(|| "tablebase-card".into())
            .flex()
            .flex_col()
            .gap(px(8.))
            .flex_none()
            .min_w_0()
            .w_full()
            .p(px(theme::SPACE_SM))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface())
            .child(header);
        if let Some(body) = body {
            card = card.child(body);
        }
        card.into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::TestAppContext;
    use std::sync::{Arc, Mutex};

    #[test]
    fn piece_count_counts_pieces_not_digits() {
        assert_eq!(
            piece_count("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"),
            32
        );
        assert_eq!(piece_count("8/8/8/8/8/8/4K3/7k w - - 0 1"), 2);
        assert_eq!(piece_count("r3k2r/8/8/8/8/8/8/R3K2R w KQkq - 0 1"), 6);
        assert_eq!(piece_count("8/8/8/8/8/8/8/8 w - - 0 1"), 0);
    }

    #[test]
    fn side_to_move_reads_fen() {
        assert_eq!(side_to_move("8/8/8/8/8/8/4K3/7k w - - 0 1"), "white");
        assert_eq!(side_to_move("8/8/8/8/8/8/4K3/7k b - - 0 1"), "black");
        assert_eq!(side_to_move("bad"), "white");
    }

    #[test]
    fn outcome_labels_match_react() {
        assert_eq!(
            outcome_label(TablebaseCategory::Win, "white", true, 0, 0),
            "White wins"
        );
        assert_eq!(
            outcome_label(TablebaseCategory::Win, "black", true, 0, 0),
            "Black wins"
        );
        assert_eq!(
            outcome_label(TablebaseCategory::Loss, "white", true, 0, 0),
            "Black wins"
        );
        assert_eq!(
            outcome_label(TablebaseCategory::Loss, "black", true, 0, 0),
            "White wins"
        );
        assert_eq!(
            outcome_label(TablebaseCategory::BlessedLoss, "white", true, 0, 0),
            "Draw"
        );
        assert_eq!(
            outcome_label(TablebaseCategory::MaybeWin, "white", true, 0, 0),
            "Unknown"
        );
        assert_eq!(
            outcome_label(TablebaseCategory::Win, "white", false, 12, 0),
            "DTZ 12"
        );
        assert_eq!(
            outcome_label(TablebaseCategory::Win, "white", false, -12, -7),
            "DTM 7"
        );
        assert_eq!(
            outcome_label(TablebaseCategory::Draw, "white", false, 0, 0),
            "Draw"
        );
    }

    #[test]
    fn sorted_moves_orders_losses_then_others_then_wins() {
        let mv = |san: &str, category: TablebaseCategory| TablebaseMove {
            san: san.to_string(),
            category: Some(category),
            ..Default::default()
        };
        let data = TablebaseData {
            moves: vec![
                mv("a", TablebaseCategory::Win),
                mv("b", TablebaseCategory::Draw),
                mv("c", TablebaseCategory::Loss),
                mv("d", TablebaseCategory::Win),
                mv("e", TablebaseCategory::Unknown),
            ],
            ..Default::default()
        };
        let order: Vec<String> = sorted_moves(&data).into_iter().map(|m| m.san).collect();
        assert_eq!(order, vec!["c", "b", "e", "a", "d"]);
    }

    struct MockHttp {
        requests: Mutex<Vec<String>>,
        body: Vec<u8>,
        status: u16,
    }

    #[async_trait::async_trait]
    impl ec_accounts::HttpClient for MockHttp {
        async fn send(
            &self,
            request: ec_accounts::HttpRequest,
            cancel: &CancelToken,
        ) -> Result<ec_accounts::HttpResponse, ec_accounts::HttpError> {
            if cancel.is_cancelled() {
                return Err(ec_accounts::HttpError::Cancelled);
            }
            self.requests.lock().unwrap().push(request.url.clone());
            Ok(ec_accounts::HttpResponse {
                status: self.status,
                status_text: if self.status == 200 {
                    "OK"
                } else {
                    "Not Found"
                }
                .into(),
                url: request.url,
                headers: Default::default(),
                body: self.body.clone(),
            })
        }

        async fn stream(
            &self,
            _request: ec_accounts::HttpRequest,
            _cancel: &CancelToken,
        ) -> Result<ec_accounts::HttpStream, ec_accounts::HttpError> {
            Err(ec_accounts::HttpError::Transport("unused".into()))
        }
    }

    fn wait_until(
        cx: &mut gpui::TestAppContext,
        workspace: &gpui::Entity<Workspace>,
        check: impl Fn(&Workspace, &gpui::App) -> bool,
    ) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            cx.executor().advance_clock(Duration::from_millis(25));
            cx.run_until_parked();
            if workspace.read_with(cx, |view, cx| check(view, cx)) {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for test condition"
            );
            // Let real engine worker threads make progress while the test
            // executor's fake clock advances.
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[gpui::test]
    fn tablebase_card_loads_debounces_caches_and_plays_moves(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        cx.update(crate::bind_keys);
        let http = Arc::new(MockHttp {
            requests: Mutex::new(Vec::new()),
            status: 200,
            body: br#"{"category":"win","dtz":5,"dtm":9,"moves":[{"uci":"a1a8","san":"Ra8+","category":"win","dtz":5,"dtm":9},{"uci":"h1g1","san":"Kg1","category":"loss","dtz":-3,"dtm":-7}]}"#.to_vec(),
        });
        let profile = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.fide_http = http.clone();
            view.focus.focus(window, cx);
            view
        });
        let endgame = "6k1/5ppp/8/8/8/8/8/R6K w - - 0 1";
        let other = "6k1/5ppp/8/8/8/8/7R/R6K w - - 0 1";
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = ec_domain::Tree::from_fen(endgame).unwrap();
            });
            view.page = Page::Board;
            view.panel_tab = PanelTab::Analysis;
            view.set_analysis_tab(crate::review::AnalysisTab::Engines, cx);
            view.refresh(false, cx);
            // Move again before the debounce fires: only the final FEN is fetched.
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = ec_domain::Tree::from_fen(other).unwrap();
            });
            view.refresh(false, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            matches!(
                view.analysis_panel.tablebase.status,
                TablebaseStatus::Loaded(_)
            )
        });
        assert_eq!(http.requests.lock().unwrap().len(), 1);
        assert!(http.requests.lock().unwrap()[0].contains("tablebase.lichess.org"));
        assert!(cx.debug_bounds("tablebase-card").is_some());
        assert!(cx.debug_bounds("tablebase-move-0").is_some());
        assert!(cx.debug_bounds("tablebase-move-1").is_some());

        // Sorted losses first: move 1 is Ra8+; clicking it plays it on the board.
        let win = cx.debug_bounds("tablebase-move-1").unwrap().center();
        cx.simulate_click(win, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes()[view.tree(cx).current()].san, "Ra8#");
        });

        // Navigating back to the cached FEN uses the cache (no new request).
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = ec_domain::Tree::from_fen(other).unwrap();
            });
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert_eq!(http.requests.lock().unwrap().len(), 1);
        workspace.read_with(cx, |view, _| {
            assert!(matches!(
                view.analysis_panel.tablebase.status,
                TablebaseStatus::Loaded(_)
            ));
        });
    }

    #[gpui::test]
    fn tablebase_card_respects_network_preference_and_shows_errors(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        cx.update(crate::bind_keys);
        let http = Arc::new(MockHttp {
            requests: Mutex::new(Vec::new()),
            status: 404,
            body: Vec::new(),
        });
        let profile = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.fide_http = http.clone();
            view.focus.focus(window, cx);
            view
        });
        let endgame = "6k1/5ppp/8/8/8/8/8/R6K w - - 0 1";
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = ec_domain::Tree::from_fen(endgame).unwrap();
            });
            view.page = Page::Board;
            view.panel_tab = PanelTab::Analysis;
            view.preferences.network_enabled = false;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(http.requests.lock().unwrap().len(), 0);
            assert!(matches!(
                view.analysis_panel.tablebase.status,
                TablebaseStatus::Error(ref message) if message.contains("Network access is disabled")
            ));
        });
        assert!(cx.debug_bounds("tablebase-card").is_some());

        // Re-enabling network access retries and surfaces the HTTP error.
        workspace.update(cx, |view, cx| {
            view.preferences.network_enabled = true;
            view.set_database_network_enabled(true, cx);
            view.tablebase_retry(cx);
        });
        wait_until(cx, &workspace, |view, _| {
            matches!(
                view.analysis_panel.tablebase.status,
                TablebaseStatus::Error(_)
            )
        });
        assert_eq!(http.requests.lock().unwrap().len(), 1);
        workspace.read_with(cx, |view, _| {
            assert!(matches!(
                view.analysis_panel.tablebase.status,
                TablebaseStatus::Error(ref message) if !message.contains("Network access is disabled")
            ));
        });
    }
}
