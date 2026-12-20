//! Practice panel: spaced-repetition training for repertoire tabs.
//!
//! Uses the UI-free `ec-practice` crate for deck construction/sync, FSRS
//! scheduling, session state and persisted storage (`practice/decks.json`,
//! `practice/settings.json` in the same format migration writes).

use crate::document::Document;
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{activate_with_key, button, card, danger_button, icon, icon_button};
use crate::{PanelTab, Workspace};
use ec_domain::Tree;
use ec_practice::{
    AutoAdvanceOutcome, Color, DeckStats, MoveOutcome, PracticeAutoDifficulty, PracticeData,
    PracticePhase, PracticeSession, SessionMode, SyncEvent,
};
use ec_puzzles::Grade;
use gpui::{Context, Div, Role, Stateful, div, prelude::*, px, relative};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PracticeTab {
    Train,
    Build,
}

pub(crate) struct PracticeUi {
    pub(crate) tab: PracticeTab,
    pub(crate) reset_confirm: bool,
    pub(crate) positions_open: bool,
    pub(crate) logs_open: bool,
    pub(crate) sync_alert: Option<SyncEvent>,
    pub(crate) error: Option<String>,
}

impl Default for PracticeUi {
    fn default() -> Self {
        Self {
            tab: PracticeTab::Train,
            reset_confirm: false,
            positions_open: false,
            logs_open: false,
            sync_alert: None,
            error: None,
        }
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn tree_color(tree: &Tree) -> Color {
    tree.tags()
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Orientation"))
        .and_then(|(_, value)| Color::from_storage_value(&value.trim().to_lowercase()))
        .unwrap_or(Color::White)
}

pub(crate) fn tree_start(tree: &Tree) -> Vec<usize> {
    tree.tags()
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Start"))
        .and_then(|(_, value)| serde_json::from_str::<Vec<usize>>(value).ok())
        .unwrap_or_default()
}

pub(crate) fn select_path(tree: &mut Tree, path: &[usize]) {
    let mut node = 0usize;
    for &index in path {
        let Some(&child) = tree.nodes()[node].children.get(index) else {
            break;
        };
        node = child;
    }
    tree.select(node);
}

pub(crate) fn node_index_at_path(tree: &Tree, path: &[usize]) -> usize {
    let mut node = 0usize;
    for &index in path {
        let Some(&child) = tree.nodes()[node].children.get(index) else {
            break;
        };
        node = child;
    }
    node
}

impl Workspace {
    pub(crate) fn auto_difficulty(&self) -> PracticeAutoDifficulty {
        PracticeAutoDifficulty::from_storage_value(&self.practice_settings.auto_difficulty)
            .unwrap_or_default()
    }

    pub(crate) fn practice_key_for_active(&self, cx: &Context<Self>) -> String {
        let doc = self.documents[self.game].read(cx);
        let file = doc
            .path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        ec_practice::deck_storage_key(&file, doc.index as i64)
    }

    pub(crate) fn practice_key_for_document(&self, doc: &Document) -> String {
        let file = doc
            .path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        ec_practice::deck_storage_key(&file, doc.index as i64)
    }

    /// True when the active tab is a repertoire file (or already owns a
    /// non-empty practice deck).
    pub(crate) fn practice_is_repertoire_doc(&self, index: usize, cx: &Context<Self>) -> bool {
        let Some(document) = self.documents.get(index) else {
            return false;
        };
        let doc = document.read(cx);
        if doc.is_play() {
            return false;
        }
        if doc
            .practice
            .as_ref()
            .is_some_and(|session| !session.deck.positions.is_empty())
        {
            return true;
        }
        let Some(path) = &doc.path else {
            return false;
        };
        if let Ok(bytes) = std::fs::read(path.with_extension("info"))
            && let Ok(metadata) = serde_json::from_slice::<crate::files::FileInfoMetadata>(&bytes)
            && metadata.kind == crate::files::FileType::Repertoire
        {
            return true;
        }
        if let Some(dir) = &self.profile_dir
            && let Ok(decks) = crate::migration::read_practice_decks(dir)
        {
            let key = self.practice_key_for_document(doc);
            if decks
                .get(&key)
                .is_some_and(|deck| !deck.positions.is_empty())
            {
                return true;
            }
        }
        false
    }

    pub(crate) fn practice_is_repertoire_active(&self, cx: &Context<Self>) -> bool {
        self.practice_is_repertoire_doc(self.game, cx)
    }

    fn practice_stored_decks(&self) -> Result<BTreeMap<String, PracticeData>, String> {
        match &self.profile_dir {
            Some(dir) => crate::migration::read_practice_state(dir).map(|state| state.decks),
            None => Ok(BTreeMap::new()),
        }
    }

    /// Loads the persisted deck (if any) and synchronises it with the current
    /// tree, keeping one [`PracticeSession`] per document.
    pub(crate) fn practice_ensure_for_active(&mut self, cx: &mut Context<Self>) {
        if self.documents.is_empty() || self.documents[self.game].read(cx).is_play() {
            return;
        }
        let needs_session = self.documents[self.game].read(cx).practice.is_none();
        let stored = if needs_session {
            match self.practice_stored_decks() {
                Ok(decks) => {
                    let key = self.practice_key_for_active(cx);
                    Some(decks.get(&key).cloned())
                }
                Err(error) => {
                    self.practice_ui.error = Some(error);
                    None
                }
            }
        } else {
            None
        };
        let now = now_ms();
        let target = self.documents[self.game].clone();
        let mut event = None;
        let mut changed = false;
        target.update(cx, |doc, _| {
            if doc.practice.is_none() {
                let deck = stored.flatten().unwrap_or_default();
                let mut session = PracticeSession::new(deck);
                session.practice_path = doc.practice_path.clone();
                doc.practice = Some(session);
            }
            if let Some(session) = doc.practice.as_mut() {
                let color = tree_color(&doc.tree);
                let start = tree_start(&doc.tree);
                if let Some(sync) = session.sync_with_tree(&doc.tree, color, &start, now) {
                    changed = true;
                    event = Some(sync);
                }
            }
        });
        if let Some(sync) = event
            && matches!(sync, SyncEvent::Synced { .. })
        {
            self.practice_ui.sync_alert = Some(sync);
            let executor = cx.background_executor().clone();
            cx.spawn(async move |this, cx| {
                executor
                    .timer(Duration::from_millis(ec_practice::SYNC_MESSAGE_TIMEOUT_MS))
                    .await;
                this.update(cx, |view, cx| {
                    view.practice_ui.sync_alert = None;
                    cx.notify();
                })
                .ok();
            })
            .detach();
        }
        if changed {
            self.practice_persist_active(cx);
        }
    }

    pub(crate) fn practice_persist_active(&mut self, cx: &mut Context<Self>) {
        let Some(dir) = self.profile_dir.clone() else {
            return;
        };
        let key = self.practice_key_for_active(cx);
        let deck = self.documents[self.game]
            .read(cx)
            .practice
            .as_ref()
            .map(|session| session.deck.clone());
        let Some(deck) = deck else {
            return;
        };
        if let Err(error) = crate::migration::save_practice_deck(&dir, &key, &deck) {
            self.practice_ui.error = Some(error);
        }
    }

    pub(crate) fn practice_settings_changed(&mut self) {
        if let Some(dir) = self.profile_dir.clone()
            && let Err(error) =
                crate::migration::save_practice_settings(&dir, &self.practice_settings)
        {
            self.practice_ui.error = Some(error);
        }
    }

    pub(crate) fn practice_set_auto_difficulty(&mut self, value: &str, cx: &mut Context<Self>) {
        if PracticeAutoDifficulty::from_storage_value(value).is_none() {
            return;
        }
        self.practice_settings.auto_difficulty = value.to_string();
        self.practice_settings_changed();
        cx.notify();
    }

    pub(crate) fn practice_set_coverage_min_games(&mut self, value: i64, cx: &mut Context<Self>) {
        self.practice_settings.coverage_min_games = value.clamp(1, 10_000);
        self.practice_settings_changed();
        cx.notify();
    }

    pub(crate) fn practice_set_tab(&mut self, tab: PracticeTab, cx: &mut Context<Self>) {
        self.practice_ui.tab = tab;
        cx.notify();
    }

    pub(crate) fn practice_dismiss_sync_alert(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.sync_alert = None;
        cx.notify();
    }

    pub(crate) fn practice_start(&mut self, mode: SessionMode, cx: &mut Context<Self>) {
        self.practice_ensure_for_active(cx);
        let now = now_ms();
        let target = self.documents[self.game].clone();
        let started = target.update(cx, |doc, _| {
            let Some(session) = doc.practice.as_mut() else {
                return false;
            };
            session.start_practice(mode, &mut doc.tree, now).is_some()
        });
        if started {
            self.refresh(false, cx);
        } else {
            cx.notify();
        }
    }

    pub(crate) fn practice_stop(&mut self, cx: &mut Context<Self>) {
        let target = self.documents[self.game].clone();
        target.update(cx, |doc, _| {
            if let Some(session) = doc.practice.as_mut() {
                session.reset_to_idle();
            }
        });
        self.practice_ui.tab = PracticeTab::Train;
        self.refresh(false, cx);
    }

    pub(crate) fn practice_skip(&mut self, cx: &mut Context<Self>) {
        let now = now_ms();
        let target = self.documents[self.game].clone();
        target.update(cx, |doc, _| {
            if let Some(session) = doc.practice.as_mut() {
                session.skip_card(&mut doc.tree, now);
            }
        });
        self.refresh(false, cx);
    }

    pub(crate) fn practice_rate(&mut self, grade: Grade, cx: &mut Context<Self>) {
        let now = now_ms();
        let target = self.documents[self.game].clone();
        let changed = target.update(cx, |doc, _| {
            let Some(session) = doc.practice.as_mut() else {
                return false;
            };
            let Ok(qualified) = session.qualify_current(grade, &mut doc.tree, now) else {
                return false;
            };
            qualified
        });
        if changed {
            self.practice_persist_active(cx);
            self.refresh(false, cx);
        } else {
            cx.notify();
        }
    }

    pub(crate) fn practice_auto_advance(&mut self, cx: &mut Context<Self>) {
        let now = now_ms();
        let auto = self.auto_difficulty();
        let target = self.documents[self.game].clone();
        let outcome = target.update(cx, |doc, _| {
            let Some(session) = doc.practice.as_mut() else {
                return AutoAdvanceOutcome::Ignored;
            };
            session
                .auto_advance_correct(&mut doc.tree, auto, now)
                .unwrap_or(AutoAdvanceOutcome::Ignored)
        });
        match outcome {
            AutoAdvanceOutcome::Rated(_) | AutoAdvanceOutcome::AdvancedFull => {
                self.practice_persist_active(cx);
                self.refresh(false, cx);
            }
            _ => cx.notify(),
        }
    }

    fn practice_schedule_auto_advance(&mut self, cx: &mut Context<Self>) {
        let should = self.documents[self.game]
            .read(cx)
            .practice
            .as_ref()
            .is_some_and(|session| {
                session.state.phase == PracticePhase::Correct
                    && (session.stats.mode == SessionMode::Full
                        || self.auto_difficulty().grade().is_some())
            });
        if !should {
            return;
        }
        let target = self.documents[self.game].clone();
        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            executor
                .timer(Duration::from_millis(ec_practice::AUTO_ADVANCE_DELAY_MS))
                .await;
            this.update(cx, |view, cx| {
                if view.documents.get(view.game) == Some(&target)
                    && target
                        .read(cx)
                        .practice
                        .as_ref()
                        .is_some_and(|session| session.state.phase == PracticePhase::Correct)
                {
                    view.practice_auto_advance(cx);
                }
            })
            .ok();
        })
        .detach();
    }

    /// Intercepts a move made while a practice card is waiting. Always returns
    /// true when the board is in the waiting phase (locked positions and
    /// incorrect moves are not applied to the tree).
    pub(crate) fn practice_board_move(&mut self, uci: &str, cx: &mut Context<Self>) -> bool {
        let (current_fen, expected_fen, waiting) = {
            let doc = self.documents[self.game].read(cx);
            let Some(session) = doc.practice.as_ref() else {
                return false;
            };
            (
                doc.tree.fen(),
                session.state.current_fen.clone(),
                session.state.phase == PracticePhase::Waiting,
            )
        };
        if !waiting {
            return false;
        }
        if expected_fen.as_deref() != Some(current_fen.as_str()) {
            return true;
        }
        let san = {
            let doc = self.documents[self.game].read(cx);
            let mut probe = doc.tree.clone();
            if probe.play(uci).is_err() {
                return true;
            }
            let current = probe.current();
            probe
                .nodes()
                .get(current)
                .map(|node| node.san.clone())
                .unwrap_or_default()
        };
        if san.is_empty() {
            return true;
        }
        let now = now_ms();
        let target = self.documents[self.game].clone();
        let outcome = target.update(cx, |doc, _| {
            let session = doc.practice.as_mut()?;
            Some(session.record_move(&mut doc.tree, &current_fen, &san, now))
        });
        match outcome {
            Some(MoveOutcome::Correct { .. }) => {
                self.play_san_sound(&san);
                self.refresh(false, cx);
                self.practice_schedule_auto_advance(cx);
            }
            Some(MoveOutcome::Incorrect { .. }) => {
                self.practice_persist_active(cx);
                self.refresh(false, cx);
            }
            _ => cx.notify(),
        }
        true
    }

    pub(crate) fn practice_reset_confirm_open(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.reset_confirm = true;
        cx.notify();
    }

    pub(crate) fn practice_reset_cancel(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.reset_confirm = false;
        cx.notify();
    }

    pub(crate) fn practice_reset(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.reset_confirm = false;
        let now = now_ms();
        let target = self.documents[self.game].clone();
        target.update(cx, |doc, _| {
            if let Some(session) = doc.practice.as_mut() {
                let color = tree_color(&doc.tree);
                let start = tree_start(&doc.tree);
                session.reset_deck(&doc.tree, color, &start, now);
            }
        });
        self.practice_persist_active(cx);
        self.refresh(false, cx);
    }

    pub(crate) fn practice_go_to_fen(&mut self, fen: &str, cx: &mut Context<Self>) {
        let path = ec_practice::find_fen(self.tree(cx), fen);
        self.navigate(
            |tree| {
                select_path(tree, &path);
            },
            cx,
        );
    }

    pub(crate) fn practice_go_back(&mut self, cx: &mut Context<Self>) {
        let fen = self.documents[self.game]
            .read(cx)
            .practice
            .as_ref()
            .and_then(|session| session.state.current_fen.clone());
        if let Some(fen) = fen {
            self.practice_go_to_fen(&fen, cx);
        }
    }

    pub(crate) fn practice_open_positions(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.positions_open = true;
        cx.notify();
    }

    pub(crate) fn practice_open_logs(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.logs_open = true;
        cx.notify();
    }

    pub(crate) fn practice_close_modals(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.positions_open = false;
        self.practice_ui.logs_open = false;
        cx.notify();
    }

    pub(crate) fn practice_ui_key(&mut self, key: &str, cx: &mut Context<Self>) -> bool {
        if self.panel_tab != PanelTab::Practice {
            return false;
        }
        let phase = self.documents[self.game]
            .read(cx)
            .practice
            .as_ref()
            .map(|session| session.state.phase);
        match (phase, key) {
            (Some(PracticePhase::Correct), "1") => {
                self.practice_rate(Grade::Again, cx);
                true
            }
            (Some(PracticePhase::Correct), "2") => {
                self.practice_rate(Grade::Hard, cx);
                true
            }
            (Some(PracticePhase::Correct), "3") => {
                self.practice_rate(Grade::Good, cx);
                true
            }
            (Some(PracticePhase::Correct), "4") => {
                self.practice_rate(Grade::Easy, cx);
                true
            }
            (Some(PracticePhase::Incorrect), "space") => {
                self.practice_skip(cx);
                true
            }
            _ => false,
        }
    }

    pub(crate) fn practice_panel(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let now = now_ms();
        let decor = self
            .documents
            .get(self.game)
            .map(|doc| doc.read(cx))
            .and_then(|doc| {
                doc.practice.clone().map(|session| {
                    let stats = ec_practice::get_stats(&session.deck.positions, now);
                    (doc.tree.clone(), session, stats)
                })
            });
        let mut panel = div()
            .id("practice-panel")
            .debug_selector(|| "practice-panel".into())
            .relative()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .flex_1()
            .min_h_0()
            .min_w_0();

        let mut tabs = div()
            .flex()
            .items_center()
            .gap(px(4.))
            .flex_none()
            .pb(px(6.))
            .border_b_1()
            .border_color(theme::border());
        for (tab, key, icon_name, debug) in [
            (
                PracticeTab::Train,
                "Train",
                "target",
                "practice-subtab-train",
            ),
            (PracticeTab::Build, "Build", "book", "practice-subtab-build"),
        ] {
            let active = self.practice_ui.tab == tab;
            tabs = tabs.child(
                div()
                    .id(debug)
                    .debug_selector(move || debug.into())
                    .role(Role::Tab)
                    .aria_label(t(key))
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|style| style.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(6.))
                    .flex_1()
                    .h(px(34.))
                    .rounded(px(theme::RADIUS_SM))
                    .cursor_pointer()
                    .border_b_2()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border().opacity(0.0)
                    })
                    .bg(if active {
                        theme::primary_light()
                    } else {
                        theme::surface()
                    })
                    .text_size(px(theme::FONT_SM))
                    .text_color(if active {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    })
                    .hover(|style| style.bg(theme::surface_hover()))
                    .child(icon(
                        icon_name,
                        16.,
                        if active {
                            theme::primary_light_text()
                        } else {
                            theme::dimmed()
                        },
                    ))
                    .child(t(key))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.practice_ui.tab = tab;
                        cx.notify();
                    })),
            );
        }
        panel = panel.child(tabs);

        if let Some(error) = self.practice_ui.error.clone() {
            panel = panel.child(
                div()
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::danger().opacity(0.6))
                    .bg(theme::danger().opacity(0.12))
                    .px(px(10.))
                    .py(px(8.))
                    .text_size(px(theme::FONT_XS))
                    .text_color(theme::danger())
                    .child(error),
            );
        }

        let body = match self.practice_ui.tab {
            PracticeTab::Train => self.practice_train_body(decor.clone(), now, cx),
            PracticeTab::Build => self.practice_build_body(decor.clone(), cx),
        };
        panel = panel.child(body);

        if self.practice_ui.reset_confirm {
            let name = self
                .documents
                .get(self.game)
                .and_then(|doc| doc.read(cx).path.clone())
                .and_then(|path| path.file_stem().map(|s| s.to_string_lossy().into_owned()))
                .unwrap_or_else(|| {
                    self.documents
                        .get(self.game)
                        .map(|doc| doc.read(cx).title(cx))
                        .unwrap_or_default()
                });
            panel = panel.child(
                div()
                    .id("practice-reset-dialog")
                    .debug_selector(|| "practice-reset-dialog".into())
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(theme::dim_black())
                    .child(
                        card()
                            .w(px(340.))
                            .gap(px(theme::SPACE_SM))
                            .p(px(theme::SPACE_MD))
                            .child(
                                div()
                                    .text_size(px(theme::FONT_LG))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(t("Reset opening data")),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::FONT_SM))
                                    .text_color(theme::text())
                                    .child(
                                        t("Are you sure you want to reset the opening data for \"{name}\"? All the learning progress will be lost.")
                                            .replace("{name}", &name),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_end()
                                    .gap(px(8.))
                                    .child(
                                        button("Cancel")
                                            .debug_selector(|| {
                                                "practice-reset-cancel".into()
                                            })
                                            .on_click(cx.listener(|view, _, _, cx| {
                                                view.practice_reset_cancel(cx);
                                            })),
                                    )
                                    .child(
                                        danger_button(
                                            "practice-reset-confirm",
                                            "Reset",
                                            "Confirm reset practice data",
                                        )
                                        .debug_selector(|| "practice-reset-confirm".into())
                                        .on_click(cx.listener(|view, _, _, cx| {
                                            view.practice_reset(cx);
                                        })),
                                    ),
                            ),
                    ),
            );
        }
        if self.practice_ui.positions_open {
            panel = panel.child(self.practice_positions_modal(decor.as_ref(), now, cx));
        }
        if self.practice_ui.logs_open {
            panel = panel.child(self.practice_logs_modal(decor.as_ref(), cx));
        }
        panel
    }

    fn practice_train_body(
        &self,
        decor: Option<(Tree, PracticeSession, DeckStats)>,
        now: i64,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .flex_1()
            .min_h_0()
            .min_w_0();
        let Some((tree, session, stats)) = decor else {
            return body.child(
                div()
                    .p(px(theme::SPACE_SM))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .text_size(px(theme::FONT_SM))
                    .text_color(theme::dimmed())
                    .child(t("There are no positions to practice. Use the Build tab to add moves to your repertoire.")),
            );
        };
        if stats.total == 0 {
            body = body
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .p(px(theme::SPACE_SM))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(icon("info-circle", 18., theme::dimmed()))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(theme::FONT_SM))
                                        .text_color(theme::text())
                                        .child(t("There are no positions to practice. Use the Build tab to add moves to your repertoire.")),
                                ),
                        )
                        .child(
                            button("Go to Build")
                                .debug_selector(|| "practice-go-build".into())
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.practice_set_tab(PracticeTab::Build, cx);
                                })),
                        ),
                );
            return body;
        }

        if let Some(sync) = self.practice_ui.sync_alert {
            let (added, removed) = match sync {
                SyncEvent::Built { count } => (count, 0),
                SyncEvent::Synced { added, removed } => (added, removed),
            };
            let mut message = Vec::new();
            if added > 0 {
                message.push(
                    t("{{number}} new positions added").replace("{{number}}", &added.to_string()),
                );
            }
            if removed > 0 {
                message.push(
                    t("{{number}} positions removed").replace("{{number}}", &removed.to_string()),
                );
            }
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::primary().opacity(0.5))
                    .bg(theme::primary_light())
                    .child(icon("refresh", 16., theme::primary_light_text()))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::text())
                            .child(format!("{}: {}", t("Deck synced"), message.join(" · "))),
                    )
                    .child(
                        icon_button("practice-sync-close", "x", "Close", false, 20.).on_click(
                            cx.listener(|view, _, _, cx| {
                                view.practice_dismiss_sync_alert(cx);
                            }),
                        ),
                    ),
            );
        }

        // Progress bar.
        let percent = stats.progress_percent();
        let mut bar = div()
            .flex()
            .flex_none()
            .items_center()
            .w_full()
            .h(px(8.))
            .rounded_full()
            .overflow_hidden()
            .bg(theme::surface_hover());
        for (count, color) in [
            (stats.practiced, theme::primary()),
            (stats.due, theme::warning()),
            (stats.unseen, theme::dimmed().opacity(0.6)),
        ] {
            if count > 0 && stats.total > 0 {
                let fraction = (count as f32 / stats.total as f32).clamp(0.0, 1.0);
                bar = bar.child(div().h_full().w(relative(fraction)).bg(color));
            }
        }
        body = body
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(theme::FONT_XS))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(theme::text())
                            .child(t("Progress")),
                    )
                    .child(
                        div()
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::dimmed())
                            .child(format!("{percent}%")),
                    ),
            )
            .child(bar);

        // Deck stats.
        let mut deck_stats = div().grid().grid_cols(3).gap(px(6.)).w_full();
        for (label, value, color) in [
            (t("Practiced"), stats.practiced, theme::primary_light_text()),
            (t("Due"), stats.due, theme::warning()),
            (t("Unseen"), stats.unseen, theme::dimmed()),
        ] {
            deck_stats = deck_stats.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .child(
                        div()
                            .text_size(px(10.))
                            .font_weight(theme::WEIGHT_SEMIBOLD)
                            .text_color(theme::dimmed())
                            .child(label.to_uppercase()),
                    )
                    .child(
                        div()
                            .text_size(px(theme::FONT_LG))
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_color(color)
                            .child(value.to_string()),
                    ),
            );
        }
        body = body.child(deck_stats);

        if session.state.phase != PracticePhase::Idle
            || session.stats.correct > 0
            || session.stats.incorrect > 0
        {
            let accuracy = session.stats.accuracy_percent();
            let answered = session.stats.answered();
            let mut session_stats = div().grid().grid_cols(3).gap(px(6.)).w_full();
            for (label, value, color) in [
                (
                    t("Correct"),
                    session.stats.correct.to_string(),
                    theme::success(),
                ),
                (
                    t("Incorrect"),
                    session.stats.incorrect.to_string(),
                    theme::danger(),
                ),
                (
                    if answered { t("Accuracy") } else { t("Streak") },
                    accuracy
                        .map(|value| format!("{value}%"))
                        .unwrap_or_else(|| session.stats.streak.to_string()),
                    if answered {
                        theme::primary_light_text()
                    } else {
                        theme::warning()
                    },
                ),
            ] {
                session_stats = session_stats.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .p(px(8.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .child(
                            div()
                                .text_size(px(10.))
                                .font_weight(theme::WEIGHT_SEMIBOLD)
                                .text_color(theme::dimmed())
                                .child(label.to_uppercase()),
                        )
                        .child(
                            div()
                                .text_size(px(theme::FONT_LG))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(color)
                                .child(value),
                        ),
                );
            }
            body = body.child(session_stats);
        }

        match session.state.phase {
            PracticePhase::Idle => {
                if stats.due == 0 && stats.unseen == 0 {
                    let next = stats
                        .next_due
                        .map(format_datetime)
                        .unwrap_or_else(|| "—".to_string());
                    body = body.child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap(px(8.))
                            .p(px(theme::SPACE_SM))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(theme::border())
                            .bg(theme::surface())
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size(px(40.))
                                    .rounded_full()
                                    .bg(theme::success().opacity(0.16))
                                    .child(icon("circle-check", 22., theme::success())),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::FONT_SM))
                                    .font_weight(theme::WEIGHT_MEDIUM)
                                    .child(t("You have practiced all positions.")),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::FONT_XS))
                                    .text_color(theme::dimmed())
                                    .child(format!("{} {next}", t("The next review is on"))),
                            ),
                    );
                } else {
                    body = body.child(self.practice_start_button(
                        "practice-start",
                        "Start Practice",
                        stats.due + stats.unseen,
                        "target",
                        SessionMode::Anki,
                        cx,
                    ));
                }
                body = body.child(self.practice_start_button(
                    "practice-start-full",
                    "Practice Full Repertoire",
                    session.deck.positions.len(),
                    "book",
                    SessionMode::Full,
                    cx,
                ));
            }
            PracticePhase::Waiting => {
                let off_position = session.state.is_off_position(&tree.fen());
                if off_position {
                    body = body.child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap(px(8.))
                            .p(px(theme::SPACE_SM))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(theme::border())
                            .bg(theme::surface())
                            .child(
                                div()
                                    .text_size(px(theme::FONT_SM))
                                    .text_color(theme::dimmed())
                                    .child(t("You've navigated away from the practice position.")),
                            )
                            .child(
                                button("Go back to position")
                                    .debug_selector(|| "practice-go-back".into())
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        view.practice_go_back(cx);
                                    })),
                            ),
                    );
                } else {
                    body = body.child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .gap(px(8.))
                            .flex_wrap()
                            .p(px(theme::SPACE_SM))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(theme::border())
                            .bg(theme::surface())
                            .child(
                                div()
                                    .text_size(px(theme::FONT_SM))
                                    .text_color(theme::dimmed())
                                    .child(t("Make your move on the board...")),
                            )
                            .child(
                                button("Stop")
                                    .text_color(theme::danger())
                                    .debug_selector(|| "practice-stop".into())
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        view.practice_stop(cx);
                                    })),
                            ),
                    );
                }
            }
            PracticePhase::Correct => {
                let grade_card = session
                    .state
                    .position_index
                    .and_then(|index| session.deck.positions.get(index))
                    .map(|position| position.card.clone());
                let intervals = grade_card
                    .as_ref()
                    .map(|grade_card| ec_practice::get_next_review_times(grade_card, now));
                let mut rating = div()
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .p(px(theme::SPACE_SM))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size(px(26.))
                                    .rounded_full()
                                    .bg(theme::success().opacity(0.16))
                                    .child(icon("circle-check", 16., theme::success())),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::FONT_SM))
                                    .font_weight(theme::WEIGHT_MEDIUM)
                                    .text_color(theme::success())
                                    .child(t("Correct!")),
                            )
                            .when(session.state.time_taken.is_some(), |row| {
                                row.child(
                                    div()
                                        .text_size(px(theme::FONT_XS))
                                        .text_color(theme::dimmed())
                                        .child(format!(
                                            "({:.1}s)",
                                            session.state.time_taken.unwrap_or(0) as f64 / 1000.0
                                        )),
                                )
                            }),
                    );
                if session.stats.mode == SessionMode::Anki {
                    rating = rating.child(
                        div()
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::dimmed())
                            .child(t("How difficult was this?")),
                    );
                    let mut grid = div().grid().grid_cols(4).gap(px(6.)).w_full();
                    for (grade, key, hint, color) in [
                        (Grade::Again, "1", "AgainHint", theme::danger()),
                        (Grade::Hard, "2", "HardHint", theme::warning()),
                        (Grade::Good, "3", "GoodHint", theme::primary_light_text()),
                        (Grade::Easy, "4", "EasyHint", theme::success()),
                    ] {
                        let label_key = match grade {
                            Grade::Again => "Again",
                            Grade::Hard => "Hard",
                            Grade::Good => "Good",
                            Grade::Easy => "Easy",
                        };
                        let interval = intervals
                            .map(|times| ec_practice::format_review_interval(times.get(grade), now))
                            .unwrap_or_default();
                        grid = grid.child(
                            div()
                                .id(format!("practice-rate-{key}"))
                                .debug_selector(move || format!("practice-rate-{key}"))
                                .role(Role::Button)
                                .aria_label(format!("{} {} {}", t(label_key), t(hint), interval))
                                .tab_index(0)
                                .focus(|style| style.border_1().border_color(theme::focus_ring()))
                                .flex()
                                .flex_col()
                                .items_center()
                                .justify_center()
                                .gap(px(1.))
                                .py(px(5.))
                                .rounded(px(theme::RADIUS_SM))
                                .border_1()
                                .border_color(color.opacity(0.5))
                                .bg(color.opacity(0.12))
                                .cursor_pointer()
                                .hover(|style| style.bg(color.opacity(0.22)))
                                .child(
                                    div()
                                        .text_size(px(theme::FONT_XS))
                                        .font_weight(theme::WEIGHT_SEMIBOLD)
                                        .text_color(color)
                                        .child(t(label_key)),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.))
                                        .text_color(theme::dimmed())
                                        .child(interval),
                                )
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.practice_rate(grade, cx);
                                })),
                        );
                    }
                    rating = rating.child(grid).child(
                        div()
                            .text_size(px(10.))
                            .text_color(theme::dimmed())
                            .child(t("Press 1-4 to rate quickly")),
                    );
                }
                body = body.child(rating);
            }
            PracticePhase::Incorrect => {
                body = body.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .p(px(theme::SPACE_SM))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .size(px(26.))
                                        .rounded_full()
                                        .bg(theme::danger().opacity(0.16))
                                        .child(icon("circle-x", 16., theme::danger())),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::FONT_SM))
                                        .font_weight(theme::WEIGHT_MEDIUM)
                                        .text_color(theme::danger())
                                        .child(t("Incorrect")),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(theme::FONT_SM))
                                .text_color(theme::dimmed())
                                .child(t("The correct move was {move}").replace(
                                    "{move}",
                                    session.state.answer.as_deref().unwrap_or(""),
                                )),
                        )
                        .child(
                            button("Next")
                                .debug_selector(|| "practice-next".into())
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.practice_skip(cx);
                                })),
                        ),
                );
            }
        }

        let mut footer_actions = div().flex().items_center().gap(px(6.)).flex_wrap();
        for (id, _label, debug, danger) in [
            (
                "practice-show-positions",
                "Show all positions",
                "practice-show-positions",
                false,
            ),
            (
                "practice-show-logs",
                "Show logs",
                "practice-show-logs",
                false,
            ),
            ("practice-reset", "Reset", "practice-reset", true),
        ] {
            let mut item = button(id)
                .debug_selector(move || debug.into())
                .h(px(26.))
                .px(px(8.))
                .text_size(px(theme::FONT_XS));
            if danger {
                item = item.text_color(theme::danger());
            }
            item = match id {
                "practice-show-positions" => {
                    item.on_click(cx.listener(|view, _, _, cx| view.practice_open_positions(cx)))
                }
                "practice-show-logs" => {
                    item.on_click(cx.listener(|view, _, _, cx| view.practice_open_logs(cx)))
                }
                _ => item
                    .on_click(cx.listener(|view, _, _, cx| view.practice_reset_confirm_open(cx))),
            };
            footer_actions = footer_actions.child(item);
        }
        body = body
            .child(div().h(px(1.)).bg(theme::border()).flex_none())
            .child(footer_actions);
        body
    }

    fn practice_start_button(
        &self,
        id: &'static str,
        label: &'static str,
        count: usize,
        icon_name: &'static str,
        mode: SessionMode,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let primary = mode == SessionMode::Anki;
        let mut button = div()
            .id(id)
            .debug_selector(move || id.into())
            .role(Role::Button)
            .aria_label(t(label))
            .tab_index(0)
            .focus(|style| style.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .w_full()
            .h(px(theme::CONTROL_HEIGHT))
            .px(px(theme::SPACE_MD))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(if primary {
                theme::primary().opacity(0.5)
            } else {
                theme::border()
            })
            .bg(if primary {
                theme::primary_light()
            } else {
                theme::surface()
            })
            .text_size(px(theme::FONT_SM))
            .font_weight(theme::WEIGHT_MEDIUM)
            .text_color(if primary {
                theme::primary_light_text()
            } else {
                theme::text()
            })
            .cursor_pointer()
            .hover(|style| {
                style.bg(if primary {
                    theme::primary_light_hover()
                } else {
                    theme::surface_hover()
                })
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .min_w_0()
                    .child(icon(icon_name, 18., theme::text()))
                    .child(div().truncate().child(t(label))),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .px(px(6.))
                    .h(px(20.))
                    .rounded(px(theme::RADIUS_XS))
                    .bg(theme::background().opacity(0.5))
                    .text_size(px(theme::FONT_XS))
                    .child(count.to_string()),
            )
            .on_click(cx.listener(move |view, _, _, cx| {
                view.practice_start(mode, cx);
            }));
        button = activate_with_key(button, cx, move |view, _, cx| {
            view.practice_start(mode, cx);
        });
        button
    }

    fn practice_build_body(
        &self,
        decor: Option<(Tree, PracticeSession, DeckStats)>,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .flex_1()
            .min_h_0()
            .min_w_0();
        let tree = decor.map(|(tree, _, _)| tree).unwrap_or_default();
        let stats = ec_practice::tree_stats(&tree);
        let start = tree_start(&tree);
        let color = tree_color(&tree);
        let mut stat_row = div().grid().grid_cols(3).gap(px(6.)).w_full();
        for (label, value) in [
            (t("Total moves"), stats.total.to_string()),
            (t("Leaf nodes"), stats.leafs.to_string()),
            (t("Max depth"), stats.depth.to_string()),
        ] {
            stat_row = stat_row.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .child(
                        div()
                            .text_size(px(10.))
                            .font_weight(theme::WEIGHT_SEMIBOLD)
                            .text_color(theme::dimmed())
                            .child(label.to_uppercase()),
                    )
                    .child(
                        div()
                            .text_size(px(theme::FONT_SM))
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_color(theme::text_bright())
                            .child(value),
                    ),
            );
        }
        body = body.child(stat_row).child(
            div()
                .text_size(px(theme::FONT_XS))
                .text_color(theme::dimmed())
                .child(format!(
                    "{} {}",
                    t("Practice side:"),
                    match color {
                        Color::White => t("White"),
                        Color::Black => t("Black"),
                    }
                )),
        );
        if !start.is_empty() {
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::dimmed())
                            .child(format!(
                                "{} {}",
                                t("Start move path:"),
                                start
                                    .iter()
                                    .map(usize::to_string)
                                    .collect::<Vec<_>>()
                                    .join(".")
                            )),
                    )
                    .child(
                        button("Go to Start position")
                            .debug_selector(|| "practice-go-start".into())
                            .on_click(cx.listener(move |view, _, _, cx| {
                                let path = start.clone();
                                view.navigate(|tree| select_path(tree, &path), cx);
                            })),
                    ),
            );
        } else {
            body = body.child(
                div()
                    .text_size(px(theme::FONT_XS))
                    .text_color(theme::dimmed())
                    .child(t("Play some moves and mark as Start when you reach the starting position of the desired opening.")),
            );
        }
        if self.databases.reference.is_none() {
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .child(icon("info-circle", 16., theme::dimmed()))
                    .child(
                        div()
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::dimmed())
                            .child(t("Select a reference database to use the Build view.")),
                    ),
            );
        } else {
            body = body.child(
                div()
                    .text_size(px(theme::FONT_XS))
                    .text_color(theme::dimmed())
                    .child(t("Reference database selected")),
            );
        }

        // Current position moves in the repertoire.
        let current = tree.current();
        let current_node = tree.nodes().get(current);
        if let Some(node) = current_node {
            let mut moves = div().flex().flex_col().gap(px(2.));
            for (index, &child) in node.children.iter().enumerate() {
                if let Some(child_node) = tree.nodes().get(child) {
                    let san = child_node.san.clone();
                    moves = moves.child(
                        div()
                            .id(("practice-move", index))
                            .role(Role::Button)
                            .aria_label(san.clone())
                            .tab_index(0)
                            .focus(|style| style.border_1().border_color(theme::focus_ring()))
                            .flex()
                            .items_center()
                            .justify_between()
                            .px(px(8.))
                            .py(px(4.))
                            .rounded(px(theme::RADIUS_SM))
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::surface_hover()))
                            .child(div().text_size(px(theme::FONT_SM)).child(san.clone()))
                            .child(icon("arrow-right", 14., theme::dimmed()))
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.navigate(
                                    |tree| {
                                        let node = tree.current();
                                        let Some(&child) = tree.nodes()[node].children.get(index)
                                        else {
                                            return;
                                        };
                                        tree.select(child);
                                    },
                                    cx,
                                );
                            })),
                    );
                }
            }
            body = body.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .child(
                        div()
                            .text_size(px(theme::FONT_XS))
                            .font_weight(theme::WEIGHT_SEMIBOLD)
                            .text_color(theme::dimmed())
                            .child(t("Moves at this position")),
                    )
                    .child(if node.children.is_empty() {
                        div()
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::dimmed())
                            .child(t(
                                "No moves found in the reference database for this position.",
                            ))
                            .into_any_element()
                    } else {
                        moves.into_any_element()
                    }),
            );
        }

        // Practice settings persisted in practice/settings.json.
        let mut auto_row = div().flex().items_center().gap(px(4.)).flex_wrap();
        for (value, label, key) in [
            ("none", "None", "practice-auto-diff-none"),
            ("1", "Again", "practice-auto-diff-1"),
            ("2", "Hard", "practice-auto-diff-2"),
            ("3", "Good", "practice-auto-diff-3"),
            ("4", "Easy", "practice-auto-diff-4"),
        ] {
            let active = self.practice_settings.auto_difficulty == value;
            auto_row = auto_row.child(
                div()
                    .id(key)
                    .debug_selector(move || key.into())
                    .role(Role::RadioButton)
                    .aria_label(t(label))
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|style| style.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .items_center()
                    .justify_center()
                    .h(px(26.))
                    .px(px(8.))
                    .rounded(px(theme::RADIUS_XS))
                    .border_1()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border()
                    })
                    .bg(if active {
                        theme::primary()
                    } else {
                        theme::surface()
                    })
                    .text_size(px(theme::FONT_XS))
                    .text_color(if active {
                        theme::text_bright()
                    } else {
                        theme::text()
                    })
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::surface_hover()))
                    .child(t(label))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.practice_set_auto_difficulty(value, cx);
                    })),
            );
        }
        let settings_card = div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .p(px(8.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface())
            .child(
                div()
                    .text_size(px(theme::FONT_XS))
                    .font_weight(theme::WEIGHT_SEMIBOLD)
                    .text_color(theme::dimmed())
                    .child(t("Practice settings")),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_size(px(10.))
                            .text_color(theme::dimmed())
                            .child(t("Auto-select Difficulty")),
                    )
                    .child(auto_row),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(theme::FONT_XS))
                                    .text_color(theme::text())
                                    .child(t("Repertoire Depth")),
                            )
                            .child(
                                div()
                                    .text_size(px(10.))
                                    .text_color(theme::dimmed())
                                    .child(t("Minimum number of games for a move to be considered relevant")),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .flex_none()
                            .child(
                                button("-")
                                    .debug_selector(|| "practice-min-games-minus".into())
                                    .w(px(26.))
                                    .h(px(26.))
                                    .px(px(0.))
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        let next = view.practice_settings.coverage_min_games - 5;
                                        view.practice_set_coverage_min_games(next, cx);
                                    })),
                            )
                            .child(
                                div()
                                    .debug_selector(|| "practice-min-games-value".into())
                                    .w(px(36.))
                                    .text_center()
                                    .text_size(px(theme::FONT_SM))
                                    .text_color(theme::text_bright())
                                    .child(self.practice_settings.coverage_min_games.to_string()),
                            )
                            .child(
                                button("+")
                                    .debug_selector(|| "practice-min-games-plus".into())
                                    .w(px(26.))
                                    .h(px(26.))
                                    .px(px(0.))
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        let next = view.practice_settings.coverage_min_games + 5;
                                        view.practice_set_coverage_min_games(next, cx);
                                    })),
                            ),
                    ),
            );
        body = body.child(settings_card);
        body
    }

    fn practice_positions_modal(
        &self,
        decor: Option<&(Tree, PracticeSession, DeckStats)>,
        now: i64,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let rows = decor.map(|(tree, session, _)| {
            session
                .deck
                .positions
                .iter()
                .map(|position| {
                    let path = ec_practice::find_fen(tree, &position.fen);
                    let node = tree.nodes().get(node_index_at_path(tree, &path));
                    (
                        position.clone(),
                        node.map(|node| node.san.clone()).unwrap_or_default(),
                    )
                })
                .collect::<Vec<_>>()
        });
        let mut list = div()
            .id("practice-positions-list")
            .flex()
            .flex_col()
            .gap(px(4.))
            .flex_1()
            .min_h_0()
            .overflow_y_scroll();
        match rows {
            Some(rows) if !rows.is_empty() => {
                for (index, (position, _)) in rows.into_iter().enumerate() {
                    let due = position.card.due;
                    let (status, color) = if position.card.reps == 0 {
                        (t("Unseen"), theme::dimmed())
                    } else if due <= now {
                        (t("Due"), theme::warning())
                    } else {
                        (t("Practiced"), theme::primary_light_text())
                    };
                    let fen = position.fen.clone();
                    let debug_fen = fen.clone();
                    list = list.child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .p(px(8.))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(theme::border())
                            .bg(theme::surface())
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.))
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(px(theme::FONT_SM))
                                            .font_weight(theme::WEIGHT_MEDIUM)
                                            .child(format!("1. {}", position.answer)),
                                    )
                                    .child(
                                        div().text_size(px(10.)).text_color(theme::dimmed()).child(
                                            format!("{} · {}", t("Due"), format_datetime(due)),
                                        ),
                                    ),
                            )
                            .child(
                                div()
                                    .px(px(6.))
                                    .py(px(2.))
                                    .rounded(px(theme::RADIUS_XS))
                                    .bg(color.opacity(0.16))
                                    .text_size(px(10.))
                                    .text_color(color)
                                    .child(status),
                            )
                            .child(
                                icon_button(
                                    ("practice-jump-position", index),
                                    "arrow-right",
                                    "Go to position",
                                    false,
                                    26.,
                                )
                                .debug_selector(move || format!("practice-position-{debug_fen}"))
                                .on_click(cx.listener(
                                    move |view, _, _, cx| {
                                        view.practice_close_modals(cx);
                                        view.practice_go_to_fen(&fen, cx);
                                    },
                                )),
                            ),
                    );
                }
            }
            _ => {
                list = list.child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .text_color(theme::dimmed())
                        .child(t("You haven't added any positions to practice yet.")),
                );
            }
        }
        self.practice_modal_shell(
            "practice-positions-modal",
            "Practice Positions",
            list.into_any_element(),
            cx,
        )
    }

    fn practice_logs_modal(
        &self,
        decor: Option<&(Tree, PracticeSession, DeckStats)>,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let logs = decor
            .map(|(_, session, _)| session.deck.logs.clone())
            .unwrap_or_default();
        let mut list = div()
            .id("practice-logs-list")
            .flex()
            .flex_col()
            .gap(px(4.))
            .flex_1()
            .min_h_0()
            .overflow_y_scroll();
        if logs.is_empty() {
            list = list.child(
                div()
                    .text_size(px(theme::FONT_SM))
                    .text_color(theme::dimmed())
                    .child(t("No logs yet")),
            );
        }
        for (index, log) in logs.into_iter().enumerate() {
            let (label, color) = match log.rating {
                ec_puzzles::Rating::Again => (t("Again"), theme::danger()),
                ec_puzzles::Rating::Hard => (t("Hard"), theme::warning()),
                ec_puzzles::Rating::Good => (t("Good"), theme::primary_light_text()),
                _ => (t("Easy"), theme::success()),
            };
            let fen = log.fen.clone();
            list = list.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(10.))
                                    .text_color(theme::dimmed())
                                    .child(log.fen.clone()),
                            )
                            .child(
                                div().text_size(px(10.)).text_color(theme::dimmed()).child(
                                    format!("{} {}", t("Date"), format_datetime(log.review)),
                                ),
                            ),
                    )
                    .child(
                        div()
                            .px(px(6.))
                            .py(px(2.))
                            .rounded(px(theme::RADIUS_XS))
                            .bg(color.opacity(0.16))
                            .text_size(px(10.))
                            .text_color(color)
                            .child(label),
                    )
                    .child(
                        icon_button(
                            ("practice-jump-log", index),
                            "arrow-right",
                            "Go to position",
                            false,
                            26.,
                        )
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.practice_close_modals(cx);
                            view.practice_go_to_fen(&fen, cx);
                        })),
                    ),
            );
        }
        self.practice_modal_shell(
            "practice-logs-modal",
            "Practice Logs",
            list.into_any_element(),
            cx,
        )
    }

    fn practice_modal_shell(
        &self,
        id: &'static str,
        title: &'static str,
        body: impl gpui::IntoElement,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .debug_selector(move || id.into())
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(theme::dim_black())
            .child(
                card()
                    .w(px(420.))
                    .max_h(px(460.))
                    .gap(px(8.))
                    .p(px(theme::SPACE_MD))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(theme::FONT_MD))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(t(title)),
                            )
                            .child(
                                icon_button(
                                    format!("practice-modal-close-{id}"),
                                    "x",
                                    "Close",
                                    false,
                                    26.,
                                )
                                .on_click(cx.listener(
                                    |view, _, _, cx| {
                                        view.practice_close_modals(cx);
                                    },
                                )),
                            ),
                    )
                    .child(body),
            )
    }
}

pub(crate) fn format_datetime(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        day_secs / 3600,
        (day_secs % 3600) / 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Page;
    use crate::files::{self, FileType};
    use gpui::{Entity, TestAppContext, VisualTestContext};
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    type SoundCapture = Option<Arc<Mutex<Vec<ec_sound::PlayRequest>>>>;

    fn open_practice<'a>(
        cx: &'a mut TestAppContext,
        profile: &Path,
        with_sound: bool,
    ) -> (Entity<Workspace>, &'a mut VisualTestContext, SoundCapture) {
        cx.update(crate::bind_keys);
        let profile_dir = profile.to_path_buf();
        let sound = with_sound.then(crate::sound::recording_player);
        let player = sound.as_ref().map(|(player, _, _)| player.clone());
        let played = sound.as_ref().map(|(_, played, _)| played.clone());
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            if let Some(player) = player {
                view.set_sound(player);
            }
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        (workspace, cx, played)
    }

    fn create_repertoire(docs: &Path, name: &str, pgn: &str) -> std::path::PathBuf {
        files::create_file(docs, name, FileType::Repertoire, Some(pgn)).unwrap()
    }

    fn open_repertoire(workspace: &Entity<Workspace>, cx: &mut VisualTestContext, pgn: &Path) {
        workspace.update(cx, |view, cx| {
            view.load_game(Some(pgn.to_path_buf()), 0, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("panel-tab-practice").is_some());
        let bounds = cx.debug_bounds("panel-tab-practice").unwrap().center();
        cx.simulate_click(bounds, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("practice-panel").is_some());
    }

    #[gpui::test]
    fn deck_builds_grades_and_persists_across_correct_and_incorrect(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        let pgn = create_repertoire(
            docs.path(),
            "repertoire",
            "[Event \"Repertoire\"]\n\n1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 *",
        );
        let (workspace, cx, played) = open_practice(cx, profile.path(), true);
        open_repertoire(&workspace, cx, &pgn);

        let key = ec_practice::deck_storage_key(&pgn.to_string_lossy(), 0);
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().expect("practice session");
            let answers: Vec<&str> = session
                .deck
                .positions
                .iter()
                .map(|position| position.answer.as_str())
                .collect();
            assert_eq!(answers, ["Nf3", "Bb5"]);
        });
        let stored = crate::migration::read_practice_decks(profile.path()).unwrap();
        assert_eq!(stored.get(&key).unwrap().positions.len(), 2);

        // Start due practice: the first card is the position after 1.e4 e5.
        let start = cx.debug_bounds("practice-start").unwrap().center();
        cx.simulate_click(start, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().unwrap();
            assert_eq!(session.state.phase, PracticePhase::Waiting);
            assert_eq!(
                session.state.current_fen.as_deref(),
                Some(session.deck.positions[0].fen.as_str())
            );
            assert_eq!(doc.tree.current(), 2);
        });

        // Correct move: phase Correct, move sound plays, card waits for rating.
        workspace.update(cx, |view, cx| view.play("g1f3", cx));
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().unwrap();
            assert_eq!(session.state.phase, PracticePhase::Correct);
            assert_eq!(session.deck.positions[0].card.reps, 0);
            assert_eq!(doc.tree.current(), 3);
        });
        assert_eq!(played.as_ref().unwrap().lock().unwrap().len(), 1);
        assert_eq!(
            played.as_ref().unwrap().lock().unwrap()[0].kind,
            ec_sound::SoundKind::Move
        );

        // Manual quality rating schedules the card, advances and persists.
        let rate = cx.debug_bounds("practice-rate-3").unwrap().center();
        cx.simulate_click(rate, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().unwrap();
            assert_eq!(session.state.phase, PracticePhase::Waiting);
            assert_eq!(session.deck.positions[0].card.reps, 1);
            assert_eq!(session.deck.logs.len(), 1);
            assert_eq!(
                session.state.current_fen.as_deref(),
                Some(session.deck.positions[1].fen.as_str())
            );
            assert_eq!(doc.tree.current(), 4);
        });
        let stored = crate::migration::read_practice_decks(profile.path()).unwrap();
        let persisted = stored.get(&key).unwrap();
        assert_eq!(persisted.positions[0].card.reps, 1);
        assert_eq!(persisted.logs.len(), 1);

        // Incorrect move on the second card (2.Nf3 Nc6, answer Bb5): not
        // added to the tree, rescheduled Again and persisted.
        workspace.update(cx, |view, cx| view.play("d2d4", cx));
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().unwrap();
            assert_eq!(session.state.phase, PracticePhase::Incorrect);
            assert_eq!(session.state.answer.as_deref(), Some("Bb5"));
            assert!(session.state.time_taken.is_some());
            assert_eq!(session.stats.correct, 1);
            assert_eq!(session.stats.incorrect, 1);
            assert_eq!(session.stats.streak, 0);
            assert_eq!(doc.tree.current(), 4);
            assert!(session.deck.positions[1].card.reps >= 1);
            assert_eq!(session.deck.logs.len(), 2);
        });
        assert_eq!(played.as_ref().unwrap().lock().unwrap().len(), 1);
        let raw_store: serde_json::Value = serde_json::from_slice(
            &std::fs::read(profile.path().join("practice/decks.json")).unwrap(),
        )
        .unwrap();
        let raw = raw_store["decks"][&key].as_str().unwrap();
        let persisted = PracticeData::from_storage_json(raw).unwrap();
        assert_eq!(persisted.logs.len(), 2);
        assert_eq!(persisted.positions[1].answer, "Bb5");
        assert_eq!(persisted.positions[1].card.reps, 1);
        // Reset confirmation works and is persisted.
        workspace.update(cx, |view, cx| view.practice_reset_confirm_open(cx));
        cx.run_until_parked();
        assert!(cx.debug_bounds("practice-reset-dialog").is_some());
        let confirm = cx.debug_bounds("practice-reset-confirm").unwrap().center();
        cx.simulate_click(confirm, Default::default());
        cx.run_until_parked();
        let stored = crate::migration::read_practice_decks(profile.path()).unwrap();
        let reset_deck = stored.get(&key).unwrap();
        assert!(reset_deck.logs.is_empty());
        assert!(
            reset_deck
                .positions
                .iter()
                .all(|position| position.card.reps == 0)
        );
    }

    #[gpui::test]
    fn imported_migration_deck_and_settings_load(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        let pgn = create_repertoire(
            docs.path(),
            "imported",
            "[Event \"Imported\"]\n\n1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 *",
        );
        let tree = Tree::parse("1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 *").unwrap();
        let now = now_ms() - 60_000;
        let mut deck = ec_practice::build_deck(&tree, Color::White, &[], now);
        assert_eq!(deck.positions.len(), 2);
        ec_practice::update_card_performance(&mut deck, 0, Grade::Good, now).unwrap();
        let key = ec_practice::deck_storage_key(&pgn.to_string_lossy(), 0);
        // Same writer format migration uses for practice/decks.json.
        crate::migration::save_practice_deck(profile.path(), &key, &deck).unwrap();
        crate::migration::save_practice_settings(
            profile.path(),
            &crate::migration::PracticeSettingsStore {
                coverage_min_games: 25,
                auto_difficulty: "2".to_string(),
            },
        )
        .unwrap();

        let (workspace, cx, _) = open_practice(cx, profile.path(), false);
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.practice_settings.coverage_min_games, 25);
            assert_eq!(view.practice_settings.auto_difficulty, "2");
            assert_eq!(view.auto_difficulty(), PracticeAutoDifficulty::Hard);
        });
        open_repertoire(&workspace, cx, &pgn);
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().unwrap();
            assert_eq!(session.deck, deck);
            assert_eq!(session.deck.logs.len(), 1);
            assert_eq!(session.deck.positions[0].card.reps, 1);
            assert_eq!(session.deck.positions[1].answer, "Bb5");
        });
    }

    #[test]
    fn datetime_formatting_is_utc_calendar_time() {
        assert_eq!(format_datetime(0), "1970-01-01 00:00");
        assert_eq!(format_datetime(1_767_225_600_000), "2026-01-01 00:00");
    }

    // Keep Page imported for explicit navigation assertions in future tests.
    #[allow(dead_code)]
    fn _page_marker(_: Page) {}
}
