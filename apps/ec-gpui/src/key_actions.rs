//! Handlers for the keymap-table actions (keyboard shortcuts, panel tabs,
//! annotations, copy PGN, eval bar, blur, game switching and layout toggles).

use crate::i18n::text as t;
use crate::{Page, PanelTab, Workspace, navigation};
use ec_domain::Tree;
use gpui::{ClipboardItem, Context, Window};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShortcutGate {
    Execute,
    ExecuteAndPropagate,
    Defer,
}

fn coordinate_file(ch: char) -> bool {
    ('a'..='h').contains(&ch)
}

fn coordinate_prefix(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() > 5 {
        return false;
    }
    for (index, ch) in chars.iter().copied().enumerate() {
        let ok = match index {
            0 | 2 => coordinate_file(ch),
            1 | 3 => ('1'..='8').contains(&ch),
            4 => matches!(ch, 'q' | 'r' | 'b' | 'n'),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

impl Workspace {
    /// Resolves the single-character shortcut vs. typed-coordinate-move
    /// conflict. While the user is entering a UCI coordinate move (for example
    /// `e2e4` or `c7c5`), printable shortcut keys that would extend the
    /// coordinate are passed to `type_move`. A lone file-letter shortcut also
    /// starts the coordinate buffer so typed moves keep working; a subsequent
    /// non-coordinate shortcut clears that stale buffer and runs normally.
    pub(crate) fn shortcut_gate(
        &mut self,
        default_key: char,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> ShortcutGate {
        if self.confirm.is_some()
            || self.about_open
            || self.home_rep_open
            || self.tab_menu.is_some()
            || self.report_dialog.is_some()
            || self.vision_model.dialog.is_some()
        {
            return ShortcutGate::Defer;
        }
        if !matches!(self.page, Page::Board | Page::Play) {
            return ShortcutGate::Execute;
        }
        if !self.preferences.move_input {
            if !self.move_input.is_empty() {
                self.move_input.clear();
                cx.notify();
            }
            return ShortcutGate::Execute;
        }
        let mods = window.modifiers();
        if mods.control || mods.alt || mods.platform || mods.function || mods.shift {
            return ShortcutGate::Execute;
        }
        if !self.move_input.is_empty() {
            let mut candidate = self.move_input.clone();
            candidate.push(default_key.to_ascii_lowercase());
            if coordinate_prefix(&candidate) {
                return ShortcutGate::Defer;
            }
            // The buffer was left by a previous single-key shortcut or a typo.
            self.move_input.clear();
            cx.notify();
            return ShortcutGate::Execute;
        }
        if coordinate_file(default_key.to_ascii_lowercase()) {
            return ShortcutGate::ExecuteAndPropagate;
        }
        ShortcutGate::Execute
    }

    pub(super) fn copy_pgn(&mut self, _: &crate::CopyPgn, _: &mut Window, cx: &mut Context<Self>) {
        cx.stop_propagation();
        if self.page != Page::Board
            || self.documents[self.game].read(cx).is_play()
            || !self.remember_note(cx)
        {
            return;
        }
        let pgn = self.tree(cx).to_pgn();
        cx.write_to_clipboard(ClipboardItem::new_string(pgn));
        self.message = t("PGN copied to clipboard.").into();
        cx.notify();
    }

    pub(super) fn clear_shapes(
        &mut self,
        _: &crate::ClearShapes,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Board || self.documents[self.game].read(cx).is_play() {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.change(Tree::clear_shapes, cx);
    }

    pub(super) fn go_branch_start(
        &mut self,
        _: &crate::GoBranchStart,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some((compact, path, direction)) = self.focused_layout_split(window)
            && self.adjust_layout_split_key(compact, &path, direction, "up", cx)
        {
            cx.stop_propagation();
            return;
        }
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.navigate(navigation::go_to_branch_start, cx);
    }

    pub(super) fn go_branch_end(
        &mut self,
        _: &crate::GoBranchEnd,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some((compact, path, direction)) = self.focused_layout_split(window)
            && self.adjust_layout_split_key(compact, &path, direction, "down", cx)
        {
            cx.stop_propagation();
            return;
        }
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.navigate(navigation::go_to_branch_end, cx);
    }

    pub(super) fn next_branch(
        &mut self,
        _: &crate::NextBranch,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Board {
            return;
        }
        match self.shortcut_gate('c', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.navigate(navigation::next_branch, cx);
    }

    pub(super) fn previous_branch(
        &mut self,
        _: &crate::PreviousBranch,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Board {
            return;
        }
        match self.shortcut_gate('x', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.navigate(navigation::previous_branch, cx);
    }

    pub(super) fn next_branching(
        &mut self,
        _: &crate::NextBranching,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.navigate(navigation::next_branching, cx);
    }

    pub(super) fn previous_branching(
        &mut self,
        _: &crate::PreviousBranching,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.navigate(navigation::previous_branching, cx);
    }

    pub(super) fn toggle_eval_bar(
        &mut self,
        _: &crate::ToggleEvalBar,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Board {
            return;
        }
        match self.shortcut_gate('z', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.documents[self.game].update(cx, |doc, _| doc.eval_open = !doc.eval_open);
        cx.notify();
    }

    pub(super) fn toggle_all_engines(
        &mut self,
        _: &crate::ToggleAllEngines,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.documents[self.game].update(cx, |doc, _| {
            doc.analysis_enabled = !doc.analysis_enabled;
        });
        let enabled = self.documents[self.game].read(cx).analysis_enabled;
        self.message = if enabled {
            t("Engines enabled for this tab.").into()
        } else {
            t("Engines paused for this tab.").into()
        };
        self.analyse(cx);
        cx.notify();
    }

    pub(super) fn toggle_blur(
        &mut self,
        _: &crate::ToggleBlur,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Board || self.documents[self.game].read(cx).is_play() {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.documents[self.game].update(cx, |doc, _| {
            doc.notation_blurred = !doc.notation_blurred;
        });
        cx.notify();
    }

    pub(super) fn previous_game(
        &mut self,
        _: &crate::PreviousGame,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.step_game(-1, window, cx);
    }

    pub(super) fn next_game(
        &mut self,
        _: &crate::NextGame,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.step_game(1, window, cx);
    }

    fn step_game(&mut self, delta: i8, window: &mut Window, cx: &mut Context<Self>) {
        let doc = self.documents[self.game].read(cx);
        let Some(source) = &doc.source else {
            return;
        };
        let len = source.len();
        if len <= 1 {
            return;
        }
        let current = doc.index as i64;
        let target = (current + i64::from(delta)).clamp(0, len as i64 - 1) as usize;
        let index = self.game;
        if target != doc.index {
            self.request_switch_game_at(index, target, window, cx);
        }
    }

    pub(super) fn toggle_sidebar(
        &mut self,
        _: &crate::ToggleSidebar,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.stop_propagation();
        self.preferences.show_sidebar = !self.preferences.show_sidebar;
        self.focus.focus(window, cx);
        self.persist(cx);
    }

    pub(super) fn toggle_tab_bar(
        &mut self,
        _: &crate::ToggleTabBar,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.stop_propagation();
        self.preferences.show_tab_bar = !self.preferences.show_tab_bar;
        self.focus.focus(window, cx);
        self.persist(cx);
    }

    fn select_panel(&mut self, tab: PanelTab, cx: &mut Context<Self>) {
        if self.page != Page::Board || self.documents[self.game].read(cx).is_play() {
            cx.propagate();
            return;
        }
        if tab == PanelTab::Practice && !self.practice_is_repertoire_active(cx) {
            return;
        }
        self.panel_tab = tab;
        if tab == PanelTab::Practice {
            self.practice_ensure_for_active(cx);
        }
        self.sync_database_panel(cx);
        self.mark_session_dirty(cx);
        cx.notify();
    }

    pub(super) fn practice_tab(
        &mut self,
        _: &crate::PracticeTabAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.shortcut_gate('p', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.select_panel(PanelTab::Practice, cx);
    }
    pub(super) fn analysis_tab(
        &mut self,
        _: &crate::AnalysisTabAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.shortcut_gate('a', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.select_panel(PanelTab::Analysis, cx);
    }
    pub(super) fn database_tab(
        &mut self,
        _: &crate::DatabaseTabAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.shortcut_gate('b', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.select_panel(PanelTab::Database, cx);
    }
    pub(super) fn annotate_tab(
        &mut self,
        _: &crate::AnnotateTabAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.shortcut_gate('d', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.select_panel(PanelTab::Annotate, cx);
    }
    pub(super) fn info_tab(
        &mut self,
        _: &crate::InfoTabAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.shortcut_gate('i', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.select_panel(PanelTab::Info, cx);
    }
    fn toggle_annotation(&mut self, nag: u8, cx: &mut Context<Self>) {
        if self.page != Page::Board || self.documents[self.game].read(cx).is_play() {
            cx.propagate();
            return;
        }
        self.change(|tree| tree.annotate(nag), cx);
    }

    pub(super) fn annotation_brilliant(
        &mut self,
        _: &crate::AnnotationBrilliant,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.shortcut_gate('1', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.toggle_annotation(3, cx);
    }
    pub(super) fn annotation_good(
        &mut self,
        _: &crate::AnnotationGood,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.shortcut_gate('2', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.toggle_annotation(1, cx);
    }
    pub(super) fn annotation_interesting(
        &mut self,
        _: &crate::AnnotationInteresting,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.shortcut_gate('3', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.toggle_annotation(5, cx);
    }
    pub(super) fn annotation_dubious(
        &mut self,
        _: &crate::AnnotationDubious,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.shortcut_gate('4', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.toggle_annotation(6, cx);
    }
    pub(super) fn annotation_mistake(
        &mut self,
        _: &crate::AnnotationMistake,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.shortcut_gate('5', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.toggle_annotation(2, cx);
    }
    pub(super) fn annotation_blunder(
        &mut self,
        _: &crate::AnnotationBlunder,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.shortcut_gate('6', window, cx) {
            ShortcutGate::Defer => {
                cx.propagate();
                return;
            }
            ShortcutGate::Execute => cx.stop_propagation(),
            ShortcutGate::ExecuteAndPropagate => cx.propagate(),
        }
        self.toggle_annotation(4, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bind_keys;
    use gpui::{TestAppContext, VisualTestContext};

    fn open(cx: &mut TestAppContext) -> (gpui::Entity<Workspace>, &mut VisualTestContext) {
        cx.update(bind_keys);
        cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.preferences.flip_board_after_move = false;
            view.focus.focus(window, cx);
            view
        })
    }

    #[gpui::test]
    fn keymap_annotations_panels_eval_blur_shapes_and_copy_pgn(cx: &mut TestAppContext) {
        let (workspace, cx) = open(cx);
        workspace.update(cx, |view, cx| view.play("e4", cx));
        cx.run_until_parked();
        assert!(cx.debug_bounds("eval-bar").is_some());

        for (key, nag) in [("1", 3u8), ("2", 1), ("3", 5), ("4", 6), ("5", 2), ("6", 4)] {
            cx.simulate_keystrokes(key);
            cx.run_until_parked();
            workspace.update(cx, |view, cx| {
                let tree = view.tree(cx);
                let node = &tree.nodes()[tree.current()];
                assert!(node.nags.contains(&nag), "key {key} should add NAG {nag}");
            });
            cx.simulate_keystrokes(key);
            cx.run_until_parked();
            workspace.update(cx, |view, cx| {
                let tree = view.tree(cx);
                let node = &tree.nodes()[tree.current()];
                assert!(
                    !node.nags.contains(&nag),
                    "key {key} should toggle NAG {nag} off"
                );
            });
        }

        // Side-panel tab shortcuts.
        for (key, panel) in [
            ("a", PanelTab::Analysis),
            ("i", PanelTab::Info),
            ("b", PanelTab::Database),
            ("d", PanelTab::Annotate),
        ] {
            cx.simulate_keystrokes(key);
            cx.run_until_parked();
            workspace.update(cx, |view, _| assert_eq!(view.panel_tab, panel));
        }
        // Practice only switches for repertoire tabs.
        cx.simulate_keystrokes("p");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.panel_tab, PanelTab::Annotate));

        // Eval bar toggle.
        cx.simulate_keystrokes("z");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.documents[view.game].read(cx).eval_open)
        });
        assert!(cx.debug_bounds("eval-bar").is_none());
        cx.simulate_keystrokes("z");
        cx.run_until_parked();
        assert!(cx.debug_bounds("eval-bar").is_some());

        // Notation blur overlay.
        cx.simulate_keystrokes("ctrl-b");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(view.documents[view.game].read(cx).notation_blurred)
        });
        assert!(cx.debug_bounds("moves-blur-overlay").is_some());
        cx.simulate_keystrokes("ctrl-b");
        cx.run_until_parked();
        assert!(cx.debug_bounds("moves-blur-overlay").is_none());

        // Clear shapes.
        workspace.update(cx, |view, cx| {
            view.change(|tree| tree.toggle_shape('G', "e2", "e4"), cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let tree = view.tree(cx);
            assert!(
                tree.nodes()[tree.current()]
                    .comments
                    .iter()
                    .any(|c| c.contains("[%cal"))
            );
        });
        cx.simulate_keystrokes("ctrl-l");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let tree = view.tree(cx);
            assert!(
                !tree.nodes()[tree.current()]
                    .comments
                    .iter()
                    .any(|c| c.contains("[%cal"))
            );
        });

        // Report shortcut f12 and copy PGN.
        cx.simulate_keystrokes(shortcut!("k"));
        cx.run_until_parked();
        let clipboard = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .unwrap();
        assert!(clipboard.contains("1. e4"), "{clipboard}");
        cx.simulate_keystrokes("f12");
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert!(view.page == Page::Board);
            assert!(view.panel_tab == PanelTab::Analysis);
            assert!(view.analysis_tab == crate::review::AnalysisTab::Report);
            assert!(view.report_dialog.is_some());
        });

        // Delete move and toggle all engines on the board.
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        cx.simulate_keystrokes("delete");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| assert_eq!(view.tree(cx).nodes().len(), 1));
        cx.simulate_keystrokes("ctrl-a");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.documents[view.game].read(cx).analysis_enabled)
        });
        // Flip with f and create a tab with the keymap's meta+T.
        cx.simulate_keystrokes("f");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(view.documents[view.game].read(cx).flipped)
        });
        let before_tabs = workspace.read_with(cx, |view, _| view.documents.len());
        cx.simulate_keystrokes(shortcut!("t"));
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert_eq!(view.documents.len(), before_tabs + 1)
        });
    }

    #[gpui::test]
    fn branch_shortcuts_follow_move_controls_semantics(cx: &mut TestAppContext) {
        let (workspace, cx) = open(cx);
        workspace.update(cx, |view, cx| {
            view.play("e4", cx);
            view.play("e5", cx);
            view.navigate(|tree| tree.back(), cx);
            view.play("c5", cx);
            view.play("Nf3", cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes()[view.tree(cx).current()].san, "Nf3");
        });
        // Up/Down go to the start/end of the current branch.
        cx.simulate_keystrokes("up");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes()[view.tree(cx).current()].san, "c5");
        });
        cx.simulate_keystrokes("down");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes()[view.tree(cx).current()].san, "Nf3");
        });

        // c/x cycle sibling variations at a branch point.
        workspace.update(cx, |view, cx| {
            let e4_id = view.tree(cx).nodes()[0].children[0];
            view.navigate(|tree| tree.select(e4_id), cx);
        });
        cx.run_until_parked();
        cx.simulate_keystrokes("c");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes()[view.tree(cx).current()].san, "e5");
        });
        cx.simulate_keystrokes("c");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes()[view.tree(cx).current()].san, "c5");
        });
        cx.simulate_keystrokes("x");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes()[view.tree(cx).current()].san, "e5");
        });

        // Shift+Right jumps to the next branching point, Shift+Left back.
        cx.simulate_keystrokes(shortcut!("n"));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            for mv in ["e4", "e5", "Nf3", "Nc6"] {
                view.play(mv, cx);
            }
        });
        cx.run_until_parked();
        cx.simulate_keystrokes("shift-right");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let tree = view.tree(cx);
            assert_eq!(tree.nodes()[tree.current()].san, "Nc6");
        });
        cx.simulate_keystrokes("left");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let tree = view.tree(cx);
            assert_eq!(tree.nodes()[tree.current()].san, "Nf3");
        });
        cx.simulate_keystrokes("shift-left");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| assert_eq!(view.tree(cx).current(), 0));
        cx.simulate_keystrokes("shift-down");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let tree = view.tree(cx);
            assert_eq!(tree.nodes()[tree.current()].san, "Nc6");
        });
        cx.simulate_keystrokes("shift-up");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| assert_eq!(view.tree(cx).current(), 0));
    }

    #[gpui::test]
    fn previous_next_game_switch_active_tab_and_confirm_dirty(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let pgn = dir.path().join("two.pgn");
        std::fs::write(
            &pgn,
            "[Event \"One\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"1-0\"]\n\n1. e4 e5 1-0\n\n[Event \"Two\"]\n[White \"Carol\"]\n[Black \"Dave\"]\n[Result \"0-1\"]\n\n1. d4 d5 0-1\n",
        )
        .unwrap();
        let (workspace, cx) = open(cx);
        workspace.update(cx, |view, cx| {
            view.preferences.auto_save = false;
            view.load_game(Some(pgn.clone()), 0, cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
            let doc = view.documents[view.game].read(cx);
            assert_eq!(doc.custom_title.as_deref(), Some("Alice - Bob"));
            assert_eq!(doc.index, 0);
        });
        cx.simulate_keystrokes("pagedown");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes()[1].san, "d4");
            assert_eq!(view.documents[view.game].read(cx).index, 1);
        });
        cx.simulate_keystrokes("pageup");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
            assert_eq!(view.documents[view.game].read(cx).index, 0);
        });
        // Dirty switch asks for confirmation and discards on confirm.
        workspace.update(cx, |view, cx| view.play("c4", cx));
        cx.simulate_keystrokes("pagedown");
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_some());
        let discard = cx.debug_bounds("confirm-discard").unwrap().center();
        cx.simulate_click(discard, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.tree(cx).nodes()[1].san, "d4");
            assert_eq!(view.documents[view.game].read(cx).index, 1);
        });
    }

    #[gpui::test]
    fn practice_tab_shortcut_requires_repertoire(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        crate::files::set_document_dir(profile.path(), docs.path()).unwrap();
        let path = crate::files::create_file(
            docs.path(),
            "rep",
            crate::files::FileType::Repertoire,
            Some("[Event \"Rep\"]\n\n1. e4 e5 *"),
        )
        .unwrap();
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.load_game(Some(path), 0, cx));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.documents.is_empty());
            view.panel_tab = PanelTab::Info;
            cx.notify();
        });
        cx.run_until_parked();
        cx.simulate_keystrokes("p");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.panel_tab, PanelTab::Practice));
        assert!(cx.debug_bounds("practice-panel").is_some());
    }
}
