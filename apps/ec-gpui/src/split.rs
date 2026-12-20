use super::*;

impl Workspace {
    pub(super) fn board_setup(
        &mut self,
        _: &BoardSetup,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus.focus(window, cx);
        if self.page == Page::Setup {
            self.setup_board.in_place_target = None;
            self.page = Page::Board;
        } else {
            let fen = self.tree(cx).fen();
            let flipped = self.documents[self.game].read(cx).flipped;
            // Edit Position on an analysis tab edits that tab's current node
            // in place; a New Tab chooser or other entry keeps the separate
            // Setup flow that opens a new tab on Apply.
            let in_place_target = (self.page == Page::Board)
                .then(|| self.documents.get(self.game).cloned())
                .flatten()
                .filter(|document| {
                    let doc = document.read(cx);
                    !doc.new_tab && !doc.is_play()
                });
            let mut board = setup::Setup::new(&fen);
            board.attach_inputs(cx);
            board.set_appearance(
                crate::board_images::background_path(&self.preferences.board_image),
                flipped,
            );
            board.in_place_target = in_place_target;
            self.setup_board = board;
            self.page = Page::Setup;
        }
        self.message.clear();
        cx.notify();
    }

    pub(super) fn compare(&mut self, _: &Compare, window: &mut Window, cx: &mut Context<Self>) {
        self.focus.focus(window, cx);
        self.page = Page::Board;
        if self.comparison.take().is_none() {
            if self.documents.len() == 1 {
                if !self.remember_note(cx) {
                    return;
                }
                let active = self.documents[self.game].read(cx);
                let mut copy = Document::new(active.tree.clone(), None, 0, None);
                copy.flipped = active.flipped;
                let tab = cx.new(|_| copy);
                self.documents.push(tab);
            }
            let other = (self.game + self.documents.len() - 1) % self.documents.len();
            self.comparison = Some(self.documents[other].clone());
        }
        cx.notify();
    }

    pub(super) fn secondary(
        &self,
        other: &Entity<Document>,
        width: f32,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let doc = other.read(cx);
        let pieces = position(&doc.tree.fen());
        let side = px(width / 8.);
        let mut board = div()
            .id("second-board")
            .cursor_pointer()
            .flex()
            .flex_col()
            .size(px(width))
            .flex_none();
        for rank in 0..8 {
            let mut row = div().flex().h(side);
            for file in 0..8 {
                let piece = pieces[index(rank * 8 + file, doc.flipped)];
                let (light, dark) = self.theme.colors();
                row = row.child(
                    div()
                        .size(side)
                        .bg(rgb(if (rank + file) % 2 == 0 { light } else { dark }))
                        .when(piece != ' ', |d| {
                            d.child(
                                img(crate::board::piece_path(self.piece_set(), piece)).size_full(),
                            )
                        }),
                );
            }
            board = board.child(row);
        }
        let name = doc.title(cx);
        let tab = other.clone();
        let (top, bottom) = if doc.flipped {
            ("White", "Black")
        } else {
            ("Black", "White")
        };
        let (top_name, top_elo) = player_parts(&doc.tree, top);
        let (bottom_name, bottom_elo) = player_parts(&doc.tree, bottom);
        div()
            .ml(px(8.))
            .flex_none()
            .w(px(width))
            .child(player_row(top_name, top_elo))
            .child(board.on_click(cx.listener(move |view, _, window, cx| {
                if let Some(i) = view.documents.iter().position(|d| *d == tab) {
                    view.focus.focus(window, cx);
                    view.switch(i, cx);
                }
            })))
            .child(
                div()
                    .flex()
                    .gap_1()
                    .items_center()
                    .children([(false, "◀"), (true, "▶")].map(|(forward, label)| {
                        let tab = other.clone();
                        button(label).on_click(cx.listener(move |_, _, _, cx| {
                            tab.update(cx, |doc, _| {
                                if forward {
                                    doc.tree.forward()
                                } else {
                                    doc.tree.back()
                                }
                            });
                            cx.notify();
                        }))
                    }))
                    .child(div().truncate().child(name)),
            )
            .child(player_row(bottom_name, bottom_elo))
    }
}

#[gpui::test]
fn comparison_tracks_document_identity(cx: &mut gpui::TestAppContext) {
    cx.update(bind_keys);
    let (workspace, cx) = cx.add_window_view(|window, cx| {
        let view = Workspace::new(cx);
        view.focus.focus(window, cx);
        view
    });
    workspace.update(cx, |view, cx| view.play("e4", cx));
    cx.simulate_keystrokes(shortcut!("shift-l"));
    workspace.update(cx, |view, cx| {
        assert_eq!(view.documents.len(), 2);
        view.play("e5", cx);
        view.reorder(1, cx);
        view.switch(0, cx);
        assert_eq!(view.tree(cx).current(), 1);
        assert_eq!(view.comparison.as_ref().unwrap().read(cx).tree.current(), 2);
    });
}
