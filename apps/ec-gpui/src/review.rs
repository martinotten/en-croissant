use super::*;
use ec_services::report::Report;

pub(super) struct Job {
    worker: Report,
    done: usize,
    total: usize,
}

impl Job {
    pub(super) fn progress(&self) -> String {
        format!(
            "Report: {} of {} positions evaluated · Open Report to cancel",
            self.done, self.total
        )
    }
}

fn mainline(tree: &Tree) -> Vec<String> {
    let mut positions = Vec::new();
    let mut node = &tree.nodes()[0];
    loop {
        positions.push(node.fen.clone());
        let Some(&next) = node.children.first() else {
            break;
        };
        node = &tree.nodes()[next];
    }
    positions
}

impl Workspace {
    pub(super) fn cancel_review(&mut self) {
        if let Some(job) = self.review.take() {
            self.retiring.extend(job.worker.cancel());
        }
    }

    pub(super) fn show_report(
        &mut self,
        _: &ShowReport,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus.focus(window, cx);
        self.page = if self.page == Page::Report {
            Page::Board
        } else {
            Page::Report
        };
        cx.notify();
    }

    fn generate(&mut self, cx: &mut Context<Self>) {
        if !self.remember_note(cx) {
            return;
        }
        let target = self.documents[self.game].clone();
        let Some(engine) = target.read(cx).engine.clone() else {
            self.choose(true, cx);
            return;
        };
        let positions = mainline(self.tree(cx));
        self.search = None;
        if let Some(old) = self.analysis.take() {
            self.retiring.extend(old.cancel());
        }
        self.cancel_review();
        self.generation += 1;
        let generation = self.generation;
        self.evaluation.clear();
        self.message.clear();
        target.update(cx, |doc, _| {
            doc.scores.clear();
            doc.score_source = Some(format!(
                "{} · depth {}",
                engine.file_name().unwrap_or_default().to_string_lossy(),
                self.review_depth
            ));
        });
        self.review = Some(Job {
            done: 0,
            total: positions.len(),
            worker: Report::launch(engine, positions, self.review_depth),
        });
        cx.notify();
        let executor = cx.background_executor().clone();
        self.search = Some(cx.spawn(async move |this, cx| {
            loop {
                executor.timer(Duration::from_millis(75)).await;
                let keep = this.update(cx, |view, cx| {
                    if generation != view.generation || target != view.documents[view.game] {
                        return false;
                    }
                    let Some(job) = view.review.as_mut() else {
                        return false;
                    };
                    for _ in 0..32 {
                        match job.worker.try_recv() {
                            None => break,
                            Some(Ok((fen, score))) => {
                                target.update(cx, |doc, _| {
                                    doc.scores.insert(fen, score);
                                });
                                job.done += 1;
                                cx.notify();
                                if job.done == job.total {
                                    view.message =
                                        "Main line evaluated. Scores are kept in this tab only."
                                            .into();
                                    view.analyse(cx);
                                    return false;
                                }
                            }
                            Some(Err(error)) => {
                                view.message = format!("Report stopped: {error}");
                                view.analyse(cx);
                                cx.notify();
                                return false;
                            }
                        }
                    }
                    true
                });
                if !matches!(keep, Ok(true)) {
                    break;
                }
            }
        }));
    }

    pub(crate) fn review_page(&self, cx: &mut Context<Self>) -> gpui::Div {
        let doc = self.documents[self.game].read(cx);
        let mut controls = div().flex().gap_2().items_center();
        if let Some(job) = &self.review {
            controls = controls
                .child(
                    button("Cancel report").on_click(cx.listener(|view, _, _, cx| {
                        view.analyse(cx);
                        view.message = "Report cancelled. Partial evaluations retained.".into();
                        cx.notify();
                    })),
                )
                .child(format!(
                    "Evaluating {} / {} · depth {}",
                    job.done, job.total, self.review_depth
                ));
        } else {
            controls = controls
                .child(
                    button(if doc.engine.is_some() {
                        "Evaluate main line"
                    } else {
                        "Choose UCI engine…"
                    })
                    .on_click(cx.listener(|view, _, _, cx| view.generate(cx))),
                )
                .child("Depth");
            for (depth, label) in [(6, "6"), (10, "10"), (14, "14")] {
                controls = controls.child(
                    button(label)
                        .when(depth == self.review_depth, |d| d.bg(theme::primary()))
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.review_depth = depth;
                            view.persist(cx);
                            cx.notify();
                        })),
                );
            }
        }
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .gap_3()
            .child(controls)
            .when(self.review.is_none(), |page| {
                page.child(
                    div()
                        .flex()
                        .gap_1()
                        .items_center()
                        .child("Result")
                        .children(["1-0", "1/2-1/2", "0-1", "*"].map(|result| {
                            button(result)
                                .when(doc.tree.result() == result, |d| d.bg(theme::primary()))
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.change(|tree| tree.set_result(result), cx);
                                    view.page = Page::Report;
                                }))
                        })),
                )
            })
            .when_some(doc.score_source.clone(), |d, name| {
                d.child(
                    div()
                        .text_sm()
                        .child(format!("Engine scores: {name} · PGN evaluations fill gaps")),
                )
            })
            .child(
                div()
                    .id("report-panel")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(report::panel(&doc.tree, &doc.scores, cx)),
            )
    }
}

#[test]
fn report_follows_promoted_line() {
    let mut tree = Tree::parse("1. e4 e5 (1... c5) 2. Nf3 *").unwrap();
    assert_eq!(mainline(&tree).len(), 4);
    tree.select(3);
    tree.promote();
    assert_eq!(mainline(&tree).len(), 3);
    assert_eq!(mainline(&tree).last(), Some(&tree.fen()));
}
