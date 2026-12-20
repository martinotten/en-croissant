use super::*;
use crate::ui::segment;
use gpui::prelude::*;
use gpui::px;

impl Workspace {
    pub(super) fn persist(&mut self, cx: &mut Context<Self>) {
        self.sync_play_board_preferences(cx);
        self.schedule_auto_save(cx);
        cx.notify();
        if self.profile_error.is_some() {
            return;
        }
        self.preferences.theme = self.theme.key().into();
        self.preferences.recent = self.recent.clone();
        let mut engine_paths = Vec::new();
        for engine in &self.engines {
            if !engine_paths.contains(&engine.path) {
                engine_paths.push(engine.path.clone());
            }
        }
        self.preferences.engines = engine_paths;
        self.dirty_preferences = true;
        // Chain writes so they land in order; each runs off the UI thread.
        let previous = self.writes.take();
        let snapshot = self.preferences.clone();
        let dir = self.profile_dir.clone();
        self.writes = Some(cx.spawn(async move |this, cx| {
            if let Some(previous) = previous {
                previous.await;
            }
            let result = cx
                .background_spawn(async move {
                    match dir {
                        Some(dir) => preferences::save_to_dir(&dir, &snapshot),
                        None => snapshot.save(),
                    }
                })
                .await;
            if let Err(error) = result {
                this.update(cx, |view, cx| {
                    view.profile_error = Some(error);
                    cx.notify();
                })
                .ok();
            }
        }));
    }

    pub(super) fn languages(&self, cx: &mut Context<Self>) -> gpui::Div {
        let active_tag = ec_i18n::canonical_tag(&self.preferences.locale);
        let controls = i18n::LANGUAGES
            .iter()
            .enumerate()
            .map(|(index, &(code, name))| {
                let selected = self.preferences.locale.eq_ignore_ascii_case(code)
                    || active_tag == ec_i18n::canonical_tag(code);
                // The bundled font set has no CJK coverage; keep those
                // language choices readable in Latin text instead of tofu.
                let display_name = match code {
                    "ko-KR" => "Korean",
                    "zh-CN" => "Chinese (Simplified)",
                    "zh-TW" => "Chinese (Traditional)",
                    _ => name,
                };
                segment(("language", index), display_name, selected)
                    .debug_selector(move || format!("settings-language-{code}"))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.preferences.locale = code.into();
                        i18n::activate(code);
                        view.persist(cx);
                        cx.notify();
                    }))
            });
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(4.))
            .max_w(px(460.))
            .children(controls)
    }
}
