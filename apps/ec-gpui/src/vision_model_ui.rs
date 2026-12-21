//! Modal and Settings UI for the optional ChessQ board-recognition model.

use crate::Workspace;
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{activate_with_key, button, danger_button, primary_button};
use crate::vision_model::{self, MODEL_LICENSE, MODEL_SOURCE, NOTICE_CHESSQ};
use gpui::{Context, Div, Window, div, prelude::*, px, relative};

impl Workspace {
    pub(crate) fn vision_model_dialog_overlay(
        &self,
        cx: &mut Context<Self>,
    ) -> Option<gpui::Stateful<Div>> {
        self.vision_model.dialog.as_ref()?;
        let body = self.vision_model_dialog_body(cx);
        Some(crate::catalog::modal_shell(
            "vision-model-dialog",
            "Board recognition model",
            vision_dialog_close,
            body,
            580.,
            700.,
            &self.dialog_focus,
            cx,
        ))
    }

    fn vision_model_dialog_body(&self, cx: &mut Context<Self>) -> Div {
        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(theme::SPACE_MD))
            .min_w_0()
            .child(paragraph(
                "Board image recognition converts a picture of a chess board into a position. The optional ChessQ model is not bundled with the app.",
            ))
            .child(paragraph(
                "It is 63 MB and licensed under PolyForm Noncommercial 1.0.0. This project is non-commercial.",
            ))
            .child(paragraph_owned(format!(
                "{}: {MODEL_SOURCE}",
                t("Source")
            )));
        body = body.child(notice_box());
        if self.vision_model.downloading {
            body = body.child(progress_box(self.vision_model.progress_percent()));
            body = body.child(status_text(
                "vision-model-progress",
                self.vision_model.progress_label(),
                theme::text(),
            ));
        }
        if let Some(error) = &self.vision_model.error {
            body = body.child(status_text(
                "vision-model-error",
                error.clone(),
                theme::danger(),
            ));
        }
        let buttons = self.vision_model_dialog_buttons(cx);
        body.child(div().mt(px(4.)).child(buttons))
    }

    fn vision_model_dialog_buttons(&self, cx: &mut Context<Self>) -> Div {
        let cancel = button("Cancel")
            .debug_selector(|| "vision-model-cancel".into())
            .on_click(cx.listener(|view, _, window, cx| {
                view.cancel_vision_model_dialog(Some(window), cx);
            }));
        let cancel = activate_with_key(cancel, cx, |view, window, cx| {
            view.cancel_vision_model_dialog(Some(window), cx);
        });
        let mut buttons = crate::ui::dialog_buttons().child(cancel);
        if !self.vision_model.downloading {
            let download = primary_button("vision-model-download", "Download", "Download")
                .debug_selector(|| "vision-model-download".into())
                .on_click(cx.listener(|view, _, _, cx| view.start_vision_download(cx)));
            let download = activate_with_key(download, cx, |view, _, cx| {
                view.start_vision_download(cx);
            });
            buttons = buttons.child(download);
        }
        buttons
    }

    pub(crate) fn vision_model_setting_control(&self, cx: &mut Context<Self>) -> Div {
        let installed = vision_model::installed_bytes(self.profile_dir.as_deref());
        let status = self.vision_model_status_label();
        let mut line = div().flex().items_center().gap(px(8.)).child(
            div()
                .debug_selector(|| "settings-vision-model-status".into())
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(theme::text())
                .child(status),
        );
        line = self.vision_settings_actions(line, installed.is_some(), cx);
        let mut column = div().flex().flex_col().items_end().gap(px(4.)).child(line);
        if let Some(error) = &self.vision_model.error {
            column = column.child(
                div()
                    .debug_selector(|| "settings-vision-model-error".into())
                    .max_w(px(260.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::danger())
                    .child(error.clone()),
            );
        }
        column
    }

    fn vision_settings_actions(&self, line: Div, installed: bool, cx: &mut Context<Self>) -> Div {
        if self.vision_model.downloading {
            let cancel = button("Cancel")
                .debug_selector(|| "settings-vision-cancel".into())
                .on_click(cx.listener(|view, _, _, cx| view.cancel_vision_download(cx)));
            let cancel = activate_with_key(cancel, cx, |view, _, cx| {
                view.cancel_vision_download(cx);
            });
            return line.child(cancel);
        }
        if installed {
            let remove = danger_button("settings-vision-remove", "Remove", "Remove")
                .debug_selector(|| "settings-vision-remove".into())
                .on_click(cx.listener(|view, _, _, cx| view.remove_vision_model(cx)));
            let remove = activate_with_key(remove, cx, |view, _, cx| {
                view.remove_vision_model(cx);
            });
            return line.child(remove);
        }
        let download = primary_button("settings-vision-download", "Download", "Download")
            .debug_selector(|| "settings-vision-download".into())
            .on_click(cx.listener(|view, _, _, cx| view.start_vision_download(cx)));
        let download = activate_with_key(download, cx, |view, _, cx| {
            view.start_vision_download(cx);
        });
        line.child(download)
    }
}

fn vision_dialog_close(view: &mut Workspace, window: &mut Window, cx: &mut Context<Workspace>) {
    view.cancel_vision_model_dialog(Some(window), cx);
}

fn paragraph(text: &'static str) -> Div {
    div()
        .min_w_0()
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .text_color(theme::text())
        .child(t(text))
}

fn paragraph_owned(text: String) -> Div {
    div()
        .min_w_0()
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(theme::dimmed())
        .child(text)
}

fn status_text(selector: &'static str, text: String, color: gpui::Rgba) -> Div {
    div()
        .debug_selector(move || selector.into())
        .min_w_0()
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(color)
        .child(text)
}

fn notice_box() -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .min_w_0()
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .font_weight(theme::WEIGHT_SEMIBOLD)
                .child(t("Notice and license")),
        )
        .child(
            div()
                .id("vision-model-notice")
                .debug_selector(|| "vision-model-notice".into())
                .max_h(px(150.))
                .overflow_y_scroll()
                .p(px(8.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::background())
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(NOTICE_CHESSQ),
        )
        .child(paragraph_owned(format!(
            "{}: {MODEL_LICENSE} · {}",
            t("License"),
            t("NOTICE-ChessQ, LICENSE-ChessQ and LICENSE-DINOv2 are written next to the installed model.")
        )))
}

fn progress_box(percent: f32) -> Div {
    div()
        .w_full()
        .h(px(6.))
        .rounded(px(3.))
        .bg(theme::border())
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(relative(percent.clamp(0.0, 100.0) / 100.0))
                .bg(theme::primary()),
        )
}

#[cfg(test)]
#[path = "vision_model_ui_tests.rs"]
mod tests;
