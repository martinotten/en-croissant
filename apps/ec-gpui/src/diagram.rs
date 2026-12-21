//! Board image import through the shared ChessQ recognizer.
//!
//! Recognition only yields piece placement and can be wrong, so the result
//! opens in the Setup editor for review instead of creating a game directly.

use super::*;
use std::path::Path;

pub(super) fn supports(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ["png", "jpg", "jpeg", "webp", "bmp"]
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))
        })
}

pub(super) fn position(placement: &str) -> String {
    format!("{placement} w - - 0 1")
}

impl Workspace {
    pub(super) fn open_diagram(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.open_diagram_with_window(path, None, cx);
    }

    pub(crate) fn open_diagram_with_window(
        &mut self,
        path: PathBuf,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let request = crate::vision_model_state::VisionRequest::Diagram(path.clone());
        let Some(weights) = self.ensure_vision_model(request, window, cx) else {
            return;
        };
        self.recognize_diagram(path, weights, cx);
    }

    pub(crate) fn recognize_diagram(
        &mut self,
        path: PathBuf,
        weights: PathBuf,
        cx: &mut Context<Self>,
    ) {
        self.message = t("Recognizing board image…").into();
        cx.notify();
        let job = cx.background_spawn(async move {
            let path = path
                .to_str()
                .ok_or("Image path is not valid UTF-8")?
                .to_owned();
            ec_services::vision::recognize(&path, &weights)
        });
        self.load = Some(cx.spawn(async move |this, cx| {
            let result = job.await;
            this.update(cx, |view, cx| {
                match result {
                    Ok(placement) => {
                        let mut board = setup::Setup::new(&position(&placement));
                        board.attach_inputs(cx);
                        board.set_appearance(
                            crate::board_images::background_path(&view.preferences.board_image),
                            view.documents[view.game].read(cx).flipped,
                        );
                        view.setup_board = board;
                        view.page = Page::Setup;
                        view.message = t(
                            "Check the recognized position, side to move and castling, then Apply.",
                        )
                        .into();
                    }
                    Err(error) => view.message = error,
                }
                cx.notify();
            })
            .ok();
        }));
    }
}

#[test]
fn image_types_and_position() {
    assert!(supports(Path::new("a/board.PNG")));
    assert!(supports(Path::new("b.jpeg")));
    assert!(!supports(Path::new("game.pgn")));
    assert!(!supports(Path::new("export.svg")));
    let fen = position("8/8/8/8/8/8/4K3/7k");
    assert!(Tree::from_fen(&fen).is_ok());
}

// Renders an exported diagram to PNG with ImageMagick and reads it back.
#[test]
#[ignore = "requires ImageMagick (`magick`) and the ChessQ model"]
fn recognizes_rendered_export() {
    let dir = tempfile::tempdir().unwrap();
    let svg = dir.path().join("board.svg");
    let png = dir.path().join("board.png");
    let fen = "r1bqkbnr/pppp1ppp/2n5/4p3/4P3/5N2/PPPP1PPP/RNBQKB1R w KQkq - 2 3";
    image_export::export_svg(
        &svg,
        fen,
        false,
        crate::theme::BoardTheme::Walnut.colors(),
        crate::theme::PieceSet::Cburnett,
    )
    .unwrap();
    let status = std::process::Command::new("magick")
        .args(["-density", "144"])
        .arg(&svg)
        .arg(&png)
        .status()
        .unwrap();
    assert!(status.success());
    let weights = crate::vision_model::resolve_model(None, true).unwrap();
    let placement = ec_services::vision::recognize(png.to_str().unwrap(), &weights).unwrap();
    assert_eq!(placement, fen.split(' ').next().unwrap());
}
