use crate::board::{self, Pieces, piece_path};
use crate::i18n::text as t;
use crate::theme::PieceSet;
use base64::{Engine, engine::general_purpose::STANDARD};
use gpui::{AppContext, AssetSource, Context, Window};
use resvg::{tiny_skia, usvg};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

// Read only the metadata emitted by this exporter. Never render input SVG,
// resolve references, or load scripts from an imported diagram.
pub fn import(path: &Path) -> Result<(ec_domain::Tree, bool), String> {
    let mut prefix = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(1024).read_to_end(&mut prefix))
        .map_err(|e| e.to_string())?;
    let error = crate::brand::SVG_METADATA_ERROR;
    let content = String::from_utf8_lossy(&prefix);
    let (_, rest) = content
        .split_once("<metadata id=\"ec-fen-v1\">")
        .ok_or(error)?;
    let (meta, _) = rest.split_once("</metadata>").ok_or(error)?;
    let (orientation, encoded) = meta.split_once(':').ok_or(error)?;
    if !matches!(orientation, "w" | "b") {
        return Err(error.into());
    }
    let fen = String::from_utf8(STANDARD.decode(encoded).map_err(|_| error)?).map_err(|_| error)?;
    if fen.chars().any(char::is_control) {
        return Err(error.into());
    }
    let tree = ec_domain::Tree::from_fen(&fen).map_err(|e| e.to_string())?;
    Ok((tree, orientation == "b"))
}

fn svg(fen: &str, flipped: bool, colors: (u32, u32), piece_set: PieceSet) -> String {
    let pieces = Pieces::load_theme();
    let board = board::position(fen);

    let mut out = String::from(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"512\" height=\"512\" viewBox=\"0 0 8 8\">",
    );

    let orientation = if flipped { "b" } else { "w" };
    out.push_str(&format!(
        "<metadata id=\"ec-fen-v1\">{orientation}:{}</metadata>",
        STANDARD.encode(fen)
    ));
    for cell in 0..64 {
        let row = cell / 8;
        let col = cell % 8;
        let fill = if (row + col) % 2 == 0 {
            colors.0
        } else {
            colors.1
        };
        out.push_str(&format!(
            "<rect x=\"{col}\" y=\"{row}\" width=\"1\" height=\"1\" fill=\"#{fill:06x}\"/>"
        ));
    }

    for cell in 0..64 {
        let Some(&piece) = board.get(board::index(cell, flipped)) else {
            continue;
        };
        if piece == ' ' {
            continue;
        }
        let name = piece_path(piece_set, piece);
        let Some(bytes) = pieces.load(&name).ok().flatten() else {
            continue;
        };
        let data = String::from_utf8_lossy(&bytes);
        let inner = data
            .find('>')
            .and_then(|start| data.rfind("</svg>").map(|end| &data[start + 1..end]))
            .unwrap_or(&data);
        let row = cell / 8;
        let col = cell % 8;
        out.push_str(&format!(
            "<svg x=\"{col}\" y=\"{row}\" width=\"1\" height=\"1\" viewBox=\"0 0 50 50\">{inner}</svg>"
        ));
    }

    out.push_str("</svg>");
    out
}

const PNG_SIZE: u32 = 512;
const PNG_CELL: f32 = 64.0;

/// Board appearance for image exports: the selected piece set plus the
/// selected board image (falling back to the palette colours).
#[derive(Clone, PartialEq)]
pub(crate) struct BoardExportStyle {
    pub piece_set: PieceSet,
    pub board_image: String,
    pub colors: (u32, u32),
}

fn write_noclobber(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("failed to create temporary file: {e}"))?;
    temp.write_all(bytes)
        .map_err(|e| format!("failed to write temporary file: {e}"))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| format!("failed to sync temporary file: {e}"))?;
    temp.persist_noclobber(path)
        .map_err(|e| format!("failed to save {}: {}", path.display(), e.error))?;
    Ok(())
}

fn palette_pixmap(colors: (u32, u32)) -> tiny_skia::Pixmap {
    let mut pixmap = tiny_skia::Pixmap::new(PNG_SIZE, PNG_SIZE).unwrap();
    let cell = PNG_SIZE as f32 / 8.0;
    let mut paint = tiny_skia::Paint::default();
    for row in 0..8 {
        for col in 0..8 {
            let hex = if (row + col) % 2 == 0 {
                colors.0
            } else {
                colors.1
            };
            paint.set_color_rgba8(
                ((hex >> 16) & 0xff) as u8,
                ((hex >> 8) & 0xff) as u8,
                (hex & 0xff) as u8,
                255,
            );
            if let Some(rect) =
                tiny_skia::Rect::from_xywh(col as f32 * cell, row as f32 * cell, cell, cell)
            {
                pixmap.fill_rect(rect, &paint, tiny_skia::Transform::identity(), None);
            }
        }
    }
    pixmap
}

fn board_image_pixmap(assets: &Pieces, board_image: &str, colors: (u32, u32)) -> tiny_skia::Pixmap {
    let Some(path) = crate::board_images::background_path(board_image) else {
        return palette_pixmap(colors);
    };
    let Some(bytes) = assets.load(path).ok().flatten() else {
        return palette_pixmap(colors);
    };
    if board_image.to_ascii_lowercase().ends_with(".svg") {
        if let Ok(tree) = usvg::Tree::from_data(&bytes, &usvg::Options::default()) {
            let mut canvas = palette_pixmap(colors);
            let size = tree.size();
            let sx = PNG_SIZE as f32 / size.width();
            let sy = PNG_SIZE as f32 / size.height();
            resvg::render(
                &tree,
                tiny_skia::Transform::from_scale(sx, sy),
                &mut canvas.as_mut(),
            );
            return canvas;
        }
        return palette_pixmap(colors);
    }
    if let Ok(image) = image::load_from_memory(&bytes) {
        let rgba = image
            .resize_exact(PNG_SIZE, PNG_SIZE, image::imageops::FilterType::Triangle)
            .to_rgba8();
        let mut data = rgba.into_raw();
        // tiny-skia expects premultiplied RGBA.
        for pixel in data.as_chunks_mut::<4>().0 {
            let alpha = pixel[3] as u32;
            if alpha != 255 {
                pixel[0] = ((pixel[0] as u32 * alpha + 127) / 255) as u8;
                pixel[1] = ((pixel[1] as u32 * alpha + 127) / 255) as u8;
                pixel[2] = ((pixel[2] as u32 * alpha + 127) / 255) as u8;
            }
        }
        if let Some(decoded) = tiny_skia::Pixmap::from_vec(
            data,
            tiny_skia::IntSize::from_wh(PNG_SIZE, PNG_SIZE).unwrap(),
        ) {
            let mut canvas = palette_pixmap(colors);
            canvas.draw_pixmap(
                0,
                0,
                decoded.as_ref(),
                &tiny_skia::PixmapPaint::default(),
                tiny_skia::Transform::identity(),
                None,
            );
            return canvas;
        }
    }
    palette_pixmap(colors)
}

fn render_png(fen: &str, flipped: bool, style: &BoardExportStyle) -> Result<Vec<u8>, String> {
    let assets = Pieces::load_theme();
    let mut pixmap = board_image_pixmap(&assets, &style.board_image, style.colors);
    let pieces = board::position(fen);
    for cell in 0..64usize {
        let Some(&piece) = pieces.get(board::index(cell, flipped)) else {
            continue;
        };
        if piece == ' ' {
            continue;
        }
        let name = piece_path(style.piece_set, piece);
        let Some(bytes) = assets.load(&name).ok().flatten() else {
            continue;
        };
        let tree = usvg::Tree::from_data(&bytes, &usvg::Options::default())
            .map_err(|error| format!("failed to render piece {name}: {error}"))?;
        let size = tree.size();
        let sx = PNG_CELL / size.width();
        let sy = PNG_CELL / size.height();
        let col = (cell % 8) as f32;
        let row = (cell / 8) as f32;
        let transform =
            tiny_skia::Transform::from_row(sx, 0.0, 0.0, sy, col * PNG_CELL, row * PNG_CELL);
        resvg::render(&tree, transform, &mut pixmap.as_mut());
    }
    pixmap
        .encode_png()
        .map_err(|error| format!("failed to encode PNG: {error}"))
}

pub(crate) fn export_png(
    path: &Path,
    fen: &str,
    flipped: bool,
    style: &BoardExportStyle,
) -> Result<(), String> {
    let data = render_png(fen, flipped, style)?;
    write_noclobber(path, &data)
}

pub fn export_svg(
    path: &Path,
    fen: &str,
    flipped: bool,
    colors: (u32, u32),
    piece_set: PieceSet,
) -> Result<(), String> {
    let data = svg(fen, flipped, colors, piece_set);
    write_noclobber(path, data.as_bytes())
}

impl crate::Workspace {
    /// Prompt for a new file path and export the current board as a PNG using
    /// the selected piece set and board image (or palette colours). Existing
    /// files are never overwritten.
    pub(crate) fn export_png_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.file_dialog.is_some() {
            return;
        }
        let target = self.documents[self.game].clone();
        if target.read(cx).is_play() {
            return;
        }
        if target.read(cx).saving || !self.remember_note(cx) {
            return;
        }
        let folder = target
            .read(cx)
            .path
            .as_deref()
            .and_then(|path| path.parent())
            .map(PathBuf::from)
            .or_else(std::env::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let prompt = cx.prompt_for_new_path(&folder, Some("position.png"));
        let (tree, flipped) = target.update(cx, |doc, _| {
            doc.saving = true;
            (doc.tree.clone(), doc.flipped)
        });
        let style = BoardExportStyle {
            piece_set: self.piece_set(),
            board_image: self.preferences.board_image.clone(),
            colors: self.theme.colors(),
        };
        self.analysis_panel.export_menu_open = false;
        self.message = t("Choose a new file name…").into();
        cx.notify();
        cx.spawn_in(window, async move |view, cx| {
            let result = match prompt.await {
                Ok(Ok(Some(path))) => {
                    cx.background_spawn(async move {
                        export_png(&path, &tree.fen(), flipped, &style)?;
                        Ok::<_, String>(Some(path))
                    })
                    .await
                }
                Ok(Err(error)) => Err(error.to_string()),
                _ => Ok(None),
            };
            view.update_in(cx, |view, _window, cx| {
                target.update(cx, |doc, _| doc.saving = false);
                view.message = match &result {
                    Ok(Some(path)) => {
                        t("Exported {path}").replace("{path}", &path.display().to_string())
                    }
                    Ok(None) => String::new(),
                    Err(error) => t("Export failed: {error}").replace("{error}", error),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const COLORS: (u32, u32) = crate::theme::BoardTheme::Walnut.colors();

    #[test]
    fn renders_initial_position_and_flips() {
        let fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR";
        let normal = svg(fen, false, COLORS, PieceSet::Cburnett);
        let flipped = svg(fen, true, COLORS, PieceSet::Cburnett);

        assert!(normal.starts_with("<svg "));
        assert!(normal.ends_with("</svg>"));
        assert_eq!(
            normal
                .matches("<rect x=\"0\" y=\"0\" width=\"1\" height=\"1\" fill=\"")
                .count(),
            1
        );
        assert_eq!(
            normal.matches("width=\"1\" height=\"1\" fill=\"#").count(),
            64
        );
        assert_eq!(normal.matches("<svg x=").count(), 32);
        assert_eq!(flipped.matches("<svg x=").count(), 32);
        // The top-left square is a8 in normal orientation and h1 when flipped.
        assert!(normal.contains("<svg x=\"0\" y=\"0\" width=\"1\" height=\"1\""));
        assert_ne!(normal, flipped);
        assert!(normal.contains("fill=\"#f0d9b5\""));
        assert!(normal.contains("fill=\"#b58863\""));
    }

    #[test]
    fn renders_empty_board_without_pieces() {
        let rendered = svg(
            "8/8/8/8/8/8/8/8 w - - 0 1",
            false,
            COLORS,
            PieceSet::Cburnett,
        );
        assert_eq!(rendered.matches("<rect ").count(), 64);
        assert_eq!(rendered.matches("<svg x=").count(), 0);
    }

    #[test]
    fn svg_export_uses_the_selected_piece_set() {
        let fen = "8/8/8/8/8/8/8/4K2k w - - 0 1";
        let cburnett = svg(fen, false, COLORS, PieceSet::Cburnett);
        let staunty = svg(fen, false, COLORS, PieceSet::Staunty);
        assert_eq!(cburnett.matches("<svg x=").count(), 2);
        assert_eq!(staunty.matches("<svg x=").count(), 2);
        assert_ne!(cburnett, staunty);
    }

    #[test]
    fn exports_and_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("board.svg");
        let fen = "8/8/8/8/8/8/8/4K2k w - - 0 1";

        export_svg(&path, fen, true, COLORS, PieceSet::Cburnett).unwrap();
        let (tree, flipped) = import(&path).unwrap();
        assert_eq!(tree.fen(), fen);
        assert!(flipped);
        let original = std::fs::read_to_string(&path).unwrap();
        assert_eq!(original, svg(fen, true, COLORS, PieceSet::Cburnett));

        let err = export_svg(&path, fen, false, COLORS, PieceSet::Cburnett).unwrap_err();
        assert!(err.contains("failed to save"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        std::fs::write(&path, "<svg/>").unwrap();
        assert!(import(&path).is_err());
    }

    #[test]
    fn exports_png_with_selected_piece_set_board_image_and_palette() {
        let dir = tempfile::tempdir().unwrap();
        let fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
        let wood = dir.path().join("wood.png");
        let wood_style = BoardExportStyle {
            piece_set: PieceSet::Staunty,
            board_image: "wood.jpg".into(),
            colors: crate::theme::BoardTheme::Gray.colors(),
        };
        export_png(&wood, fen, false, &wood_style).unwrap();
        let bytes = std::fs::read(&wood).unwrap();
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
        let image = image::load_from_memory(&bytes).unwrap().to_rgba8();
        assert_eq!(image.dimensions(), (512, 512));

        // Another board image changes the background.
        let gray = dir.path().join("gray.png");
        let gray_style = BoardExportStyle {
            board_image: "gray.svg".into(),
            ..wood_style.clone()
        };
        export_png(&gray, fen, false, &gray_style).unwrap();
        assert_ne!(std::fs::read(&gray).unwrap(), bytes);

        // Another piece set changes the rendered pieces.
        let cburnett = dir.path().join("cburnett.png");
        let cburnett_style = BoardExportStyle {
            piece_set: PieceSet::Cburnett,
            ..wood_style.clone()
        };
        export_png(&cburnett, fen, false, &cburnett_style).unwrap();
        assert_ne!(std::fs::read(&cburnett).unwrap(), bytes);

        // Unknown board image falls back to the palette colours.
        let palette = dir.path().join("palette.png");
        let palette_style = BoardExportStyle {
            piece_set: PieceSet::Staunty,
            board_image: "custom.png".into(),
            colors: (0xFF0000, 0x00FF00),
        };
        export_png(&palette, "8/8/8/8/8/8/8/8 w - - 0 1", false, &palette_style).unwrap();
        let rgba = image::load_from_memory(&std::fs::read(&palette).unwrap())
            .unwrap()
            .to_rgba8();
        assert_eq!(rgba.get_pixel(10, 10).0[..3], [0xFF, 0x00, 0x00]);
        assert_eq!(rgba.get_pixel(70, 10).0[..3], [0x00, 0xFF, 0x00]);

        // No-clobber Save As.
        let original = std::fs::read(&palette).unwrap();
        let error = export_png(&palette, fen, false, &palette_style).unwrap_err();
        assert!(error.contains("failed to save"));
        assert_eq!(std::fs::read(&palette).unwrap(), original);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 4);
    }
}
