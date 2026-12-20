use crate::board::{self, Pieces, piece_path};
use crate::theme::PieceSet;
use base64::{Engine, engine::general_purpose::STANDARD};
use gpui::AssetSource;
use std::{
    io::{Read, Write},
    path::Path,
};

// Read only the metadata emitted by this exporter. Never render input SVG,
// resolve references, or load scripts from an imported diagram.
pub fn import(path: &Path) -> Result<(ec_domain::Tree, bool), String> {
    let mut prefix = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(1024).read_to_end(&mut prefix))
        .map_err(|e| e.to_string())?;
    let error = "Expected an SVG with En Croissant position metadata.";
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

fn svg(fen: &str, flipped: bool, colors: (u32, u32)) -> String {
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
        let name = piece_path(PieceSet::Staunty, piece);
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

pub fn export_svg(path: &Path, fen: &str, flipped: bool, colors: (u32, u32)) -> Result<(), String> {
    let data = svg(fen, flipped, colors);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("failed to create temporary file: {e}"))?;
    temp.write_all(data.as_bytes())
        .map_err(|e| format!("failed to write temporary file: {e}"))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| format!("failed to sync temporary file: {e}"))?;
    temp.persist_noclobber(path)
        .map_err(|e| format!("failed to save {}: {}", path.display(), e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const COLORS: (u32, u32) = crate::theme::BoardTheme::Walnut.colors();

    #[test]
    fn renders_initial_position_and_flips() {
        let fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR";
        let normal = svg(fen, false, COLORS);
        let flipped = svg(fen, true, COLORS);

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
        let rendered = svg("8/8/8/8/8/8/8/8 w - - 0 1", false, COLORS);
        assert_eq!(rendered.matches("<rect ").count(), 64);
        assert_eq!(rendered.matches("<svg x=").count(), 0);
    }

    #[test]
    fn exports_and_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("board.svg");
        let fen = "8/8/8/8/8/8/8/4K2k w - - 0 1";

        export_svg(&path, fen, true, COLORS).unwrap();
        let (tree, flipped) = import(&path).unwrap();
        assert_eq!(tree.fen(), fen);
        assert!(flipped);
        let original = std::fs::read_to_string(&path).unwrap();
        assert_eq!(original, svg(fen, true, COLORS));

        let err = export_svg(&path, fen, false, COLORS).unwrap_err();
        assert!(err.contains("failed to save"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        std::fs::write(&path, "<svg/>").unwrap();
        assert!(import(&path).is_err());
    }
}
