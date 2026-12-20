use base64::{Engine, engine::general_purpose::STANDARD};
use gpui::{AssetSource, SharedString};
use std::{borrow::Cow, collections::HashMap};

use crate::theme::PieceSet;

macro_rules! asset_files {
    ($prefix:literal, $($name:literal),+ $(,)?) => {
        &[$(($name, include_bytes!(concat!("../assets/", $prefix, "/", $name)) as &[u8])),+]
    };
}

const ICONS: &[(&str, &[u8])] = asset_files!(
    "icons",
    "alert-triangle.svg",
    "arrow-back-up.svg",
    "arrow-forward-up.svg",
    "arrows-exchange.svg",
    "chess.svg",
    "chessboard.svg",
    "chevron-left.svg",
    "chevron-right.svg",
    "chevrons-left.svg",
    "chevrons-right.svg",
    "clock.svg",
    "cpu.svg",
    "database.svg",
    "device-floppy.svg",
    "edit.svg",
    "file-import.svg",
    "file-plus.svg",
    "file-text.svg",
    "file-description.svg",
    "files.svg",
    "folder.svg",
    "folder-plus.svg",
    "folder-open.svg",
    "home.svg",
    "copy.svg",
    "info-circle.svg",
    "keyboard.svg",
    "language.svg",
    "notes.svg",
    "player-stop.svg",
    "plus.svg",
    "search.svg",
    "settings.svg",
    "switch-vertical.svg",
    "target.svg",
    "target-arrow.svg",
    "x.svg",
    "book.svg",
    "bulb.svg",
    "circle-check.svg",
    "circle-x.svg",
    "eye.svg",
    "flag.svg",
    "puzzle.svg",
    "refresh.svg",
    "swords.svg",
    "trash.svg",
    "user.svg",
    "zoom-check.svg",
    "zoom-in.svg",
    "user-plus.svg",
    "download.svg",
    "refresh.svg",
    "logout.svg",
    "link.svg",
    "world.svg",
    "external-link.svg",
    "braces.svg",
    "loader.svg",
    "database-off.svg",
    "user-check.svg",
    "arrow-up-right.svg",
    "arrow-down-right.svg",
    "arrow-right.svg",
    "chart-line.svg",
    "chart-bar.svg",
    "player-play.svg",
    "player-pause.svg",
    "selector.svg",
    "photo.svg",
    "photo-plus.svg",
    "calendar.svg",
    "key.svg",
    "chess-knight.svg",
    "horse.svg",
    "volume.svg",
    "chevron-down.svg",
    "trophy.svg",
    "camera.svg",
    "eraser.svg",
    "eye-off.svg",
    "layout-list.svg",
    "list.svg",
    "article.svg",
    "article-off.svg",
    "arrows-split.svg",
    "minus.svg",
    "file-export.svg",
    "filter.svg",
    "terminal-2.svg",
    "flame.svg",
    "hourglass-high.svg",
    "clock-hour-4.svg",
    "send.svg",
);

/// Combined asset source: Staunty and Cburnett piece sets plus Tabler outline
/// icons. Piece assets are keyed `staunty/K.svg` / `cburnett/k.svg`; icons are
/// keyed `icons/chess.svg`.
pub struct Pieces(HashMap<String, Vec<u8>>);

fn parse_piece_css(css: &str, name: &str, out: &mut HashMap<String, Vec<u8>>) {
    for line in css.lines().filter(|s| !s.is_empty()) {
        let Some((selector, data)) = line.split_once("base64,") else {
            continue;
        };
        let Some(role) = selector.split('.').nth(1) else {
            continue;
        };
        let mut symbol = if role == "knight" {
            'n'
        } else {
            role.chars().next().unwrap()
        };
        if selector.contains(".white") {
            symbol.make_ascii_uppercase();
        }
        let Some(encoded) = data.split('\'').next() else {
            continue;
        };
        if let Ok(bytes) = STANDARD.decode(encoded) {
            out.insert(format!("{name}/{symbol}.svg"), bytes);
        }
    }
}

impl Pieces {
    pub fn load_theme() -> Self {
        let mut files = HashMap::new();
        parse_piece_css(
            include_str!("../../../public/pieces/staunty.css"),
            "staunty",
            &mut files,
        );
        parse_piece_css(
            include_str!("../../../public/pieces/cburnett.css"),
            "cburnett",
            &mut files,
        );
        for (name, bytes) in ICONS {
            files.insert(format!("icons/{name}"), bytes.to_vec());
        }
        Self(files)
    }
}

impl AssetSource for Pieces {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        Ok(self.0.get(path).cloned().map(Cow::Owned))
    }
    fn list(&self, path: &str) -> gpui::Result<Vec<SharedString>> {
        Ok(self
            .0
            .keys()
            .filter(|k| k.starts_with(path))
            .cloned()
            .map(Into::into)
            .collect())
    }
}

pub fn piece_path(set: PieceSet, piece: char) -> String {
    format!("{}/{piece}.svg", set.key())
}

pub fn position(fen: &str) -> Vec<char> {
    fen.split_whitespace()
        .next()
        .unwrap()
        .chars()
        .filter(|c| *c != '/')
        .flat_map(|c| match c.to_digit(10) {
            Some(n) => std::iter::repeat_n(' ', n as usize),
            None => std::iter::repeat_n(c, 1),
        })
        .collect()
}

pub fn square(index: usize) -> String {
    format!("{}{}", (b'a' + (index % 8) as u8) as char, 8 - index / 8)
}

/// Parses a square name such as `e4` into the array index used by the board.
pub fn parse_square(name: &str) -> Option<usize> {
    let bytes = name.as_bytes();
    if bytes.len() != 2 || !(b'a'..=b'h').contains(&bytes[0]) || !(b'1'..=b'8').contains(&bytes[1])
    {
        return None;
    }
    Some(((b'8' - bytes[1]) * 8 + bytes[0] - b'a') as usize)
}

pub fn index(cell: usize, flipped: bool) -> usize {
    if flipped { 63 - cell } else { cell }
}

#[cfg(test)]
mod tests {
    /// Every literal icon name passed to `icon` must be a registered asset,
    /// otherwise it renders as an empty gap.
    #[test]
    fn every_icon_used_in_the_sources_is_registered() {
        fn scan(dir: &std::path::Path, missing: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    scan(&path, missing);
                    continue;
                }
                if path.extension().is_none_or(|ext| ext != "rs") {
                    continue;
                }
                let source = std::fs::read_to_string(&path).unwrap();
                for (index, _) in source.match_indices("icon(\"") {
                    let rest = &source[index + 6..];
                    let Some(end) = rest.find('"') else { continue };
                    let name = &rest[..end];
                    let file = format!("{name}.svg");
                    if !super::ICONS
                        .iter()
                        .any(|(registered, _)| *registered == file)
                    {
                        missing.push(format!("{}: {name}", path.display()));
                    }
                }
            }
        }
        let mut missing = Vec::new();
        scan(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut missing,
        );
        assert!(missing.is_empty(), "unregistered icons: {missing:?}");
    }

    use super::*;
    #[test]
    fn theme_and_orientation() {
        let pieces = Pieces::load_theme();
        for set in ["staunty", "cburnett"] {
            for piece in "KQRBNPkqrbnp".chars() {
                assert!(
                    pieces.0.contains_key(&format!("{set}/{piece}.svg")),
                    "missing {set} {piece}"
                );
            }
        }
        for set in ["staunty", "cburnett"] {
            for piece in "KQRBNP".chars() {
                let black = piece.to_ascii_lowercase();
                assert_ne!(
                    pieces.0[&format!("{set}/{piece}.svg")],
                    pieces.0[&format!("{set}/{black}.svg")],
                    "{set} {piece} and {black} share artwork"
                );
            }
        }
        assert!(pieces.0.contains_key("icons/chess.svg"));
        let board = position(&ec_domain::Tree::default().fen());
        assert_eq!(board[index(0, false)], 'r');
        assert_eq!(square(index(0, true)), "h1");
        assert_eq!(square(index(36, false)), "e4");
        assert_eq!(piece_path(PieceSet::Staunty, 'K'), "staunty/K.svg");
    }
}
