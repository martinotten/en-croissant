//! Embedded 2D board background textures and their licence notice.
//!
//! The 27 images in `public/board/` come from Lichess Lila's
//! `public/images/board` (see `assets/board/NOTICE-board-images`), which
//! `COPYING.md` lists as AGPL-3.0-or-later by the lila authors and pirouetti.
//! The 3D texture pack is not embedded.

use std::collections::HashMap;

macro_rules! board_images {
    ($($file:literal),* $(,)?) => {
        /// The 27 embedded 2D board image file names, in React's order.
        pub const BOARD_IMAGES: &[&str] = &[$($file),*];

        pub fn load_board_images(out: &mut HashMap<String, Vec<u8>>) {
            $(
                let bytes: &[u8] = include_bytes!(concat!("../../../public/board/", $file));
                let bytes = if $file.ends_with(".svg") {
                    sized_svg(bytes)
                } else {
                    bytes.to_vec()
                };
                out.insert(concat!("board/", $file).to_string(), bytes);
            )*
        }

        /// Asset path for an embedded board image, if selected.
        pub fn asset_path(file: &str) -> Option<&'static str> {
            match file {
                $($file => Some(concat!("board/", $file)),)*
                _ => None,
            }
        }
    };
}

board_images!(
    "blue.png",
    "blue2.jpg",
    "blue3.jpg",
    "blue4.svg",
    "blue-marble.jpg",
    "canvas2.jpg",
    "wood.jpg",
    "wood2.jpg",
    "wood3.jpg",
    "wood4.jpg",
    "maple.jpg",
    "maple2.jpg",
    "leather.jpg",
    "green.png",
    "brown.png",
    "pink-pyramid.png",
    "marble.jpg",
    "green-plastic.png",
    "grey.jpg",
    "metal.jpg",
    "olive.jpg",
    "newspaper.svg",
    "purple.png",
    "purple-diag.png",
    "ic.png",
    "horsey.jpg",
    "gray.svg",
);

/// Raster size for SVG boards. Lila's SVG boards only declare an 8×8
/// `viewBox`, so GPUI would rasterize them at 8 px and upscale them into a
/// blurry board; giving the root element an explicit size makes them render
/// crisp at any board size.
const SVG_RASTER_PX: u32 = 1024;

fn sized_svg(bytes: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bytes.to_vec();
    };
    let Some(start) = text.find("<svg") else {
        return bytes.to_vec();
    };
    let Some(end) = text[start..].find('>').map(|offset| start + offset) else {
        return bytes.to_vec();
    };
    let tag = &text[start..end];
    if tag.contains(" width=") || tag.contains(" height=") {
        return bytes.to_vec();
    }
    let insert_at = start + "<svg".len();
    format!(
        "{} width=\"{SVG_RASTER_PX}\" height=\"{SVG_RASTER_PX}\"{}",
        &text[..insert_at],
        &text[insert_at..]
    )
    .into_bytes()
}

/// Background image asset for the selected preference. The 3D board images
/// are not bundled because their redistribution licence is unclear, so 3D
/// names fall back to the configured palette and 2D pieces.
pub fn background_path(board_image: &str) -> Option<&'static str> {
    asset_path(board_image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn svg_boards_get_an_explicit_raster_size() {
        let mut out = HashMap::new();
        load_board_images(&mut out);
        for name in ["board/gray.svg", "board/blue4.svg", "board/newspaper.svg"] {
            let text = String::from_utf8(out[name].clone()).unwrap();
            let start = text.find("<svg").unwrap();
            let tag = &text[start..start + text[start..].find('>').unwrap()];
            assert!(
                tag.contains("width=\"1024\" height=\"1024\""),
                "{name}: {tag}"
            );
            assert!(tag.contains("viewBox=\"0 0 8 8\""), "{name}: {tag}");
        }
        let sized = sized_svg(br#"<svg width="5" viewBox="0 0 8 8"></svg>"#);
        assert_eq!(
            sized,
            br#"<svg width="5" viewBox="0 0 8 8"></svg>"#.to_vec()
        );
    }

    #[test]
    fn all_27_board_images_are_embedded_with_licence_notice() {
        assert_eq!(BOARD_IMAGES.len(), 27);
        let mut files = HashMap::new();
        load_board_images(&mut files);
        for file in BOARD_IMAGES {
            let path = asset_path(file).expect("registered");
            let bytes = files.get(path).expect("embedded");
            assert!(!bytes.is_empty(), "empty {file}");
            assert!(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../public/board")
                    .join(file)
                    .is_file()
            );
        }
        assert_eq!(background_path("gray.svg"), Some("board/gray.svg"));
        assert_eq!(background_path("wood.jpg"), Some("board/wood.jpg"));
        assert_eq!(background_path("Glass.png"), None);
        let notice = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/board/NOTICE-board-images"),
        )
        .unwrap();
        assert!(notice.contains("the lila authors and pirouetti"));
        assert!(notice.contains("AGPL-3.0-or-later"));
        assert!(
            notice.contains("https://github.com/lichess-org/lila/tree/master/public/images/board")
        );
        for file in BOARD_IMAGES {
            assert!(notice.contains(file), "notice missing {file}");
        }
        assert_eq!(files.len(), 27);
    }
}
