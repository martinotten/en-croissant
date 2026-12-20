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
                out.insert(
                    concat!("board/", $file).to_string(),
                    include_bytes!(concat!("../../../public/board/", $file)).to_vec(),
                );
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

/// Background image asset for the selected preference (3D images fall back
/// to the configured palette until a licensed 3D texture pack is bundled).
pub fn background_path(board_image: &str) -> Option<&'static str> {
    asset_path(board_image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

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
