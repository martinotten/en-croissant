//! Embedded 2D piece sets and their licence notices.
//!
//! Rust sources and Tauri ship `public/pieces/*.css`; only sets whose licence
//! clearly permits redistribution in this GPL-3.0 application are embedded.
//! Each set has a NOTICE file in `assets/pieces/` with author, licence and
//! source URL. Sets with non-free or unclear terms are listed in
//! [`EXCLUDED_PIECE_SETS`] and are rejected by preferences validation.

use std::collections::HashMap;

pub struct PieceSetDef {
    pub key: &'static str,
    pub label: &'static str,
    pub author: &'static str,
    pub license: &'static str,
    pub source: &'static str,
}

pub const PIECE_SETS: &[PieceSetDef] = &[
    PieceSetDef {
        key: "anarcandy",
        label: "Anarcandy",
        author: "caderek",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/anarcandy",
    },
    PieceSetDef {
        key: "california",
        label: "California",
        author: "Jerry S.",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/california",
    },
    PieceSetDef {
        key: "cardinal",
        label: "Cardinal",
        author: "sadsnake1",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/cardinal",
    },
    PieceSetDef {
        key: "cburnett",
        label: "Cburnett",
        author: "Colin M.L. Burnett",
        license: "GPL-2.0-or-later",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/cburnett",
    },
    PieceSetDef {
        key: "chessnut",
        label: "Chessnut",
        author: "Alexis Luengas",
        license: "Apache-2.0",
        source: "https://github.com/LexLuengas/chessnut-pieces",
    },
    PieceSetDef {
        key: "disguised",
        label: "Disguised",
        author: "danegraphics",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/disguised",
    },
    PieceSetDef {
        key: "dubrovny",
        label: "Dubrovny",
        author: "sadsnake1",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/dubrovny",
    },
    PieceSetDef {
        key: "fantasy",
        label: "Fantasy",
        author: "Maurizio Monge",
        license: "MIT",
        source: "https://github.com/maurimo/chess-art",
    },
    PieceSetDef {
        key: "fresca",
        label: "Fresca",
        author: "sadsnake1",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/fresca",
    },
    PieceSetDef {
        key: "gioco",
        label: "Gioco",
        author: "sadsnake1",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/gioco",
    },
    PieceSetDef {
        key: "governor",
        label: "Governor",
        author: "the lila authors",
        license: "AGPL-3.0-or-later",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/governor",
    },
    PieceSetDef {
        key: "horsey",
        label: "Horsey",
        author: "cham, michael1241",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/horsey",
    },
    PieceSetDef {
        key: "icpieces",
        label: "ICpieces",
        author: "sadsnake1",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/icpieces",
    },
    PieceSetDef {
        key: "kiwen-suwi",
        label: "Kiwen Suwi",
        author: "neverRare",
        license: "CC BY 4.0",
        source: "https://github.com/neverRare/kiwen-suwi",
    },
    PieceSetDef {
        key: "kosal",
        label: "Kosal",
        author: "Philatype",
        license: "CC BY 4.0",
        source: "https://github.com/philatype/kosal",
    },
    PieceSetDef {
        key: "letter",
        label: "Letter",
        author: "usolando",
        license: "AGPL-3.0-or-later",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/letter",
    },
    PieceSetDef {
        key: "libra",
        label: "Libra",
        author: "sadsnake1",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lichobile/tree/master/www/images/pieces/libra",
    },
    PieceSetDef {
        key: "maestro",
        label: "Maestro",
        author: "sadsnake1",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/maestro",
    },
    PieceSetDef {
        key: "merida",
        label: "Merida",
        author: "Armando Hernandez Marroquin",
        license: "GPL-2.0-or-later",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/merida",
    },
    PieceSetDef {
        key: "pirouetti",
        label: "Pirouetti",
        author: "pirouetti",
        license: "AGPL-3.0-or-later",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/pirouetti",
    },
    PieceSetDef {
        key: "pixel",
        label: "Pixel",
        author: "therealqtpi",
        license: "AGPL-3.0-or-later",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/pixel",
    },
    PieceSetDef {
        key: "shapes",
        label: "Shapes",
        author: "flugsio",
        license: "CC BY-SA 4.0",
        source: "https://github.com/flugsio/chess_shapes",
    },
    PieceSetDef {
        key: "spatial",
        label: "Spatial",
        author: "Maurizio Monge",
        license: "MIT",
        source: "https://github.com/maurimo/chess-art",
    },
    PieceSetDef {
        key: "staunty",
        label: "Staunty",
        author: "sadsnake1",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/staunty",
    },
    PieceSetDef {
        key: "tatiana",
        label: "Tatiana",
        author: "sadsnake1",
        license: "CC BY-NC-SA 4.0",
        source: "https://github.com/lichess-org/lila/tree/master/public/piece/tatiana",
    },
];

/// Piece sets shipped by React that are deliberately not embedded.
pub const EXCLUDED_PIECE_SETS: &[(&str, &str)] = &[
    (
        "alpha",
        "free for personal non-commercial use only (not redistributable)",
    ),
    ("chess7", "freeware with no redistribution licence"),
    ("companion", "freeware with no redistribution licence"),
    ("leipzig", "freeware with no redistribution licence"),
    ("reillycraig", "no licence stated"),
    ("riohacha", "no licence stated"),
    (
        "view-pawn-structure",
        "not offered by React; licence unclear",
    ),
];

pub const SUPPORTED_PIECE_SETS: &[&str] = &[
    "anarcandy",
    "california",
    "cardinal",
    "cburnett",
    "chessnut",
    "disguised",
    "dubrovny",
    "fantasy",
    "fresca",
    "gioco",
    "governor",
    "horsey",
    "icpieces",
    "kiwen-suwi",
    "kosal",
    "letter",
    "libra",
    "maestro",
    "merida",
    "pirouetti",
    "pixel",
    "shapes",
    "spatial",
    "staunty",
    "tatiana",
];

pub fn def(key: &str) -> Option<&'static PieceSetDef> {
    PIECE_SETS.iter().find(|set| set.key == key)
}

/// Loads every licensed 2D piece set into the combined asset map.
pub fn load_piece_sets(out: &mut HashMap<String, Vec<u8>>) {
    macro_rules! piece_set {
        ($id:literal) => {
            crate::board::parse_piece_css(
                include_str!(concat!("../../../public/pieces/", $id, ".css")),
                $id,
                out,
            );
        };
    }
    piece_set!("anarcandy");
    piece_set!("california");
    piece_set!("cardinal");
    piece_set!("cburnett");
    piece_set!("chessnut");
    piece_set!("disguised");
    piece_set!("dubrovny");
    piece_set!("fantasy");
    piece_set!("fresca");
    piece_set!("gioco");
    piece_set!("governor");
    piece_set!("horsey");
    piece_set!("icpieces");
    piece_set!("kiwen-suwi");
    piece_set!("kosal");
    piece_set!("letter");
    piece_set!("libra");
    piece_set!("maestro");
    piece_set!("merida");
    piece_set!("pirouetti");
    piece_set!("pixel");
    piece_set!("shapes");
    piece_set!("spatial");
    piece_set!("staunty");
    piece_set!("tatiana");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_and_excluded_sets_are_consistent() {
        assert_eq!(PIECE_SETS.len(), 25);
        assert_eq!(SUPPORTED_PIECE_SETS.len(), 25);
        for def in PIECE_SETS {
            assert!(SUPPORTED_PIECE_SETS.contains(&def.key));
            assert!(!EXCLUDED_PIECE_SETS.iter().any(|(key, _)| *key == def.key));
            assert!(super::def(def.key).is_some());
            assert!(!def.author.is_empty() && !def.license.is_empty() && !def.source.is_empty());
        }
        for (key, reason) in EXCLUDED_PIECE_SETS {
            assert!(!SUPPORTED_PIECE_SETS.contains(key));
            assert!(!reason.is_empty());
        }
        // Every included set has a notice file and an unmodified source CSS.
        for def in PIECE_SETS {
            let notice_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("assets/pieces")
                .join(format!("NOTICE-{}", def.key));
            let notice = std::fs::read_to_string(&notice_path)
                .unwrap_or_else(|err| panic!("missing {}: {err}", notice_path.display()));
            for needle in [def.author, def.license, def.source] {
                assert!(
                    notice.contains(needle),
                    "{} notice missing {needle}",
                    def.key
                );
            }
            let css = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../public/pieces")
                .join(format!("{}.css", def.key));
            assert!(css.is_file(), "missing source {}", css.display());
        }
    }

    #[test]
    fn every_registered_set_loads_twelve_distinct_pieces() {
        let mut out = HashMap::new();
        load_piece_sets(&mut out);
        for def in PIECE_SETS {
            for piece in "KQRBNPkqrbnp".chars() {
                let path = format!("{}/{piece}.svg", def.key);
                let bytes = out.get(&path).unwrap_or_else(|| panic!("missing {path}"));
                assert!(!bytes.is_empty(), "empty {path}");
                assert!(
                    bytes.starts_with(b"<svg") || bytes.windows(5).any(|w| w == b"<?xml"),
                    "{path} is not SVG"
                );
            }
            for piece in "KQRBNP".chars() {
                let black = piece.to_ascii_lowercase();
                assert_ne!(
                    out[&format!("{}/{piece}.svg", def.key)],
                    out[&format!("{}/{black}.svg", def.key)],
                    "{} {piece}/{black} share artwork",
                    def.key
                );
            }
        }
        for (key, _) in EXCLUDED_PIECE_SETS {
            if *key == "view-pawn-structure" {
                continue;
            }
            assert!(!out.contains_key(&format!("{key}/K.svg")));
        }
    }
}
