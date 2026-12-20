use crate::save::FileFingerprint;
use ec_domain::Tree;
use std::{
    cell::Cell,
    io::{self, Read},
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
};

pub struct Collection {
    source: String,
    games: Vec<Range<usize>>,
    path: Option<PathBuf>,
    fingerprint: Option<FileFingerprint>,
}

// Account for pgn-reader's read-ahead without seeking once per game.
struct Counted<'a> {
    input: &'a [u8],
    offset: &'a Cell<usize>,
}

impl Read for Counted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buf)?;
        self.offset.set(self.offset.get() + n);
        Ok(n)
    }
}

impl Collection {
    /// Opens a PGN file, resolving symlinks once so later saves always write
    /// next to the canonical path rather than re-following the original link.
    ///
    /// Valid UTF-8 (with an optional UTF-8 BOM) is decoded as UTF-8; legacy
    /// non-UTF-8 PGNs are decoded as Windows-1252/Latin-1 so `Müller`-style
    /// names remain readable. In-place saves preserve the raw file encoding.
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let canonical = std::fs::canonicalize(&path)
            .map_err(|e| format!("failed to resolve {}: {e}", path.display()))?;
        let bytes = std::fs::read(&canonical)
            .map_err(|e| format!("failed to read {}: {e}", canonical.display()))?;
        let fingerprint = crate::save::fingerprint_bytes(&canonical, &bytes)?;
        let source = ec_db::pgn_format::decode_pgn_text(&bytes);
        let mut collection = Self::index(source).map_err(|e| e.to_string())?;
        collection.path = Some(canonical);
        collection.fingerprint = Some(fingerprint);
        Ok(collection)
    }

    pub(crate) fn index(source: String) -> io::Result<Self> {
        let offset = Cell::new(0);
        let mut reader = pgn_reader::Reader::new(Counted {
            input: source.as_bytes(),
            offset: &offset,
        });
        let mut games = Vec::new();
        let mut start = 0;
        while reader.skip_game()? {
            let end = offset.get() - reader.buffer().len();
            if end <= start || !source.is_char_boundary(end) {
                return Err(io::Error::other("Invalid PGN boundary"));
            }
            games.push(start..end);
            start = end;
        }
        Ok(Self {
            source,
            games,
            path: None,
            fingerprint: None,
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn fingerprint(&self) -> Option<&FileFingerprint> {
        self.fingerprint.as_ref()
    }

    pub fn len(&self) -> usize {
        self.games.len()
    }
    fn game(&self, i: usize) -> &str {
        &self.source[self.games[i].clone()]
    }
    pub fn parse(&self, i: usize) -> Result<Tree, String> {
        if i >= self.len() {
            return Err("No games in file".into());
        }
        Tree::parse(self.game(i)).map_err(|e| e.to_string())
    }
    pub(crate) fn into_arc(self) -> Arc<Self> {
        Arc::new(self)
    }

    pub fn label(&self, i: usize) -> String {
        let mut white = "?";
        let mut black = "?";
        for line in self.game(i).lines().take(40).map(str::trim) {
            if let Some(name) = line.strip_prefix("[White \"") {
                white = name.trim_end_matches("\"]");
            }
            if let Some(name) = line.strip_prefix("[Black \"") {
                black = name.trim_end_matches("\"]");
            }
        }
        format!("{}. {white} – {black}", i + 1)
    }
}

#[test]
fn index_keeps_multiline_comments_and_buffer_offsets() {
    let game = "[White \"Éva\"]\n[Black \"Jan\"]\n\n1. e4 {a\n\nb} *\n\n";
    let collection = Collection::index(game.repeat(2000)).unwrap();
    assert_eq!(collection.len(), 2000);
    assert_eq!(collection.label(1999), "2000. Éva – Jan");
    assert_eq!(collection.parse(1523).unwrap().nodes().len(), 2);
}
