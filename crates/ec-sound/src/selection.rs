//! Sound selection rules and collection metadata.
//!
//! This mirrors `src/utils/sound.ts` and the collection list in
//! `src/components/settings/SoundSelect.tsx`.

use std::path::Path;

/// The move sound kinds a collection directory can contain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SoundKind {
    Move,
    Capture,
    Check,
    Castles,
    Checkmate,
}

/// What a move sounds like, read from its SAN.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MoveCue {
    pub capture: bool,
    /// Check or checkmate.
    pub check: bool,
    pub castles: bool,
    pub checkmate: bool,
}

impl MoveCue {
    pub fn from_san(san: &str) -> Self {
        let checkmate = san.contains('#');
        Self {
            capture: san.contains('x'),
            check: checkmate || san.contains('+'),
            castles: san.starts_with("O-O"),
            checkmate,
        }
    }

    /// Sounds to try, best match first. Most collections have no `Castles`
    /// or `Checkmate` file, and `standard` has no `Check` file either.
    fn candidates(self) -> Vec<SoundKind> {
        let mut kinds = Vec::with_capacity(3);
        if self.checkmate {
            kinds.push(SoundKind::Checkmate);
        } else if self.castles {
            kinds.push(SoundKind::Castles);
        }
        if self.check {
            kinds.push(SoundKind::Check);
        }
        kinds.push(if self.capture {
            SoundKind::Capture
        } else {
            SoundKind::Move
        });
        kinds
    }
}

impl SoundKind {
    /// File name inside a collection directory (for example `Move.mp3`).
    pub fn file_name(self) -> &'static str {
        match self {
            SoundKind::Move => "Move.mp3",
            SoundKind::Capture => "Capture.mp3",
            SoundKind::Check => "Check.mp3",
            SoundKind::Castles => "Castles.mp3",
            SoundKind::Checkmate => "Checkmate.mp3",
        }
    }

    /// Kind name without the file extension.
    pub fn as_str(self) -> &'static str {
        match self {
            SoundKind::Move => "Move",
            SoundKind::Capture => "Capture",
            SoundKind::Check => "Check",
            SoundKind::Castles => "Castles",
            SoundKind::Checkmate => "Checkmate",
        }
    }
}

/// A selectable sound collection for a settings dropdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoundCollection {
    /// Directory name under `sound/` and the persisted `sound-collection` value.
    pub id: &'static str,
    /// Display label used by the React settings page.
    pub label: &'static str,
}

/// Collections in the exact order and with the exact labels of
/// `SoundSelect.tsx`.
pub const COLLECTIONS: &[SoundCollection] = &[
    SoundCollection {
        id: "futuristic",
        label: "Futuristic",
    },
    SoundCollection {
        id: "lisp",
        label: "Lisp",
    },
    SoundCollection {
        id: "nes",
        label: "NES",
    },
    SoundCollection {
        id: "piano",
        label: "Piano",
    },
    SoundCollection {
        id: "robot",
        label: "Robot",
    },
    SoundCollection {
        id: "sfx",
        label: "SFX",
    },
    SoundCollection {
        id: "standard",
        label: "Standard",
    },
    SoundCollection {
        id: "woodland",
        label: "WoodLand",
    },
];

/// Lists the sound collections available for a settings dropdown.
pub fn collections() -> &'static [SoundCollection] {
    COLLECTIONS
}

/// Resolves the sound that can actually be played from `sound_dir`: the best
/// matching kind whose file exists in the collection, or `None`.
pub fn resolve_kind(sound_dir: &Path, collection: &str, cue: MoveCue) -> Option<SoundKind> {
    cue.candidates()
        .into_iter()
        .find(|kind| sound_file(sound_dir, collection, *kind).is_file())
}

pub(crate) fn sound_file(
    sound_dir: &Path,
    collection: &str,
    kind: SoundKind,
) -> std::path::PathBuf {
    sound_dir.join(collection).join(kind.file_name())
}
