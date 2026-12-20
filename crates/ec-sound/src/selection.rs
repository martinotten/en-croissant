//! Sound selection rules and collection metadata.
//!
//! This mirrors `src/utils/sound.ts` and the collection list in
//! `src/components/settings/SoundSelect.tsx`.

use std::path::Path;

/// The move sound kinds shipped in each collection directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SoundKind {
    Move,
    Capture,
    Check,
}

impl SoundKind {
    /// File name inside a collection directory (for example `Move.mp3`).
    pub fn file_name(self) -> &'static str {
        match self {
            SoundKind::Move => "Move.mp3",
            SoundKind::Capture => "Capture.mp3",
            SoundKind::Check => "Check.mp3",
        }
    }

    /// Kind name without the file extension.
    pub fn as_str(self) -> &'static str {
        match self {
            SoundKind::Move => "Move",
            SoundKind::Capture => "Capture",
            SoundKind::Check => "Check",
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

/// Pure selection logic matching `playSound(capture, check)` in the shipping
/// app:
///
/// 1. `capture` selects `Capture`, otherwise `Move`.
/// 2. For any collection other than `standard`, `check` overrides that with
///    `Check` (even when the move was also a capture).
pub fn select_kind(collection: &str, capture: bool, check: bool) -> SoundKind {
    let mut kind = if capture {
        SoundKind::Capture
    } else {
        SoundKind::Move
    };
    if collection != "standard" && check {
        kind = SoundKind::Check;
    }
    kind
}

/// Resolves the sound that can actually be played from `sound_dir`.
///
/// If `Check` was selected but that collection has no `Check.mp3`, falls back
/// to `Capture` for a capture and `Move` otherwise, matching the task's
/// missing-file fallback. Returns `None` when no candidate file exists.
pub fn resolve_kind(
    sound_dir: &Path,
    collection: &str,
    capture: bool,
    check: bool,
) -> Option<SoundKind> {
    let requested = select_kind(collection, capture, check);
    if sound_file(sound_dir, collection, requested).is_file() {
        return Some(requested);
    }
    if requested == SoundKind::Check {
        let fallback = if capture {
            SoundKind::Capture
        } else {
            SoundKind::Move
        };
        if sound_file(sound_dir, collection, fallback).is_file() {
            return Some(fallback);
        }
    }
    None
}

pub(crate) fn sound_file(
    sound_dir: &Path,
    collection: &str,
    kind: SoundKind,
) -> std::path::PathBuf {
    sound_dir.join(collection).join(kind.file_name())
}
