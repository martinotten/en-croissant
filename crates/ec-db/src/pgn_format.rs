//! Formatting-preserving in-place replacement of one game in a PGN file.
//!
//! The readers in En Croissant accept UTF-8 PGNs directly and GPUI decodes
//! legacy files as Windows-1252/Latin-1 so PGNs containing names such as
//! `Müller` can be opened. In-place saves therefore preserve the on-disk byte
//! layout of the file:
//!
//! - The replaced game is encoded in the file's encoding. UTF-8 files stay
//!   UTF-8; legacy files stay Windows-1252/Latin-1 when every character of the
//!   new game is representable. Otherwise the save is refused with
//!   [`PgnFormatError::UnrepresentableCharacter`] so callers can offer Save As
//!   (which writes UTF-8) instead of creating a mixed-encoding file.
//! - Every byte outside the target game's range is copied verbatim, including
//!   other games, mixed line endings, separators and a leading UTF-8 BOM.
//! - The replacement game uses the file's dominant line ending (LF, CRLF, or
//!   CR). Leading/trailing whitespace around the target game is preserved and
//!   the replacement PGN does not add an extra trailing blank line.

use std::{
    cell::Cell,
    fmt,
    io::{self, Read},
    ops::Range,
};

pub const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Text encoding detected for a PGN file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    /// Windows-1252, which extends ISO-8859-1/Latin-1 for the 0x80..=0x9F
    /// range. All Latin-1 accented characters (for example `ü` = 0xFC) share
    /// the same byte values in both encodings.
    Windows1252,
}

/// Line ending used to serialize the replaced game.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineEnding {
    Lf,
    CrLf,
    Cr,
}

impl LineEnding {
    fn as_str(self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::CrLf => "\r\n",
            Self::Cr => "\r",
        }
    }
}

/// Failure modes of an in-place game replacement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PgnFormatError {
    NoGames,
    GameOutOfRange { index: usize, count: usize },
    UnrepresentableCharacter { character: char },
    InvalidPgn(String),
}

impl fmt::Display for PgnFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoGames => write!(f, "no games found in file"),
            Self::GameOutOfRange { index, count } => write!(
                f,
                "game {} does not exist in the file ({} games)",
                index + 1,
                count
            ),
            Self::UnrepresentableCharacter { character } => write!(
                f,
                "character '{character}' cannot be represented in the file's Windows-1252/Latin-1 encoding; use Save As to save a copy in UTF-8"
            ),
            Self::InvalidPgn(error) => write!(f, "invalid PGN: {error}"),
        }
    }
}

impl std::error::Error for PgnFormatError {}

/// Decodes PGN file bytes into text for parsing.
///
/// Valid UTF-8 (with an optional UTF-8 BOM, which is stripped) is decoded as
/// UTF-8. Legacy non-UTF-8 PGNs are decoded as Windows-1252/Latin-1, matching
/// the single-byte encoding preserved by [`replace_game_in_bytes`].
pub fn decode_pgn_text(bytes: &[u8]) -> String {
    let body = bytes.strip_prefix(&UTF8_BOM).unwrap_or(bytes);
    match std::str::from_utf8(body) {
        Ok(text) => text.to_string(),
        Err(_) => decode_windows_1252(body),
    }
}

fn decode_windows_1252(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&byte| decode_windows_1252_byte(byte))
        .collect()
}

fn decode_windows_1252_byte(byte: u8) -> char {
    match byte {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        _ => char::from(byte),
    }
}

fn encode_windows_1252_char(character: char) -> Option<u8> {
    let byte = match character {
        '\u{20AC}' => 0x80,
        '\u{201A}' => 0x82,
        '\u{0192}' => 0x83,
        '\u{201E}' => 0x84,
        '\u{2026}' => 0x85,
        '\u{2020}' => 0x86,
        '\u{2021}' => 0x87,
        '\u{02C6}' => 0x88,
        '\u{2030}' => 0x89,
        '\u{0160}' => 0x8A,
        '\u{2039}' => 0x8B,
        '\u{0152}' => 0x8C,
        '\u{017D}' => 0x8E,
        '\u{2018}' => 0x91,
        '\u{2019}' => 0x92,
        '\u{201C}' => 0x93,
        '\u{201D}' => 0x94,
        '\u{2022}' => 0x95,
        '\u{2013}' => 0x96,
        '\u{2014}' => 0x97,
        '\u{02DC}' => 0x98,
        '\u{2122}' => 0x99,
        '\u{0161}' => 0x9A,
        '\u{203A}' => 0x9B,
        '\u{0153}' => 0x9C,
        '\u{017E}' => 0x9E,
        '\u{0178}' => 0x9F,
        _ => {
            let code = u32::from(character);
            if (code <= 0xFF && !(0x80..=0x9F).contains(&code))
                || matches!(code, 0x81 | 0x8D | 0x8F | 0x90 | 0x9D)
            {
                code as u8
            } else {
                return None;
            }
        }
    };
    Some(byte)
}

fn encode_text(text: &str, encoding: TextEncoding) -> Result<Vec<u8>, PgnFormatError> {
    match encoding {
        TextEncoding::Utf8 => Ok(text.as_bytes().to_vec()),
        TextEncoding::Windows1252 => {
            let mut out = Vec::with_capacity(text.len());
            for character in text.chars() {
                let Some(byte) = encode_windows_1252_char(character) else {
                    return Err(PgnFormatError::UnrepresentableCharacter { character });
                };
                out.push(byte);
            }
            Ok(out)
        }
    }
}

fn detect_encoding(bytes: &[u8]) -> TextEncoding {
    if std::str::from_utf8(bytes).is_ok() {
        TextEncoding::Utf8
    } else {
        TextEncoding::Windows1252
    }
}

fn dominant_line_ending(bytes: &[u8]) -> LineEnding {
    let mut crlf = 0usize;
    let mut lf = 0usize;
    let mut cr = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'\r' => {
                if bytes.get(index + 1) == Some(&b'\n') {
                    crlf += 1;
                    index += 1;
                } else {
                    cr += 1;
                }
            }
            b'\n' => lf += 1,
            _ => {}
        }
        index += 1;
    }
    if crlf == 0 && lf == 0 && cr == 0 {
        LineEnding::Lf
    } else if crlf > lf && crlf >= cr {
        LineEnding::CrLf
    } else if lf >= cr {
        LineEnding::Lf
    } else {
        LineEnding::Cr
    }
}

fn convert_line_endings(text: &str, ending: LineEnding) -> String {
    let target = ending.as_str();
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str(target);
            }
            '\n' => out.push_str(target),
            _ => out.push(character),
        }
    }
    out
}

// Account for pgn-reader's read-ahead without seeking once per game.
struct Counted<'a> {
    input: &'a [u8],
    offset: &'a Cell<usize>,
}

impl Read for Counted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.input.read(buf)?;
        self.offset.set(self.offset.get() + count);
        Ok(count)
    }
}

fn game_ranges(bytes: &[u8]) -> Result<Vec<Range<usize>>, String> {
    // pgn-reader only breaks movetext lines at `\n`/`\r\n`; normalize pure
    // CR-only files for indexing (same byte length, so ranges still index the
    // original bytes) while leaving the output bytes untouched.
    let normalized_cr;
    let input = if !bytes.contains(&b'\n') && bytes.contains(&b'\r') {
        normalized_cr = bytes
            .iter()
            .map(|&byte| if byte == b'\r' { b'\n' } else { byte })
            .collect::<Vec<_>>();
        normalized_cr.as_slice()
    } else {
        bytes
    };
    let offset = Cell::new(0);
    let mut reader = pgn_reader::Reader::new(Counted {
        input,
        offset: &offset,
    });
    let mut games = Vec::new();
    let mut start = if bytes.starts_with(&UTF8_BOM) { 3 } else { 0 };
    while reader
        .skip_game()
        .map_err(|error| format!("could not index PGN: {error}"))?
    {
        let end = offset.get() - reader.buffer().len();
        if end <= start || end > bytes.len() {
            return Err("Invalid PGN boundary".to_string());
        }
        games.push(start..end);
        start = end;
    }
    Ok(games)
}

/// Replaces the game at `game_index` in `bytes` with `pgn`, preserving the
/// file's encoding, BOM, untouched bytes and surrounding whitespace.
///
/// The replacement PGN's line endings are converted to the file's dominant
/// line ending and trailing line breaks are dropped so the original separator
/// bytes (including the trailing newline/blank line of the file) remain the
/// single source of formatting between games.
pub fn replace_game_in_bytes(
    bytes: &[u8],
    game_index: usize,
    pgn: &str,
) -> Result<Vec<u8>, PgnFormatError> {
    replace_game_with_original(bytes, game_index, pgn).map(|(updated, _)| updated)
}

/// Like [`replace_game_in_bytes`], but also returns the decoded text of the
/// game being replaced so callers can check what the replacement would lose.
pub fn replace_game_with_original(
    bytes: &[u8],
    game_index: usize,
    pgn: &str,
) -> Result<(Vec<u8>, String), PgnFormatError> {
    let has_bom = bytes.starts_with(&UTF8_BOM);
    let encoding = detect_encoding(bytes);
    let ending = dominant_line_ending(bytes);
    let body = if has_bom { &bytes[3..] } else { bytes };

    if body.iter().all(|byte| byte.is_ascii_whitespace()) {
        // Empty/new/whitespace-only file: write the new game using the
        // detected encoding (UTF-8 for an empty file) and keep its own
        // trailing newlines as supplied by the caller.
        let mut out = Vec::new();
        if has_bom {
            out.extend_from_slice(&UTF8_BOM);
        }
        out.extend_from_slice(&encode_text(pgn, encoding)?);
        return Ok((out, String::new()));
    }

    let ranges = game_ranges(bytes).map_err(PgnFormatError::InvalidPgn)?;
    if ranges.is_empty() {
        return Err(PgnFormatError::NoGames);
    }
    if game_index >= ranges.len() {
        return Err(PgnFormatError::GameOutOfRange {
            index: game_index,
            count: ranges.len(),
        });
    }

    let range = &ranges[game_index];
    let mut start = range.start;
    let mut end = range.end;
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }

    let trimmed = pgn.trim_matches(['\r', '\n']);
    let normalized = convert_line_endings(trimmed, ending);
    let encoded = encode_text(&normalized, encoding)?;

    let mut out = Vec::with_capacity(bytes.len() + encoded.len());
    out.extend_from_slice(&bytes[..start]);
    out.extend_from_slice(&encoded);
    out.extend_from_slice(&bytes[end..]);
    // Decode with the whole file's encoding: one game alone may be plain ASCII
    // or valid UTF-8 by accident.
    let original = match encoding {
        TextEncoding::Utf8 => String::from_utf8_lossy(&bytes[start..end]).into_owned(),
        TextEncoding::Windows1252 => decode_windows_1252(&bytes[start..end]),
    };
    Ok((out, original))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crlf_games() -> [&'static str; 3] {
        [
            "[Event \"One\"]\r\n[White \"A\"]\r\n[Result \"*\"]\r\n\r\n1. e4 e5 *\r\n\r\n",
            "[Event \"Two\"]\r\n[White \"B\"]\r\n[Result \"*\"]\r\n\r\n1. d4 d5 *\r\n\r\n",
            "[Event \"Three\"]\r\n[White \"C\"]\r\n[Result \"*\"]\r\n\r\n1. c4 c5 *\r\n",
        ]
    }

    #[test]
    fn crlf_round_trip_changes_only_target_bytes_and_line_endings() {
        let [first, second, third] = crlf_games();
        let original = format!("{first}{second}{third}").into_bytes();
        let replacement = "[Event \"New\"]\n[White \"X\"]\n\n1. Nf3 Nf6 *";
        for index in 0..3 {
            let updated = replace_game_in_bytes(&original, index, replacement).unwrap();
            assert!(std::str::from_utf8(&updated).is_ok());
            let updated = String::from_utf8(updated).unwrap();
            assert_eq!(
                updated
                    .matches("[Event \"New\"]\r\n[White \"X\"]\r\n\r\n1. Nf3 Nf6 *")
                    .count(),
                1
            );
            assert!(!updated.replace("\r\n", "").contains('\n'), "lone LF");
            assert!(!updated.replace("\r\n", "").contains('\r'), "lone CR");
            match index {
                0 => {
                    assert!(updated.ends_with(&format!("{second}{third}")));
                    assert!(updated.ends_with("1. c4 c5 *\r\n"));
                }
                1 => {
                    assert!(updated.starts_with(first));
                    assert!(updated.ends_with(third));
                }
                2 => {
                    assert!(updated.starts_with(&format!("{first}{second}")));
                    assert!(updated.ends_with("1. Nf3 Nf6 *\r\n"));
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn mixed_line_endings_use_dominant_ending_and_keep_other_games_exact() {
        let first = "[Event \"One\"]\r\n[White \"A\"]\r\n\r\n1. e4 e5 *\r\n\r\n";
        let second = "[Event \"Two\"]\n[White \"B\"]\n\n1. d4 d5 *\n\n";
        let third = "[Event \"Three\"]\r\n[White \"C\"]\r\n\r\n1. c4 c5 *\r\n\r\n";
        let fourth = "[Event \"Four\"]\n[White \"D\"]\n\n1. b4 b5 *\n";
        // CRLF dominates (more line breaks than LF across the file).
        let original = format!("{first}{second}{third}{fourth}");
        let updated = replace_game_in_bytes(
            original.as_bytes(),
            1,
            "[Event \"Edited\"]\n[White \"E\"]\n\n1. Nf3 Nf6 *\n",
        )
        .unwrap();
        let updated = String::from_utf8(updated).unwrap();
        assert!(updated.starts_with(first));
        assert!(updated.ends_with(&format!("{third}{fourth}")));
        let middle = &updated[first.len()..updated.len() - third.len() - fourth.len()];
        // The replaced game's own lines use the dominant CRLF; the original
        // target separator bytes (LF/LF here) stay byte-identical.
        assert_eq!(
            middle,
            "[Event \"Edited\"]\r\n[White \"E\"]\r\n\r\n1. Nf3 Nf6 *\n\n"
        );
        assert_eq!(dominant_line_ending(original.as_bytes()), LineEnding::CrLf);
    }

    #[test]
    fn latin1_other_game_survives_and_target_is_reencoded_in_latin1() {
        let first =
            b"[Event \"M\xfcller\"]\r\n[White \"M\xfcller\"]\r\n\r\n1. e4 *\r\n\r\n".to_vec();
        let second = b"[Event \"Two\"]\r\n[White \"B\"]\r\n\r\n1. d4 d5 *\r\n";
        let mut original = first.clone();
        original.extend_from_slice(second);
        assert!(std::str::from_utf8(&original).is_err());

        let updated = replace_game_in_bytes(
            &original,
            1,
            "[Event \"Zwei\"]\r\n[White \"Müller\"]\r\n\r\n1. Nf3 Nf6 *",
        )
        .unwrap();
        assert!(updated.starts_with(&first), "Latin-1 game changed");
        assert_eq!(
            &updated[first.len()..],
            b"[Event \"Zwei\"]\r\n[White \"M\xfcller\"]\r\n\r\n1. Nf3 Nf6 *\r\n".as_slice()
        );
        assert!(std::str::from_utf8(&updated[first.len()..]).is_err());
        assert_eq!(
            decode_pgn_text(&updated),
            "[Event \"Müller\"]\r\n[White \"Müller\"]\r\n\r\n1. e4 *\r\n\r\n[Event \"Zwei\"]\r\n[White \"Müller\"]\r\n\r\n1. Nf3 Nf6 *\r\n"
        );
    }

    #[test]
    fn unrepresentable_character_is_refused_without_touching_file() {
        let mut original =
            b"[Event \"M\xfcller\"]\r\n[White \"A\"]\r\n\r\n1. e4 *\r\n\r\n".to_vec();
        original.extend_from_slice(b"[Event \"Two\"]\r\n[White \"B\"]\r\n\r\n1. d4 *\r\n");
        let error =
            replace_game_in_bytes(&original, 1, "[Event \"Ж\"]\r\n\r\n1. Nf3 *").unwrap_err();
        assert_eq!(
            error,
            PgnFormatError::UnrepresentableCharacter { character: 'Ж' }
        );
        let message = error.to_string();
        assert!(message.contains('Ж'));
        assert!(message.contains("Save As"));
        assert!(message.contains("UTF-8"));
    }

    #[test]
    fn utf8_bom_is_preserved_for_first_and_later_games() {
        let mut original = UTF8_BOM.to_vec();
        original.extend_from_slice(
            b"[Event \"One\"]\n[White \"A\"]\n\n1. e4 e5 *\n\n[Event \"Two\"]\n[White \"B\"]\n\n1. d4 d5 *\n",
        );
        for index in 0..2 {
            let updated =
                replace_game_in_bytes(&original, index, "[Event \"New\"]\n\n1. Nf3 Nf6 *").unwrap();
            assert!(updated.starts_with(&UTF8_BOM), "BOM lost for game {index}");
            assert_eq!(
                updated.iter().filter(|&&byte| byte == 0xEF).count(),
                1,
                "BOM duplicated"
            );
            let decoded = decode_pgn_text(&updated);
            assert!(!decoded.starts_with('\u{FEFF}'));
            if index == 0 {
                assert!(decoded.starts_with("[Event \"New\"]"));
            } else {
                assert!(decoded.starts_with("[Event \"One\"]"));
                assert!(decoded.contains("[Event \"New\"]"));
            }
        }
    }

    #[test]
    fn first_middle_last_replacement_preserves_leading_and_trailing_whitespace() {
        let first = "[Event \"One\"]\r\n[White \"A\"]\r\n\r\n1. e4 e5 *\r\n\r\n";
        let second = "[Event \"Two\"]\r\n[White \"B\"]\r\n\r\n1. d4 d5 *\r\n\r\n";
        let third = "[Event \"Three\"]\r\n[White \"C\"]\r\n\r\n1. c4 c5 *\r\n\r\n";
        let original = format!("\r\n{first}{second}{third}");
        let replacement = "[Event \"Edited\"]\n[White \"E\"]\n\n1. Nf3 Nf6 *";

        let updated = replace_game_in_bytes(original.as_bytes(), 0, replacement).unwrap();
        let updated = String::from_utf8(updated).unwrap();
        assert!(updated.starts_with("\r\n[Event \"Edited\"]"));
        assert!(updated.ends_with(&format!("{second}{third}")));

        let updated = replace_game_in_bytes(original.as_bytes(), 1, replacement).unwrap();
        let updated = String::from_utf8(updated).unwrap();
        assert!(updated.starts_with(&format!("\r\n{first}")));
        assert!(updated.ends_with(third));

        let updated = replace_game_in_bytes(original.as_bytes(), 2, replacement).unwrap();
        let updated = String::from_utf8(updated).unwrap();
        assert!(updated.starts_with(&format!("\r\n{first}{second}")));
        assert!(updated.ends_with("1. Nf3 Nf6 *\r\n\r\n"));
    }

    #[test]
    fn empty_file_and_invalid_index_errors() {
        let updated = replace_game_in_bytes(b"", 0, "[Event \"New\"]\n\n1. e4 *").unwrap();
        assert_eq!(updated, b"[Event \"New\"]\n\n1. e4 *");

        let original = b"[Event \"One\"]\n\n1. e4 *\n";
        let error = replace_game_in_bytes(original, 1, "1. d4 *").unwrap_err();
        assert_eq!(error, PgnFormatError::GameOutOfRange { index: 1, count: 1 });
        assert!(error.to_string().contains("game 2 does not exist"));
    }

    #[test]
    fn windows1252_special_characters_round_trip() {
        let text = "€ ‚ ƒ „ … † ‡ ˆ ‰ Š ‹ Œ Ž ‘ ’ “ ” • – — ˜ ™ š › œ ž Ÿ Müller";
        let encoded = encode_text(text, TextEncoding::Windows1252).unwrap();
        assert_eq!(decode_windows_1252(&encoded), text);
        assert_eq!(
            encode_text("♞", TextEncoding::Windows1252).unwrap_err(),
            PgnFormatError::UnrepresentableCharacter { character: '♞' }
        );
    }

    #[test]
    fn detects_encoding_and_handles_cr_only() {
        assert_eq!(detect_encoding(b"1. e4 *\n"), TextEncoding::Utf8);
        assert_eq!(
            detect_encoding(b"[White \"M\xfcller\"]\n"),
            TextEncoding::Windows1252
        );
        assert_eq!(dominant_line_ending(b"a\rb\rc\r"), LineEnding::Cr);
        let updated = replace_game_in_bytes(
            b"[Event \"One\"]\r\n\r\n1. e4 *",
            0,
            "[Event \"New\"]\n\n1. Nf3 *",
        )
        .unwrap();
        assert_eq!(updated, b"[Event \"New\"]\r\n\r\n1. Nf3 *");

        let first = "[Event \"One\"]\r\r1. e4 e5 *\r\r";
        let second = "[Event \"Two\"]\r\r1. d4 d5 *\r";
        let original = format!("{first}{second}");
        let updated =
            replace_game_in_bytes(original.as_bytes(), 1, "[Event \"Edited\"]\n\n1. Nf3 Nf6 *")
                .unwrap();
        let updated = String::from_utf8(updated).unwrap();
        assert!(updated.starts_with(first));
        assert!(updated.ends_with("[Event \"Edited\"]\r\r1. Nf3 Nf6 *\r"));
        assert!(!updated.replace('\r', "").contains('\n'));
    }
}
