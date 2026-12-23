//! Checks on raw PGN text that the move tree cannot answer.
//!
//! In-place saves rewrite a game from its parsed tree. Anything the reader
//! skips would silently vanish from the user's file, so savers ask
//! [`unsupported_content`] about the original text first.

use shakmaty::san::SanPlus;

/// Longest excerpt reported for one unsupported fragment.
const MAX_FRAGMENT_CHARS: usize = 40;

/// A piece of movetext as far as these checks need to tell them apart.
enum Piece<'a> {
    /// Tag pairs, whitespace, brace comments and parentheses.
    Copied(&'a str),
    /// `; text` up to the end of the line, without the semicolon.
    LineComment(&'a str),
    /// A `%` escape line.
    Escape(&'a str),
    /// Everything else: moves, move numbers, results, NAGs or unknown text.
    Token(&'a str),
}

struct Pieces<'a> {
    rest: &'a str,
    /// Nothing but blanks since the last line break; tags may be indented.
    line_blank: bool,
    line_start: bool,
}

impl<'a> Pieces<'a> {
    fn new(pgn: &'a str) -> Self {
        Self {
            rest: pgn,
            line_blank: true,
            line_start: true,
        }
    }

    fn take(&mut self, len: usize) -> &'a str {
        let (piece, rest) = self.rest.split_at(len);
        self.rest = rest;
        piece
    }
}

fn is_line_break(ch: char) -> bool {
    matches!(ch, '\n' | '\r')
}

fn ends_token(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '{' | '(' | ')' | ';')
}

impl<'a> Iterator for Pieces<'a> {
    type Item = Piece<'a>;

    fn next(&mut self) -> Option<Piece<'a>> {
        let first = self.rest.chars().next()?;
        let line_start = std::mem::replace(&mut self.line_start, is_line_break(first));
        let line_blank = self.line_blank;
        self.line_blank = is_line_break(first) || (line_blank && first.is_whitespace());
        let line_end = self.rest.find(is_line_break).unwrap_or(self.rest.len());
        Some(match first {
            '[' if line_blank => Piece::Copied(self.take(line_end)),
            '%' if line_start => Piece::Escape(self.take(line_end)),
            ';' => {
                self.take(1);
                Piece::LineComment(self.take(line_end - 1))
            }
            '{' => {
                let end = self.rest.find('}').map_or(self.rest.len(), |end| end + 1);
                Piece::Copied(self.take(end))
            }
            ch if ends_token(ch) => Piece::Copied(self.take(ch.len_utf8())),
            _ => {
                let end = self.rest.find(ends_token).unwrap_or(self.rest.len());
                Piece::Token(self.take(end))
            }
        })
    }
}

/// Rewrites `; line comments` as `{brace comments}`, which pgn-reader keeps.
/// A comment containing `}` cannot be written that way and stays as it is;
/// [`unsupported_content`] reports it.
pub(crate) fn brace_line_comments(pgn: &str) -> String {
    let mut out = String::with_capacity(pgn.len() + 1);
    for piece in Pieces::new(pgn) {
        match piece {
            Piece::LineComment(text) if text.contains('}') => {
                out.push(';');
                out.push_str(text);
            }
            Piece::LineComment(text) => {
                out.push('{');
                out.push_str(text);
                out.push('}');
            }
            Piece::Copied(text) | Piece::Escape(text) | Piece::Token(text) => out.push_str(text),
        }
    }
    out
}

/// Fragments of one game's PGN text that parsing drops and a save would
/// therefore delete, in source order. Empty when the game is fully supported.
pub fn unsupported_content(pgn: &str) -> Vec<String> {
    let pgn = pgn.strip_prefix('\u{feff}').unwrap_or(pgn);
    Pieces::new(pgn)
        .filter_map(|piece| match piece {
            Piece::Copied(_) => None,
            Piece::Escape(text) => Some(excerpt(text)),
            Piece::LineComment(text) => text.contains('}').then(|| excerpt(text)),
            Piece::Token(text) => (!is_supported_token(text)).then(|| excerpt(text)),
        })
        .collect()
}

fn excerpt(text: &str) -> String {
    let text = text.trim();
    match text.char_indices().nth(MAX_FRAGMENT_CHARS) {
        Some((end, _)) => format!("{}…", text.get(..end).unwrap_or(text)),
        None => text.to_string(),
    }
}

/// Whether the reader keeps every part of a whitespace-delimited token such as
/// `12.Nf3!?$14`, `...`, `1-0` or `$3`.
fn is_supported_token(token: &str) -> bool {
    let (token, nags) = match token.split_once('$') {
        Some((token, nags)) => (token, Some(nags)),
        None => (token, None),
    };
    let nags_fit = nags.is_none_or(|nags| nags.split('$').all(|nag| nag.parse::<u8>().is_ok()));
    nags_fit && is_supported_move_token(token)
}

fn is_supported_move_token(token: &str) -> bool {
    if matches!(
        token,
        "1-0" | "0-1" | "1/2-1/2" | "½-½" | "*" | "e.p." | "ep"
    ) {
        return true;
    }
    let san = token.trim_end_matches(['!', '?']);
    // Castling may be written with zeros, so try it before the move number.
    is_move(san) || {
        let rest = san.trim_start_matches(|ch: char| ch.is_ascii_digit());
        let rest = rest.trim_start_matches(['.', '…']);
        rest.is_empty() || is_move(rest)
    }
}

fn is_move(san: &str) -> bool {
    san.replace('0', "O").parse::<SanPlus>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Tree;

    #[test]
    fn supported_games_report_nothing() {
        for pgn in [
            "",
            "1. e4 e5 *",
            "  [White \"B\"]  \n\t[Black \"C; D\"]\n\n  1.   d4\t{odd   whitespace} d5 *",
            "\u{feff}[Event \"a; b % c\"]\n\n1.e4! e5?! 2.Nf3$14$36 Nc6 $5 3. O-O-O 0-0 1/2-1/2",
            "[White \"A\"]\r\n\r\n1. e4 {a ; b\r\n% kept} (1. d4 d5) 1... e5 ; line comment\r\n0-1",
            "1. e8=Q+ dxe1=N# 2. R1xa3 Nbd7 3. -- *",
        ] {
            assert_eq!(unsupported_content(pgn), Vec::<String>::new(), "{pgn}");
        }
    }

    #[test]
    fn dropped_fragments_are_reported_in_order() {
        assert_eq!(
            unsupported_content("junk\n1. e4 ; odd } text\n% escape line\ne5 $300 foo 2. Nf3+- *"),
            [
                "junk",
                "odd } text",
                "% escape line",
                "$300",
                "foo",
                "Nf3+-"
            ]
        );
        let long = format!("1. e4\n%{}\n*", "ä".repeat(60));
        assert_eq!(
            unsupported_content(&long),
            [format!("%{}…", "ä".repeat(39))]
        );
    }

    #[test]
    fn percent_is_only_an_escape_at_line_start() {
        assert_eq!(unsupported_content("1. e4 %x *"), ["%x"]);
        assert_eq!(unsupported_content("%x\n1. e4 *"), ["%x"]);
    }

    #[test]
    fn brackets_are_only_tags_at_line_start() {
        assert_eq!(unsupported_content("1. e4 [junk e5\n*"), ["[junk"]);
        assert_eq!(unsupported_content("1. e4 *\n \t[Event \"x y\"]"), [""; 0]);
    }

    #[test]
    fn line_comments_with_a_closing_brace_are_left_alone() {
        let pgn = "1. e4 ; odd } text\ne5 *";
        assert_eq!(brace_line_comments(pgn), pgn);
    }

    #[test]
    fn a_stray_closing_parenthesis_does_not_end_the_main_line() {
        let tree = Tree::parse("1. e4 ) e5 2. Nf3 *").unwrap();
        assert_eq!(tree.to_pgn(), "1. e4 e5 2. Nf3 *");
    }

    #[test]
    fn line_comments_survive_a_round_trip() {
        let tree = Tree::parse("1. e4 ; best move\ne5 (1... c5 ;Sicilian\n) 2. Nf3 *").unwrap();
        assert_eq!(
            tree.to_pgn(),
            "1. e4 {best move} e5 (1... c5 {Sicilian}) 2. Nf3 *"
        );
        // A semicolon inside tags or brace comments is ordinary text.
        let pgn = "[Event \"a;b\"]\n\n1. e4 {x ; y} *";
        assert_eq!(Tree::parse(pgn).unwrap().to_pgn(), pgn);
    }
}
