//! Bundled symbol font and fallback helpers.
//!
//! The notation/report glyphs include U+2A71 (⩱) and U+2A72 (⩲), which are
//! missing from DejaVu Sans and many default UI fonts on Linux, macOS and
//! Windows. Noto Sans Math (SIL Open Font License 1.1, see
//! `assets/fonts/OFL.txt`) covers every glyph in the annotation table and is
//! registered with GPUI's text system at startup; glyph-bearing elements also
//! list it in their explicit fallback chain so platform text engines pick it
//! up consistently.

use gpui::{App, FontFallbacks, Styled};
use std::borrow::Cow;

/// Family name of the bundled math/symbol font.
pub(crate) const MATH_FONT_FAMILY: &str = "Noto Sans Math";

const MATH_FONT_BYTES: &[u8] = include_bytes!("../assets/fonts/NotoSansMath-Regular.ttf");

/// Register the bundled fonts with the platform text system. Safe to call
/// once during app startup (also registers them in the test text system).
pub(crate) fn register(cx: &mut App) {
    let _ = cx
        .text_system()
        .add_fonts(vec![Cow::Borrowed(MATH_FONT_BYTES)]);
}

/// Explicit fallback chain for text that can contain annotation/notation
/// glyphs. Noto Sans Math comes first, followed by common system symbol fonts.
pub(crate) fn fallbacks() -> FontFallbacks {
    FontFallbacks::from_fonts(vec![
        MATH_FONT_FAMILY.to_string(),
        "DejaVu Sans".to_string(),
        "Segoe UI Symbol".to_string(),
        "Apple Symbols".to_string(),
        "Arial Unicode MS".to_string(),
    ])
}

/// Extension trait that installs the symbol fallback chain on any styled
/// element (cascading to its text children).
pub(crate) trait SymbolFallback: Styled + Sized {
    fn symbol_fallback(mut self) -> Self {
        self.text_style().font_fallbacks = Some(fallbacks());
        self
    }
}

impl<E: Styled> SymbolFallback for E {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_font_is_registered_in_the_fallback_chain() {
        assert!(!MATH_FONT_BYTES.is_empty());
        assert!(
            fallbacks()
                .fallback_list()
                .iter()
                .any(|family| family == MATH_FONT_FAMILY)
        );
    }
}
