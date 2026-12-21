//! Design tokens derived from the Tauri client (Mantine dark theme).
//!
//! The React app uses `createTheme({ defaultRadius: "sm", primaryColor: "blue" })`
//! with Mantine's default dark palette plus the custom `dark` scale from
//! `src/App.tsx`. All colors shown by the native preview live here.

#![allow(dead_code)]
use gpui::{FontWeight, Rgba, rgb};

// Mantine `dark` scale from src/App.tsx.
pub const DARK_0: u32 = 0xC1C2C5;
pub const DARK_1: u32 = 0xA6A7AB;
pub const DARK_2: u32 = 0x909296;
pub const DARK_3: u32 = 0x5C5F66;
pub const DARK_4: u32 = 0x373A40;
pub const DARK_5: u32 = 0x2C2E33;
pub const DARK_6: u32 = 0x25262B;
pub const DARK_7: u32 = 0x1A1B1E;
pub const DARK_8: u32 = 0x141517;
pub const DARK_9: u32 = 0x101113;

// Mantine default blue palette (`primaryColor: "blue"`, dark primary shade 8).
pub const BLUE_0: u32 = 0xE7F5FF;
pub const BLUE_1: u32 = 0xD0EBFF;
pub const BLUE_2: u32 = 0xA5D8FF;
pub const BLUE_3: u32 = 0x74C0FC;
pub const BLUE_4: u32 = 0x4DABF7;
pub const BLUE_5: u32 = 0x339AF0;
pub const BLUE_6: u32 = 0x228BE6;
pub const BLUE_7: u32 = 0x1C7ED6;
pub const BLUE_8: u32 = 0x1971C2;
pub const BLUE_9: u32 = 0x1864AB;

pub const RED_4: u32 = 0xFF8787;
pub const GREEN_6: u32 = 0x40C057;
pub const GREEN_4: u32 = 0x69DB7C;
pub const YELLOW_4: u32 = 0xFFD43B;

pub const WHITE: u32 = 0xFFFFFF;

// ── Live app appearance (Settings → Appearance) ────────────────────────────
//
// Tokens below are functions so the theme/accent/font-size settings can be
// applied live without restarting. Defaults preserve the original Mantine
// dark theme with blue primary exactly.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ThemeMode {
    Light,
    Dark,
    Auto,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Accent {
    Dark,
    Gray,
    Red,
    Pink,
    Grape,
    Violet,
    Indigo,
    Blue,
    Cyan,
    Teal,
    Green,
    Lime,
    Yellow,
    Orange,
}

impl Accent {
    pub fn from_key(key: &str) -> Self {
        match key {
            "dark" => Self::Dark,
            "gray" => Self::Gray,
            "red" => Self::Red,
            "pink" => Self::Pink,
            "grape" => Self::Grape,
            "violet" => Self::Violet,
            "indigo" => Self::Indigo,
            "cyan" => Self::Cyan,
            "teal" => Self::Teal,
            "green" => Self::Green,
            "lime" => Self::Lime,
            "yellow" => Self::Yellow,
            "orange" => Self::Orange,
            _ => Self::Blue,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Gray => "gray",
            Self::Red => "red",
            Self::Pink => "pink",
            Self::Grape => "grape",
            Self::Violet => "violet",
            Self::Indigo => "indigo",
            Self::Blue => "blue",
            Self::Cyan => "cyan",
            Self::Teal => "teal",
            Self::Green => "green",
            Self::Lime => "lime",
            Self::Yellow => "yellow",
            Self::Orange => "orange",
        }
    }

    pub fn shade(self, shade: usize) -> u32 {
        let colors: [u32; 10] = match self {
            Self::Dark => [
                0xC1C2C5, 0xA6A7AB, 0x909296, 0x5C5F66, 0x373A40, 0x2C2E33, 0x25262B, 0x1A1B1E,
                0x141517, 0x101113,
            ],
            Self::Gray => [
                0xF8F9FA, 0xF1F3F5, 0xE9ECEF, 0xDEE2E6, 0xCED4DA, 0xADB5BD, 0x868E96, 0x495057,
                0x343A40, 0x212529,
            ],
            Self::Red => [
                0xFFF5F5, 0xFFE3E3, 0xFFC9C9, 0xFFA8A8, 0xFF8787, 0xFF6B6B, 0xFA5252, 0xF03E3E,
                0xE03131, 0xC92A2A,
            ],
            Self::Pink => [
                0xFFF0F6, 0xFFDEEB, 0xFCC2D7, 0xFAA2C1, 0xF783AC, 0xF06595, 0xE64980, 0xD6336C,
                0xC2255C, 0xA61E4D,
            ],
            Self::Grape => [
                0xF8F0FC, 0xF3D9FA, 0xEEBEFA, 0xE599F7, 0xDA77F2, 0xCC5DE8, 0xBE4BDB, 0xAE3EC9,
                0x9C36B5, 0x862E9C,
            ],
            Self::Violet => [
                0xF3F0FF, 0xE5DBFF, 0xD0BFFF, 0xB197FC, 0x9775FA, 0x845EF7, 0x7950F2, 0x7048E8,
                0x6741D9, 0x5F3DC4,
            ],
            Self::Indigo => [
                0xEDF2FF, 0xDBE4FF, 0xBAC8FF, 0x91A7FF, 0x748FFC, 0x5C7CFA, 0x4C6EF5, 0x4263EB,
                0x3B5BDB, 0x364FC7,
            ],
            Self::Blue => [
                0xE7F5FF, 0xD0EBFF, 0xA5D8FF, 0x74C0FC, 0x4DABF7, 0x339AF0, 0x228BE6, 0x1C7ED6,
                0x1971C2, 0x1864AB,
            ],
            Self::Cyan => [
                0xE3FAFC, 0xC5F6FA, 0x99E9F2, 0x66D9E8, 0x3BC9DB, 0x22B8CF, 0x15AABF, 0x1098AD,
                0x0C8599, 0x0B7285,
            ],
            Self::Teal => [
                0xE6FCF5, 0xC3FAE8, 0x96F2D7, 0x63E6BE, 0x38D9A9, 0x20C997, 0x12B886, 0x0CA678,
                0x099268, 0x087F5B,
            ],
            Self::Green => [
                0xEBFBEE, 0xD3F9D8, 0xB2F2BB, 0x8CE99A, 0x69DB7C, 0x51CF66, 0x40C057, 0x37B24D,
                0x2F9E44, 0x2B8A3E,
            ],
            Self::Lime => [
                0xF4FCE3, 0xE9FAC8, 0xD8F5A2, 0xC0EB75, 0xA9E34B, 0x94D82D, 0x82C91E, 0x74B816,
                0x66A80F, 0x5C940D,
            ],
            Self::Yellow => [
                0xFFF9DB, 0xFFF3BF, 0xFFEC99, 0xFFE066, 0xFFD43B, 0xFCC419, 0xFAB005, 0xF59F00,
                0xF08C00, 0xE67700,
            ],
            Self::Orange => [
                0xFFF4E6, 0xFFE8CC, 0xFFD8A8, 0xFFC078, 0xFFA94D, 0xFF922B, 0xFD7E14, 0xF76707,
                0xE8590C, 0xD9480F,
            ],
        };
        colors[shade.min(9)]
    }
}

thread_local! {
    static THEME_MODE: std::cell::Cell<ThemeMode> = const { std::cell::Cell::new(ThemeMode::Dark) };
    static SYSTEM_DARK: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    static ACCENT: std::cell::Cell<Accent> = const { std::cell::Cell::new(Accent::Blue) };
    static FONT_SIZE_PCT: std::cell::Cell<u32> = const { std::cell::Cell::new(100) };
}

/// Applies the persisted Settings → Appearance values. Invalid values fall
/// back to the defaults (dark, blue, 100%).
pub fn apply_appearance(app_theme: &str, accent_color: &str, font_size: u32) {
    let mode = match app_theme {
        "light" => ThemeMode::Light,
        "auto" => ThemeMode::Auto,
        _ => ThemeMode::Dark,
    };
    THEME_MODE.set(mode);
    ACCENT.set(Accent::from_key(accent_color));
    FONT_SIZE_PCT.set(font_size.clamp(50, 200));
}

/// Updates the system appearance used by the `auto` theme mode.
pub fn sync_window_appearance(is_dark: bool) {
    SYSTEM_DARK.set(is_dark);
}

pub fn accent() -> Accent {
    ACCENT.get()
}

pub fn font_size_pct() -> u32 {
    FONT_SIZE_PCT.get()
}

/// Scales a design-token font size by the Settings → Font Size percentage.
pub fn scaled_font(size: f32) -> f32 {
    size * FONT_SIZE_PCT.get() as f32 / 100.0
}

pub fn is_dark() -> bool {
    match THEME_MODE.get() {
        ThemeMode::Light => false,
        ThemeMode::Dark => true,
        ThemeMode::Auto => SYSTEM_DARK.get(),
    }
}

fn accent_shade(shade_dark: usize, shade_light: usize) -> u32 {
    ACCENT
        .get()
        .shade(if is_dark() { shade_dark } else { shade_light })
}

// Radii (Mantine radius scale; the app sets defaultRadius: "sm").
pub const RADIUS_XS: f32 = 2.;
pub const RADIUS_SM: f32 = 4.;
pub const RADIUS_MD: f32 = 8.;
pub const RADIUS_LG: f32 = 16.;

// Spacing scale (Mantine spacing).
pub const SPACE_XS: f32 = 10.;
pub const SPACE_SM: f32 = 12.;
pub const SPACE_MD: f32 = 16.;
pub const SPACE_LG: f32 = 20.;
pub const SPACE_XL: f32 = 32.;

// Font sizes (px). The desktop chrome uses 14px as its base text size.
pub const FONT_XS: f32 = 12.;
pub const FONT_SM: f32 = 14.;
pub const FONT_MD: f32 = 16.;
pub const FONT_LG: f32 = 18.;
pub const FONT_XL: f32 = 20.;
pub const FONT_BASE: f32 = 14.;

pub const WEIGHT_REGULAR: FontWeight = FontWeight(400.0);
pub const WEIGHT_MEDIUM: FontWeight = FontWeight(500.0);
pub const WEIGHT_SEMIBOLD: FontWeight = FontWeight(600.0);
pub const WEIGHT_BOLD: FontWeight = FontWeight(700.0);

pub const SIDEBAR_ITEM: f32 = 48.;
pub const TAB_HEIGHT: f32 = 36.;
pub const CONTROL_HEIGHT: f32 = 36.;

// Board highlights (chessground defaults from src/styles).
pub const LAST_MOVE_ALPHA: f32 = 0.4;
pub const SELECTED_ALPHA: f32 = 0.5;
pub const DIM_ALPHA: f32 = 0.3;
pub const SHAPE_ALPHA: u8 = 0xC8;

pub fn background() -> Rgba {
    rgb(if is_dark() { DARK_7 } else { 0xFFFFFF })
}
pub fn surface() -> Rgba {
    rgb(if is_dark() { DARK_6 } else { 0xF8F9FA })
}
pub fn surface_hover() -> Rgba {
    rgb(if is_dark() { DARK_5 } else { 0xF1F3F5 })
}
pub fn surface_deep() -> Rgba {
    rgb(if is_dark() { DARK_8 } else { 0xE9ECEF })
}
pub fn overlay() -> Rgba {
    rgb(if is_dark() { DARK_9 } else { 0xFFFFFF })
}
pub fn border() -> Rgba {
    rgb(if is_dark() { DARK_4 } else { 0xDEE2E6 })
}
pub fn border_subtle() -> Rgba {
    rgb(if is_dark() { DARK_5 } else { 0xE9ECEF })
}
pub fn text() -> Rgba {
    rgb(if is_dark() { DARK_0 } else { 0x212529 })
}
pub fn text_bright() -> Rgba {
    rgb(if is_dark() { WHITE } else { 0x000000 })
}
pub fn dimmed() -> Rgba {
    rgb(if is_dark() { DARK_2 } else { 0x868E96 })
}
pub fn placeholder() -> Rgba {
    rgb(if is_dark() { DARK_3 } else { 0xADB5BD })
}
pub fn primary() -> Rgba {
    rgb(accent_shade(8, 6))
}
pub fn primary_hover() -> Rgba {
    rgb(accent_shade(9, 7))
}
pub fn primary_light() -> Rgba {
    rgb(accent_shade(6, 6)).opacity(0.15)
}
pub fn primary_light_hover() -> Rgba {
    rgb(accent_shade(6, 6)).opacity(0.20)
}
pub fn primary_light_text() -> Rgba {
    rgb(accent_shade(3, 7))
}
pub fn primary_5() -> Rgba {
    rgb(accent_shade(5, 5))
}
pub fn focus_ring() -> Rgba {
    rgb(accent_shade(5, 5))
}
pub fn danger() -> Rgba {
    rgb(RED_4)
}
pub fn success() -> Rgba {
    rgb(GREEN_4)
}
pub fn warning() -> Rgba {
    rgb(YELLOW_4)
}
/// Move colour for a move-quality NAG, as in `src/presentation/annotation.ts`
/// (Mantine shade 5 of cyan, teal, lime, yellow, orange and red).
pub fn annotation_color(nag: u8) -> Option<Rgba> {
    Some(rgb(match nag {
        3 => 0x22B8CF,
        1 => 0x20C997,
        5 => 0x94D82D,
        6 => 0xFCC419,
        2 => 0xFF922B,
        4 => 0xFF6B6B,
        _ => return None,
    }))
}

/// Annotation colour shade 6 (React notation move text and tooltip title).
pub fn annotation_color_text(nag: u8) -> Option<Rgba> {
    Some(rgb(match nag {
        3 => 0x15AABF,
        1 => 0x12B886,
        5 => 0x82C91E,
        6 => 0xFAB005,
        2 => 0xFD7E14,
        4 => 0xFA5252,
        _ => return None,
    }))
}

/// Annotation colour shade 7 (React EvalChart dots).
pub fn annotation_color_strong(nag: u8) -> Option<Rgba> {
    Some(rgb(match nag {
        3 => 0x1098AD,
        1 => 0x0CA678,
        5 => 0x66A80F,
        6 => 0xF59F00,
        2 => 0xF76707,
        4 => 0xF03E3E,
        _ => return None,
    }))
}

/// Mantine `gray.5`, used by the EvalChart line and phase reference lines.
pub fn chart_line() -> Rgba {
    rgb(0xADB5BD)
}
/// Mantine `gray.1`, the EvalChart fill above zero.
pub fn chart_white_fill() -> Rgba {
    rgb(0xF1F3F5)
}
/// EvalChart fill below zero.
pub fn chart_black_fill() -> Rgba {
    rgb(0x000000)
}
/// Mantine `gray.6`, the EvalChart WDL draw band.
pub fn chart_draw() -> Rgba {
    rgb(0x868E96)
}
/// React EvalChart WDL series colours: `white`, `gray`, `black` at 0.8
/// `fillOpacity`.
pub fn chart_wdl_bands() -> [Rgba; 3] {
    [
        rgb(0xFFFFFF).opacity(0.8),
        chart_draw().opacity(0.8),
        chart_black_fill().opacity(0.8),
    ]
}
fn chart_wdl_background_for(dark: bool) -> Rgba {
    rgb(if dark { DARK_6 } else { 0xE9ECEF })
}
/// Subtle plot tint behind the WDL bands. React's chart sits on a plain white
/// Paper in light mode, where its white win band blends into the card; the
/// inset keeps all three bands distinct in both themes.
pub fn chart_wdl_background() -> Rgba {
    chart_wdl_background_for(is_dark())
}
fn chart_wdl_outline_for(dark: bool) -> Rgba {
    chart_line().opacity(if dark { 0.65 } else { 1.0 })
}
/// 1px outline for the WDL white-win band, matching its React `white` series
/// colour while keeping it visible over the light card/plot background.
pub fn chart_wdl_outline() -> Rgba {
    chart_wdl_outline_for(is_dark())
}
/// Mantine `blue.7`, the EvalChart current-move indicator line.
pub fn chart_current() -> Rgba {
    rgb(0x1C7ED6)
}
/// Mantine `gray.2`, the white side of the eval bar.
pub fn eval_white() -> Rgba {
    rgb(0xE9ECEF)
}
/// Mantine `gray.1` in dark mode, default text colour in light mode.
pub fn move_text() -> Rgba {
    rgb(if is_dark() { 0xF1F3F5 } else { 0x212529 })
}
/// Notation variation border/connector colour (`#404040` in React CSS).
pub fn variation_border() -> Rgba {
    rgb(0x404040)
}
pub fn switch_off() -> Rgba {
    rgb(if is_dark() { DARK_5 } else { 0xCED4DA })
}
pub fn dim_black() -> Rgba {
    rgb(0x000000).opacity(if is_dark() { DIM_ALPHA } else { 0.35 })
}
pub fn selection() -> Rgba {
    rgb(BLUE_5).opacity(0.35)
}
pub fn shape_green() -> u32 {
    0x139348
}
pub fn shape_red() -> u32 {
    0xE13F34
}
pub fn shape_yellow() -> u32 {
    0xF5C62A
}
pub fn shape_blue() -> u32 {
    0x256AD7
}

pub fn mix(a: u32, b: u32, t: f32) -> u32 {
    let channel = |shift: u32| {
        let x = ((a >> shift) & 0xff) as f32;
        let y = ((b >> shift) & 0xff) as f32;
        ((x + (y - x) * t).round() as u32).clamp(0, 255) << shift
    };
    channel(16) | channel(8) | channel(0)
}

pub fn with_alpha(hex: u32, alpha: f32) -> Rgba {
    rgb(hex).opacity(alpha)
}

#[derive(Clone, Copy, PartialEq)]
pub enum BoardTheme {
    Gray,
    Sage,
    Walnut,
    Blue,
}

impl BoardTheme {
    pub fn from_key(key: &str) -> Self {
        match key {
            "sage" => Self::Sage,
            "walnut" => Self::Walnut,
            "blue" => Self::Blue,
            _ => Self::Gray,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Gray => "gray",
            Self::Sage => "sage",
            Self::Walnut => "walnut",
            Self::Blue => "blue",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Gray => "Gray",
            Self::Sage => "Sage",
            Self::Walnut => "Walnut",
            Self::Blue => "Blue",
        }
    }

    pub const fn colors(self) -> (u32, u32) {
        match self {
            // Tauri default public/board/gray.svg.
            Self::Gray => (0xE9ECEF, 0x868E96),
            Self::Sage => (0xEEEEDA, 0x79968C),
            Self::Walnut => (0xF0D9B5, 0xB58863),
            Self::Blue => (0xE1EAF2, 0x7192B1),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PieceSet(&'static str);

impl PieceSet {
    #[allow(non_upper_case_globals)]
    pub const Staunty: Self = Self("staunty");
    #[allow(non_upper_case_globals)]
    pub const Cburnett: Self = Self("cburnett");

    /// All licensed piece sets available in the picker.
    pub fn all() -> impl Iterator<Item = Self> {
        crate::pieces::PIECE_SETS.iter().map(|set| Self(set.key))
    }

    pub fn from_key(key: &str) -> Self {
        crate::pieces::def(key)
            .map(|set| Self(set.key))
            .unwrap_or(Self::Cburnett)
    }

    pub fn key(self) -> &'static str {
        self.0
    }

    pub fn label(self) -> &'static str {
        crate::pieces::def(self.0)
            .map(|set| set.label)
            .unwrap_or("Staunty")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wdl_chart_colors_match_react_and_stay_distinct_on_tinted_background() {
        let bands = chart_wdl_bands();
        assert_eq!(
            bands,
            [
                rgb(0xFFFFFF).opacity(0.8),
                rgb(0x868E96).opacity(0.8),
                rgb(0x000000).opacity(0.8),
            ]
        );
        assert_eq!(chart_wdl_background_for(false), rgb(0xE9ECEF));
        assert_ne!(chart_wdl_background_for(false), rgb(WHITE));
        assert_eq!(chart_wdl_background_for(true), rgb(DARK_6));
        let outline = chart_wdl_outline_for(false);
        assert_eq!(outline, rgb(0xADB5BD));
        assert_ne!(outline, bands[0]);
        assert_ne!(outline, chart_wdl_background_for(false));
        assert_ne!(chart_wdl_outline_for(true), outline);
    }
}
