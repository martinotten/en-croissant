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
    rgb(DARK_7)
}
pub fn surface() -> Rgba {
    rgb(DARK_6)
}
pub fn surface_hover() -> Rgba {
    rgb(DARK_5)
}
pub fn surface_deep() -> Rgba {
    rgb(DARK_8)
}
pub fn overlay() -> Rgba {
    rgb(DARK_9)
}
pub fn border() -> Rgba {
    rgb(DARK_4)
}
pub fn border_subtle() -> Rgba {
    rgb(DARK_5)
}
pub fn text() -> Rgba {
    rgb(DARK_0)
}
pub fn text_bright() -> Rgba {
    rgb(WHITE)
}
pub fn dimmed() -> Rgba {
    rgb(DARK_2)
}
pub fn placeholder() -> Rgba {
    rgb(DARK_3)
}
pub fn primary() -> Rgba {
    rgb(BLUE_8)
}
pub fn primary_hover() -> Rgba {
    rgb(BLUE_9)
}
pub fn primary_light() -> Rgba {
    rgb(BLUE_6).opacity(0.15)
}
pub fn primary_light_hover() -> Rgba {
    rgb(BLUE_6).opacity(0.20)
}
pub fn primary_light_text() -> Rgba {
    rgb(BLUE_3)
}
pub fn primary_5() -> Rgba {
    rgb(BLUE_5)
}
pub fn focus_ring() -> Rgba {
    rgb(BLUE_5)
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
/// Mantine `blue.7`, the EvalChart current-move indicator line.
pub fn chart_current() -> Rgba {
    rgb(0x1C7ED6)
}
/// Mantine `gray.2`, the white side of the eval bar.
pub fn eval_white() -> Rgba {
    rgb(0xE9ECEF)
}
/// Mantine `gray.1`, notation move text.
pub fn move_text() -> Rgba {
    rgb(0xF1F3F5)
}
/// Notation variation border/connector colour (`#404040` in React CSS).
pub fn variation_border() -> Rgba {
    rgb(0x404040)
}
pub fn switch_off() -> Rgba {
    rgb(DARK_5)
}
pub fn dim_black() -> Rgba {
    rgb(0x000000).opacity(DIM_ALPHA)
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
pub enum PieceSet {
    Staunty,
    Cburnett,
}

impl PieceSet {
    pub fn from_key(key: &str) -> Self {
        match key {
            "cburnett" => Self::Cburnett,
            _ => Self::Staunty,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Staunty => "staunty",
            Self::Cburnett => "cburnett",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Staunty => "Staunty",
            Self::Cburnett => "Cburnett",
        }
    }
}
