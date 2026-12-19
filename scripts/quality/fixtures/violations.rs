// Fixture for scripts/quality/quality.test.mjs: rust suppression scanning. Do not fix it.
#[allow(dead_code)]
fn unjustified() {}

#[allow(dead_code, reason = "kept for the fixture on purpose")]
fn justified() {}

#[allow(
    clippy::too_many_arguments,
    reason = "a wrapped attribute keeps its reason on a later line"
)]
fn wrapped(_a: u8, _b: u8, _c: u8, _d: u8, _e: u8, _f: u8, _g: u8, _h: u8) {}
