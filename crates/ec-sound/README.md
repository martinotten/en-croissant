# ec-sound

UI-framework-free move sound selection and playback for En Croissant. This is
a port of `src/utils/sound.ts` and
`src/state/atoms/preferences/sound.ts` for the native GPUI app. It has no
`tauri`, `specta`, `gpui` or other UI dependencies and keeps its own
`Cargo.lock`.

## Behaviour matched from the shipping app

- **Collections** are the directories under repo-root `sound/`:
  `futuristic`, `lisp`, `nes`, `piano`, `robot`, `sfx`, `standard`,
  `woodland`. Every collection ships `Move.mp3` and `Capture.mp3`; all except
  `standard` ship `Check.mp3` (`lisp` also has an unused `Castles.mp3`).
- **Selection**: `capture` selects `Capture`, otherwise `Move`. If the
  collection is not `standard` and `check` is set, `Check` overrides both.
  If `Check.mp3` is missing for a collection, playback falls back to
  `Capture` for a capture and `Move` otherwise.
- **Throttle**: at most one sound per 75 ms, using an injected `SoundClock`
  (`SystemClock` in production, `ManualClock` in tests). As in the shipping
  app, the throttle is consumed when a move happens even if the file cannot
  be resolved.
- **Volume**: `0.0..=1.0`, default `0.8`; values are clamped and non-finite
  values reset to the default.
- **Default collection**: `standard`.
- **Decode cache**: decoded PCM is cached per `(collection, kind)` and shared
  through an `Arc`; an unavailable/corrupt clip is cached as absent so it is
  not decoded on every move.
- **Settings dropdown data**: `collections()` returns the eight React
  `SoundSelect` entries with their exact ids, labels (`WoodLand` included)
  and order.

## API

```rust
use std::sync::Arc;
use ec_sound::{resolve_sound_dir, SoundPlayer};

let dir = resolve_sound_dir().expect("bundled sound/ directory");
let player = Arc::new(SoundPlayer::new(dir));

// Restore persisted preferences (sound-collection / sound-volume).
player.set_collection("piano");
player.set_volume(0.8);

// On a board/puzzle move:
player.play(/* capture */ false, /* check */ false);

// Settings dropdown and preview (matches SoundSelect / VolumeSlider):
let options = ec_sound::collections();
player.set_collection(options[0].id);
player.play(false, false);
```

Main exports:

- `SoundPlayer::new(sound_dir)` — rodio backend + wall clock.
- `SoundPlayer::with_parts(sound_dir, sink, clock)` — inject a `SoundSink`
  and `SoundClock` (tests/deterministic embedders).
- `SoundPlayer::{collection, volume, set_collection, set_volume, play}`.
  `play(capture, check) -> bool` returns whether a decoded clip was dispatched
  to the sink; it never blocks on playback, decodes the first time a clip is
  used, and never panics or surfaces errors.
- `resolve_sound_dir() -> Option<PathBuf>` — lookup order:
  1. `EC_SOUND_DIR` environment variable,
  2. `sound/` beside the current executable,
  3. `../Resources/sound` relative to the executable on macOS,
  4. repo-root `sound/` (`CARGO_MANIFEST_DIR/../../sound`) for local builds.
- `collections() -> &'static [SoundCollection]` / `COLLECTIONS`.
- `select_kind(collection, capture, check) -> SoundKind` — pure React logic.
- `resolve_kind(sound_dir, collection, capture, check) -> Option<SoundKind>`
  — selection plus missing-`Check.mp3` fallback.
- `decode_mp3(path) -> Result<DecodedAudio, String>` — decode-only, opens no
  audio device.
- `SoundSink`, `PlayRequest`, `RodioSink`, `SoundClock`, `SystemClock`,
  `ManualClock`, `DEFAULT_COLLECTION`, `DEFAULT_VOLUME`,
  `THROTTLE_INTERVAL`.

### Backend

`rodio` (0.23, latest stable) is built with `default-features = false` and
features `playback` + `mp3`, so MP3 decoding is pure Rust via Symphonia and
no C decoder is required. `RodioSink` spawns a dedicated `ec-sound` thread
that owns the output stream for its lifetime and mixes queued
`SamplesBuffer`s with the requested volume. `SoundPlayer::play` only sends on
an unbounded channel. If no audio device or playback thread is available
(CI/headless), the backend logs one `log::warn!` and becomes a silent no-op.

On Linux, building `alsa-sys`/`cpal` needs ALSA development headers. On
Alpine: `apk add alsa-lib-dev`; on Debian/Ubuntu CI:
`libasound2-dev`.

## Module layout

| File | Contents |
| --- | --- |
| `src/lib.rs` | `SoundPlayer`, `resolve_sound_dir`, cache and public re-exports |
| `src/selection.rs` | collection list, `SoundKind`, selection and fallback |
| `src/decode.rs` | rodio/Symphonia MP3 decode into `DecodedAudio` |
| `src/backend.rs` | `SoundSink`, `PlayRequest`, threaded `RodioSink` |
| `src/clock.rs` | `SoundClock`, `SystemClock`, `ManualClock` |
| `tests/sound.rs` | selection table, throttle, fallback, cache, decode tests |

## Tests

From the repository root (use `-j1` on the 4 GB CI host):

```sh
NUM_JOBS=1 RUSTC_WRAPPER=/tmp/opencode/link.py \
  CARGO_TARGET_DIR=/tmp/opencode/tauri-target CARGO_PROFILE_DEV_DEBUG=0 \
  /root/.cargo/bin/cargo test -j1 --manifest-path crates/ec-sound/Cargo.toml
```

Then re-run with `--locked`, and:

```sh
NUM_JOBS=1 RUSTC_WRAPPER=/tmp/opencode/link.py \
  CARGO_TARGET_DIR=/tmp/opencode/tauri-target CARGO_PROFILE_DEV_DEBUG=0 \
  /root/.cargo/bin/cargo clippy -j1 --locked --all-targets \
  --manifest-path crates/ec-sound/Cargo.toml -- -D warnings
```

Coverage includes:

- selection table across all collections × capture/check,
- React label/order and bundled `Move`/`Capture`/`Check` file presence,
- 75 ms throttle with `ManualClock` (no sleeps),
- missing-`Check.mp3` fallback for moves and captures,
- absent clip is silent and still consumes the throttle window,
- decode-once cache (same `Arc` per collection/kind, fallback reuses cache),
- volume clamping and sink propagation,
- missing audio device is a silent no-op and the audio thread exits cleanly,
- every bundled `sound/*/*.mp3` decodes successfully (decode only, no device).

## GPUI wiring follow-up

1. Add `ec-sound = { path = "../../crates/ec-sound" }` to
   `apps/ec-gpui/Cargo.toml`.
2. Create one `Arc<SoundPlayer>` at workspace/app startup from
   `resolve_sound_dir()` (log once and keep a no-op player if the directory is
   missing), and package `sound/` beside the executable / in macOS
   `Resources/sound`.
3. On Play **board moves** (and engine moves, when appropriate), call
   `player.play(is_capture, gives_check)` after a move is applied; use
   `ec-game` move/position data to detect captures and check. Avoid playing on
   history navigation/undo unless the shipping app does.
4. On **puzzle / practice moves** (solve, opponent reply, replay), call
   `player.play(is_capture, gives_check)` in the same places the React app
   calls `playSound`.
5. Settings: add sound collection selector populated from
   `ec_sound::collections()` and a volume slider `0.0..=1.0` (marks at
   20/50/80 as in `VolumeSlider.tsx`). Persist `sound-collection` and
   `sound-volume`; on change update `set_collection` / `set_volume` and preview
   with `player.play(false, false)`, matching `SoundSelect`/`VolumeSlider`.
6. Migration: `crates/ec-migration` currently reports `sound-collection` and
   `sound-volume` as `NotYetSupported` (`src/keys.rs`: “GPUI has no sound pack
   selection” / “GPUI has no sound volume control”) even though snapshot
   validation already accepts them. Once GPUI persists these preferences,
   flip those keys to supported and update the migration docs/tests/fixtures.
   Defaults when absent are `standard` and `0.8`.
