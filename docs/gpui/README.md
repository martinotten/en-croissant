# GPUI migration

The [native preview](../../apps/ec-gpui/README.md) is in phase 2 development.
The user confirmed the phase 1 preview launches on macOS; architecture and
performance were not recorded. Tauri stays the release default. The exporter is under **Settings →
Privacy → Data export**. It writes a private JSON file; the preview has no
profile importer. Existing PGNs and libraries remain read-only in the preview.

## Phase 2 coverage

The preview supports independent tabs, variation and annotation edits,
undo/redo, clipboard FEN setup, keyboard moves, SVG export and multi-PV.
Save As validates the serialized game by reparsing and comparing the tree
before writing to a new path. Tests exercise tab isolation, edit/save/reopen,
failed writes, simulated dirty-close prompts and three live Stockfish lines.
History uses whole-tree snapshots; measure memory on large annotated games.

Note (visual parity pass): the preview now uses Mantine dark-theme tokens
(`apps/ec-gpui/src/theme.rs`), Tabler outline icons and the freely licensed
Cburnett piece set (all 25 licensed sets remain selectable; ADR-013) with the
Tauri gray board as defaults, adds last-move highlights and
piece-destination markers, and splits the shell and pages into modules
(`shell.rs`, `ui.rs`, `pages/{board,home,settings}.rs`). See the preview
README for the "Adding a page" checklist.

The cross-app gate still needs an installed Tauri and GPUI round trip.
The user confirmed the second phase 2 increment on macOS. The final increment
adds rich comments (wrapping, `**bold**`/`*italic*` stored as plain PGN text),
a persistent preview-only profile (recent files, engine library, colors,
language, PV lines, report settings), editable shortcuts with conflict
detection, English/German/French UI text, focus and screen-reader roles and
labels on controls, and board-image import. Recognition uses the same ChessQ
code as Tauri, now in `ec-services` behind the `vision` feature; the model is
an optional, network-gated, checksum-verified download with embedded notices
(not packaged, ADR-013), and results open in Setup for review.

All phase 2 features in the plan are implemented in the preview. The phase 2
**gate is not passed**: it still needs a Tauri ↔ GPUI round trip on installed
builds, real IME and screen-reader checks (VoiceOver, Narrator, Orca), and
keyboard-only play on installed builds. The shipping Tauri build was not
compiled here after the vision move (no network for its git dependencies).
The platform and performance gates below remain open.

## Local verification and outstanding gates

On ARM64 Alpine Linux, with Rust 1.100.1, GPUI 0.3.0 and Mesa software
rendering, the debug preview opened a five-game fixture collection on Xvfb
and responded to arrow-key navigation. A nested Weston session accepted
Wayland buffers. Seatless headless Weston failed at startup (`wl_seat`
required). This environment needed dynamic musl linking for the application.
Stockfish 11 returned a score and principal variation in the local engine
integration test. Scripted Unix engines cover cancellation during startup,
search and shutdown. GPUI tests exercise board clicks at 125%, dragging at
150%, Unicode editing and stale result rejection.

These are development checks. No target has passed installed-app acceptance.
The [preview workflow](../../.github/workflows/gpui-preview.yml) builds
unsigned archives; it does not sign, publish, register protocols or change
the release workflow. The Tauri and native release benchmarks still require
fixed hardware, representative drivers and a real display. The drag p95,
startup and peak-memory comparison remain unknown. Recheck process cleanup
on Windows, including engines that spawn helpers. Verify dialogs, real IME,
accessibility and signed packaging before estimating the rest of the migration.

## Baseline artifacts

- [`parity-checklist.md`](./parity-checklist.md): route/workflow, BoardsPage,
  keybind and `build_specta` baseline inventory with existing tests, native
  equivalent and platform coverage.
- [`measurement-protocol.md`](./measurement-protocol.md): fixed-hardware
  release-build protocol for launch, first board, drag frame times under
  analysis, large PGN open, database scrolling and peak memory.
- [`pgn-fixtures.md`](./pgn-fixtures.md): deterministic TS PGN fixture schema,
  comparison rules, documented export formatting differences and edit
  operation protocol.
- `scripts/gpui/export-pgn-fixtures.ts`: exporter.
- `tests/gpui/fixtures/pgn/cases.json`: generated fixtures (checked in;
  regenerate with `pnpm dlx tsx@4.21.0 scripts/gpui/export-pgn-fixtures.ts`).
