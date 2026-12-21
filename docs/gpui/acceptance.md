# GPUI acceptance scenarios

Automated GPUI interaction tests for the migration gates in
`GPUI-MIGRATION.md` §2 and §3. All tests use temporary profiles, disposable
fixtures, scripted engines or local test doubles, and no network access.

Run them with:

```sh
cargo test --manifest-path apps/ec-gpui/Cargo.toml -- --include-ignored --skip recognizes_rendered_export acceptance::
```

| Area | Scenario | Test |
| --- | --- | --- |
| Analysis gate (§2) | Open an annotated PGN, edit move/variation/comment/NAG/arrow, undo/redo, save in place, reopen without losing data; read-only save failure keeps dirty state; dirty-close confirmation. | `acceptance::analysis::analysis_gate_edit_save_reopen_undo_redo_and_failures` |
| Analysis gate (§2) | Two tabs analyse independently with per-tab settings and positions. | `acceptance::analysis::two_tabs_analyse_independently` |
| Analysis gate (§2) | Auto-save writes a dirty file after the debounce, pauses with a non-modal notice on external change/read-only, and only overwrites on explicit click. | `acceptance::analysis::auto_save_debounce_pauses_on_external_change_and_overwrites_on_click` |
| First launch / profile | First-run welcome shows language/theme and Start fresh only (no Tauri detection or import button), writes the marker, and stable first launch copies only an existing preview profile. | `welcome::tests::welcome_screen_has_no_tauri_import_when_tauri_data_exists`, `profile_migration::tests::*` (unit tests) |
| Databases (§3) | Import a PGN into a disposable DuckDB database, browse players and tournaments, edit a game, export a collection, cancel a long import and reopen the profile; position search reports the missing-AIX message when the extension is unavailable. | `acceptance::databases::databases_import_browse_edit_export_cancel_and_reopen` |
| Play (§3) | Timed game against a scripted engine, takeback, resignation, timeout, and clocks stopping after game end. | `acceptance::play::play_timed_engine_game_takeback_resignation_timeout_and_clocks` |
| Play (§3) | Closing a play tab while the engine is thinking reaps the engine process and removes the game/clocks. | `acceptance::play::closing_play_tab_during_engine_thinking_reaps_engine_and_stops_clocks` |
| Puzzles and practice (§3) | Load a puzzle database, filter by theme/rating, solve and resume the persisted session. | `acceptance::puzzles::puzzle_database_filter_themes_solve_and_resume` |
| Puzzles and practice (§3) | Fixed-time practice review schedule matches the committed `ts-fsrs` fixture. | `acceptance::puzzles::practice_review_schedule_matches_ts_fsrs_fixture` |
