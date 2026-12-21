# Product Backlog

**Ranking and status.** The order of the epics below **is** the ranking: Epic 1
has the highest user value and lowest migration risk, and the non-functional
release-readiness items come last because they gate shipping rather than user
capability. Each feature carries a status:

- **Done in GPUI** — implemented on master with automated evidence in the
  [parity checklist](../gpui/parity-checklist.md#routes-and-user-workflows);
  installed-build verification remains a release-readiness gate (R.2) unless
  stated otherwise.
- **Gap** — partially implemented or a documented functional/coverage gap.
- **Deferred** — consciously postponed to a later version or after the first
  stable release.

Acceptance scenarios are in [`docs/gpui/acceptance.md`](../gpui/acceptance.md);
the full workflow inventory with test evidence is the
[parity checklist](../gpui/parity-checklist.md). Epic statements use the form
"As <role> I want <functionality> so that <advantage>." Status labels are
summary judgements; the checklist row is authoritative for test evidence.

## Epic 1: Analyse and annotate games

As a chess player, coach or opening preparer I want to open games on an
analysis board, navigate and edit variation trees, annotate positions and
export snapshots so that I can study, explain and share chess games.

### FEATURE 1.1: Analysis board and move tree

**Status:** Done in GPUI.

- **STORY 1.1.1:** As an analyst I want to play legal moves by clicking,
  dragging or typing coordinates (for example `e2e4`, `a7a8q` + Enter) with
  promotion handling and displayed legal destinations, so that I can enter
  moves quickly.
  - *Acceptance:* moves respect move-method, auto-promote, forced en passant
    and check-highlight preferences; coordinate input defers printable
    shortcuts; tests `tests::keyboard_play_and_comment_focus`,
    `tests::fractional_board_hits_and_stale_results`,
    `pages::board::tests::move_method_drag_ignores_clicks_and_both_allows_them`.
- **STORY 1.1.2:** As an analyst I want to flip the board, navigate moves,
  branches and branching points with the keyboard, undo/redo edits and clear
  shapes, so that I can explore lines without losing my place.
  - *Acceptance:* all Tauri keymap actions are bound; each tab keeps up to 64
    edit snapshots; tests `navigation::tests::branch_navigation_matches_react_store_tests`,
    `tests::navigation_jumps_to_start_and_end`,
    `key_actions::tests::keymap_annotations_panels_eval_blur_shapes_and_copy_pgn`.
- **STORY 1.1.3:** As an analyst I want right-click highlights and arrows with
  colour modifiers stored as PGN `[%csl]`/`[%cal]` marks, so that annotations
  survive saving and reopening.
  - *Acceptance:* repeat gestures remove marks and right-drag annotations are
    undoable (`tests::right_drag_annotations_are_undoable`); shapes round-trip
    through comments (`comment::tests::comment_edits_preserve_hidden_shape_markup_roundtrip`).
- **STORY 1.1.4:** As a user I want notation header toggles (comments,
  variations, table view, blur) and split-board comparison, so that the board
  and move list match how I study.
  - *Acceptance:* per-tab flags persist in the session; tests
    `tests::notation_header_toggles_comments_variations_table_and_blur`,
    `split::comparison_tracks_document_identity`.

### FEATURE 1.2: Variation editing, PGN domain pipeline and export

**Status:** Done in GPUI with a documented PGN parity gap.

- **STORY 1.2.1:** As an analyst I want to edit the tree (play/delete moves,
  promote or delete variations, annotate NAGs, edit comments) with undo/redo,
  so that I can build and clean up variations.
  - *Acceptance:* `ec-domain` owns parsing, legality, edits and navigation;
    acceptance `acceptance::analysis::analysis_gate_edit_save_reopen_undo_redo_and_failures`
    reopens a saved PGN without losing variations or annotations.
- **STORY 1.2.2:** As an analyst I want the editor to parse and export
  annotated PGN (nested variations, starting comments, unknown/symbolic NAGs,
  eval/shape metadata, custom FEN, castling, promotions, malformed fixtures),
  so that games from other tools load and round-trip.
  - *Acceptance:* `apps/ec-gpui/tests/parity.rs` passes all 14 TypeScript PGN
    fixtures plus long comments/escaped tags/illegal SAN/empty PGN; `Tree::to_pgn_with`
    matches React export options.
- **GAP 1.2.3:** No separate token-stream `lex_pgn` API/fixture parity, PGN
  metadata stays as tag pairs instead of typed `GameHeaders`, and
  malformed-input parity is limited to the fixture corpus (no fuzz/full
  TypeScript parser parity). Tracked in parity checklist row 16 and R.8.

### FEATURE 1.3: Comments, annotations and game information

**Status:** Done in GPUI with a spell-check gap.

- **STORY 1.3.1:** As a coach I want rich comments with bold, italic,
  underline, strikethrough, links, headings, lists, blockquote, rule, local
  undo, Markdown source mode and Tiptap-compatible Markdown, so that
  annotations look the same as in En Croissant.
  - *Acceptance:* live styling hides markup when unfocused, Unicode
    editing/clipboard works, hidden shape markup round-trips, and the Tiptap
    serializer fixtures round-trip (`comment::tests::*`).
- **STORY 1.3.2:** As an analyst I want annotation glyph shortcuts 1–6, a full
  Annotate panel and evaluation-bar blur, so that I can classify moves quickly.
  - *Acceptance:* glyph keys map to React NAG semantics;
    `pages::analysis_panel::tests::annotate_panel_full_glyph_set_collapsible_and_sets_nags`.
- **STORY 1.3.3:** As a user I want to edit game tags/custom tags/partial
  dates, synchronise the result, preview and edit PGN, autocomplete FEN and
  opening names, and look up FIDE data from the info panel, so that headers
  stay accurate.
  - *Acceptance:* `info::tests::info_tags_edit_undo_dirty_title_escape_and_tab`,
    `info_custom_tags_partial_dates_and_result_sync`,
    `info_pgn_editor_updates_tree_undo_and_rejects_invalid`,
    `fide_modal_fetches_with_mock_http_and_closes`,
    `info::tests::info_fen_autocomplete_is_debounced_keyboard_navigable_and_selects`.
- **GAP 1.3.4:** Comment spell-check is unsupported because GPUI 0.3 has no
  platform spell-check API; `preferences.spell_check` is persisted/displayed
  but not wired (parity checklist readiness item 2).

### FEATURE 1.4: Position setup, edit position and snapshot export

**Status:** Done in GPUI.

- **STORY 1.4.1:** As an analyst I want a Setup editor to paint pieces and set
  turn/castling/en-passant/counters with validation and opening-name search, so
  that I can analyse arbitrary positions.
  - *Acceptance:* `setup::tests::setup_editor_controls_validation_and_apply`,
    `setup::tests::ep_options_only_offer_legal_squares_and_numeric_fields_validate`,
    `setup::tests::opening_search_is_limited_and_keyboard_navigation_wraps`.
- **STORY 1.4.2:** As an analyst I want Edit Position to apply in place as one
  undoable dirty edit (Cancel/Esc restore) while a separate New Tab Setup still
  opens a new tab, so that setup does not surprise me.
  - *Acceptance:* `setup::tests::edit_position_in_place_applies_as_one_undoable_edit_and_cancel_restores`,
    `setup::tests::setup_from_new_tab_still_opens_a_new_tab_on_apply`.
- **STORY 1.4.3:** As a user I want SVG/PNG board snapshots with my selected
  piece set, board palette and orientation, and SVG FEN recovery, so that I can
  share positions.
  - *Acceptance:* `image_export::tests::exports_png_with_selected_piece_set_board_image_and_palette`,
    `pages::board::tests::camera_menu_offers_svg_and_png_export`; Open recovers
    position/orientation from embedded FEN in exported SVGs.
- **STORY 1.4.4:** As a user I want to open PNG/JPEG/WebP/BMP board images and
  have the optional ChessQ vision model recognise the position into Setup for
  review, so that I can digitise a game from a diagram.
  - *Acceptance:* `ec-services::vision::recognize` and preprocessing tests;
    when the model is missing an explicit Download dialog (with licence/notice
    and network gating) resumes recognition after a verified download; open
    Setup for review, never applies unreviewed.

## Epic 2: Engine analysis

As a player or coach I want to run UCI, cloud and remote engines with multi-PV
lines, tablebase/explorer lookups and generated game reports so that I can
understand positions and my mistakes.

### FEATURE 2.1: Local UCI engine analysis in tabs

**Status:** Done in GPUI.

- **STORY 2.1.1:** As an analyst I want to add one or more saved engines to a
  tab and toggle analysis per tab (1–5 PV lines, Hash capped at half host
  memory), so that only the active tab uses CPU and results stay readable.
  - *Acceptance:* engines do not auto-start until toggled;
    `pages::analysis_panel::tests::engines_do_not_auto_start_until_toggled_and_stream_multipv`,
    `multiple_engines_summary_strip_and_toggle_all`,
    `system::tests::max_hash_is_half_ram_rounded_down_to_power_of_two`.
- **STORY 2.1.2:** As an analyst I want evaluation bars, engine arrows, threat
  arrows on the swapped position, detached eval pinning and an engine-logs
  panel, so that I can interpret engine output.
  - *Acceptance:* `ec_domain::eval_arrows::tests::*`,
    `pages::analysis_panel::tests::threat_toggle_searches_swapped_position_and_builds_arrows`,
    `detached_eval_pins_above_notation_and_persists`,
    `tests::analysis_logs_panel_filters_gui_and_engine_lines`.
- **STORY 2.1.3:** As an analyst I want stale results dropped by
  tab/request generation, cancellation during search/startup, and engines
  killed on close or shutdown, so that results never jump and no processes
  leak.
  - *Acceptance:* mailbox coalesces updates but keeps terminal results/errors
    (`ec-services` analysis tests); `acceptance::analysis::two_tabs_analyse_independently`;
    `acceptance::play::closing_play_tab_during_engine_thinking_reaps_engine_and_stops_clocks`.

### FEATURE 2.2: Cloud, ChessDB and remote engines

**Status:** Done in GPUI.

- **STORY 2.2.1:** As an analyst I want a built-in Lichess Cloud card that
  debounces, caches and changes MultiPV without touching local processes, so
  that I can query cloud evaluations with one click.
  - *Acceptance:* `pages::analysis_panel::tests::cloud_engine_loads_debounces_caches_and_changes_multipv`,
    `cloud_engine_respects_network_gate_and_not_found`.
- **STORY 2.2.2:** As an analyst I want to save ChessDB or Lichess Cloud as
  remote engine profiles in `engines.json` and run them through the shared
  cloud pipeline, so that remote engines appear next to local ones without
  duplicating Lichess.
  - *Acceptance:* `pages::engines::tests::cloud_tab_adds_persists_and_reloads_remote_engines`,
    `crates/ec-accounts/tests/network.rs::chessdb_*` (mock HTTP only);
    saved remote engines respect the network setting.

### FEATURE 2.3: Game report generation

**Status:** Done in GPUI.

- **STORY 2.3.1:** As a coach I want a Generate report dialog with engine,
  Depth/Time/Nodes go mode (default Time 500), reversed, novelty and variations
  options persisted in preferences, so that reports match React defaults.
  - *Acceptance:* `review::flow_tests::*`; empty-engine state links to Engines;
    novelty requires a reference database and is disabled with explanation
    otherwise.
- **STORY 2.3.2:** As a coach I want report generation to run off the UI
  thread with progress/cancel, apply as one undoable dirty edit, and show
  accuracy/ACPL, annotation counts and an interactive eval graph (including
  WDL when the engine reports it), so that I can review the analysis.
  - *Acceptance:* `review::flow_tests::generate_report_writes_eval_comments_nags_and_summary`,
    `review::flow_tests::*` cancel/failure leave the tree unchanged;
    `report::tests::report_series_uses_stored_wdl_and_wdl_tooltip`; WDL stays
    in memory only and PGN export remains React-compatible.

### FEATURE 2.4: Tablebase and opening explorer

**Status:** Done in GPUI.

- **STORY 2.4.1:** As an analyst I want a Lichess tablebase card that debounces
  lookups, caches results and plays tablebase moves on click, so that endgames
  are easy to study.
  - *Acceptance:* `pages::tablebase::tests::tablebase_card_loads_debounces_caches_and_plays_moves`;
    network setting and error states respected.
- **STORY 2.4.2:** As an analyst I want the Database panel's Local / Lichess
  All / Lichess Masters explorer with Stats, Games and Options tabs, persisted
  options, authentication warning, rate-limit/error states and stale-request
  dropping, so that opening study works from local databases or online.
  - *Acceptance:* Local needs a reference database and the AIX extension for
    position search (graceful message if missing);
    `pages::databases::tests::database_panel_*`; Lichess requests send a token
    only when one is in the credential store; network disable gates all
    requests.

## Epic 3: Files, sessions and safe saving

As a user I want to open, edit and save PGN games without ever overwriting
unrelated data, and resume my workspace after a restart, so that I never lose
work.

### FEATURE 3.1: New-tab chooser, opening games and recent files

**Status:** Done in GPUI.

- **STORY 3.1.1:** As a user I want a New Tab chooser with Play Chess, Analysis
  Board, New Repertoire, Import Game and Puzzles cards plus recent files, so
  that I can start any workflow from one place.
  - *Acceptance:* `pages::new_tab::tests::new_tab_layout_cards_empty_state_and_single_tab_context`;
    cards convert the tab in place; opening a file/URL replaces an untouched
    New Tab; recent files prune missing entries and show repertoire due badges.
- **STORY 3.1.2:** As a user I want to open PGN files from a dialog, CLI/file
  URLs, drag-and-drop, recent files, deep-link import or collection rows, and
  switch games inside a multi-game PGN, so that files are easy to reach.
  - *Acceptance:* `tests::launch_actions_open_pgn_files_and_report_bad_links`,
    `tests::drag_and_drop_opens_pgn_files_and_ignores_other_paths`,
    `key_actions::tests::previous_next_game_switch_active_tab_and_confirm_dirty`.
- **STORY 3.1.3:** As a user I want the Files page to browse the document
  directory with recursive scan, `.info` sidecars, search/filter/sort, no-clobber
  create/rename/duplicate/delete, drag-move with conflict dialog and Open/Change
  folder, so that my PGN library is manageable in-app.
  - *Acceptance:* `files::tests::move_moves_pgn_with_sidecar_and_refuses_overwrite`,
    `pages::files::tests::create_never_overwrites_and_duplicate_is_unique`,
    `rename_refuses_collision_and_updates_sidecar`,
    `delete_requires_explicit_confirmation`,
    `files_dialog_focus_order_and_escape_restore_opener`.

### FEATURE 3.2: Safe in-place saving and no-clobber Save As

**Status:** Done in GPUI.

- **STORY 3.2.1:** As a user I want Ctrl/Cmd+S to save the active game back
  into its opened file atomically (and prompt Save As for untitled tabs), so
  that editing feels normal and existing files are never corrupted.
  - *Acceptance:* serialized PGN is re-parsed and semantically compared before
    writing; temporary file in the same directory + fsync + rename; file
    permissions preserved; only game N's byte range changes in a multi-game
    PGN (other bytes, BOM, mixed/CRLF line endings kept); canonical path fixed
    at open so symlink swaps cannot redirect saves.
- **STORY 3.2.2:** As a user I want explicit Save As (Ctrl/Cmd+Shift+S) to
  always prompt and create a new file without overwriting existing files or
  symlinks, so that I can branch to a copy safely.
  - *Acceptance:* `save::tests::in_place_*`,
    `tests::save_in_place_keeps_other_games_and_save_as_never_clobbers`;
    Save As export contains only the active game.
- **STORY 3.2.3:** As a user I want external-change, read-only, encoding and
  conflict errors to be detected and never silently bypassed, so that
  concurrent edits and legacy files are protected.
  - *Acceptance:* fingerprint (length, mtime, content hash) mismatch triggers
    **The file changed on disk** with Overwrite/Save As…/Cancel; read-only
    offers Save As; unrepresentable characters in legacy Latin-1 files are
    refused with Save As; database-origin tabs save through `write_db_game`
    (`tests::external_change_shows_conflict_dialog_and_overwrite_proceeds`,
    `tests::read_only_file_is_refused_and_offers_save_as`).

### FEATURE 3.3: Auto-save

**Status:** Done in GPUI.

- **STORY 3.3.1:** As a user I want auto-save (on by default, debounced ~1 s)
  for dirty analysis tabs with a PGN file or managed database origin, flushed on
  tab close, game switch and quit, so that my edits survive crashes.
  - *Acceptance:* `autosave::tests::debounces_and_coalesces_multiple_edits`,
    `multi_game_auto_save_keeps_other_games_byte_identical`,
    `close_and_game_switch_flush_without_prompt`,
    `quit_flushes_all_dirty_file_tabs`.
- **STORY 3.3.2:** As a user I want a failed auto-save (external change,
  read-only, encoding) to pause that tab's auto-save with a non-modal notice
  offering Save As… (and Overwrite only for external changes on explicit
  click), so that nothing is overwritten unprompted.
  - *Acceptance:* `autosave::tests::external_change_pauses_with_notice_and_explicit_overwrite`,
    `read_only_auto_save_pauses_without_dialog_or_write`,
    `untitled_tabs_are_never_auto_saved`,
    `acceptance::analysis::auto_save_debounce_pauses_on_external_change_and_overwrites_on_click`.
- **STORY 3.3.3:** As a user I want file/database save I/O off the UI thread,
  with newer edits staying dirty for the next pass and a Saving… status on
  close/quit flush, so that large files do not freeze the board.
  - *Acceptance:* background saves are tagged in perf frames; a failed save
    keeps the tab open with the notice.

### FEATURE 3.4: Session persistence and workspace restore

**Status:** Done in GPUI.

- **STORY 3.4.1:** As a user I want `<profile>/tabs.json` to persist open tabs
  (trees incl. unsaved edits, dirty flag, title, origin, fingerprint, board
  orientation, current position), active tab, side-panel tab and Mosaic
  wide/compact layouts, written atomically off the UI thread with ordered
  snapshots, so that a restart restores my workspace.
  - *Acceptance:* `session::tests::session_round_trip_restores_tabs_trees_dirty_active_orientation_and_panel`,
    `session_restores_missing_origin_as_unsaved_and_keeps_tree`,
    `session_debounces_tab_changes_to_disk`;
    `layout::tests::mosaic_splitters_drag_keyboard_persist_and_restore_wide_and_compact`,
    `old_or_damaged_layouts_load_and_repair_without_quarantine`.
- **STORY 3.4.2:** As a user I want a corrupt `tabs.json` quarantined as
  `tabs.json.corrupt-<timestamp>` (never deleted) and reported, and missing
  origin files to keep the tree marked unsaved, so that damage is recoverable.
  - *Acceptance:* `session::tests::corrupt_tabs_json_is_moved_aside_and_reported`;
    fingerprints restore the external-change baseline after restart.
- **STORY 3.4.3:** As a user I want Play tabs persisted as a snapshot that
  reopens for review without restarting engines or clocks, so that a restart is
  safe. *Known limitation:* live Play clocks/engines never resume (see FEATURE
  5.4).

### FEATURE 3.5: Tabs workspace

**Status:** Done in GPUI.

- **STORY 3.5.1:** As a user I want to create, select, cycle, rename (F2 or
  double-click), duplicate, reorder by drag, close by middle-click or
  Ctrl/Cmd+W, toggle sidebar/tab bar, and access a context menu, so that many
  games can be handled comfortably.
  - *Acceptance:* `tabs::tests::rename_tab_inline_f2_double_click_and_escape`,
    `context_menu_and_middle_click_operate_on_tabs`,
    `duplicate_tab_clones_tree_title_and_origin`,
    `drag_reorder_tab_bar_sidebar_toggles`;
    Play duplicate copies setup/snapshot without starting.
- **STORY 3.5.2:** As a user I want dirty close to offer Cancel / Close Without
  Saving / Save and Close (or flush silently when auto-save succeeds), and
  closing a tab to cancel analysis, abort live games and reap engines, so that
  no work is lost and no processes leak.
  - *Acceptance:* `tests::dirty_close_and_save_dialogs`,
    `tests::tab_close_button_closes_by_index`,
    `pages::play::tests::closing_tab_during_engine_thinking_reaps_processes`;
    closing the last tab opens a New Tab chooser
    (`tests::closing_last_tab_opens_new_tab`).

## Epic 4: Game databases

As a player, coach or opening preparer I want to import, browse, search and edit
DuckDB chess databases and export games/collections so that I can study large
game collections and my own games.

### FEATURE 4.1: Database list, import, catalog and maintenance

**Status:** Done in GPUI.

- **STORY 4.1.1:** As a user I want an Add database dialog with Web catalog,
  Import PGN (`.pgn`, `.pgn.zst`, `.pgn.bz2`) and Open existing
  (`.duckdb`/`.db3`) tabs, progress and cancel, so that any database can be
  brought into my profile.
  - *Acceptance:* `pages::databases::tests::add_dialog_web_catalog_error_retry_and_install_selects`,
    `import_browse_sort_filter_open_edit_export_and_delete`,
    `cancel_import_mid_way_and_reopen`; new databases live under
    `<profile>/databases/`; catalog installs use a temp file and never overwrite.
- **STORY 4.1.2:** As a user I want external databases treated read-only, legacy
  SQLite databases converted on a temporary copy, and edit-info/delete/compact
  maintenance guarded by confirmation, so that shared libraries are never
  modified unexpectedly.
  - *Acceptance:* `external_database_stays_read_only`,
    `legacy_conversion_works_on_a_copy`;
    `acceptance::databases::databases_import_browse_edit_export_cancel_and_reopen`.

### FEATURE 4.2: Browse, query, players, tournaments and collections

**Status:** Done in GPUI.

- **STORY 4.2.1:** As an analyst I want virtualized Games, Players and Events
  tables with sort/filter/paging, collapsible filter panels, player profile
  and FIDE dialog, and position/FEN piece editor/Scoutfish search, so that I
  can find games by player, rating, date, result, event or position.
  - *Acceptance:* `database_position_filter_piece_editor_and_scoutfish_modal`,
    `database_games_filters_collapse_persists_per_view`,
    `database_player_profile_tabs_openings_and_fide_dialog`,
    `position_search_without_extension_shows_message`,
    `position_search_stats_and_games`.
- **STORY 4.2.2:** As an analyst I want a game preview, row selection with
  collections (export/copy/delete), PGN export that never overwrites a file,
  and opening a game in an analysis tab, so that database study flows into
  analysis.
  - *Acceptance:* export to PGN refuses existing files; double-click/Enter
    opens an analysis tab; games from the managed profile database can be saved
    back through `write_db_game` while external databases remain read-only.

### FEATURE 4.3: Database-origin analysis tabs

**Status:** Done in GPUI.

- **STORY 4.3.1:** As an analyst I want Ctrl/Cmd+S and auto-save on a game
  opened from a database to route through Save to database, with read-only
  refusals surfaced, so that database edits are as safe as file edits.
  - *Acceptance:* database-origin tabs keep `DatabaseOrigin` metadata and use
    `write_db_game`; cancellation of long database jobs leaves a refreshed,
    reopened usable partial database.

## Epic 5: Play against engines

As a player I want to set up and play timed games against engines or a human
with clocks, premoves, takebacks and opening books, and then analyse the game,
so that I can practise and review.

### FEATURE 5.1: Play setup and starting positions

**Status:** Done in GPUI.

- **STORY 5.1.1:** As a player I want to configure sides, human/engine players,
  time presets (`1+0` … `15+10`) or custom minutes/increment, a starting FEN
  (validated and graphically editable), an optional `.pgn`/`.epd`/`.bin`/`.zip`
  opening book, an engine from the library and engine go mode (time, depth or
  nodes), so that games start the way I want.
  - *Acceptance:* `pages::play::tests::fen_validation_and_piece_editor_update_starting_position`,
    `play_setup_choices_persist_and_restore_from_preferences`,
    `play_from_here_opens_setup_with_current_fen`,
    `duplicate_play_tab_copies_settings_and_setup_without_starting`.
- **STORY 5.1.2:** As a player I want Polyglot (`bin`) and PGN/EPD opening
  books limited by `max_ply`, so that engine/player openings can be drilled
  from a chosen book.
  - *Acceptance:* `crates/ec-game/src/book.rs` selection/load tests; book
    enablement and path persist in preferences.

### FEATURE 5.2: Live game, clocks and controls

**Status:** Done in GPUI.

- **STORY 5.2.1:** As a player I want `ec-game::GameManager` to own legality,
  clocks and move state, with click/drag/typed moves, premoves while the engine
  thinks, takeback, resign, draw offer/accept/decline, abort and timeout, so
  that the game is authoritative and clocks stop when it ends.
  - *Acceptance:* `pages::play::tests::timed_game_move_takeback_timeout_shows_game_over`,
    `board_moves_from_both_sides_play_sounds`,
    `premove_is_queued_while_engine_thinks_and_applied`;
    `acceptance::play::play_timed_engine_game_takeback_resignation_timeout_and_clocks`.
- **STORY 5.2.2:** As a player I want game-over dialogs with result and reason,
  Play again with the same settings, board preference parity and an Analyze
  action opening the game in a new analysis tab, so that a finished game flows
  into review.
  - *Acceptance:* `play_again_restarts_with_same_settings_after_game_over`,
    `play_board_preferences_follow_settings`,
    `play_board_move_method_dests_forced_ep_and_check`,
    `play_board_shapes_snap_and_erase_preferences`,
    `play_board_piece_animation_follows_preference`.
- **STORY 5.2.3:** As a player I want engine events tagged by game id and
  generation, with stale/foreign events ignored, so that an aborted or previous
  game cannot affect the current board.
  - *Acceptance:* `crates/ec-game/src/events.rs` channel sink and manager
    tests; `crates/ec-game/src/manager.rs` game/clock/game-over event tests.

### FEATURE 5.3: Engine cleanup and lifecycle

**Status:** Done in GPUI.

- **STORY 5.3.1:** As a user I want closing a Play tab or quitting to abort the
  game and reap engine processes during setup/thinking, so that no orphan
  engines remain.
  - *Acceptance:* `pages::play::tests::closing_tab_during_engine_thinking_reaps_processes`,
    `acceptance::play::closing_play_tab_during_engine_thinking_reaps_engine_and_stops_clocks`;
    installed cleanup on Windows remains a release gate (R.2).

### FEATURE 5.4: Restore of live Play tabs

**Status:** Gap / Deferred (known limitation).

- **GAP 5.4.1:** As a user I want a restored Play tab to reopen as a finished,
  reviewable snapshot without resuming live clocks or engines, so that a
  restart is safe. This is less than full live-session restoration (no live
  engine/clocks resume; timestamped in the parity checklist rows 11/13).

## Epic 6: Puzzles and repertoire training

As a player I want to solve puzzles and train my opening repertoire with FSRS
spaced repetition so that I improve tactics and remember my lines.

### FEATURE 6.1: Puzzle databases and solving

**Status:** Done in GPUI.

- **STORY 6.1.1:** As a player I want to add puzzle databases from the catalog,
  from files or from `<profile>/puzzles/`, delete them with confirmation, and
  filter by rating range and theme, so that I can focus training.
  - *Acceptance:* `pages::puzzles::tests::add_dialog_offline_error_retry_and_catalog_install`,
    `cancel_catalog_download_removes_partial_file`,
    `configured_puzzles_directory_is_scanned`,
    `crates/ec-puzzles/tests/puzzles.rs::filters_by_rating_range_theme_and_limit`.
- **STORY 6.1.2:** As a player I want to solve with the opponent's first move
  auto-played, see correct/incorrect feedback, use progressive hints
  (square/arrow/off), view/replay the solution, jump/new puzzle/clear session,
  and resume the persisted queue/results after restart, so that training is
  continuous.
  - *Acceptance:* `pages::puzzles::tests::filter_solve_correct_incorrect_hint_solution_and_delete`,
    `puzzle_moves_and_replay_play_sounds`,
    `session_resumes_after_restart`,
    `acceptance::puzzles::puzzle_database_filter_themes_solve_and_resume`;
    puzzle board preferences follow settings.
- **STORY 6.1.3:** As a player I want my puzzle database list, selection,
  rating/theme filters, progressive/hide-rating, jump-to-next and track-time
  settings persisted in `puzzles.json`, and the session in
  `puzzle-session.json`, so that settings survive restarts.
  - *Acceptance:* Puzzle sessions use `ec_puzzles::PuzzleSession`; puzzle
    solving does not force an FSRS schedule (FSRS belongs to repertoire
    practice).

### FEATURE 6.2: Repertoire practice with spaced repetition

**Status:** Done in GPUI.

- **STORY 6.2.1:** As an opening preparer I want a Practice panel for
  repertoire files (`.info` type `repertoire` or an existing deck), with a
  deck built/synced from my repertoire tree, orientation/start from PGN tags,
  progress/due/unseen counts and session stats, so that I can drill my lines.
  - *Acceptance:* `pages::practice::tests::deck_builds_grades_and_persists_across_correct_and_incorrect`,
    `pages::practice::tests::imported_migration_deck_and_settings_load`,
    `crates/ec-practice/tests/deck.rs::*`,
    `crates/ec-practice/tests/repertoire.rs::*`.
- **STORY 6.2.2:** As a player I want the board to ask for my repertoire move,
  accept correct moves into the Again/Hard/Good/Easy rating phase (keys 1–4,
  FSRS intervals, optional auto-difficulty), reschedule incorrect moves as
  Again without adding them to the tree, and support full-repertoire mode,
  Reset, positions/logs modals and sounds, so that grading matches ts-fsrs.
  - *Acceptance:* `acceptance::puzzles::practice_review_schedule_matches_ts_fsrs_fixture`,
    `crates/ec-practice/tests/parity.rs::matches_committed_typescript_practice_fixture`.
- **STORY 6.2.3:** As a user I want decks persisted as compact `ec-practice`
  JSON in `<profile>/practice/decks.json` under `deck-<file>-<game>` and
  settings in `practice/settings.json`, compatible with migrated decks, so that
  progress survives restarts and import.
  - *Acceptance:* `pages::practice::tests::build_rows_*`; settings keys
    `coverage_min_games` and `auto_difficulty`.

### FEATURE 6.3: Repertoire Build view

**Status:** Done in GPUI (requires a reference database/AIX extension, matching
React).

- **STORY 6.3.1:** As an opening preparer I want a Build view with tree stats,
  side/start info, current-position moves, reference-database status and
  practice settings (coverage minimum games, auto-difficulty), presets/start/
  gaps/coverage/rare toggle and response rows, so that I can review and extend
  my repertoire.
  - *Acceptance:* `pages::practice::tests::build_view_presets_mark_start_and_before_start_paper`,
    `build_rows_rare_toggle_gaps_and_move_clicks`,
    `build_response_rows_and_no_moves_state`;
    coverage recomputes with reference database queries and cancellation/
    generation guards; without the AIX extension the panel reports a clear
    state.

## Epic 7: Online accounts and imports

As a user I want to link my Lichess and Chess.com accounts, import games from
accounts, files, links, FEN or images, and view ratings/FIDE data, so that I
can analyse my own games in one place.

### FEATURE 7.1: Account linking and credential storage

**Status:** Done in GPUI.

- **STORY 7.1.1:** As a user I want to add Lichess accounts by username, token
  or browser OAuth (PKCE) and Chess.com accounts by username, grouped under an
  optional player alias, so that my accounts are easy to manage.
  - *Acceptance:* `pages::accounts::tests::add_chesscom_download_incremental_and_sign_out`,
    `lichess_token_sign_in_stores_token_and_sign_out_removes_it`,
    `crates/ec-accounts/tests/service.rs`.
- **STORY 7.1.2:** As a privacy-conscious user I want tokens stored only in the
  OS keychain with no plaintext fallback, `accounts.json` token-free, clear
  errors if the keychain is unavailable, working public accounts without a
  keychain, and sign-out deleting the credential and account, so that
  credentials stay protected.
  - *Acceptance:* `public_accounts_work_without_a_keychain`,
    `token_sign_in_without_a_keychain_explains_the_fix`;
    `LichessSession::access_token` is skipped by serde.

### FEATURE 7.2: Account cards, ratings and game downloads

**Status:** Done in GPUI.

- **STORY 7.2.1:** As a user I want account cards with Lichess perfs or
  Chess.com stats, progress deltas, authenticated badge, downloaded/total
  counts, progress bar, last update, refresh/download/sign-out, and Overview/
  Ratings/Openings panels with website/account selectors, alias rename and FIDE
  header/dialog, so that I can track my accounts.
  - *Acceptance:* `personal_card_tabs_selectors_fide_header_openings_and_alias_rename`;
    ratings/activity panels use persisted token-free sessions.
- **STORY 7.2.2:** As a user I want incremental game downloads into
  `<username>_lichess.duckdb` / `<username>_chesscom.duckdb` in the native
  profile's `databases/` folder with live progress and cancel, so that new
  games are fetched without duplicates.
  - *Acceptance:* `add_chesscom_download_incremental_and_sign_out`,
    `cancelling_a_download_leaves_no_database`; downloads use
    `timestamp_ms`, `DbService::convert_pgn` and `delete_empty_games`.

### FEATURE 7.3: Import Game dialog and deep-link import

**Status:** Done in GPUI.

- **STORY 7.3.1:** As a user I want a Home → Import Game dialog with PGN paste
  (validated, save and overwrite guard), file selection, Game URL import from
  Lichess/Chess.com, FEN tab and image recognition (opens Setup for review), so
  that I can bring in a single game from wherever I found it.
  - *Acceptance:* `pages::accounts::tests::import_game_from_url_on_home_dialog`,
    `import_dialog_pgn_paste_validation_save_and_overwrite_guard`,
    `import_dialog_file_selection_and_fen_tab`,
    `deep_link_import_opens_game_tab`.
- **GAP 7.3.2:** Installed browser OAuth, OS keychain and real network runtime
  verification are pending, and the shipping e2e suite has no account coverage
  (parity checklist row 8, release gate R.2).

## Epic 8: Engine and resource management

As a user I want to add, configure and download engines, databases and puzzle
sets, and have bundled resources resolve reliably, while nothing downloads or
executes without my explicit action.

### FEATURE 8.1: Engine library

**Status:** Done in GPUI.

- **STORY 8.1.1:** As a user I want to add a trusted local UCI executable or
  pick one from the Download catalog, run a UCI handshake to autodetect
  name/author/options, and choose a configured engines directory, so that
  engines are easy to install.
  - *Acceptance:* `pages::engines::tests::add_edit_persist_reload_delete_engine`,
    `add_engine_download_catalog_installs_detects_options_and_selects`,
    `handshake_reports_missing_or_broken_engine_without_leaking_processes`,
    `configured_engines_directory_is_used`; archives install to a temp path and
    0755 on Unix; never overwrite existing files.
- **STORY 8.1.2:** As a user I want to edit engine name/version/ELO/options
  (spin/string/combo/check/button, `UCI_Chess960` fixed), MultiPV 1–5, reset,
  duplicate, inspect/copy JSON and delete with confirmation, so that engine
  profiles are controllable.
  - *Acceptance:* profiles persist in `<profile>/engines.json` and are never
    started automatically on restart; Detect options explicitly re-runs the
    handshake; analysis/Play/report pickers share this library.

### FEATURE 8.2: Download catalogs and network gating

**Status:** Done in GPUI.

- **STORY 8.2.1:** As a user I want Add Engine Download, and Puzzle/Database
  Web catalog dialogs, to fetch their catalog when opened, show cards with
  details, install with progress/cancel and retry offline errors, so that
  resources are one action away.
  - *Acceptance:* `pages::engines::tests::add_engine_download_catalog_installs_detects_options_and_selects`,
    `pages::databases::tests::add_dialog_web_catalog_error_retry_and_install_selects`,
    `pages::puzzles::tests::add_dialog_offline_error_retry_and_catalog_install`,
    `cancel_catalog_download_removes_partial_file`; catalogs use upstream hosts
    (`www.encroissant.org`), debug-only mocks
    (`EC_GPUI_CATALOG_MOCK`, `EC_GPUI_EXPLORER_MOCK`) are honoured only in
    debug builds, nothing downloads without user action, and the network
    setting gates requests.

### FEATURE 8.3: Packaged resources and asset licensing

**Status:** Done in GPUI; optional vision model download (ADR-013, 2026-12-21).

- **STORY 8.3.1:** As a user I want the packaged AIX DuckDB extension, sound
  collections, icons and board/piece assets to be packaged per target and
  resolved by the shared resolver (env override → executable relative → macOS
  Resources → Linux `/usr/lib/ec-gpui` + `$APPDIR` → legacy AIX paths → repo dev
  paths), while the optional 63 MB ChessQ model is not packaged and resolves as
  `EC_VISION_MODEL` → `<profile>/models/chessq-lite-v4.safetensors` → debug-only
  repo copy, so that GPUI installers ship no non-commercial model and users can
  opt into verified recognition.
  - *Acceptance:* `resources.rs` layout tests for macOS/Windows/Linux deb/
    AppImage; missing AIX extension yields a clear message and normal database
    browsing still works; the freely licensed Cburnett set stays the default
    and all 25 piece sets remain available ([ADR-007](../architecture/09_architecture_decisions.md),
    [ADR-013](../architecture/09_architecture_decisions.md)); vision tests cover
    verified success, checksum/temp cleanup, cancel, network-disabled refusal,
    missing-model dialog/no-request, resolution order and Settings row states.
- **STORY 8.3.2:** As a maintainer I want licence notices for the optional
  ChessQ model (PolyForm Noncommercial; embedded in `assets/vision/` and written
  beside the downloaded model), Staunty pieces, Tabler icons and board textures
  recorded beside the assets, so that redistribution terms are traceable and
  the 2026-12-21 non-commercial decision stays auditable.

## Epic 9: Migration from En Croissant (Tauri)

As an existing En Croissant user I want to import my preferences, engines,
settings, open tabs and practice decks from the Tauri app (or the GPUI preview
profile) without modifying the source profile, so that switching to Tempozug
keeps my setup and an intact rollback path.

### FEATURE 9.1: First-run welcome and Tauri detection

**Status:** Done in GPUI.

- **STORY 9.1.1:** As a new user I want a welcome screen on first launch (no
  `preferences.json` and no marker) with language and theme selection plus
  **Import from En Croissant (Tauri)** or **Start fresh**, so that I can choose
  how to begin.
  - *Acceptance:* `welcome::tests::first_run_shows_welcome_screen_and_controls`,
    `acceptance::migration::welcome_import_from_tauri_app_data_folder_reloads_workspace`;
    seeded `preferences.json`, the `first_run_done` marker and `EC_GPUI_PERF`
    runs skip the welcome; locale defaults to the OS locale on first run.
- **STORY 9.1.2:** As a privacy-conscious user I want Tauri data detection to
  only `stat` the default Tauri app-data directory (`org.encroissant.app`) and
  never read Tauri files, and the welcome to pre-fill the import wizard, so that
  detection has no side effects.
  - *Acceptance:* `welcome::tests::tauri_app_data_paths_and_detection_only_stat_the_directory`,
    `welcome::tests::stable_builds_detect_tauri_profile_using_tauri_bundle_id`.

### FEATURE 9.2: Exporter JSON and manual folder import

**Status:** Done in GPUI with a documented manual-folder gap.

- **STORY 9.2.1:** As a migrating user I want Settings → Import (and Help →
  Import from En Croissant…) to accept an exporter JSON snapshot or a Tauri
  app-data folder read-only, preview imported/skipped/unsupported counts and
  expandable item lists with reasons, and Apply atomically to the GPUI profile
  (`preferences.json` incl. locale/theme/board/sound/shortcuts/recent/engine
  paths, `engines.json`, `puzzles.json`, `databases.json`, `tabs.json`,
  `practice/settings.json`, `practice/decks.json`, `directories.json`), so that
  a switch is transparent.
  - *Acceptance:* `crates/ec-migration/tests/migration.rs::full_snapshot_maps_allowlisted_preferences_and_reports_gaps`,
    `invalid_values_are_skipped_individually_without_aborting`,
    `migration::tests::fixture_apply_writes_all_gpui_profile_stores`,
    `licensed_piece_sets_are_imported_and_unlicensed_ones_reported`.
- **STORY 9.2.2:** As a migrating user I want skipped items reported with
  reasons, credentials/secrets rejected by allowlist, **Retry skipped** to
  re-read the same source, and missing-tree tabs reported, so that nothing is
  silently lost.
  - *Acceptance:* `ImportReport` carries only key paths/reasons (never raw
    secret values); `manual_tauri_folder_import_reads_engines_and_databases_and_reports_storage`;
    Tauri profile is never modified.
- **GAP 9.2.3:** Manual folder import cannot read WebView
  `localStorage`/`sessionStorage`
  ([`crates/ec-migration/src/folder.rs`](../../crates/ec-migration/src/folder.rs));
  a real Tauri-profile rehearsal on every target is pending (R.3).

### FEATURE 9.3: Tabs, layout, explorer options and remote engines migration

**Status:** Done in GPUI.

- **STORY 9.3.1:** As a migrating user I want open tabs with trees to reopen as
  analysis tabs (missing-tree tabs skipped and reported), Mosaic
  `windowsState`/`compactWindowsState` mapped into `tabs.json` v2 when tabs are
  present (else `NoSessionTabs`), and old/damaged layouts repaired without
  quarantining the session, so that my workspace looks familiar.
  - *Acceptance:* `crates/ec-migration/tests/migration.rs::layout_fixture_maps_wide_and_compact_mosaic_state_to_migrated_tabs`,
    `migration::tests::layout_fixture_applies_to_tabs_json_and_restores_workspace`,
    `layout::tests::old_or_damaged_layouts_load_and_repair_without_quarantine`.
- **STORY 9.3.2:** As a migrating user I want React remote engines (ChessDB /
  Lichess Cloud) mapped with validation into `engines.json`, Lichess/Masters
  explorer options parsed from `lichess-all-options`/`lichess-master-options`
  into `database-panel.json`, and removed 3D board/piece names normalised to
  licensed 2D defaults with a reported reason, so that old preferences still
  make sense.
  - *Acceptance:* `crates/ec-migration/tests/migration.rs::remote_engines_map_chessdb_and_lichess_with_validation`,
    `keybinds.rs::tauri_action` maps all 37 Tauri keymap actions.

### FEATURE 9.4: GPUI profile export and preview→stable profile migration

**Status:** Done in GPUI.

- **STORY 9.4.1:** As a GPUI user I want a versioned, allowlisted GPUI profile
  export snapshot (preferences, keybinds, recent files, directories and opt-in
  open-tabs/tree snapshot) that never overwrites an existing file, so that
  settings are portable/backup-able.
  - *Acceptance:* `migration::tests::export_snapshot_roundtrips_and_never_overwrites`;
    credential keys excluded.
- **STORY 9.4.2:** As a preview user upgrading to stable **Tempozug** I want
  the first stable launch to copy the known preview stores from
  `ec-gpui-preview` into `tempozug` via a private staging directory, fsync,
  JSON/size/hash verification and atomic rename with a `profile_migration.json`
  marker, leaving preview untouched as backup and falling back to the welcome
  screen on failure, so that my preview data follows me safely.
  - *Acceptance:* `profile_migration::tests::*` incl.
    `verifies_staged_copy_and_rejects_mismatch`;
    `EC_GPUI_PROFILE` override skips the migration; the Tauri profile is never
    consulted here; preview→stable and rollback runbook is
    [`docs/gpui/packaging.md#default-switch`](../gpui/packaging.md#default-switch).

## Epic 10: Desktop integration and personalisation

As a desktop user I want the native app to integrate with my operating system
(menus, shortcuts, file association, deep links, single instance, window
state), respect my appearance/language/sound choices and be accessible, so that
it feels like a first-class desktop tool.

### FEATURE 10.1: App shell, menus and configurable shortcuts

**Status:** Done in GPUI.

- **STORY 10.1.1:** As a user I want a sidebar (Home, Board, Play, Puzzles,
  Accounts, Files, Databases, Engines, Settings), tab bar, status line, About
  dialog, logs/clear saved data and toasts, so that the window matches the
  Tauri shell.
  - *Acceptance:* `data::tests::about_dialog_opens_and_closes`,
    `data::tests::logs_append_under_profile_and_clear_only_removes_saved_json_stores`,
    `clear_saved_data_prompts_and_resets_profile`,
    `shell::tests::toast_queue_renders_and_dismisses`,
    `shell::tests::sidebar_places_home_first_and_keeps_relative_order`.
- **STORY 10.1.2:** As a user I want native menus on macOS plus an in-app
  File/View/Help fallback (hidden on macOS), with all 37 Tauri keymap actions
  mapped, editable shortcuts with conflict detection applied live, and text
  inputs suppressing global shortcuts, so that keyboard workflows match.
  - *Acceptance:* `menus::tests::menu_groups_match_the_react_structure`,
    `native_menus_include_the_same_groups_and_items`,
    `shortcuts::tests::refresh_applies_shortcut_changes_without_restart`,
    `default_configuration_is_complete_and_conflict_free`,
    `custom_preferences_override_defaults_and_text_inputs_suppress_shortcuts`.

### FEATURE 10.2: Window, launch, single instance and updates

**Status:** Done in GPUI; in-app updater deferred.

- **STORY 10.2.1:** As a user I want window size/position/maximized state
  persisted in `window.json` and clamped to a visible display, PGN drag/drop,
  CLI/`file://` launch, a single running instance via a loopback socket with a
  random token file (mode 0600/0700 on Unix, validated sizes, no shell), and
  channel-specific deep links (`tempozug://import?url=…` stable;
  `encroissant-preview://` + legacy `encroissant://` preview), so that the app
  behaves like a native desktop program.
  - *Acceptance:* `window_state::tests::*`, `tests::window_state_attaches_and_records_bounds`,
    `launch.rs` parsing tests (`encroissant-preview://`/`tempozug://` reject
    unsupported hosts/schemes), `instance.rs` forwarding tests;
    installed registration is release gate R.2.
- **STORY 10.2.2:** As a user I want Help → Check for updates to run only on
  request with network enabled, read the channel-specific public GitHub release
  list (`gpui-v*` preview; `tempozug-v*` only stable, ignoring `v*`/`gpui-v*`)
  and open the release page, so that it never downloads or installs silently.
  - *Acceptance:* `updates::tests::preview_channel_picks_newest_published_gpui_release`,
    `stable_channel_reads_tempozug_v_tags_only_from_the_same_release_list`,
    `update_check_dialog_reports_status_and_respects_network_setting`.
- **DEFERRED 10.2.3:** In-app updater download/install/rollback is deferred
  until after the first stable release and never reuses Tauri's updater
  keys/feed ([ADR-010](../architecture/09_architecture_decisions.md)).

### FEATURE 10.3: Settings and personalisation

**Status:** Done in GPUI with two preference gaps.

- **STORY 10.3.1:** As a user I want Settings with section navigation, search,
  keyboard focus order, light/dark appearance, accent colour and font size
  scaling, board colours/piece sets (25 licensed 2D sets, 27 embedded board
  textures)/coordinates/notation/highlight/destinations/move-method/animation,
  sounds and volume preview, directories, network toggle, auto-save and
  keybinds, so that I can tune the app and changes persist live.
  - *Acceptance:* `pages::settings::tests::react_sections_and_controls_are_present_and_persisted`,
    `settings_search_finds_new_rows`,
    `settings_keyboard_tab_order_reaches_sections_and_first_control`,
    `custom_directories_apply_live_and_keep_external_databases_read_only`,
    `pieces::tests::registry_and_excluded_sets_are_consistent`,
    `board_images::tests::all_27_board_images_are_embedded_with_licence_notice`.
- **STORY 10.3.2:** As a user I want stale 3D preferences to normalise to
  licensed 2D defaults and 3D controls to be hidden, so that removed non-free
  assets are not referenced ([ADR-007](../architecture/09_architecture_decisions.md)).
  - *Acceptance:* `pages::settings::tests::settings_hides_3d_controls_and_keeps_migrated_preference`.
- **GAP 10.3.3:** `preferences.spell_check` is persisted/displayed but not
  wired (no GPUI 0.3 platform spell-check API), and `telemetry_enabled` is
  persisted/migrated but no analytics client exists; the title-bar
  Native/Custom row is not applicable (GPUI native decorations). See parity
  checklist readiness items 2, 9 and row 9.

### FEATURE 10.4: Localisation

**Status:** Done in GPUI.

- **STORY 10.4.1:** As a user I want 16 interface locales embedded verbatim from
  `src/translation/*.json` (en, en-GB, de, fr, es-ES, it-IT, pt-PT, pl-PL,
  ru-RU, uk-UA, be-BY, nb-NO, tr-TR, ko-KR, zh-CN, zh-TW), locale canonical
  tags (e.g. `de-AT` → `de-DE`), and safe English fallback for missing keys and
  GPUI-only strings, so that the interface speaks my language.
  - *Acceptance:* `ec_i18n::tests::embeds_all_sixteen_react_locales`,
    `i18n::tests::lists_expected_languages_with_english_first`,
    `i18n::tests::translates_english_sources_through_the_shared_catalogs`;
    Settings language choices persist in `preferences.locale`; GPUI-only
    strings use `fallback_pairs()` for en/de/fr and otherwise fall back to
    English.
- **STORY 10.4.2:** As a migrating user I want my Tauri locale mapped and
  restricted to supported locales during import, so that my language choice
  carries over.

### FEATURE 10.5: Accessibility and installed desktop behaviour

**Status:** Gap — automated coverage exists, installed-build matrix pending.

- **STORY 10.5.1:** As a keyboard-only or assistive-technology user I want focus
  rings/order, dialog opener restoration, accessible roles/names/tooltips,
  Tab between board and comment field, keyboard-only play, IME/Unicode input,
  native dialogs/portal and clipboard support, so that the app is usable
  without a mouse and with screen readers.
  - *Acceptance (automated):* `shell::tests::tab_bar_focus_order_tabs_close_buttons_and_enter_switch`,
    `data::tests::about_dialog_focus_order_and_opener_restore`,
    `pages::files::tests::files_dialog_focus_order_and_escape_restore_opener`,
    `pages::settings::tests::settings_keyboard_tab_order_reaches_sections_and_first_control`;
    GPUI tests cover clicks at 125% and dragging at 150% and Unicode editing.
- **GAP 10.5.2:** Installed-build verification of macOS/Windows native menus,
  native file dialogs/portal, clipboard edge cases, IME, keyboard-only play,
  screen readers (VoiceOver, Narrator, Orca), focus order, window decorations
  and orphan-engine cleanup on Windows is pending (release gate R.2; parity
  checklist section "(b)").

## Release readiness (non-functional backlog)

The features below are the open gates from the
[parity checklist readiness section](../gpui/parity-checklist.md#default-switch-readiness),
the [default-switch runbook](../gpui/packaging.md#default-switch) and
[`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md). They gate making Tempozug the
default before or at the first stable release; they rank last only because they
are enablers/checks rather than end-user capabilities.

### FEATURE R.1: Fixed-hardware performance gate

**Status:** Gap (open).

- **STORY R.1.1:** As a product owner I want the full Mac performance suite
  (`apps/ec-gpui/scripts/perf-suite-mac.py`, protocol in
  [`docs/gpui/measurement-protocol.md`](../gpui/measurement-protocol.md)) run
  at display scales 1.0 and 2.0 (and 1.5 where offered), crossing cold ×10 /
  warm ×20 launches, drag/scroll loops ×10, large PGN, memory and auto-save
  scenarios against the Tauri baseline, so that the default-switch perf gate is
  evidence-based.
  - *Acceptance:* each run **PASS** if raw `p95_ms ≤ 16.7 ms`, or
    `missed_frames == 0` and `p95_paced_ms ≤ refresh + 0.5 ms`; the
    configuration passes when all ≥10 runs pass. The 60 Hz frame-pacing
    judgement is **deferred to a later version** (2026-12-21, [ADR-009](../architecture/09_architecture_decisions.md));
    forced 60 Hz on ProMotion misses frames even in the empty
    `baseline-animate` scenario, so it is recorded but does not block the first
    stable release. Launch and memory must not be worse than Tauri (measured:
    warm launch 222 ms vs 618 ms; RSS 153 MB vs 321 MB on M4 Max scale 2.0).
- **STORY R.1.2:** As a maintainer I want the recorded baseline and raw JSON
  results kept with commit/display/engine metadata and orphan-process checks,
  so that regressions are attributable.

### FEATURE R.2: Installed-build, coexistence, upgrade and accessibility matrix

**Status:** Gap (open).

- **STORY R.2.1:** As a migrating user I want stable **Tempozug** verified
  installed alongside the Tauri app and preview with its own bundle id
  (`app.tempozug.desktop`), URL scheme (`tempozug://`), profile (`tempozug`)
  and package (`tempozug`), so that no collision or data overwrite occurs.
  - *Acceptance:* exclusive-access profile tests, verified backups and
    old-app reopen/rollback checks; preview profile migration or welcome/Tauri
    detection verified on installed builds; release repo/tag prefix and update
    channel constants verified.
- **STORY R.2.2:** As a desktop user I want installed `.pgn` association
  registration/delivery, `file://`/CLI/single-instance forwarding,
  `tempozug://import` deep links, native file dialogs/portal, clipboard edge
  cases, IME, screen readers, keyboard-only play, focus rings/order, window
  decorations and orphan-engine cleanup on Windows verified across macOS arm64,
  macOS x64, Windows x64, Linux x64 X11 and Linux x64 Wayland, so that the
  parity checklist has real runtime evidence rather than unit tests on Linux CI.
- **STORY R.2.3:** As a user I want the installed binary to find the packaged
  AIX extension, sound and assets on every target, resolve/download the optional
  vision model into the profile, and honour the configured
  document/engines/databases/puzzles directories.

### FEATURE R.3: Real Tauri-profile migration rehearsal

**Status:** Gap (open).

- **STORY R.3.1:** As a migrating En Croissant user I want a real Tauri
  profile imported via exporter JSON and manual folder import on every target,
  with skipped/unsupported reporting, retry skipped, interrupted-write
  recovery, reauthentication and rollback verified, so that migration is
  proven beyond fixtures.
  - *Acceptance:* real-profile import leaves the Tauri profile byte-identical;
    changes saved in Tempozug can be reconciled/rolled back per
    [`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md#data-migration-and-rollback).

### FEATURE R.4: Tauri/React verification after 3D removal

**Status:** Gap (open).

- **STORY R.4.1:** As a maintainer I want `pnpm tsc && pnpm test` run after
  the 3D removal so that the shipping React app is known to still build and
  pass tests before it is retained as fallback/removed later.

### FEATURE R.5: Rust/GPUI quality baseline and CI coverage

**Status:** Gap (open).

- **STORY R.5.1:** As a maintainer I want `quality/baseline/rust.linux.json`
  created (only `quality/baseline/ts.json` exists; `test.yml` requires the Rust
  baseline), so that the Rust quality ratchet passes.
- **STORY R.5.2:** As a maintainer I want quality/coverage/mutation ratchets
  extended to `apps/ec-gpui` and shared crates, and `gpui-preview.yml` to run
  ignored local-engine/vision tests, Linux X11/Wayland smoke, installed-app
  checks and perf-scenario baselines, so that the native code is covered like
  the legacy code (parity checklist section "(c)").
- *Reference targets:* new code complexity ≤ 10, ≤ 50 lines/function, files
  ≤ 400 lines, no `unwrap` outside tests in `src-tauri`, diff coverage ≥ 90 %,
  mutation ≥ 95 % (`quality/README.md`).

### FEATURE R.6: Stable identity user actions

**Status:** Gap (open; user actions).

- **STORY R.6.1:** As the product owner I want `tempozug.app` registered, the
  Lichess OAuth client `app.tempozug.desktop` configured, the GitHub repository
  renamed from `martinotten/en-croissant` to `martinotten/tempozug` and a
  TMview trademark check for "Tempozug" completed, so that stable releases,
  links and OAuth work under their final identity.

### FEATURE R.7: First stable release packaging (ad-hoc/unsigned)

**Status:** Gap (verification open); signing/notarisation deferred.

- **STORY R.7.1:** As a release owner I want the first stable release cut via
  manual `workflow_dispatch` (`channel: stable`, tag `tempozug-v*`), with
  `configure-packager.mjs --channel stable`, packaged resources per target,
  verified first ad-hoc macOS/Windows installers on real runners (including the
  ad-hoc `codesign --timestamp` caveat) and unsigned status stated in release
  notes, so that installers are reproducible and users know what to expect.
  - *Acceptance:* stable never reuses Tauri's `encroissant://`, updater
    keys/feed or bundle id; signing/notarisation returns as a gate in a later
    version ([ADR-010](../architecture/09_architecture_decisions.md)).
- **STORY R.7.2:** As a user I want Check for updates to open the release page
  (no in-app download/install/rollback), so that updating is transparent until
  the updater is built later.

### FEATURE R.8: Functional gaps closed or explicitly waived

**Status:** Gap / Deferred.

- **STORY R.8.1:** As a product owner I want the documented functional gaps
  closed or explicitly approved before the default switch: comment
  spell-check (GPUI 0.3 API), PGN token lexer/typed headers/malformed fixture
  parity, manual-folder WebView storage import, telemetry toggle with no
  client, restored Play tabs as reviewable snapshots, and installed-platform
  verification in Epics 1–10 (parity checklist section "(a)").
- **STORY R.8.2:** As a user I want the Tauri app removed only after a composed
  stable window and a final audit of asset preparation, translation tooling
  and test coverage (`GPUI-MIGRATION.md#release-gate`), so that rollback stays
  available for at least one stable release.

### FEATURE R.9: Later-version deferred items

**Status:** Deferred.

- **STORY R.9.1:** In-app updater download/install/rollback, 60 Hz frame-pacing
  judgement, code signing/notarisation, and the keychain service rename (with
  a one-time credential migration that reads the old service once, verifies new
  writes and deletes old entries only after success) are deferred to later
  versions ([ADR-008](../architecture/09_architecture_decisions.md),
  [ADR-009](../architecture/09_architecture_decisions.md),
  [ADR-010](../architecture/09_architecture_decisions.md)).
