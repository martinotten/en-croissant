# Decisions

## db module split (branch `refactor/db-module-split`, worktree `350a26/db-module-split`)

Goal was to split the 2,553-line `src-tauri/src/db/mod.rs` into focused
modules. Commits: `f71d1943` (pool/schema/filters extraction), `9599e370`
(per-domain split + facade), `5cbcbfce` (cleanups, unification, renames),
`e9c7cc63` (docs: module map + mutation verification), plus a review-fix
commit narrowing visibility and making the facade exports explicit.

### Module map (`src-tauri/src/db/`)

- `mod.rs` — 55-line facade: module map doc comment, `mod` declarations,
  `pub use` re-exports. Mirrors the `game/` module pattern so `main.rs`
  (`collect_commands!`/`collect_events!`), `chess.rs` and `puzzle.rs` keep
  their import paths. The models DTOs are re-exported by explicit name, not
  by glob: exactly the four used outside `db` —
  `DatabaseProgress` (main.rs events), `GameQuery` + `PositionQueryJs`
  (chess.rs) and `Puzzle` (puzzle.rs).
- `models.rs` — the single types module: every Tauri boundary DTO (query
  inputs, results, events, `PositionQueryJs`/`PositionStats`).
  `DatabaseInfo` fields are `pub` so `legacy.rs` can construct it.
- `pool.rs` — connection pools and per-database caches, including the
  `position_cache` accessor (cache lifecycle).
- `schema.rs` — `games` table layout: `INIT_SCHEMA_SQL`, `GAME_COLUMNS`,
  `GAME_SELECT_COLUMNS`, `game_appender`, `parse_normalized_game` (the row
  mapper shared by the query, export and collection paths), and the
  `db_info` helpers (`ensure_db_info_table`, `read_db_info`,
  `write_db_info` — info.rs uses all three).
- `filters.rs` — SQL clause builders for the query commands.
- `games.rs`, `players.rs`, `tournaments.rs`, `stats.rs`, `info.rs` — one
  module per resource; Tauri commands are colocated with the domain
  functions (collection.rs precedent), not a separate commands.rs.
- `import.rs`, `export.rs`, `maintenance.rs` — file-level operations;
  `prepare_pgn_import` (table setup + title/description for a new database)
  lives in import.rs, its only caller.
- `search.rs` — position search; still owns the `PositionCache` struct
  (domain logic), while its cache lifecycle lives in `pool.rs`.
- `legacy.rs`, `legacy_encoding.rs` — the released SQLite format
  (pre-existing modules, untouched by the split).
- `collection.rs` — selected-game collections.
- `annotations.rs`, `parse.rs` — move-text encoding and PGN parsing.
  `parse.rs` was `pgn.rs` (renamed); `Progress` in `import.rs` was renamed
  `ImportProgress`. `PgnProcessor` and `DatabaseProgress` kept their names.

### Clause builders (`filters.rs`)

`build_game_where_clauses` and `build_position_where_clauses` stay separate
entry points because their semantics genuinely differ (`wanted_result`,
Any-sides AND-pair, `COALESCE(fen, INITIAL_FEN)`), but both are built from
the same `push_*` helpers. Two snapshot tests pin the exact clause order and
wording, so future refactors must keep the generated SQL byte-identical.

### Tests

- Unit tests live beside their functions; cross-cutting round-trip tests
  (import → edit → export, compaction ID stability, pool reuse) live in
  `db/tests.rs`; fixtures in `db/testutil.rs` (precedent:
  `game/testutil.rs`), including the shared `game_query()` fixture —
  using it instead of inline `GameQuery::default()` keeps clippy's
  `field_reassign_with_default` quiet.
- `tests.rs` depends on a `pub(super)` visibility contract: `update_game`
  (games.rs), `compact_db` (maintenance.rs), `read_database_info` (info.rs),
  `export_game` (export.rs), `get_or_create_database_pool` (pool.rs),
  `game_appender`/`parse_normalized_game`/`INIT_SCHEMA_SQL`/
  `GAME_SELECT_COLUMNS` (schema.rs). Everything else in `db` is either
  file-private or re-exported by the facade; `query_games` (games.rs),
  `create_duckdb_pool` and `load_aixchess_extension` (pool.rs) have no
  callers outside their own file and are private `fn`s.

### Scope and gates

- Intentional SQL exception to the behaviour-preserving claim: `f71d1943`
  moved the `db_info` reads and writes from literal keys
  (`WHERE name = 'title'`) into `read_db_info`/`write_db_info` with bind
  parameters (`WHERE name = ?`), and made table creation
  `CREATE TABLE IF NOT EXISTS`. Behaviour is identical (tests pin it), but
  the SQL text differs from the base.
- `parse.rs` (655) and `legacy_encoding.rs` (603) exceed the ~400-line
  target but were already standalone modules before the split; they were
  deliberately left as-is. `filters.rs` (749) and `search.rs` (550) are
  over 400 only because of their large inline test modules (~447 and ~338
  test lines).
- Known warnings left alone: `Error::NotDistinctPlayers` unused variant
  (error.rs), `field_reassign_with_default` in collection.rs tests and
  `too_many_arguments` in fs.rs — all pre-existing on master.
- Bindings regenerate via `cargo run` in `src-tauri/` (debug, export runs
  in `main()` before window creation); `cargo test` does not regenerate.
  The branch's `generated.ts` diff vs master is the `getPlayer` removal
  plus two DTO doc comments that models.rs had gained earlier without a
  regeneration.
- Merge state: master's MUTATION-TESTING.md / harness.tsx changes are
  committed on master, so the overlap with this branch's MUTATION-TESTING.md
  edit is resolved. What remains uncommitted on master
  (`coverage-thresholds.json`, untracked `FilesPage.test.tsx` /
  `_probe.test.tsx`) does not overlap any file this branch touches — the
  merge is clean.
