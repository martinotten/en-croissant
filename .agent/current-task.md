# Current task

## Goal

Split the 2,553-line `src-tauri/src/db/mod.rs` into focused modules and apply
the approved cleanups, behaviour-preserving (same SQL, event names, command
signatures except the removed `get_player` stub). Branch
`refactor/db-module-split`, worktree `350a26/db-module-split`.

## Current state

- **Done — three commits** on top of `3ee55e44`:
  - `f71d1943` — extract `pool.rs`, `schema.rs`, `filters.rs`, `testutil.rs`
  - `9599e370` — split into per-domain modules (`models`, `games`, `players`,
    `tournaments`, `stats`, `info`, `import`, `export`, `maintenance`,
    `tests`); `mod.rs` becomes a 55-line facade with a module-map doc
    comment, mirroring the `game/` pattern
  - `5cbcbfce` — unify both WHERE-clause builders over shared `push_*`
    helpers (two snapshot tests pin the generated SQL), share
    `GAME_SELECT_COLUMNS`, drop `ProgressPayload` and the `get_player`
    stub, rename `db::pgn` → `db::parse` and `Progress` →
    `ImportProgress`, restore the shared `game_query()` fixture
- **Gates**: `cargo test --locked` 263 passed (baseline 261 + 2 new clause
  snapshots); db tree rustfmt-clean; clippy shows only the two pre-existing
  warnings (collection.rs test style, fs.rs arg count) plus the unused
  `NotDistinctPlayers` variant; `pnpm lint` exit 0; `pnpm test` 188 files,
  1983 passed + 2 expected fail; `generated.ts` diff vs master is the
  `getPlayer` removal plus two DTO doc comments models.rs had gained
  earlier without regenerating.
- Module map, visibility contract and scope notes: `.agent/decisions.md`.
- **Mutation verification**: `pnpm test:mutation:rust --file src/db/filters.rs
  -- db::` caught all 59 mutants (35 min). A narrow `db::filters::tests`
  filter had left 23 survivors, all in the shared read helpers that the games
  and collection tests kill — a filter artifact, not a coverage gap. Recorded
  in the MUTATION-TESTING.md kill table, together with the single-TESTNAME
  filter constraint (also in `.agent/findings.md`).

## Next steps

1. Merge into master: commit master's uncommitted MUTATION-TESTING.md /
   harness.tsx / 4 untracked tests first — this branch also edits
   MUTATION-TESTING.md, so the overlap would otherwise block the merge.
2. Optional: mutation subsets for other moved modules
   (`db::games::tests` is covered via the `db::` run; consider `db::tests`,
   `db::import::tests` with a broad filter).

## Relevant files

- `src-tauri/src/db/` — the split tree; `mod.rs` facade carries the module
  map; `testutil.rs` holds shared fixtures
- `src-tauri/src/main.rs` — command/event collection (lost `get_player`)
- `src/bindings/generated.ts` — regenerate with `cargo run` in `src-tauri/`
  (debug builds export before the window opens; `cargo test` does not)
- `.agent/decisions.md` — module map and design decisions
- `MUTATION-TESTING.md` — mutation-running commands and the kill budget
