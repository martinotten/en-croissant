# Current task

## Goal

Split `src-tauri/src/game.rs` into logical modules per the approved plan
(`GAME-MODULE-SPLIT.md`), then re-verify with tests, health and mutation runs.

## Current state

- DONE — all six phases committed on `master`:
  - `127dd9d8` phase 0 (git mv → game/mod.rs) · `49d30440` phase 1 (types.rs) ·
    `4c38f704` phase 2 (controller.rs + testutil.rs + pub(crate) contract) ·
    `9959ebae` phase 3 (book.rs) · `018c67e6` phase 4 (engine.rs + 2 game_loop tests) ·
    `70f87aa4` phase 5 (manager.rs + commands.rs; mod.rs = 15-line facade).
  - Suite after every phase: 95 game / **261 crate**, 0 failures; clippy clean; diff-check clean.
  - `main.rs`, `src/bindings/`, `Cargo.toml` byte-identical across all phases (facade contract).
  - New tests in phase 4: `game_loop_abandons_when_engine_task_fails` (flaky engine script that
    dies at `position` → abandonment winner asserted) and `game_loop_stops_engines_on_shutdown`
    (healthy engine + shutdown → `quit` in the engine log) — they kill the three mutants that
    survived the refactor (abandon_game call sites, shutdown_engines call site, winner side).
  - `repowise health src-tauri/src/game --recompute`: **all 8 files 10.0/10**; only accepted
    −0.00 findings remain (read_zip_inner sync IO; std::fs inside an async test).
- DONE — mutation work finished: first run 4 h = 119 caught / 0 missed / 11 timeouts /
  39 unviable (all 11 timeouts were the unbounded `loop_handle.await` hang family); review
  fix `eabab231` bounded both awaits (10 s); `--iterate` rerun re-tested exactly the 11 in
  6 min → **11 caught**. Final: **169 mutants = 130 caught / 0 missed / 0 timeouts /
  39 unviable = 130/130 viable (100%)** — recorded in GAME-MODULE-SPLIT.md Results.

## Next steps

1. None — task complete. User decisions pending: untracked `bun.lock` (repo is pnpm-managed:
   delete / gitignore / commit) and the uncommitted `.archify/architecture-game-modules-*`
   diagram artifact.
2. Optional: `repowise update --full` if the stale wiki pages matter (auto-sync hook rolls
   forward on commits).

## Relevant files

- src-tauri/src/game/{mod,types,controller,book,engine,manager,commands,testutil}.rs
- GAME-MODULE-SPLIT.md (plan + results), scripts/mutate-rust.mjs, mutants.out/
- .archify/architecture-game-modules-20261205-140437/game-modules.html (proposal diagram)