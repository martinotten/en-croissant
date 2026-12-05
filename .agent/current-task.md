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
- IN FLIGHT — mutation rerun over the six production modules (background shell
  sh_247b88bec0015cpp3Sogvc5pYO): `node scripts/mutate-rust.mjs --file src/game/{types,book,controller,engine,manager,commands}.rs --timeout 900`.
  Previous baseline (monolith, post-refactor): 169 mutants = 127 caught / 3 missed / 39 unviable.
  The total stays 169 — the split's new code is test-only and testutil.rs is not in the --file
  set, so the mutated production code is identical. (Review note: record timeouts separately
  from caught when writing the score.)
- REVIEW FIX committed: both `game_loop` tests now wrap `loop_handle.await` in
  `tokio::time::timeout(10s, …).expect(...)` — an unbounded await hung 3 mutants into the 900s
  timeout bucket during the run (controller.rs:141, controller.rs:149, engine.rs:65:5, +1
  in flight). After the current run finishes: rerun with `--iterate` so those re-evaluate as
  caught (~4 mutants, minutes not hours).

## Next steps

1. On mutation completion: record the score in `GAME-MODULE-SPLIT.md` (Results) + here; report.
2. `repowise update --full` after the commit refreshes the two stale wiki pages.
3. Pre-existing leftovers (not this task): untracked `bun.lock` (repo is pnpm-managed),
   `.archify/architecture-game-modules-*` artifact uncommitted.

## Relevant files

- src-tauri/src/game/{mod,types,controller,book,engine,manager,commands,testutil}.rs
- GAME-MODULE-SPLIT.md (plan + results), scripts/mutate-rust.mjs, mutants.out/
- .archify/architecture-game-modules-20261205-140437/game-modules.html (proposal diagram)