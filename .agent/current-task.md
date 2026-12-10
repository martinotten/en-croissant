# Current task

## Goal

Land the four AppState pressure-point fixes from
`.agent/plans/appstate-pressure-points.md` (P1 EngineRegistry, P2 lazy auth
socket, P3 DB/PGN façade, P4 explicit imports), verify them in the graph and
in an Opus review round.

## Current state

- All four fixes committed, one commit each: `83e2ca6b` (P3), `984cda65`
  (P1), `1be3cab2` (P4), `654fb4e8` (P2). `1832fa12` landed the other
  session's rustfmt-only files first; `e29fac85` is the plan record.
- Per-commit gates: `cargo fmt --check` clean, `cargo test` 299 → 301
  (P2's two new oauth tests), `cargo clippy --all-targets` 51 warnings,
  `git diff --check` clean. The plan's "≥ 308" was stale; `HEAD` before the
  work had the same 311 test attributes, so 299 was the real baseline.
- Graphify rebuilt as a pure application graph: 2850 nodes / 7771 edges /
  124 communities, 0 non-app leaks, all communities labelled.
  `EngineRegistry` present; `AppState → EngineRegistry` EXTRACTED; the nine
  P4 handler edges EXTRACTED; two `imports_from` edges added
  (`game/commands.rs`, `progress.rs`).
- Opus review round 2: **approve with fixes, no blockers**. The fixes
  landed in `d01bd4a8`; gates re-run at 304 tests / 51 warnings. Verdict and
  actions are in the plan's "Review round" section. The graph was rebuilt
  after the fixes: 2850 nodes / 7771 edges / 124 communities, helper nodes
  gone, `EngineRegistry` present.

## Next steps

1. None — the four fixes, the graph verification and the review round are
   complete. Push state on `mo` is unverified for the new commits.

## Relevant files

- `.agent/plans/appstate-pressure-points.md` — plan + implementation record.
- `src-tauri/src/chess/registry.rs` — P1 `EngineRegistry`.
- `src-tauri/src/oauth.rs` — P2 `AuthState`/`AuthContext` lazy bind.
- `src-tauri/src/db/pool.rs` — P3 `with_pool_compaction`, extension path
  accessors.
- `graphify-out/.graphify_rebuild.py`, `.graphify_analyze.py`,
  `.graphify_filter.py`, `.graphify_label.py` — the manual pure-app pipeline.

## Untouched, still dirty (other session's work)

`src-tauri/src/engine/{process,types,uci}.rs`, `src-tauri/src/game/book.rs`,
`.github/workflows/test.yml`, `.gitignore`, `e2e/fixtures.ts`,
`package.json`, `pnpm-lock.yaml`, `scripts/*.mjs`, `src-tauri/.gitignore`;
untracked `quality/`, `scripts/quality/`, `src-tauri/clippy.toml`. Never
commit these from this task.
