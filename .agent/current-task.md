# Current task

## Goal

Clear the src-tauri dead-code warnings, then revive the merge guard the
Database v2 rewrite had orphaned.

## Current state

- Done (`befbd585`, `b84d5716`, `7017194c`): removed the orphaned
  `NotDistinctPlayers` variant; moved the sound range/content-type
  helpers and their 11 tests into the Linux-only `server` module (macOS
  `cargo test` drops 308 → 297; CI is ubuntu-only and keeps running
  them); dropped unused `btoi`/`lazy-regex` deps. Verified: `cargo
  check` 0 warnings, 297/297 tests, `cargo fmt --check`, and the Linux
  server path via a temporary cfg flip. An Opus 5.5 review found no
  blockers; the rustfmt churn in the `sound.rs` diff predates the
  cleanup (HEAD was not fmt-clean).
- Done (`94f35aaa`): `merge_player_games` extracted from the `merge_players`
  command and guarded — merging two names that already played each other
  fails with `NotDistinctPlayers` (re-added with a clarified message).
  The frontend surfaces the error through `unwrap()`'s toast, so no UI
  change was needed. Tests cover the fold and the guard in both
  directions. Verified: 299/299 tests, fmt, clippy clean on touched files.

## Next steps

1. None for this task. When the quality-gates stream resumes, generate
   `quality/baseline/rust.linux.json` on a native x86_64 Linux runner —
   after these commits, so the ratchet sees no stale improvements
   (findings.md).

## Deferred: quality gates port (prior session)

Selective port of the reviewed quality gates into master (Rust module split
and coverage safeguards intact). Remaining: generate `quality/baseline/
rust.linux.json` on a native x86_64 Linux runner (Rosetta ARM emulation
fails on `gemm-f16`); keep those changes uncommitted unless a commit is
requested. Full prior state: `git log -p -- .agent/current-task.md` and
`.agent/quality-gates-current-task.recovered.md`. Relevant files:
`.github/workflows/test.yml`, `quality/`, `scripts/quality/`,
`scripts/mutate-rust.mjs`, `package.json`, `e2e/fixtures.ts`,
`scripts/coverage.mjs`, `src-tauri/clippy.toml`.