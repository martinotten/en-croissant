# Current task

## Goal

Rust-only repository with test coverage as high as possible before release, including mutation
testing. Exceptions need a valid written reason. No more effort goes into the React/Tauri app; upstream
is the reference (ADR-016).

## Current state

- `fix/pgn-and-session-data-loss` (PR #8): three commits are not pushed yet (approved by the user).
  Pushing failed because the SSH agent had no key. Remote is `mo`, never `origin`.
- `chore/remove-tauri-app` (local, based on that branch): old app removed, assets moved, quality
  tooling reduced to Rust.
- Diff coverage 99 %, mutation score of PR #8's changes 97.9 %. Line coverage: app 82 %, crates
  74 % (`ec-sound`) to 96 % (`ec-domain`).

## Next steps

1. Push PR #8. Create `quality/baseline/gpui.linux.json` from the `quality-measured-gpui` artifact of
   its `gpui-quality` run (on this branch: `quality.mjs update <file>`).
2. Open a PR for the removal after asking.
3. Mutation-test existing code crate by crate: `ec-domain`, `ec-db`, then the other crates, the app
   last (12,300 mutants). Needs a way to record an exception with its reason that CI checks.

## Relevant files

- `quality/README.md`, `scripts/quality/`, `.github/workflows/gpui-quality.yml`
