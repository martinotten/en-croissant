# Current task

## Goal

Raise unit-test coverage around the repowise health findings: wire-pin
the route files, then cover the pages behind them, then the components
behind those pages.

## Current state

- Done (`0b1c295c`): `src/routes/tests/__root.test.tsx` pins the root route
  wiring; `vite.config.ts` gained
  `routeFileIgnorePattern: "\\.test\\.[jt]sx?$"`; ADR `72d6aaf0`
  ("Route files own wiring only; layout lives in components/root") in
  force; `__root.tsx` left the ungoverned-hotspots list.
- Done (`cab0c72d`): wiring tests for all seven sibling route files
  (component identity + real behaviour for zod `validateSearch`, loaders,
  and the databases `beforeLoad` redirect). All eight route files at 100%
  function coverage; the residual uncovered lines are the router plugin's
  SSR/HMR wrapper mapped to EOF, which v8 provably never attributes.
- Done (this commit): `AccountsPage.test.tsx` (2 tests, both branches) and
  `BoardsPage.test.tsx` (19 tests: strip rendering, boot repair, tab-bar
  toggle, new/close/rename/duplicate/close-tab guards, drag reorder via a
  captured `onDragEnd`, pending-close modal confirm/dismiss, cmd+W, hotkey
  registration + invocation of every binding, per-type `TabSwitch`
  rendering, mosaic layout persistence in both windows-state atoms,
  compact-layout flag). `AccountsPage` 100/100/100; `BoardsPage` 100%
  lines, 98.5% functions, 91% branches.
- Done (this commit): the remaining 0% components behind the pages —
  `ConfirmChangesModal` (100/100/100), `BoardTab` (100% lines),
  `Accounts` (98% lines) and `Databases` (98% lines), 27 tests total.
  The Databases tests drive the captured SWR fetchers directly and take
  the LAST render's fetcher (earlier ones close over the empty
  pre-effect `name`); the progress card's `isLoading` comes from the
  personal-info SWR call, not the databases one.
- Coverage floors raised again: UI gate now st 71.34 / br 63.26 / fn
  63.89 / ln 72.14 (no headroom); repowise coverage store ingested.
- An in-progress `origin/master` merge (5 commits) appeared mid-session
  and was **aborted at the user's request** ("don't want to integrate
  upstream master now"). Side effect of `git merge --abort`: the
  uncommitted working-tree diffs on `.graphifyignore`,
  `src-tauri/Cargo.lock`, `src-tauri/Cargo.toml`, `src-tauri/src/error.rs`
  and `src-tauri/src/sound.rs` were dropped (the merge had staged
  upstream versions). HEAD is verified healthy without them: `cargo fmt
  --check` clean, lockfile in sync, the `NotDistinctPlayers` merge guard
  and its tests present. The merge can be redone whenever wanted.
- Test-harness lessons (costly to rediscover): mock paths in
  `*/tests/` dirs are relative to the test file (`../../boards/...` from
  `tabs/tests/`); React bails out on re-render with identical props, so a
  render-time knob (e.g. a mocked `useElementSize` width) needs a fresh
  mount, not `rerender(sameElement)`; hotkey-handler captures go stale —
  flush between invocations and always read the newest captured binding;
  Mantine mounts portal content (Modal children, Menu dropdowns) on a
  LATER MACROTASK when opened through state — `waitFor` a piece of the
  content, and wrap raw `dispatchEvent` in `act`.

## Next steps

1. None for this coverage stream — the route files and the components
   behind them are all covered (the only systematic residual is the
   router plugin's SSR/HMR wrapper tail, which v8 never attributes).
2. Quality-gates stream: generate `quality/baseline/rust.linux.json` on a
   native x86_64 Linux runner (see findings.md); those changes stay
   uncommitted unless requested.
3. Optional: redo the `origin/master` merge (5 commits) whenever wanted —
   see Current state for the conflicts it would re-raise.

## Done in a parallel session (Rust cleanup)

`befbd585`/`b84d5716`/`7017194c`: dead-code warnings cleared, sound
helpers moved to the Linux-only server module; `94f35aaa`:
`merge_player_games` extracted + `NotDistinctPlayers` guard. 299/299 Rust
tests, fmt/clippy clean. Full record: `git log -p -- .agent/current-task.md`.

## Deferred: quality gates port (prior session)

Selective port of the reviewed quality gates into master (Rust module split
and coverage safeguards intact). Remaining: the Linux Rust baseline above;
keep those changes uncommitted unless a commit is requested. Relevant
files: `.github/workflows/test.yml`, `quality/`, `scripts/quality/`,
`scripts/mutate-rust.mjs`, `package.json`, `e2e/fixtures.ts`,
`scripts/coverage.mjs`, `src-tauri/clippy.toml`.