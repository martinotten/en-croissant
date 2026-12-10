# Current task

## Goal

Raise unit-test coverage around the repowise health findings: wire-pin the
route files (done), then cover the pages behind them — `AccountsPage` and
`BoardsPage`.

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
- Coverage floors raised twice via `scripts/coverage.mjs --ts
  --update-floor --repowise` (UI gate now st 68.90 / br 61.25 / fn 60.98 /
  ln 69.72, no headroom); repowise coverage store ingested.
- Test-harness lessons (costly to rediscover): mock paths in
  `*/tests/` dirs are relative to the test file (`../../boards/...` from
  `tabs/tests/`); React bails out on re-render with identical props, so a
  render-time knob (e.g. a mocked `useElementSize` width) needs a fresh
  mount, not `rerender(sameElement)`; hotkey-handler captures go stale —
  flush between invocations and always read the newest captured binding.

## Next steps

1. Remaining page-level debt, all at 0%: `home/Accounts.tsx` (195 stmts),
   `home/Databases.tsx` (90), `tabs/BoardTab.tsx` (136),
   `tabs/ConfirmChangesModal.tsx` (22) — the natural continuation, one
   test file each.
2. Quality-gates stream: generate `quality/baseline/rust.linux.json` on a
   native x86_64 Linux runner (see findings.md); those changes stay
   uncommitted unless requested.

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