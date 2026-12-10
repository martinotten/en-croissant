# Current task

## Goal

Fix the repowise health findings for `src/routes/__root.tsx` (coverage
gradient at 0% lines), give its churn hotspot a governing ADR, and
extend the same wiring treatment to the sibling route files.

## Current state

- Done (commit `0b1c295c`): `src/routes/tests/__root.test.tsx` pins the
  root route wiring. `vite.config.ts` gained
  `routeFileIgnorePattern: "\\.test\\.[jt]sx?$"` so specs under
  `src/routes/` are not scanned as route files. ADR `72d6aaf0`
  ("Route files own wiring only; layout lives in components/root") is in
  force; `__root.tsx` left the ungoverned-hotspots list.
- v8 line coverage caps route files at ~50–83%: the residual uncovered
  statement/branch is the router plugin's SSR/HMR wrapper mapped to EOF —
  verified unreachable (the HMR tail executes under vitest, yet v8
  attributes 0 hits to it). Functions reach 100% everywhere.
- Done (follow-up): wiring tests for all seven sibling route files
  (`accounts`, `engines`, `files`, `index`, `settings`,
  `databases/index`, `databases/$databaseId`) — component identity
  assertions plus real behaviour for the in-file logic (zod
  `validateSearch`, loaders calling `loadDirs`/`getVersion`, the
  databases `beforeLoad` redirect). Pages are sentinel-mocked (repo
  precedent: RootLayout.test.tsx); route options are cast to the shapes
  the files pass, because TanStack types every option as an optional
  union.
- UI coverage gates now pass with no headroom:
  `scripts/coverage.mjs --ts --update-floor --repowise` raised
  `coverage-thresholds.json` (st 66.94 / br 59.69 / fn 58.07 / ln 68)
  and ingested the lcov into repowise (358 files).
- Page-level coverage debt remains (separate concern): `AccountsPage`
  and `BoardsPage` have no dedicated tests; the route tests sentinel them.

## Next steps

1. None for the route files. Optionally re-run `repowise health` once the
   index is refreshed to fold the new coverage into the defect scores.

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