# Current task

## Goal

Fix the repowise health findings for `src/routes/__root.tsx` (coverage
gradient at 0% lines) and give its churn hotspot a governing ADR.

## Current state

- Done: `src/routes/tests/__root.test.tsx` pins the root route wiring
  (root identity + `RootLayout` as the component every page renders
  inside). The file's unit coverage went 0% → 50% lines / 100% functions
  / 85.7% branches. The residual uncovered statement/branch is the router
  plugin's SSR/HMR wrapper mapped to EOF — verified unreachable: the HMR
  tail executes under vitest (a hoisted fake `window.__TSR_ROUTER__` makes
  `handleRouteUpdate` run) yet v8 still attributes 0 hits to it.
- `vite.config.ts`: `routeFileIgnorePattern: "\\.test\\.[jt]sx?$"` so spec
  files under `src/routes/` are not scanned as route files.
- ADR `72d6aaf0` ("Route files own wiring only; layout lives in
  components/root") is in force; `__root.tsx` left the ungoverned-hotspots
  list (76 → 75).
- Pre-existing, not caused by this change: the UI coverage gate misses on
  master (statements 66.86% vs floor 66.91, branches 59.34% vs 59.35) —
  drift since the floor was last raised. `__root.tsx` at 50% sits below the
  UI group average, so covering it moves the aggregate by ~0.0pp; closing
  the gap needs coverage elsewhere in the UI group.

## Next steps

1. None for this file. The sibling route files (`accounts.tsx`,
   `index.tsx`, `engines.tsx`, `files.tsx`, `settings.tsx`,
   `databases/*`) are still at 0% unit coverage and could get the same
   wiring-test treatment if the health score demands it.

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