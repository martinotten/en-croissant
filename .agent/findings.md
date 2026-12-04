# Findings

Expensive-to-rediscover facts collected while adding TypeScript coverage.

## Environment

- A fresh `git worktree` has no `node_modules`. `pnpm install` is blocked by the sandbox (writes outside the repo).
  Working fix: `ln -s /Users/martinotten/projects/mo/en-croissant/node_modules .worktrees/ts-coverage/node_modules`, then `npx vitest`, `npx tsc`, `npx oxlint` all work from inside the worktree.
- Sanity check after a coverage change: `npx vitest run --coverage --coverage.reporter=json-summary --coverage.reportsDirectory=/tmp/cov` and read `total` from `coverage-summary.json`.
  To find the files that actually matter, sort by *missing statements* (`total * (100 - pct) / 100`), not by percentage — a 0.9 % file with 312 statements is generated code, a 75 % file with 6 statements is not worth the effort.

## Testing conventions in this repo

- Suites live either in a sibling `tests/` directory (`src/utils/tests/`, `src/domain/pgn/tests/`, `src/application/game/tests/`) or co-located (`src/adapters/tauri/*.test.ts`).
- Test config lives in `vite.config.ts` (`test.environment: "jsdom"`, excludes `.worktrees/**` and `e2e/**`); there is **no** `vitest.config.ts`. One jsdom environment for everything, so `localStorage`, `document` and `crypto.randomUUID` are available without per-file pragmas. React tests need `vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true)` before `act()` from `react`.
- `oxlint` enforces `vitest(require-mock-type-parameters)`: every `vi.fn()` needs a generic, e.g. `vi.fn<() => void>()`, `vi.fn<LiveGameEventsPort["onMove"]>()`. Without it the file emits warnings that the repo treats as review findings. A `vi.fn<typeof x.y>()` generic is usually the shortest way to get the real signature.
- `pnpm lint:ci` = `tsc --noEmit` (twice, app + e2e) + **`oxfmt --check`** + `oxlint --format=github` + `i18next-cli extract --ci`. `oxfmt --check` is a hard gate: run `npx oxfmt` before committing, `tsc` and `oxlint` alone are not enough.
- Leaving an unmocked `@tauri-apps/plugin-log` `error()` call in a test path fails the run (unhandled rejection from the missing Tauri runtime) even though every assertion passes — a test with `Errors 1` and exit code != 0. Mock `@tauri-apps/plugin-log` (and `@/adapters/feedback/mantineFeedback`) in any test that drives `unwrap`/`reportCommandError`.
- Spies and globals leak: `vi.stubGlobal`/`vi.spyOn` need `vi.unstubAllGlobals()`/`vi.restoreAllMocks()` in `afterEach`, and React roots need an unconditional unmount in `afterEach` — a failing assertion otherwise leaves the next test in a dirty environment.
- Mocking a module that the subject imports at load time works with `vi.mock()` plus a top-level `await import()` of the mocked module *after* the `vi.mock` call (`const { commands } = await import("@/bindings")`). Plain top-level `import` statements are hoisted above `vi.mock` and still work for the subject under test, but not for reading the mocks.
- **MantineProvider causes an extra render pass** in the jsdom harness: render-phase hook mocks (e.g. `useHotkeys`) fire once per cycle — assert per-cycle or mod cycles; effect-based assertions (deps unchanged) are unaffected. Verified with a two-call probe component (2 with provider, 1 bare). It is **not StrictMode**: no StrictMode in the harness/index/App, and `@mantine/core`'s MantineProvider source doesn't reference it either — the extra pass comes from Mantine's internals.
- `import.meta.env.VITE_PLATFORM` is a **compile-time define** (`vite.config.ts`: `JSON.stringify(os.platform())`), so tests cannot stub it and it varies by host (darwin here, linux on CI). To pin the native-chrome code path in component tests, set `nativeBarAtom` true via a `createStore()` + `<Provider store={store}>` (jotai v5 prop is `store`, not `value` — see App.test.tsx).
- Mocking `@/state/atoms/tabs` with plain `atom([])`/`atom(null)` cuts the heavy load-time chain (real `@/utils/tabs` → `adapters/tauri/fileReader` → `@tauri-apps/api/path` + `@/bindings`) out of a component test's module graph; a full `vi.mock("@/utils/tabs", () => ({ createTab }))` then suffices.
- `vi.clearAllMocks()` in `beforeEach` does clear `vi.hoisted` mocks (verified) — accumulated render-phase calls across tests were the MantineProvider double-render, not failed clearing.

## lint:deps baseline drift (pre-existing on master, 2026-12-04)

`node scripts/lint-deps.mjs` fails on master (bac98ac8) and on `refactor/root-layout-split` with identical output (verified via stash before/after): 4 Unlisted `legacy-src-bindings` edges (`engines/settings/{EngineName,EngineSettings,settingsHelpers}.tsx→src/bindings`, `ratings/ratingData.ts→src/bindings`) + 1 Stale (`EnginesPage.tsx→src/bindings`). Cause: bindings usage moved out of EnginesPage.tsx into the settings/ split without updating `.dependency-cruiser-known-violations.json`. Fix = refresh the baseline JSON; out of scope for the RootLayout split.

## e2e cold-run flakiness (2026-12-04)

The first `pnpm test:e2e` runs in a fresh worktree failed 7-8 webkit specs with content timeouts
("Analysis Board"/"E2E Games" not found, 5-30s) while chromium passed — looked like a regression but
was not: the same commands passed 8/8 and 30/30 once the vite transform cache warmed (parallel
webkit workers + cold on-demand transforms exceed the short locator timeouts). Before concluding a
regression from a first-run e2e failure, re-run the failing specs once warm, and compare against
master in the same worktree (`git checkout --detach <master>` works in a worktree even when the
branch is checked out elsewhere). `useNavigate` is `useCallback`-stable (deps: `from`, router), so
adding it (or callbacks derived from it) to a `useMemo` deps array cannot cause per-render churn.
- Type-only imports in the subject are erased, so tests can type fixtures against the real port interface (e.g. `vi.fn<LiveGameCallbacks["finish"]>()`).

## Domain facts worth keeping

- `chessops` `NormalMove.from/to` are square **numbers**, `makeSquare(parseSquare("e2"))` gives the number — never compare against `"e2"`.
- PGN annotations: a variation token following `e4 e5 Nf3 (d6)` replaces the *last* move, so its first move must be legal from the position *before* that move. For a black alternative after `Nf3`, the tokens must be `e4 e5 Nf3 (Bc4)`.
- Threefold repetition in `treeReducer` only reports `true` when the repetition was already recorded in the walked path — 5 development moves are not enough, 8 (two full knight cycles) are.
- `src/application/game/startGame.ts`: when a player has a `timeControl`, the engine `go` mode is sent as `null` (time based), so headers/tests must expect `go: null`.
- `buildHeaders` always spreads `timeControlFields(...)`, so `headers.time_control` exists with value `undefined` — assert with `toBeUndefined()`, never `not.toHaveProperty()`.
- `src/adapters/network-imports/tcn.ts`: the piece encoding is `file + 8 * (rank - 1)` with `a=0`; promotion codes start above index 63, and the queen variant of a promotion is the *middle* of the three codes (`"0~"` = e7-e8 queen).

## Constraints

- **Never use real network calls in tests** (user constraint). Modules that talk to lichess/chess.com take their ports as parameters (`createXAdapter({ http, headers })`) or are mocked at the module boundary; that seam is what makes `getGameFromUrl`, `downloadGames` and `chessComDownload` testable.

## Tree store (2026-12-03)

Bug-fix cluster in `src/state/store/tree.ts` (4 fixes in ~6 months, 3 in `deleteMove`).
Root cause: `getNodeAtPath` resolves the closest reachable node, so an empty path or a
path past the last move resolves `parent` to the node itself. `deleteMove` then ran
`splice(-1, 1)` (deleting the last mainline child) or mis-shifted the selection and
`headers.start`. The fix is an index guard, not a path-length check.

Since the split, `deleteMove` delegates to `resolveDeleteTarget` (strict node/parent/index
resolution), `shiftPositionAfterDeletion` and `shiftStartAfterDeletion` (pure, no mutation),
covered by `src/state/tests/deleteMove.test.ts`. Do not regress the strict resolution by
re-adding a `path.length === 0` early return — it missed out-of-range paths.
