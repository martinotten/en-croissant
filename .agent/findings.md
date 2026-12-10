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
- `pnpm test:mutation:rust -- <filters>` forwards the filters as positional
  arguments to `cargo test`, which accepts **exactly one** TESTNAME — multiple
  filters fail with `unexpected argument` before any mutant runs. Use one
  broad filter (e.g. `db::`) when a file's helpers are killed by tests in
  sibling modules; a too-narrow filter shows up as survivors concentrated in
  the helpers' line range.

## Local tsc can silently skip tests that CI checks (2026-12-04)

`tsc` keeps only `foo.ts` when `foo.ts` and `foo.tsx` share a folder, and macOS compares names
case-insensitively. So `engineSettings.test.ts` hid `EngineSettings.test.tsx` (same for
`movesView`/`MovesView`) from local tsc while Linux CI type-checked both and failed. Never give a
`.ts` and a `.tsx` file the same case-folded basename; check with
`git ls-files 'src/**/*.ts*' | sed -E 's/\.tsx?$//' | tr A-Z a-z | sort | uniq -d`.

## Allowlist additions need an `allowlist-restore` PR (2026-12-04)

CI's "dependency history check" (`scripts/lint-deps-history*.mjs`) rejects new entries in
`.dependency-cruiser-known-violations.json` unless they land on master through a merged PR labelled
`allowlist-restore`. A direct push to master that adds entries fails CI even when `lint:deps` passes.
Removing stale entries needs no authorization. Applying that label is the owner's decision.
The 4 entries pushed directly in fc339804 were resolved by removing the imports ("route engine settings and rating data through tauri adapters"), not by
authorization: components reach bindings through `adapters/tauri/{engineCompatibility,engineTypes,
statsTypes}.ts`. Prefer that over growing the allowlist. Simulate CI locally with
`pnpm lint:deps:history <master-before> --allow-additions-json <file containing []>` (needs a commit).

## lint:deps baseline drift (2026-12-04)

`node scripts/lint-deps.mjs` fails on master (bac98ac8) and on `refactor/root-layout-split` with identical output (verified via stash before/after): 4 Unlisted `legacy-src-bindings` edges (`engines/settings/{EngineName,EngineSettings,settingsHelpers}.tsx→src/bindings`, `ratings/ratingData.ts→src/bindings`) + 1 Stale (`EnginesPage.tsx→src/bindings`). Cause: bindings usage moved out of EnginesPage.tsx into the settings/ split without updating `.dependency-cruiser-known-violations.json`. Fix = refresh the baseline JSON; out of scope for the RootLayout split.

## e2e cold-cache reload (2026-12-04, fixed)

Root cause found and fixed: first-run webkit failures were not slow transforms. The e2e Tauri mock is
injected via `transformIndexHtml`, which Vite's dep scanner never sees, so `@tauri-apps/api/mocks` was
discovered on the first page load -> "optimized dependencies changed. reloading" -> every open page
reloaded mid-test. Fixed with `optimizeDeps.entries` in `vite.e2e.config.ts`. If a new dep imported
only from `e2e/tauri-mock/` brings flakes back, grep the vite log for "reloading". Reproduce cold by
merging `{ cacheDir: "<empty dir>" }` into the e2e config (leaves the shared `node_modules/.vite` alone).

`useNavigate` is `useCallback`-stable (deps: `from`, router), so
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

## Mantine 9 + jsdom component-test gotchas (engines coverage, 2026-12-06)

- **Tabs keeps every panel mounted under vitest**: `TabsPanel` checks `env !== "test"` before
  using `Activity`; with `NODE_ENV=test` all panels stay in the DOM (inactive ones only get
  `display:none`). Scope queries per panel (`[role="tabpanel"]` containing a known text) instead
  of `document.body`, or hidden panels inflate `querySelectorAll` results.
- **jsdom has no `document.fonts`** — Mantine's autosize Textarea (so `JsonInput`) crashes on
  mount. `src/tests/harness.tsx` now shims it with no-op add/removeEventListener.
- **React 19 routes event-handler errors to `reportError` only if it exists when react-dom is
  evaluated.** To catch them, define `globalThis.reportError` inside `vi.hoisted(...)` (runs
  before imports); a `vi.stubGlobal` in the test body is too late and the error surfaces as a
  vitest "Uncaught Exception" instead.
- **`waitFor` from the harness does not return the predicate's value** — capture the found
  element in a closure variable and assert it after.
- **`e.currentTarget` is null inside async atom updaters**: React nulls it when the handler
  returns, so `setEngines(async prev => { ... e.currentTarget.value ... })` throws after
  `await prev`. EnginesPage's cloud-engine rename had this latent bug (fixed by reading the
  value before the updater). Event-derived values must be captured synchronously.
- **enginesAtom mount pattern** (async `atomWithStorage`): `createStore()` →
  `store.sub(enginesAtom, () => {})` → `waitFor(store.get(enginesAtom) toEqual [])` →
  `store.set(...)` → render; mock `@tauri-apps/plugin-fs`, `@tauri-apps/api/path` (resolve/join
  as `p.join("/")`), `@/utils/directories`, `@tauri-apps/plugin-log` (warn AND error — `unwrap`
  uses both).
- **Mantine DOM shapes that cost debugging time**: NumberInput renders extra control buttons,
  so find file-picker buttons by `button.mantine-Input-input`, not by index; Mantine `FileInput`
  root is `.mantine-FileInput-input` (the hidden `input[type=file]`'s `nextElementSibling` is
  the wrapper div, and its clear button is the other nested button); Checkbox labels live in
  `.mantine-Checkbox-labelWrapper` without the input inside — walk up from the `<label>` until
  an ancestor contains the input; Modal/portal content is in `document.body`, not the render
  container; inline styles serialize via CSSOM (`cursor: pointer` with a space), so match
  `[style*="cursor"]`, not `[style*="cursor:pointer"]`.
- Mocking `swr/immutable` wholesale works for components whose SWR result feeds effects: a
  key-aware mock (`key[0] === "engine-config"` → run the real fetcher, return fixture data)
  covers the fetcher line while keeping data synchronous.

## Mutation testing workflow (coverage + mutation goal, 2026-12-06)

- Two mutators: **Stryker** for TS (`test:mutation:{logic,tabs,ui}` → `reports/mutation/`) and
  **cargo-mutants** for Rust (`scripts/mutate-rust.mjs` → `mutants.out/`, already 100%).
- A full `stryker.config.logic.json` run is ~31 min (6299 mutants). Verify one file with a
  **subset run**: `stryker run stryker.config.logic.json --mutate "src/domain/pgn/export.ts"`
  (~3-4 min; `src/utils/chess.ts` no longer exists after the chess split). `--mutate` accepts
  files outside the config's globs too (e.g. `components/*`).
- Score = `Killed / total`. Statuses: Killed / Survived / Timeout / NoCoverage / RuntimeError.
  The logic config sets `high:80` and no `break`, so it never fails the build — survivors are a
  quality signal, not a gate. Rust gates nothing either.
- **Exclude `.stryker-tmp/**` from vitest discovery** (done in `vite.config.ts`): a Stryker run
  in flight otherwise gets its sandbox copies double-discovered and spuriously "failed".
- Survivors are mostly **killable condition-mutations** (ConditionalExpression 260,
  EqualityOperator 90, LogicalOperator 45, BooleanLiteral 28, ArithmeticOperator 31), clustered
  in `state/store/tree.ts` (132, plus 36 timeouts to triage), `utils/chess.ts` (77),
  `utils/repertoire.ts` (77). StringLiteral (121) and many ConditionalExpression survivors are
  often equivalent.
- Killing an arithmetic/conditional survivor means asserting the **exact** return for an input
  where every term/branch is exercised: `getMaterialDiff` only survived because its test used
  balanced FENs (diff 0), so the 1/3/3/5/9 multipliers never fired — one full-advantage FEN
  (diff 39) kills the cluster.
- **NoCoverage** mutants (57) die by covering the code (coverage work), not by assertions.

## Graphify exclusion rule: tests, stubs, non-application (2026-12-07, revised 2026-12-10)

- User decision: the graphify graph is a **pure application graph** — test nodes, external-dependency nodes and all non-application content (docs, tooling scripts, CI, configs, `.archify` artifacts) stay out. This is NOT a graphify feature — re-apply it after every rebuild/`--update`.
- Mechanism (2026-12-10): `.graphifyignore` excludes test files/configs (`*.test.*`, `e2e/`, `**/tests/`, `**/testutil.rs`, `**/tests.rs`, stryker/vite.e2e/playwright configs), dependency manifests (`package.json`, `Cargo.toml`) and the non-application trees (`scripts/`, `.github/`, `quality/`, `.archify/`, `.agent/`, `reports/`, root configs and `/*.md`, `src-tauri/{build.rs,capabilities/,data/,tauri*.conf.json}`, tauri/editor/quality dotfiles). `graphify-out/.graphify_filter.py` then drops (1) inline `#[cfg(test)]` Rust modules by source-line range — 337 nodes, superseding the old id-matching heuristic that caught 8 — (2) every no-source_file dependency placeholder (243), re-targeting uniquely-resolvable import edges to real symbols (194) and dropping edges to unknown endpoints so the build cannot re-materialize stub nodes, and (3) any node whose `source_file` is outside `src/` + `src-tauri/src/` — the safety net for leaks (e.g. `graphify-out/memory/` docs, which detect always ingests). The label pass (`.graphify_label.py`) inherits community names by member overlap (≥50%) and names reshaped communities manually.
- `to_json` refuses to shrink (#479); a full rebuild with `force=True` is the answer when exclusions shrink the graph (4081 → 4032 → 2813 nodes across the three runs).
- **Rebuild recipe (2026-12-10, after `graphify update`):** `update` writes the unfiltered graph and produces no extract/analysis sidecars, so the manual pipeline is `graphify-out/.graphify_rebuild.py` (detect with `.graphify_build.json` excludes → `extract`) → `.graphify_filter.py` → `.graphify_analyze.py` (cluster + `score_all` + gods/surprises; `cohesion` is required by the label pass) → `.graphify_label.py`, then `generate_html` (the label pass writes `graph.json`/report but not `graph.html`). Run each with `graphify-out/.graphify_python`. `extract` must be called from a script with an `if __name__ == "__main__"` guard or its spawn pool aborts and it falls back to sequential.
- **OVERRIDES in `.graphify_label.py` are keyed by community id, and ids reshuffle on every rebuild.** Stale entries silently rename unrelated communities (the 13 curated ids pointed at different clusters after the 2026-12-10 rebuild). Keep only genuinely new communities there; overlap inheritance from `/tmp/old_communities.json` handles the rest.
- Coverage-check false positive: vision subagents report image coverage as `1` (one pass); the B3.5 line-count check flags every PNG as partial. Exclude image extensions before writing `.graphify_partial.txt`.
- Chunk-03-style memory failures: a ~1.1MB rendered Archify HTML blows the oMLX prefill guard even condensed; extract the SVG region (`data-node-id`/`data-node-kind`/`data-edge-*` attributes) plus the `archify-source-evidence-data` JSON programmatically and emit the chunk fragment in-session.

## Repowise generation with local oMLX (2026-12-04)

- Repowise 0.63.0 sends the repo `max_tokens` setting (default 16,384) as an explicit completion cap. oMLX logged two Qwen completions hitting that exact limit. For this model, Repowise `reasoning: off` sends `enable_thinking: false` per request. A suggested 24,576-token cap and `--concurrency 1` have yet to be verified with a generation run.
- After a partial stale run, inspect `.repowise/jobs/` for the failed page IDs. Here `--unwritten --dry-run` selected five different module pages. Explicit `--page` selectors with `--cascade none` matched the job's five failures in dry run.

## Aggregate phases — lessons (2026-12-10)

- **A version/id that lives in the wrong frame is a stale version.** Both
  review blockers were runtime breaks invisible to tsc and to the tests as
  written: phase 2's rename changed the shape of *persisted* settings
  (storage data never passes the type checker); phase 5's search id was
  echoed from the first `get_best_moves` frame while a re-search reused the
  process's reader loop. When a value crosses a frame boundary (storage, a
  reused process, a long-lived closure), pin the crossing itself.
- **A pin must test the boundary it names.** The phase-4 boot pin called the
  helper by hand — green without the effect. Phase 5's echo pin tested only
  the first call — blind to re-search. Write the pin against the caller,
  not the helper.
- **Documentary closures are a category.** Stating a contract in code (the
  `None`-marker, key granularity, cache asymmetry) closes an entry honestly
  without enforcing it; the re-tally counts them separately (8 stated).
- **The transaction-body pattern generalises.** Phase 1's `createChildNode`
  (checks first, one commit last) reappears as the coverage transaction
  (one run, one key space), the publish port (seed before place) and the
  reply predicate (`engine_reply_is_current`): every aggregate mutation is a
  pure body whose checks precede its single commit.
- **A closure note must close the entry's own question.** Phase 5's "read
  sides" unified two FEN-turn readers, but T-5/C-1 ask whether *parity*
  agrees with the FEN. Before counting a note as a closure, check it
  against the entry's *assumed at* list.

## Rust quality ratchet: baseline pending, counts dead-code warnings (2026-12-10)

`scripts/quality/metrics.mjs` counts every coded compiler warning (incl.
rustc `dead_code`), not just clippy lints, and `quality.mjs check` fails on
stale improvements as well as regressions. The dead-code cleanup
(`befbd585`/`b84d5716`/`7017194c`) and the merge-guard follow-up (`94f35aaa`)
landed with no `quality/baseline/rust.linux.json` recorded yet — generate the
Rust baseline on the Linux runner after them, or the ratchet reports
"improvement(s) not yet locked in". Baseline generation itself stays deferred
to a native x86_64 runner (Rosetta fails on `gemm-f16`); see current-task.md.

## AppState god-node validation (2026-12-10, Opus review)

- Verdict: `AppState` (main.rs:77, 78 graph edges, #1 god node) is a
  **composition root, not a god object** — zero `impl` blocks. Fan-in =
  43 command handlers taking `State<AppState>` (34 plain + 9 fully qualified
  `crate::AppState` — no import edges, source of the 10 INFERRED graph
  edges), 16 module import edges (double-counted with the function edges;
  dedup 78 → 62), and the db/pool.rs accessor family (13 helper edges).
- **`AppState::default()` binds a TCP socket**: the derived `Default` calls
  `AuthState::default()` → `get_available_addr()` (oauth.rs:31-61).
  Production builds it once (main.rs:264); the chess/game testutil avoids the
  side effect with struct literals (game/testutil.rs:208-238).
- Engine pressure point (corrected): **16 production accesses across 9
  functions** — `engine_processes` 13 (chess/commands.rs ×12 before its test
  module + main.rs:328), `analysis_cancel_flags` 3 (chess/analysis.rs:71,90,
  230); an earlier "63" counted test modules. An `EngineRegistry` façade is
  a modest candidate, not urgent — `EngineProcess` itself is encapsulated
  (new/set_options/go/stop/kill_sync/search_id, R-30); what is inlined is
  keyed lookup + lifecycle, not process I/O.
- `DatabaseCacheInvalidation` (pool.rs:196-218) **removes** the
  player_catalogs + position_caches entries on both `new()` and `Drop` —
  eviction at either end of the write (R-13), not restore.
- The DB façade is partial: `pgn_offsets` is the PGN reader's offset cache
  (pgn.rs), not a DB resource; `duckdb_connection_pool` is accessed directly
  in db/maintenance.rs; `aixchess_extension_path` in db/search.rs ×2 + the
  setter in main.rs.
- Phase-label correction: phase 3's transaction was `computeTreeCoverage`
  (TS, repertoire.ts); `progress.rs` (ProgressStore; 6 production accesses
  across progress.rs/fs.rs/analysis.rs) was not part of it.
